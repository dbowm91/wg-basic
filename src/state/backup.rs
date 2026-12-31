//! Backup, restore, and validation of the durable state database.
//!
//! # Backup
//!
//! Backup uses SQLite's **online backup API**, never a `cp` of a live WAL
//! database. Copying `state.db` while WAL sidecars hold committed transactions
//! produces a file that is missing recent commits, which is worse than an
//! obviously stale backup because it looks intact.
//!
//! The store's own mutation lock is held for the duration. The database is
//! small, so serializing is cheap, and it turns "backup corresponds to
//! generation N" from a hopeful claim into a receipt the caller can rely on.
//!
//! # Restore
//!
//! Restore is **offline and exclusive**. It never writes into a database a live
//! store still owns, and it never touches the kernel: after a restore, ordinary
//! startup reconciliation does that, under the ordinary owner-tag rules. A
//! restored database is not authority over unrelated host state.
//!
//! The order is validate-then-replace. A candidate is proved readable,
//! integrity-clean, not-newer-than-this-binary, migratable, and fully loadable
//! into typed state **before** anything replaces the target. A failure at any
//! step leaves the original database exactly as it was.
//!
//! # Secret handling
//!
//! Backups contain server private keys, client private keys, and preshared
//! keys. A backup is a second copy of the secrets, never a sanitized export:
//! every artifact is created `0600`, the temporary file is owned by this
//! operation and removed on failure, and no receipt or diagnostic ever carries
//! row contents.

use super::{
    error::StateError,
    inuse,
    schema::{self},
    store::StateStore,
};
use crate::domain::{validate_desired_state, DesiredGeneration, InstallationId};
use rusqlite::backup::{Backup, StepResult};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(feature = "update-test-fixtures")]
use std::fs::OpenOptions;

/// How many pages the online backup copies per step.
///
/// The backup API is stepwise; a bounded step keeps the loop simple and the
/// worst-case pause per step small.
const PAGES_PER_STEP: i32 = 64;

/// How many times the backup loop will step before giving up.
///
/// A small database needs one or two steps. The bound exists so a pathological
/// page count cannot spin forever.
const MAX_BACKUP_STEPS: u32 = 1_000_000;

/// How long to wait when the backup source reports itself busy or locked.
const TRANSIENT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(50);

/// How a completed backup ended.
///
/// A backup that did not fully complete is an error, not a receipt: a partial
/// file is never promoted into place. This enum exists so the receipt can say
/// so explicitly rather than leaving it implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackupDisposition {
    /// The full source database was copied and the result is in place.
    Complete,
}

/// What a backup produced.
///
/// Carries only identifiers and locations. It never carries row contents, so it
/// is safe to log or print in full.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupReceipt {
    /// The installation identity of the source database.
    pub installation_id: InstallationId,
    /// The desired generation the snapshot corresponds to.
    pub generation: DesiredGeneration,
    /// The schema version of the source database.
    pub schema_version: i64,
    /// Where the backup was written.
    pub destination: PathBuf,
    pub disposition: BackupDisposition,
}

/// What a restore validated and replaced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreReceipt {
    /// The installation identity carried by the restored database.
    pub installation_id: InstallationId,
    /// The desired generation carried by the restored database.
    pub generation: DesiredGeneration,
    /// The schema version after pending migrations were applied.
    pub schema_version: i64,
    /// The target that now holds the restored database.
    pub target: PathBuf,
    /// The previous target contents, retained for operator recovery.
    ///
    /// `None` when the target did not previously exist.
    pub previous_retained_at: Option<PathBuf>,
}

/// Secret-free verification of a candidate state database.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateVerification {
    pub path: PathBuf,
    pub installation_id: InstallationId,
    pub generation: DesiredGeneration,
    pub schema_version: i64,
    pub supported_schema_version: i64,
    pub integrity_ok: bool,
    pub foreign_keys_ok: bool,
    pub would_migrate: bool,
    pub too_new: bool,
}

/// Verifies the candidate without applying migrations or writing to it.
///
/// The report is produced for any readable candidate with a positive schema
/// version, even when its integrity or foreign-key checks fail; those verdicts
/// are reported as booleans so the caller can render them. A candidate that
/// cannot be opened, or whose schema version is not positive, is refused as an
/// error, matching restore validation.
pub fn verify_candidate_readonly(candidate: &Path) -> Result<CandidateVerification, StateError> {
    verify_candidate_path(candidate)?;
    let connection = open_read_only(candidate)?;
    let integrity_ok = quick_check_ok(&connection).unwrap_or(false);
    let foreign_keys_ok = matches!(any_row(&connection, "PRAGMA foreign_key_check"), Ok(false));
    let schema_version = user_version(&connection)?;
    if schema_version <= 0 {
        return Err(StateError::SchemaVersionInvalid(schema_version));
    }
    let supported_schema_version = schema::supported_version();
    let installation_id = read_installation_id(&connection)?;
    let generation = read_generation(&connection)?;
    Ok(CandidateVerification {
        path: candidate.to_path_buf(),
        installation_id,
        generation,
        schema_version,
        supported_schema_version,
        integrity_ok,
        foreign_keys_ok,
        would_migrate: schema_version < supported_schema_version,
        too_new: schema_version > supported_schema_version,
    })
}

impl StateStore {
    /// Writes a consistent snapshot of this store to `destination`.
    ///
    /// The mutation lock is held for the whole operation. The receipt is
    /// derived from the verified artifact, so its generation and schema version
    /// describe the bytes that were actually written. The destination must not
    /// already exist: overwriting is refused rather than done unsafely, because
    /// the safe operation here is to choose a new path.
    pub fn backup(&self, destination: impl AsRef<Path>) -> Result<BackupReceipt, StateError> {
        let _maintenance = super::MaintenanceLease::shared(self.path())
            .map_err(|_| StateError::MaintenanceLeaseUnavailable)?;
        let destination = destination.as_ref();
        let connection = self.lock()?;
        let installation_id = read_installation_id(&connection)?;

        prepare_destination(destination)?;
        let temporary = temporary_artifact(destination, ".backup")?;

        let outcome = (|| -> Result<(DesiredGeneration, i64), StateError> {
            create_private_file(&temporary)?;
            let mut target = rusqlite::Connection::open_with_flags(
                &temporary,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(StateError::database)?;

            {
                // The online backup API takes a consistent snapshot of a live
                // database; this is why backup is not a file copy.
                let backup = Backup::new(&connection, &mut target).map_err(StateError::database)?;
                let mut remaining = MAX_BACKUP_STEPS;
                loop {
                    match backup.step(PAGES_PER_STEP).map_err(StateError::database)? {
                        StepResult::Done => break,
                        StepResult::More => {
                            remaining -= 1;
                            if remaining == 0 {
                                // The artifact is still owned by this operation and
                                // is removed by the caller, so an unfinished copy is
                                // never left behind looking like a backup.
                                return Err(StateError::Corrupt("backup did not converge"));
                            }
                        }
                        // A busy or locked source is transient. Retry rather than
                        // treat it as completion, but keep it inside the same bound
                        // so a contended source cannot spin forever.
                        StepResult::Busy | StepResult::Locked => {
                            remaining -= 1;
                            if remaining == 0 {
                                return Err(StateError::Corrupt("backup source stayed busy"));
                            }
                            std::thread::sleep(TRANSIENT_BACKOFF);
                        }
                        // `StepResult` is `#[non_exhaustive]`, so an unhandled
                        // variant is treated as a failure rather than completion.
                        _ => return Err(StateError::Corrupt("backup ended unexpectedly")),
                    }
                }
            }

            target
                .close()
                .map_err(|(_, _)| StateError::Corrupt("backup could not be finalized"))?;
            crate::state::privacy::restrict_secret(&temporary)
                .map_err(|_| StateError::Corrupt("backup permissions could not be narrowed"))?;
            sync_file(&temporary)?;
            verify_candidate(&temporary)?;
            let artifact = open_read_only(&temporary)?;
            if read_installation_id(&artifact)? != installation_id {
                return Err(StateError::Corrupt(
                    "backup verification did not match its installation identity",
                ));
            }
            let generation = read_generation(&artifact)?;
            let schema_version = user_version(&artifact)?;
            drop(artifact);
            promote(&temporary, destination)?;
            Ok((generation, schema_version))
        })();

        if outcome.is_err() {
            // Only this operation's own temporary artifact is removed. The
            // destination was never touched, and nothing else is deleted.
            let _ = fs::remove_file(&temporary);
        }

        let (generation, schema_version) = outcome?;
        Ok(BackupReceipt {
            installation_id,
            generation,
            schema_version,
            destination: destination.to_path_buf(),
            disposition: BackupDisposition::Complete,
        })
    }
}

/// Restores `candidate` into `target` after validating it.
///
/// The caller must have stopped the management service. This function refuses
/// if this process still holds the target or candidate open, and it never
/// contacts the kernel.
pub fn restore(
    candidate: impl AsRef<Path>,
    target: impl AsRef<Path>,
) -> Result<RestoreReceipt, StateError> {
    let candidate = candidate.as_ref();
    let target = target.as_ref();
    let _lease = super::ServiceLease::acquire(target)
        .map_err(|_| StateError::MaintenanceLeaseUnavailable)?;
    let _maintenance = super::MaintenanceLease::exclusive(target)
        .map_err(|_| StateError::MaintenanceLeaseUnavailable)?;

    if inuse::is_open_in_this_process(target) {
        return Err(StateError::TargetInUse);
    }
    if inuse::is_open_in_this_process(candidate) {
        return Err(StateError::CandidateInUse);
    }
    validate_candidate(candidate)?;
    verify_target_parent(target)?;

    // Everything below works on a private copy. The candidate is an operator
    // artifact and must not be modified in place by migrating it.
    let staging = temporary_artifact(target, ".restore")?;
    let outcome = stage_restore(candidate, &staging, target);

    let staged = match outcome {
        Ok(result) => result,
        Err(error) => {
            // A failed restore must leave the original database untouched. The
            // staging artifact belongs to this operation alone.
            let _ = fs::remove_file(&staging);
            for suffix in ["-wal", "-shm"] {
                let _ = fs::remove_file(sidecar_path(&staging, suffix));
            }
            return Err(error);
        }
    };

    Ok(RestoreReceipt {
        installation_id: staged.installation_id,
        generation: staged.generation,
        schema_version: staged.schema_version,
        target: target.to_path_buf(),
        previous_retained_at: staged.previous,
    })
}

/// What one validated, migrated staging copy carried into the target.
struct StagedRestore {
    installation_id: InstallationId,
    generation: DesiredGeneration,
    schema_version: i64,
    previous: Option<PathBuf>,
}

/// Validates the candidate, migrates the staging copy, and replaces the target.
///
/// Returns the staged copy's own identity, desired generation, post-migration
/// schema version, and retained previous target.
fn stage_restore(
    candidate: &Path,
    staging: &Path,
    target: &Path,
) -> Result<StagedRestore, StateError> {
    create_private_file(staging)?;

    {
        let mut connection = rusqlite::Connection::open_with_flags(
            staging,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE,
        )
        .map_err(StateError::database)?;
        schema::configure_for_restore(&connection)?;
        let source = open_read_only(candidate)?;
        {
            let backup = Backup::new(&source, &mut connection).map_err(StateError::database)?;
            backup
                .run_to_completion(PAGES_PER_STEP, std::time::Duration::from_millis(0), None)
                .map_err(StateError::database)?;
        }
    }

    // Validate the *staged* copy: same bytes as the candidate, but it is ours,
    // so migrations may be applied without touching the operator's file.
    let inspection = StateStore::open_staging_for_restore(staging)?;
    let schema_version = inspection.schema_version()?;
    let persisted = inspection.load()?;
    validate_desired_state(&persisted.state).map_err(StateError::Validation)?;
    let product = inspection.load_product()?;
    super::store::product::validate_product(&persisted.state, &product.state)?;
    if schema_version >= super::store::product::PRODUCT_COVERAGE_SINCE_SCHEMA_VERSION {
        super::store::product::validate_product_coverage(&persisted.state, &product.state)?;
    }
    // Convergence evidence is not enforced by a CHECK constraint, so a tampered
    // or partially written database could carry an untypable generation. Refuse
    // it before promotion rather than installing a store whose convergence view
    // cannot be read.
    let _ = inspection.convergence()?;
    let metadata = inspection.installation_metadata()?;
    // The receipt describes the validated staged copy, not a path that could
    // have been re-read or replaced while the copy was made.
    let installation_id = metadata.installation_id;
    let generation = metadata.desired_generation;
    if persisted.generation != generation {
        return Err(StateError::Corrupt(
            "desired generation does not match the installation row",
        ));
    }
    drop(inspection);

    crate::state::privacy::restrict_secret(staging)
        .map_err(|_| StateError::Corrupt("restored database permissions are unsafe"))?;
    sync_file(staging)?;

    #[cfg(all(unix, feature = "update-test-fixtures"))]
    wait_at_update_fixture_restore_gate(target)?;

    let previous = replace_target(staging, target)?;
    Ok(StagedRestore {
        installation_id,
        generation,
        schema_version,
        previous,
    })
}

#[cfg(all(unix, feature = "update-test-fixtures"))]
fn wait_at_update_fixture_restore_gate(target: &Path) -> Result<(), StateError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = parent_of(target)?;
    let gate = parent.join(".update-fixture-restore-gate");
    let metadata = match fs::symlink_metadata(&gate) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(StateError::Corrupt("fixture restore gate is unsafe")),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != current_uid()
        || metadata.mode() & 0o777 != 0o600
        || fs::read(&gate).map_err(|_| StateError::Corrupt("fixture restore gate is unsafe"))?
            != b"pause"
    {
        return Err(StateError::Corrupt("fixture restore gate is unsafe"));
    }
    let entered = parent.join(".update-fixture-restore-entered");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(entered)
        .map_err(|_| StateError::Corrupt("fixture restore gate is unsafe"))?;
    while gate.exists() {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Ok(())
}

/// Atomically installs `staging` as `target`, retaining the previous target.
///
/// The previous contents are moved aside rather than deleted, so a restore that
/// turns out to be wrong is still recoverable. The retained name is
/// deterministic so operators can find it without reading a log. A failure
/// after the previous target was moved aside restores it, so a failed restore
/// never leaves the live database missing or half-replaced.
fn replace_target(staging: &Path, target: &Path) -> Result<Option<PathBuf>, StateError> {
    let parent = parent_of(target)?;
    let previous = match fs::symlink_metadata(target) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            let retained = retained_previous_path(target);
            // The deterministic retained name holds the last recovery copy.
            // Move that earlier copy aside first, so a failure later in this
            // replacement can put both target and previous recovery copy back.
            let preserved = preserve_retained_previous(&retained)?;
            if fs::rename(target, &retained).is_err() {
                restore_preserved_previous(&retained, preserved.as_deref());
                return Err(StateError::Corrupt("previous target could not be retained"));
            }
            // SQLite sidecars belong to the database they were written for:
            // they must move with the retained copy, never stay beside the
            // restored one.
            let mut moved_sidecars = Vec::new();
            for suffix in ["-wal", "-shm"] {
                match move_if_present(
                    &sidecar_path(target, suffix),
                    &sidecar_path(&retained, suffix),
                    "previous target could not be retained",
                ) {
                    Ok(true) => moved_sidecars.push(suffix),
                    Ok(false) => {}
                    Err(error) => {
                        restore_retained_sidecars_and_target(target, &retained, &moved_sidecars);
                        restore_preserved_previous(&retained, preserved.as_deref());
                        return Err(error);
                    }
                }
            }
            if let Err(error) = sync_directory(&parent) {
                restore_retained_sidecars_and_target(target, &retained, &moved_sidecars);
                restore_preserved_previous(&retained, preserved.as_deref());
                return Err(error);
            }
            Some((retained, preserved))
        }
        Ok(_) => return Err(StateError::Corrupt("existing target is not a regular file")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            for suffix in ["-wal", "-shm"] {
                remove_file_if_present(
                    &sidecar_path(target, suffix),
                    "stale target sidecar could not be removed",
                )?;
            }
            None
        }
        Err(_) => {
            return Err(StateError::Corrupt(
                "existing target could not be inspected",
            ))
        }
    };

    // Move the staged database's sidecars into place before the main file
    // appears, so SQLite can never open the restored database without the WAL
    // that belongs to it.
    let mut moved_staging_sidecars: Vec<(PathBuf, PathBuf)> = Vec::new();
    for suffix in ["-wal", "-shm"] {
        let from = sidecar_path(staging, suffix);
        let to = sidecar_path(target, suffix);
        match move_if_present(
            &from,
            &to,
            "restored database sidecar could not be installed",
        ) {
            Ok(true) => moved_staging_sidecars.push((from, to)),
            Ok(false) => {}
            Err(error) => {
                rollback_replacement(
                    staging,
                    target,
                    previous.as_ref(),
                    &moved_staging_sidecars,
                    false,
                );
                return Err(error);
            }
        }
    }
    if fs::rename(staging, target).is_err() {
        rollback_replacement(
            staging,
            target,
            previous.as_ref(),
            &moved_staging_sidecars,
            false,
        );
        return Err(StateError::Corrupt(
            "restored database could not be installed",
        ));
    }
    // The directory entry, not just the file contents, must be durable.
    if let Err(error) = sync_directory(&parent) {
        rollback_replacement(
            staging,
            target,
            previous.as_ref(),
            &moved_staging_sidecars,
            true,
        );
        return Err(error);
    }
    if let Some((_, preserved)) = &previous {
        discard_preserved_previous(preserved.as_deref());
    }
    Ok(previous.map(|(retained, _)| retained))
}

/// Moves an existing deterministic retained copy and its sidecars out of the
/// way before a new restore replaces them. The unique sibling name keeps the
/// last recovery copy safe until the new replacement is durable.
fn preserve_retained_previous(retained: &Path) -> Result<Option<PathBuf>, StateError> {
    let mut present = false;
    for path in [
        retained.to_path_buf(),
        sidecar_path(retained, "-wal"),
        sidecar_path(retained, "-shm"),
    ] {
        match fs::symlink_metadata(&path) {
            Ok(_) => present = true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(StateError::Corrupt(
                    "previous retained target could not be inspected",
                ))
            }
        }
    }
    if !present {
        return Ok(None);
    }
    let preserved = temporary_artifact(retained, ".prior")?;
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (from, to) in [
        (retained.to_path_buf(), preserved.clone()),
        (
            sidecar_path(retained, "-wal"),
            sidecar_path(&preserved, "-wal"),
        ),
        (
            sidecar_path(retained, "-shm"),
            sidecar_path(&preserved, "-shm"),
        ),
    ] {
        match move_if_present(
            &from,
            &to,
            "previous retained target could not be preserved",
        ) {
            Ok(true) => moved.push((from, to)),
            Ok(false) => {}
            Err(error) => {
                for (from, to) in moved.iter().rev() {
                    let _ = fs::rename(to, from);
                }
                return Err(error);
            }
        }
    }
    Ok(Some(preserved))
}

/// Puts the earlier recovery copy back under its deterministic name after a
/// failed replacement. Best effort: the original failure is what is reported.
fn restore_preserved_previous(retained: &Path, preserved: Option<&Path>) {
    let Some(preserved) = preserved else {
        return;
    };
    let _ = fs::remove_file(retained);
    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(sidecar_path(retained, suffix));
    }
    let _ = move_if_present(
        preserved,
        retained,
        "previous retained target could not be restored",
    );
    for suffix in ["-wal", "-shm"] {
        let _ = move_if_present(
            &sidecar_path(preserved, suffix),
            &sidecar_path(retained, suffix),
            "previous retained target could not be restored",
        );
    }
    if let Ok(parent) = parent_of(retained) {
        let _ = sync_directory(&parent);
    }
}

/// Removes the superseded recovery copy only after the replacement is durable.
fn discard_preserved_previous(preserved: Option<&Path>) {
    let Some(preserved) = preserved else {
        return;
    };
    let _ = fs::remove_file(preserved);
    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(sidecar_path(preserved, suffix));
    }
}

/// Undoes a partial replacement and restores the earlier retained copy too.
fn rollback_replacement(
    staging: &Path,
    target: &Path,
    previous: Option<&(PathBuf, Option<PathBuf>)>,
    moved_staging_sidecars: &[(PathBuf, PathBuf)],
    installed: bool,
) {
    restore_previous_target(
        staging,
        target,
        previous.map(|(retained, _)| retained.as_path()),
        moved_staging_sidecars,
        installed,
    );
    if let Some((retained, preserved)) = previous {
        restore_preserved_previous(retained, preserved.as_deref());
    }
}

/// Puts the target and its already-moved sidecars back beside the original name.
fn restore_retained_sidecars_and_target(target: &Path, retained: &Path, moved: &[&str]) {
    for suffix in moved.iter().rev() {
        let _ = fs::rename(sidecar_path(retained, suffix), sidecar_path(target, suffix));
    }
    let _ = fs::rename(retained, target);
    if let Ok(parent) = parent_of(target) {
        let _ = sync_directory(&parent);
    }
}

/// Undoes a partial target replacement after the previous target was retained.
///
/// Restores the retained database and its sidecars (or the absent-target
/// state), returns the staged database to its staging path, and restores any
/// staged sidecars that were already moved beside the target. Rollback is best
/// effort: the original failure is what the caller reports.
fn restore_previous_target(
    staging: &Path,
    target: &Path,
    previous: Option<&Path>,
    moved_staging_sidecars: &[(PathBuf, PathBuf)],
    installed: bool,
) {
    if installed {
        // Put the staged database back so the caller's staging cleanup finds
        // and removes it.
        let _ = fs::rename(target, staging);
    }
    for (from, to) in moved_staging_sidecars.iter().rev() {
        let _ = fs::rename(to, from);
    }
    if let Some(retained) = previous {
        let _ = fs::remove_file(target);
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(sidecar_path(target, suffix));
            let _ = fs::rename(sidecar_path(retained, suffix), sidecar_path(target, suffix));
        }
        let _ = fs::rename(retained, target);
    } else {
        let _ = fs::remove_file(target);
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(sidecar_path(target, suffix));
        }
    }
    if let Ok(parent) = parent_of(target) {
        let _ = sync_directory(&parent);
    }
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = path.as_os_str().to_os_string();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
}

fn remove_file_if_present(path: &Path, message: &'static str) -> Result<(), StateError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(StateError::Corrupt(message)),
    }
}

fn move_if_present(from: &Path, to: &Path, message: &'static str) -> Result<bool, StateError> {
    match fs::symlink_metadata(from) {
        Ok(_) => {
            fs::rename(from, to).map_err(|_| StateError::Corrupt(message))?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(StateError::Corrupt(message)),
    }
}

/// Validates a restore candidate before anything is copied or replaced.
pub fn validate_candidate(candidate: &Path) -> Result<(), StateError> {
    verify_candidate(candidate)?;
    let connection = open_read_only(candidate)?;
    let found = user_version(&connection)?;
    let supported = schema::supported_version();
    if found > supported {
        return Err(StateError::SchemaTooNew { found, supported });
    }
    Ok(())
}

/// Validates the candidate's path, ownership, permissions, and sidecars.
fn verify_candidate_path(candidate: &Path) -> Result<(), StateError> {
    let metadata = crate::state::privacy::inspect(candidate, current_uid()).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            StateError::DatabaseNotFound {
                path: candidate.display().to_string(),
            }
        } else {
            StateError::DatabaseOpenFailed
        }
    })?;
    if metadata.is_symlink {
        return Err(StateError::DatabaseIsSymlink {
            path: candidate.display().to_string(),
        });
    }
    if !metadata.is_file {
        return Err(StateError::DatabaseNotRegularFile {
            path: candidate.display().to_string(),
        });
    }
    if metadata.owner != current_uid() {
        return Err(StateError::DatabaseWrongOwner {
            path: candidate.display().to_string(),
            owner: metadata.owner,
            expected: current_uid(),
        });
    }
    if metadata.mode & 0o077 != 0 {
        return Err(StateError::DatabaseTooPermissive {
            path: candidate.display().to_string(),
        });
    }

    for suffix in ["-wal", "-shm"] {
        if fs::symlink_metadata(sidecar_path(candidate, suffix)).is_ok() {
            return Err(StateError::Busy);
        }
    }
    Ok(())
}

fn verify_candidate(candidate: &Path) -> Result<(), StateError> {
    verify_candidate_path(candidate)?;
    let connection = open_read_only(candidate)?;
    // `quick_check` is enough to reject a malformed or truncated file, and it
    // runs against the read-only handle so a candidate is never written. It
    // runs before the header reads so a damaged file reports an integrity
    // failure rather than a generic SQLite error.
    if !quick_check_ok(&connection).map_err(|_| StateError::IntegrityCheckFailed)? {
        return Err(StateError::IntegrityCheckFailed);
    }
    if any_row(&connection, "PRAGMA foreign_key_check")? {
        return Err(StateError::IntegrityCheckFailed);
    }
    let schema_version = user_version(&connection)?;
    if schema_version <= 0 {
        return Err(StateError::SchemaVersionInvalid(schema_version));
    }
    Ok(())
}

fn quick_check_ok(connection: &rusqlite::Connection) -> Result<bool, rusqlite::Error> {
    connection
        .query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
        .map(|verdict| verdict == "ok")
}

/// Refuses a backup destination that is not a safe, new, private path.
fn prepare_destination(destination: &Path) -> Result<(), StateError> {
    if destination.as_os_str().is_empty() {
        return Err(StateError::MissingPath);
    }
    let parent = parent_of(destination)?;
    let metadata = crate::state::privacy::inspect(&parent, current_uid()).map_err(|_| {
        StateError::MissingParent {
            path: parent.display().to_string(),
        }
    })?;
    if !metadata.is_dir {
        return Err(StateError::ParentNotDirectory {
            path: parent.display().to_string(),
        });
    }
    if metadata.owner != current_uid() {
        return Err(StateError::ParentWrongOwner {
            path: parent.display().to_string(),
            owner: metadata.owner,
            expected: current_uid(),
        });
    }
    if metadata.mode & 0o022 != 0 {
        return Err(StateError::ParentTooPermissive {
            path: parent.display().to_string(),
        });
    }
    match fs::symlink_metadata(destination) {
        // An existing destination is refused rather than replaced: the safe
        // operation is to choose a new path, and an overwrite feature would
        // need its own atomic-replacement justification.
        Ok(_) => Err(StateError::BackupDestinationExists {
            path: destination.display().to_string(),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(StateError::Corrupt(
            "backup destination could not be inspected",
        )),
    }
}

fn verify_target_parent(target: &Path) -> Result<(), StateError> {
    let parent = parent_of(target)?;
    let metadata = crate::state::privacy::inspect(&parent, current_uid()).map_err(|_| {
        StateError::MissingParent {
            path: parent.display().to_string(),
        }
    })?;
    if !metadata.is_dir {
        return Err(StateError::ParentNotDirectory {
            path: parent.display().to_string(),
        });
    }
    if metadata.owner != current_uid() {
        return Err(StateError::ParentWrongOwner {
            path: parent.display().to_string(),
            owner: metadata.owner,
            expected: current_uid(),
        });
    }
    if metadata.mode & 0o022 != 0 {
        return Err(StateError::ParentTooPermissive {
            path: parent.display().to_string(),
        });
    }
    Ok(())
}

/// Opens the candidate read-only, so validation can never modify it.
fn open_read_only(path: &Path) -> Result<rusqlite::Connection, StateError> {
    // A normal read-only open of a WAL-mode database can still create -wal and
    // -shm sidecars. Immutable mode reads only the main file and guarantees
    // inspection never changes the candidate or depends on live WAL state.
    // Portable: canonicalize macOS symlink components before NOFOLLOW.
    let canonical = fs::canonicalize(path).map_err(|_| StateError::DatabaseOpenFailed)?;
    let uri_path = canonical.to_string_lossy();
    let mut uri = String::from("file:");
    for byte in uri_path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/:._-".contains(&byte) {
            uri.push(byte as char);
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    rusqlite::Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| StateError::DatabaseOpenFailed)
}

/// Creates a file that only this user can read, even if it did not exist.
///
/// The mode is applied at creation rather than afterwards, so there is no
/// window in which a secret-bearing artifact is world-readable.
fn create_private_file(path: &Path) -> Result<(), StateError> {
    crate::state::privacy::create_secret_file(path)
        .map(|_| ())
        .map_err(|_| StateError::Corrupt("backup artifact could not be created"))
}

/// A unique temporary name beside the final destination.
///
/// Beside the destination rather than in `/tmp` so the rename is within one
/// filesystem and therefore atomic. The random suffix means a crash-left
/// artifact from an earlier process (or a reused PID) cannot block a later
/// backup or restore by colliding with its staging name.
fn temporary_artifact(destination: &Path, suffix: &str) -> Result<PathBuf, StateError> {
    let parent = parent_of(destination)?;
    let name = destination
        .file_name()
        .ok_or(StateError::MissingPath)?
        .to_string_lossy()
        .into_owned();
    Ok(parent.join(format!(".{name}{suffix}.{}", uuid::Uuid::new_v4())))
}

/// Installs a finished artifact under its final name without overwriting.
///
/// A hard link is atomic and fails when the destination already exists, so a
/// concurrent creator between destination inspection and installation is
/// refused rather than silently replaced. The temporary name is then removed.
fn promote(temporary: &Path, destination: &Path) -> Result<(), StateError> {
    promote_with(temporary, destination, sync_directory)
}

/// Installs the artifact with an injectable durability step.
///
/// The destination only becomes durable once its parent directory entry is
/// synced. A sync failure rolls the just-created destination back, so a backup
/// that reports failure never leaves a destination behind. Once durable, a
/// leftover temporary name is cleanup only and cannot turn success into
/// failure.
fn promote_with(
    temporary: &Path,
    destination: &Path,
    mut sync: impl FnMut(&Path) -> Result<(), StateError>,
) -> Result<(), StateError> {
    match fs::hard_link(temporary, destination) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(StateError::BackupDestinationExists {
                path: destination.display().to_string(),
            });
        }
        Err(_) => return Err(StateError::Corrupt("backup could not be installed")),
    }
    let parent = parent_of(destination)?;
    if let Err(error) = sync(&parent) {
        // A failed promotion must not leave a destination behind. Report a
        // failed rollback explicitly instead of hiding it behind the original
        // durability error; when cleanup succeeds, the original error is what
        // the caller sees.
        remove_file_if_present(
            destination,
            "backup rollback could not remove the destination",
        )?;
        sync(&parent)?;
        return Err(error);
    }
    let _ = fs::remove_file(temporary);
    Ok(())
}

/// Where the previous target contents are retained after a restore.
pub fn retained_previous_path(target: &Path) -> PathBuf {
    match target.file_name() {
        Some(name) => parent_of(target)
            .unwrap_or_else(|_| target.to_path_buf())
            .join(format!("{}.pre-restore", name.to_string_lossy())),
        None => target.to_path_buf(),
    }
}

fn parent_of(path: &Path) -> Result<PathBuf, StateError> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => Ok(parent.to_path_buf()),
        // A bare relative file name (`backup.db`) lives in the current
        // directory, not in an unrepresentable empty parent.
        Some(_) => Ok(PathBuf::from(".")),
        None => Err(StateError::MissingParent {
            path: path.display().to_string(),
        }),
    }
}

fn read_installation_id(connection: &rusqlite::Connection) -> Result<InstallationId, StateError> {
    let raw: String = connection
        .query_row(
            "SELECT installation_id FROM installation WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .map_err(StateError::database)?;
    raw.parse::<InstallationId>()
        .map_err(|_| StateError::Corrupt("installation identity is not valid"))
}

fn read_generation(connection: &rusqlite::Connection) -> Result<DesiredGeneration, StateError> {
    let raw: i64 = connection
        .query_row(
            "SELECT desired_generation FROM installation WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .map_err(StateError::database)?;
    DesiredGeneration::from_storage(raw).ok_or(StateError::Corrupt(
        "stored desired generation is not valid",
    ))
}

fn user_version(connection: &rusqlite::Connection) -> Result<i64, StateError> {
    connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)
}

fn any_row(connection: &rusqlite::Connection, query: &str) -> Result<bool, StateError> {
    let mut statement = connection.prepare(query).map_err(StateError::database)?;
    let mut rows = statement.query([]).map_err(StateError::database)?;
    match rows.next() {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(_) => Err(StateError::IntegrityCheckFailed),
    }
}

fn sync_file(path: &Path) -> Result<(), StateError> {
    // Windows `FlushFileBuffers` requires write access. A read-only open
    // makes the durability sync fail after a successful backup.
    let mut handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|_| StateError::Corrupt("artifact could not be synced"))?;
    // `File::sync_all` is `fsync(2)`. The database's own durability contract
    // also sets `synchronous = FULL`; this covers the file we just created.
    handle
        .flush()
        .map_err(|_| StateError::Corrupt("artifact could not be synced"))?;
    handle
        .sync_all()
        .map_err(|_| StateError::Corrupt("artifact could not be synced"))
}

/// fsyncs the directory so a rename is durable, not just the file contents.
fn sync_directory(path: &Path) -> Result<(), StateError> {
    #[cfg(windows)]
    {
        // NTFS commits the rename itself. `File::open` on a directory does not
        // yield a handle `FlushFileBuffers` accepts.
        let metadata =
            fs::metadata(path).map_err(|_| StateError::Corrupt("directory could not be synced"))?;
        if metadata.is_dir() {
            Ok(())
        } else {
            Err(StateError::Corrupt("directory could not be synced"))
        }
    }
    #[cfg(not(windows))]
    {
        let directory = fs::File::open(path)
            .map_err(|_| StateError::Corrupt("directory could not be synced"))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let _ = directory.as_raw_fd();
        }
        directory
            .sync_all()
            .map_err(|_| StateError::Corrupt("directory could not be synced"))
    }
}

fn current_uid() -> u32 {
    crate::state::privacy::current_uid()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_receipts_carry_no_row_contents() {
        let receipt = BackupReceipt {
            installation_id: InstallationId::new(),
            generation: DesiredGeneration::new(3).unwrap(),
            schema_version: 1,
            destination: PathBuf::from("/tmp/state-backup.db"),
            disposition: BackupDisposition::Complete,
        };
        let rendered = format!("{receipt:?}");
        for forbidden in ["private_key", "secret", "peer"] {
            assert!(!rendered.contains(forbidden), "{forbidden} in {rendered}");
        }
    }

    #[test]
    fn a_retained_previous_target_has_a_deterministic_name() {
        let first = retained_previous_path(Path::new("/var/lib/wg-basic/state.db"));
        let second = retained_previous_path(Path::new("/var/lib/wg-basic/state.db"));
        assert_eq!(first, second);
        assert_eq!(
            first,
            PathBuf::from("/var/lib/wg-basic/state.db.pre-restore")
        );
    }

    #[test]
    fn promote_removes_the_temporary_name_once_the_destination_is_durable() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-promote-ok-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let temporary = root.join("temporary");
        let destination = root.join("destination.db");
        fs::write(&temporary, b"replacement").unwrap();

        promote(&temporary, &destination).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"replacement");
        assert!(!temporary.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_durability_failure_rolls_back_the_promoted_destination() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-promote-sync-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let temporary = root.join("temporary");
        let destination = root.join("destination.db");
        fs::write(&temporary, b"replacement").unwrap();

        let mut calls = 0;
        let error = promote_with(&temporary, &destination, |_| {
            calls += 1;
            if calls == 1 {
                Err(StateError::Corrupt("simulated directory sync failure"))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert!(
            matches!(
                error,
                StateError::Corrupt("simulated directory sync failure")
            ),
            "the original durability failure must be preserved when cleanup succeeds: {error:?}"
        );
        assert!(
            !destination.exists(),
            "a failed promotion must not leave a destination behind"
        );
        assert_eq!(fs::read(&temporary).unwrap(), b"replacement");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_rollback_is_reported_instead_of_the_original_sync_error() {
        let root = std::env::temp_dir().join(format!(
            "wg-basic-promote-rollback-remove-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let temporary = root.join("temporary");
        let destination = root.join("destination.db");
        fs::write(&temporary, b"replacement").unwrap();

        let error = promote_with(&temporary, &destination, |_| {
            // Replace the just-linked destination with a directory so the
            // rollback removal cannot unlink it.
            fs::remove_file(&destination).unwrap();
            fs::create_dir(&destination).unwrap();
            Err(StateError::Corrupt("simulated directory sync failure"))
        })
        .unwrap_err();
        assert!(
            matches!(
                error,
                StateError::Corrupt("backup rollback could not remove the destination")
            ),
            "an incomplete rollback must be reported: {error:?}"
        );
        assert!(destination.is_dir());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_rollback_resync_is_reported_instead_of_the_original_sync_error() {
        let root = std::env::temp_dir().join(format!(
            "wg-basic-promote-rollback-sync-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let temporary = root.join("temporary");
        let destination = root.join("destination.db");
        fs::write(&temporary, b"replacement").unwrap();

        let mut calls = 0;
        let error = promote_with(&temporary, &destination, |_| {
            calls += 1;
            if calls == 1 {
                Err(StateError::Corrupt("simulated directory sync failure"))
            } else {
                Err(StateError::Corrupt("simulated rollback resync failure"))
            }
        })
        .unwrap_err();
        assert!(
            matches!(
                error,
                StateError::Corrupt("simulated rollback resync failure")
            ),
            "a rollback resync failure must be reported: {error:?}"
        );
        assert!(!destination.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn promote_refuses_a_destination_that_appeared_after_inspection() {
        use std::fs;

        let root =
            std::env::temp_dir().join(format!("wg-basic-promote-race-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let temporary = root.join("temporary");
        let destination = root.join("destination.db");
        fs::write(&temporary, b"replacement").unwrap();
        fs::write(&destination, b"existing").unwrap();

        let error = promote(&temporary, &destination).unwrap_err();
        assert!(
            matches!(error, StateError::BackupDestinationExists { .. }),
            "{error:?}"
        );
        assert_eq!(fs::read(&destination).unwrap(), b"existing");
        assert_eq!(fs::read(&temporary).unwrap(), b"replacement");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_successful_replacement_supersedes_the_previous_retained_copy() {
        let root = std::env::temp_dir().join(format!(
            "wg-basic-restore-supersede-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let target = root.join("state.db");
        let staging = root.join("staging.db");
        let retained = retained_previous_path(&target);
        fs::write(&target, b"old database").unwrap();
        fs::write(&retained, b"older retained database").unwrap();
        fs::write(sidecar_path(&retained, "-wal"), b"older wal").unwrap();
        fs::write(&staging, b"new database").unwrap();

        assert_eq!(
            replace_target(&staging, &target).unwrap(),
            Some(retained.clone())
        );
        assert_eq!(fs::read(&target).unwrap(), b"new database");
        assert_eq!(fs::read(&retained).unwrap(), b"old database");
        assert!(!sidecar_path(&retained, "-wal").exists());
        for entry in fs::read_dir(&root).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".prior"),
                "preserved copy was not discarded: {name}"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_replacement_restores_the_previous_retained_copy() {
        let root = std::env::temp_dir().join(format!(
            "wg-basic-restore-preserve-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let target = root.join("state.db");
        let staging = root.join("staging.db");
        let retained = retained_previous_path(&target);
        fs::write(&target, b"live database").unwrap();
        fs::write(sidecar_path(&target, "-wal"), b"live wal").unwrap();
        fs::write(&retained, b"older retained database").unwrap();
        fs::write(sidecar_path(&retained, "-wal"), b"older wal").unwrap();
        fs::write(sidecar_path(&retained, "-shm"), b"older shm").unwrap();

        // The staging file is absent, so the replacement fails after the live
        // target was moved aside and the older retained copy was preserved.
        let error = replace_target(&staging, &target).unwrap_err();
        assert!(matches!(
            error,
            StateError::Corrupt("restored database could not be installed")
        ));
        assert_eq!(fs::read(&target).unwrap(), b"live database");
        assert_eq!(
            fs::read(sidecar_path(&target, "-wal")).unwrap(),
            b"live wal"
        );
        assert_eq!(fs::read(&retained).unwrap(), b"older retained database");
        assert_eq!(
            fs::read(sidecar_path(&retained, "-wal")).unwrap(),
            b"older wal"
        );
        assert_eq!(
            fs::read(sidecar_path(&retained, "-shm")).unwrap(),
            b"older shm"
        );
        for entry in fs::read_dir(&root).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".prior"),
                "preserved copy was not restored: {name}"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replacing_a_target_moves_its_sidecars_with_it_and_installs_staged_ones() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-restore-sidecar-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let target = root.join("state.db");
        let staging = root.join("staging.db");
        fs::write(&target, b"old database").unwrap();
        fs::write(sidecar_path(&target, "-wal"), b"old wal").unwrap();
        fs::write(sidecar_path(&target, "-shm"), b"old shm").unwrap();
        fs::write(&staging, b"new database").unwrap();
        fs::write(sidecar_path(&staging, "-wal"), b"new wal").unwrap();
        fs::write(sidecar_path(&staging, "-shm"), b"new shm").unwrap();

        let retained = replace_target(&staging, &target).unwrap().unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new database");
        assert_eq!(fs::read(sidecar_path(&target, "-wal")).unwrap(), b"new wal");
        assert_eq!(fs::read(sidecar_path(&target, "-shm")).unwrap(), b"new shm");
        assert!(!sidecar_path(&staging, "-wal").exists());
        assert!(!sidecar_path(&staging, "-shm").exists());
        assert_eq!(fs::read(&retained).unwrap(), b"old database");
        assert_eq!(
            fs::read(sidecar_path(&retained, "-wal")).unwrap(),
            b"old wal"
        );
        assert_eq!(
            fs::read(sidecar_path(&retained, "-shm")).unwrap(),
            b"old shm"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replacing_a_missing_target_removes_stale_sidecars() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-restore-stale-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let target = root.join("state.db");
        let staging = root.join("staging.db");
        fs::write(sidecar_path(&target, "-wal"), b"stale wal").unwrap();
        fs::write(sidecar_path(&target, "-shm"), b"stale shm").unwrap();
        fs::write(&staging, b"new database").unwrap();

        assert!(replace_target(&staging, &target).unwrap().is_none());
        assert_eq!(fs::read(&target).unwrap(), b"new database");
        assert!(!sidecar_path(&target, "-wal").exists());
        assert!(!sidecar_path(&target, "-shm").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn offline_state_restore_can_be_replayed_after_an_interrupted_attempt() {
        use crate::state::StateStore;
        use std::fs;

        let root =
            std::env::temp_dir().join(format!("wg-basic-restore-replay-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let target = root.join("state.db");
        let backup = root.join("state-backup.db");
        let store = StateStore::initialize(&target).unwrap();
        let expected_id = store.installation_metadata().unwrap().installation_id;
        store.backup(&backup).unwrap();
        drop(store);

        // Model a process dying after it has already replaced the live state:
        // the next invocation must be able to apply the same verified backup.
        fs::write(&target, b"partial or incompatible database").unwrap();
        let first = restore(&backup, &target).unwrap();
        assert_eq!(first.installation_id, expected_id);
        let second = restore(&backup, &target).unwrap();
        assert_eq!(second.installation_id, expected_id);
        let restored = StateStore::open(&target).unwrap();
        assert_eq!(
            restored.installation_metadata().unwrap().installation_id,
            expected_id
        );
        assert_eq!(
            restored.schema_version().unwrap(),
            schema::supported_version()
        );
        drop(restored);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_restore_receipt_matches_the_staged_database_identity_and_generation() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-restore-receipt-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let target = root.join("state.db");
        let backup = root.join("state-backup.db");
        let store = StateStore::initialize(&target).unwrap();
        let expected_id = store.installation_metadata().unwrap().installation_id;
        store.backup(&backup).unwrap();
        drop(store);

        // Give the operator candidate a distinct desired generation; the
        // receipt must describe the validated staged database, not a stale
        // pre-copy read or a default.
        {
            let connection = rusqlite::Connection::open(&backup).unwrap();
            connection
                .execute(
                    "UPDATE installation SET desired_generation = 2 WHERE singleton = 1",
                    [],
                )
                .unwrap();
            connection
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        assert!(!sidecar_path(&backup, "-wal").exists());
        assert!(!sidecar_path(&backup, "-shm").exists());

        let receipt = restore(&backup, &target).unwrap();
        let restored = StateStore::open(&target).unwrap();
        let metadata = restored.installation_metadata().unwrap();
        assert_eq!(receipt.installation_id, expected_id);
        assert_eq!(receipt.installation_id, metadata.installation_id);
        assert_eq!(receipt.generation, DesiredGeneration::new(2).unwrap());
        assert_eq!(receipt.generation, metadata.desired_generation);
        drop(restored);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restoring_a_historical_candidate_leaves_no_migration_snapshot_beside_the_target() {
        use std::fs;

        let root =
            std::env::temp_dir().join(format!("wg-basic-restore-migrate-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let candidate = root.join("candidate.db");
        let target = root.join("state.db");
        crate::state::schema::initialize_at_version_for_test(&candidate, 1).unwrap();
        crate::state::privacy::restrict_secret(&candidate).unwrap();

        let receipt = restore(&candidate, &target).unwrap();
        assert_eq!(receipt.schema_version, schema::supported_version());
        assert!(target.exists());
        for entry in fs::read_dir(&root).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains("pre-migration") && !name.contains(".restore"),
                "unexpected artifact: {name}"
            );
        }
        let restored = StateStore::open(&target).unwrap();
        assert_eq!(
            restored.schema_version().unwrap(),
            schema::supported_version()
        );
        drop(restored);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_install_restores_the_retained_target_and_sidecars() {
        let root = std::env::temp_dir().join(format!(
            "wg-basic-restore-rollback-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let target = root.join("state.db");
        let staging = root.join("staging.db");
        let retained = retained_previous_path(&target);
        fs::write(&target, b"old database").unwrap();
        fs::write(sidecar_path(&target, "-wal"), b"old wal").unwrap();
        fs::write(sidecar_path(&target, "-shm"), b"old shm").unwrap();
        fs::write(&staging, b"new database").unwrap();
        fs::write(sidecar_path(&staging, "-wal"), b"new wal").unwrap();
        fs::write(sidecar_path(&staging, "-shm"), b"new shm").unwrap();

        // Model the partial install: the old target is retained, the staged
        // database is installed, and one staged sidecar is already beside it.
        fs::rename(&target, &retained).unwrap();
        fs::rename(
            sidecar_path(&target, "-wal"),
            sidecar_path(&retained, "-wal"),
        )
        .unwrap();
        fs::rename(
            sidecar_path(&target, "-shm"),
            sidecar_path(&retained, "-shm"),
        )
        .unwrap();
        fs::rename(&staging, &target).unwrap();
        let moved = vec![(
            sidecar_path(&staging, "-wal"),
            sidecar_path(&target, "-wal"),
        )];
        fs::rename(
            sidecar_path(&staging, "-wal"),
            sidecar_path(&target, "-wal"),
        )
        .unwrap();

        restore_previous_target(&staging, &target, Some(&retained), &moved, true);

        assert_eq!(fs::read(&target).unwrap(), b"old database");
        assert_eq!(fs::read(sidecar_path(&target, "-wal")).unwrap(), b"old wal");
        assert_eq!(fs::read(sidecar_path(&target, "-shm")).unwrap(), b"old shm");
        assert!(!retained.exists());
        assert!(!sidecar_path(&retained, "-wal").exists());
        assert_eq!(fs::read(&staging).unwrap(), b"new database");
        assert_eq!(
            fs::read(sidecar_path(&staging, "-wal")).unwrap(),
            b"new wal"
        );
        assert_eq!(
            fs::read(sidecar_path(&staging, "-shm")).unwrap(),
            b"new shm"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_install_into_an_absent_target_removes_partial_files() {
        let root = std::env::temp_dir().join(format!(
            "wg-basic-restore-rollback-absent-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let target = root.join("state.db");
        let staging = root.join("staging.db");
        fs::write(&staging, b"new database").unwrap();
        fs::write(sidecar_path(&staging, "-wal"), b"new wal").unwrap();

        fs::rename(&staging, &target).unwrap();
        let moved = vec![(
            sidecar_path(&staging, "-wal"),
            sidecar_path(&target, "-wal"),
        )];
        fs::rename(
            sidecar_path(&staging, "-wal"),
            sidecar_path(&target, "-wal"),
        )
        .unwrap();

        restore_previous_target(&staging, &target, None, &moved, true);

        assert!(!target.exists());
        assert!(!sidecar_path(&target, "-wal").exists());
        assert_eq!(fs::read(&staging).unwrap(), b"new database");
        assert_eq!(
            fs::read(sidecar_path(&staging, "-wal")).unwrap(),
            b"new wal"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn temporary_artifacts_are_unique_and_bare_relative_paths_use_the_current_directory() {
        let destination = Path::new("backup.db");
        assert_eq!(parent_of(destination).unwrap(), PathBuf::from("."));
        let first = temporary_artifact(destination, ".backup").unwrap();
        let second = temporary_artifact(destination, ".backup").unwrap();
        assert_ne!(first, second, "stale staging names must not collide");
        assert_eq!(first.parent(), Some(Path::new(".")));
    }
}
