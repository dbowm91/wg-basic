//! Non-mutating, typed inspection of the authoritative database.

use crate::{
    domain::{validate_desired_state, DesiredGeneration},
    state::{
        store::{desired, product, sql},
        AttemptDisposition, ConvergenceRecord, InstallationMetadata, PersistedDesiredState,
        ProductState, StateError,
    },
};
use rusqlite::{Connection, OpenFlags};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// A fully decoded state view. The type deliberately has no `Debug` or
/// serialization implementation because the desired state contains secrets.
pub struct StateDiagnostic {
    pub schema_version: i64,
    pub metadata: InstallationMetadata,
    pub desired: PersistedDesiredState,
    pub product: ProductState,
    pub convergence: ConvergenceRecord,
    pub recovery_artifacts: Vec<RecoveryArtifactStatus>,
}

pub struct RecoveryArtifactStatus {
    pub source_schema: i64,
    pub present: bool,
    pub safe: bool,
}

/// Secret-free identity for update compatibility checks.
#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
pub struct StateIdentity {
    pub installation_id: String,
    pub schema_version: i64,
    pub desired_generation: i64,
    pub network_enabled: bool,
    pub product_identity_sha256: String,
}

/// Reads the update identity from a live database without applying migrations
/// or changing SQLite pragmas. A read-only connection observes committed WAL
/// data when the service is running.
/// Whether a write-ahead log still carries committed transactions.
///
/// An empty log carries nothing, so an immutable read of the main database
/// file misses nothing. A log with content carries transactions that an
/// immutable read would not see.
fn wal_carries_content(path: &Path) -> bool {
    fs::metadata(path)
        .map(|metadata| metadata.len() > 0)
        .unwrap_or(false)
}

pub fn inspect_identity_readonly(path: &Path) -> Result<StateIdentity, StateError> {
    inspect_identity_readonly_with_hook(path, || {})
}

fn inspect_identity_readonly_with_hook(
    path: &Path,
    after_read: impl FnOnce(),
) -> Result<StateIdentity, StateError> {
    use sha2::Digest;

    // Portable: resolve macOS symlink components (`/var`, `/tmp`)
    // before `NOFOLLOW` opens; the file itself must still not be a symlink.
    let path = canonical_database_path(path)?;
    verify_path_readonly(&path)?;
    let wal_exists = sidecar(&path, "-wal").exists();
    let shm_exists = sidecar(&path, "-shm").exists();
    if wal_exists != shm_exists {
        return Err(StateError::Busy);
    }
    for suffix in ["-wal", "-shm"] {
        let sidecar = sidecar(&path, suffix);
        let metadata = match crate::state::privacy::inspect(&sidecar, uid()) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(StateError::DatabaseOpenFailed),
        };
        if metadata.is_symlink
            || !metadata.is_file
            || metadata.owner != uid()
            || metadata.mode & 0o077 != 0
        {
            return Err(StateError::DatabaseOpenFailed);
        }
    }
    // An immutable read never creates a sidecar. A log carrying committed
    // transactions must still be observed through a normal read-only handle.
    let immutable = !wal_carries_content(&sidecar(&path, "-wal"));
    let connection = if immutable {
        Connection::open_with_flags(
            immutable_uri(&path)?,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_URI,
        )
    } else {
        Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
    }
    .map_err(|_| StateError::DatabaseOpenFailed)?;
    let schema_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;
    if schema_version <= 0 {
        return Err(StateError::SchemaVersionInvalid(schema_version));
    }
    let supported = super::schema::supported_version();
    if schema_version > supported {
        return Err(StateError::SchemaTooNew {
            found: schema_version,
            supported,
        });
    }
    super::schema::enforce_singleton(&connection)?;
    let metadata = sql::read_installation(&connection)?;
    let product = product::read_product_at_schema(&connection, schema_version)?;
    let identifiers = serde_json::json!({
        "interfaces": product.interfaces.keys().map(ToString::to_string).collect::<Vec<_>>(),
        "clients": product.clients.keys().map(ToString::to_string).collect::<Vec<_>>(),
    });
    let encoded = serde_json::to_vec(&identifiers).map_err(|_| StateError::IntegrityCheckFailed)?;
    let product_identity_sha256 = sha2::Sha256::digest(&encoded)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let identity = StateIdentity {
        installation_id: metadata.installation_id.to_string(),
        schema_version,
        desired_generation: metadata.desired_generation.to_storage(),
        network_enabled: product
            .network_operational_enabled
            .values()
            .any(|enabled| *enabled),
        product_identity_sha256,
    };
    drop(connection);
    // A writer that committed while the immutable read was in progress put
    // its transactions in the WAL, which an immutable view cannot see.
    if immutable {
        after_read();
        if wal_carries_content(&sidecar(&path, "-wal")) {
            return Err(StateError::Busy);
        }
    }
    Ok(identity)
}

/// Loads and validates one immutable SQLite snapshot without migrations,
/// pragma updates, WAL creation, or any other writes.
pub fn inspect_readonly(path: &Path) -> Result<StateDiagnostic, StateError> {
    // Portable: see `inspect_identity_readonly`.
    let path = canonical_database_path(path)?;
    verify_path_readonly(&path)?;
    // Immutable mode ignores WAL data, so a WAL that still holds committed
    // transactions would be read as if they did not exist, and the inspection
    // has to refuse it. An *empty* WAL holds none, and the shared-memory index
    // that may be left beside it is meaningless without it: a database that
    // was closed cleanly leaves the index behind, and that is not a writer.
    // The same rule is applied again after the read, where it catches a writer
    // that arrived while the inspection was in progress.
    if wal_carries_content(&sidecar(&path, "-wal")) {
        return Err(StateError::Busy);
    }
    let uri = immutable_uri(&path)?;
    let connection = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|_| StateError::DatabaseOpenFailed)?;

    let quick_check: String = connection
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(StateError::database)?;
    if quick_check != "ok" {
        return Err(StateError::IntegrityCheckFailed);
    }
    let foreign_key_failures: i64 = connection
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .map_err(StateError::database)?;
    if foreign_key_failures != 0 {
        return Err(StateError::IntegrityCheckFailed);
    }
    let schema_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;
    if schema_version <= 0 {
        return Err(StateError::SchemaVersionInvalid(schema_version));
    }
    let supported = super::schema::supported_version();
    if schema_version > supported {
        return Err(StateError::SchemaTooNew {
            found: schema_version,
            supported,
        });
    }
    super::schema::enforce_singleton(&connection)?;

    let metadata = sql::read_installation(&connection)?;
    let desired = desired::load_desired(&connection)?;
    validate_desired_state(&desired.state)?;
    let product = product::read_product_at_schema(&connection, schema_version)?;
    product::validate_product(&desired.state, &product)?;
    if schema_version >= product::PRODUCT_COVERAGE_SINCE_SCHEMA_VERSION {
        product::validate_product_coverage(&desired.state, &product)?;
    }
    let convergence = connection
        .query_row(
            "SELECT last_attempted_generation, last_converged_generation,
                    last_attempt_timestamp, last_outcome
             FROM convergence_state WHERE singleton = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .map_err(StateError::database)
        .and_then(|(attempted, converged, timestamp, outcome)| {
            let last_outcome = match outcome {
                None => None,
                Some(value) => {
                    if AttemptDisposition::parse_category(&value).is_none() {
                        return Err(StateError::Corrupt("invalid stored convergence outcome"));
                    }
                    Some(value)
                }
            };
            Ok(ConvergenceRecord {
                last_attempted_generation: parse_generation(attempted)?,
                last_converged_generation: parse_generation(converged)?,
                last_attempt_timestamp: timestamp,
                last_outcome,
            })
        })?;

    // Immutable mode intentionally ignores WAL data, so a WAL that still
    // holds committed transactions would be read as if they did not exist.
    // An *empty* WAL holds none, and the shared-memory index that may be
    // left beside it is meaningless without it: a database that was closed
    // cleanly leaves the index behind, and that is not a writer. A writer
    // that arrives during the inspection puts its transactions in the WAL,
    // which the length check below still catches.
    if wal_carries_content(&sidecar(&path, "-wal")) {
        return Err(StateError::Busy);
    }
    let recovery_artifacts = (1..schema_version)
        .map(|source_schema| {
            let artifact = super::schema::recovery_snapshot_path(&path, source_schema);
            match crate::state::privacy::inspect(&artifact, uid()) {
                Ok(metadata) => RecoveryArtifactStatus {
                    source_schema,
                    present: true,
                    safe: metadata.is_file
                        && !metadata.is_symlink
                        && metadata.owner == uid()
                        && metadata.mode & 0o077 == 0,
                },
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    RecoveryArtifactStatus {
                        source_schema,
                        present: false,
                        safe: true,
                    }
                }
                Err(_) => RecoveryArtifactStatus {
                    source_schema,
                    present: true,
                    safe: false,
                },
            }
        })
        .collect();
    Ok(StateDiagnostic {
        schema_version,
        metadata,
        desired,
        product,
        convergence,
        recovery_artifacts,
    })
}

fn parse_generation(value: Option<i64>) -> Result<Option<DesiredGeneration>, StateError> {
    value
        .map(|value| DesiredGeneration::from_storage(value).ok_or(StateError::IntegrityCheckFailed))
        .transpose()
}

/// Canonicalizes the database parent while preserving the final component.
///
/// Resolving the final component would hide a symlinked database file from
/// `verify_path_readonly`, which must refuse it.
fn canonical_database_path(path: &Path) -> Result<PathBuf, StateError> {
    let file_name = path.file_name().ok_or(StateError::DatabaseOpenFailed)?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).map_err(|_| StateError::DatabaseOpenFailed)?;
    Ok(parent.join(file_name))
}

fn verify_path_readonly(path: &Path) -> Result<(), StateError> {
    let parent = path.parent().ok_or(StateError::MissingPath)?;
    let uid = uid();
    let parent_metadata =
        crate::state::privacy::inspect(parent, uid).map_err(|_| StateError::MissingParent {
            path: parent.display().to_string(),
        })?;
    if !parent_metadata.is_dir {
        return Err(StateError::ParentNotDirectory {
            path: parent.display().to_string(),
        });
    }
    if parent_metadata.owner != uid {
        return Err(StateError::ParentWrongOwner {
            path: parent.display().to_string(),
            owner: parent_metadata.owner,
            expected: uid,
        });
    }
    if parent_metadata.mode & 0o022 != 0 {
        return Err(StateError::ParentTooPermissive {
            path: parent.display().to_string(),
        });
    }
    let metadata = crate::state::privacy::inspect(path, uid).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            StateError::DatabaseNotFound {
                path: path.display().to_string(),
            }
        } else {
            StateError::DatabaseOpenFailed
        }
    })?;
    if metadata.is_symlink {
        return Err(StateError::DatabaseIsSymlink {
            path: path.display().to_string(),
        });
    }
    if !metadata.is_file {
        return Err(StateError::DatabaseNotRegularFile {
            path: path.display().to_string(),
        });
    }
    if metadata.owner != uid {
        return Err(StateError::DatabaseWrongOwner {
            path: path.display().to_string(),
            owner: metadata.owner,
            expected: uid,
        });
    }
    if metadata.mode & 0o077 != 0 {
        return Err(StateError::DatabaseTooPermissive {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

fn uid() -> u32 {
    crate::state::privacy::current_uid()
}

fn immutable_uri(path: &Path) -> Result<String, StateError> {
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
    let mut uri = String::from("file:");
    #[cfg(unix)]
    let bytes = path.as_os_str().as_bytes().to_vec();
    #[cfg(not(unix))]
    let bytes = path.to_string_lossy().as_bytes().to_vec();
    for byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~') {
            uri.push(char::from(byte));
        } else {
            uri.push('%');
            uri.push_str(&format!("{byte:02X}"));
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(suffix);
    value.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A per-process scratch-path counter.
    ///
    /// The wall clock is too coarse to tell two concurrent tests apart: on
    /// macOS consecutive `SystemTime::now()` calls routinely return the same
    /// nanosecond value, so a timestamped scratch path is not unique and one
    /// test's directory collides with another's. A counter is unique by
    /// construction within the process, and the pid separates processes.
    static SCRATCH_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// A scratch directory path that no concurrent test can claim.
    fn scratch_directory(prefix: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            SCRATCH_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn immutable_inspection_decodes_state_without_mutating_files() {
        let directory = scratch_directory("wg-basic-state-diagnostic");
        fs::create_dir(&directory).unwrap();
        crate::state::privacy::restrict_directory(&directory).unwrap();
        let database = directory.join("state.db");
        drop(crate::state::StateStore::initialize(&database).unwrap());
        let before = fs::read(&database).unwrap();
        let entries_before = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();

        let inspected = inspect_readonly(&database).unwrap();
        assert_eq!(
            inspected.schema_version,
            super::super::schema::supported_version()
        );
        assert_eq!(inspected.metadata.desired_generation.to_storage(), 1);
        assert!(inspected.desired.state.interfaces.is_empty());
        assert!(inspected.product.clients.is_empty());
        assert!(inspected.convergence.last_converged_generation.is_none());
        assert!(inspected
            .recovery_artifacts
            .iter()
            .all(|artifact| !artifact.present));
        assert_eq!(fs::read(&database).unwrap(), before);
        let entries_after = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries_after, entries_before);
        fs::remove_dir_all(directory).unwrap();
    }

    /// A cleanly closed database leaves an empty write-ahead log behind.
    ///
    /// The immutable inspection ignores WAL data, so it must refuse a log that
    /// still holds committed transactions — but an *empty* log holds none, and
    /// the shared-memory index that a clean close leaves beside it is
    /// meaningless without it. Refusing that state makes the doctor's
    /// immutable inspection unusable on a host whose service was stopped
    /// cleanly, which is exactly how an operator reads it.
    #[test]
    fn immutable_inspection_accepts_a_cleanly_closed_database_with_an_empty_log() {
        let directory = scratch_directory("wg-basic-state-diagnostic-clean");
        fs::create_dir(&directory).unwrap();
        crate::state::privacy::restrict_directory(&directory).unwrap();
        let database = directory.join("state.db");
        drop(crate::state::StateStore::initialize(&database).unwrap());

        // An empty write-ahead log and the shared-memory index a clean close
        // leaves behind.
        let wal = directory.join("state.db-wal");
        let shm = directory.join("state.db-shm");
        fs::write(&wal, b"").unwrap();
        fs::write(&shm, [0u8; 32]).unwrap();

        let inspected = inspect_readonly(&database);
        assert!(
            inspected.is_ok(),
            "a cleanly closed database must be inspectable: {:?}",
            inspected.err()
        );

        // A log that carries committed transactions is still refused: the
        // immutable read would miss them.
        fs::write(&wal, [7u8; 64]).unwrap();
        assert!(
            matches!(inspect_readonly(&database), Err(StateError::Busy)),
            "a log with content must still be refused"
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn immutable_inspection_refuses_a_newer_schema_without_migrating_it() {
        let directory = scratch_directory("wg-basic-newer-diagnostic");
        fs::create_dir(&directory).unwrap();
        crate::state::privacy::restrict_directory(&directory).unwrap();
        let database = directory.join("state.db");
        drop(crate::state::StateStore::initialize(&database).unwrap());
        let connection = Connection::open(&database).unwrap();
        connection
            .pragma_update(None, "user_version", 999_i64)
            .unwrap();
        drop(connection);
        let before = fs::read(&database).unwrap();
        assert!(matches!(
            inspect_readonly(&database),
            Err(StateError::SchemaTooNew { found: 999, .. })
        ));
        assert_eq!(fs::read(&database).unwrap(), before);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn identity_inspection_reads_v4_with_live_wal_without_migrating() {
        let directory = scratch_directory("wg-basic-identity-diagnostic");
        fs::create_dir(&directory).unwrap();
        crate::state::privacy::restrict_directory(&directory).unwrap();
        let database = directory.join("state.db");
        drop(crate::state::StateStore::initialize(&database).unwrap());
        let connection = Connection::open(&database).unwrap();
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .unwrap();
        connection
            .pragma_update(None, "user_version", 4_i64)
            .unwrap();
        connection
            .execute(
                "UPDATE installation SET desired_generation = 7 WHERE singleton = 1",
                [],
            )
            .unwrap();
        assert!(sidecar(&database, "-wal").exists());
        // The raw connection created these sidecars. The store narrows them
        // when it opens; this test has to do the same before the read.
        for suffix in ["-wal", "-shm"] {
            let path = sidecar(&database, suffix);
            if path.exists() {
                crate::state::privacy::restrict_secret(&path).unwrap();
            }
        }

        let identity = inspect_identity_readonly(&database).unwrap();
        assert_eq!(identity.schema_version, 4);
        assert_eq!(identity.desired_generation, 7);
        assert!(!identity.network_enabled);
        assert!(sidecar(&database, "-wal").exists());
        let schema_version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(schema_version, 4);
        drop(connection);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn inspection_refuses_a_symlinked_database_file() {
        use std::os::unix::fs::symlink;

        let directory = scratch_directory("wg-basic-state-diagnostic-symlink");
        fs::create_dir(&directory).unwrap();
        crate::state::privacy::restrict_directory(&directory).unwrap();
        let database = directory.join("state.db");
        drop(crate::state::StateStore::initialize(&database).unwrap());
        let link = directory.join("link.db");
        symlink(&database, &link).unwrap();

        assert!(
            matches!(
                inspect_readonly(&link),
                Err(StateError::DatabaseIsSymlink { .. })
            ),
            "diagnostic inspection must inspect the named file, not its target"
        );
        assert!(
            matches!(
                inspect_identity_readonly(&link),
                Err(StateError::DatabaseIsSymlink { .. })
            ),
            "identity inspection must inspect the named file, not its target"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn identity_inspection_of_a_clean_database_creates_no_sidecars() {
        let directory = scratch_directory("wg-basic-identity-clean");
        fs::create_dir(&directory).unwrap();
        crate::state::privacy::restrict_directory(&directory).unwrap();
        let database = directory.join("state.db");
        drop(crate::state::StateStore::initialize(&database).unwrap());
        let before = fs::read(&database).unwrap();
        let entries_before = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();

        let identity = inspect_identity_readonly(&database).unwrap();
        assert_eq!(
            identity.schema_version,
            super::super::schema::supported_version()
        );
        assert_eq!(fs::read(&database).unwrap(), before);
        assert_eq!(
            fs::read_dir(&directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>(),
            entries_before,
            "identity inspection must not create write-ahead-log sidecars"
        );
        crate::state::validate_candidate(&database)
            .expect("a clean database must remain a sidecar-free restore candidate");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_missing_database_is_reported_as_not_found() {
        let directory = scratch_directory("wg-basic-diagnostic-missing");
        fs::create_dir(&directory).unwrap();
        crate::state::privacy::restrict_directory(&directory).unwrap();
        let database = directory.join("state.db");

        for error in [
            inspect_readonly(&database).err().expect("inspection fails"),
            inspect_identity_readonly(&database).expect_err("inspection fails"),
        ] {
            assert!(
                matches!(error, StateError::DatabaseNotFound { .. }),
                "a missing database must not be reported as a missing parent: {error:?}"
            );
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn identity_inspection_detects_a_wal_created_during_an_immutable_read() {
        let directory = scratch_directory("wg-basic-identity-wal-race");
        fs::create_dir(&directory).unwrap();
        crate::state::privacy::restrict_directory(&directory).unwrap();
        let database = directory.join("state.db");
        drop(crate::state::StateStore::initialize(&database).unwrap());

        let wal = sidecar(&database, "-wal");
        let shm = sidecar(&database, "-shm");
        if !wal.exists() {
            fs::write(&wal, b"").unwrap();
        }
        if !shm.exists() {
            fs::write(&shm, [0u8; 32]).unwrap();
        }
        for path in [&wal, &shm] {
            crate::state::privacy::restrict_secret(path).unwrap();
        }
        assert!(!wal_carries_content(&wal));
        assert_eq!(wal.exists(), shm.exists());

        let hook_ran = std::cell::Cell::new(false);
        let error = inspect_identity_readonly_with_hook(&database, || {
            hook_ran.set(true);
            fs::write(&wal, [7u8; 64]).unwrap();
        })
        .unwrap_err();
        assert!(hook_ran.get(), "the immutable branch must reach the hook");
        assert!(
            matches!(error, StateError::Busy),
            "a WAL that gains content during the immutable read must be refused: {error:?}"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn inspection_accepts_historical_schemas_before_product_tables() {
        for version in 1..=2 {
            let directory =
                scratch_directory(&format!("wg-basic-historical-diagnostic-v{version}"));
            fs::create_dir(&directory).unwrap();
            crate::state::privacy::restrict_directory(&directory).unwrap();
            let database = directory.join("state.db");
            super::super::schema::initialize_at_version_for_test(&database, version).unwrap();
            crate::state::privacy::restrict_secret(&database).unwrap();

            let diagnostic = inspect_readonly(&database).unwrap();
            assert_eq!(diagnostic.schema_version, version);
            assert!(diagnostic.product.interfaces.is_empty());
            assert!(diagnostic.product.clients.is_empty());

            let identity = inspect_identity_readonly(&database).unwrap();
            assert_eq!(identity.schema_version, version);
            fs::remove_dir_all(directory).unwrap();
        }
    }
}
