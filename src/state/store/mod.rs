//! The typed desired-state store.
//!
//! One store owns one `rusqlite` connection behind a single synchronization
//! boundary. `Connection` is never part of the public API, there are no async
//! traits, and no caller can issue SQL.
//!
//! This module owns only the façade: the store handle, its ownership lifecycle,
//! and how a database is opened. Everything a caller can ask the store to do
//! lives behind a named method, and the SQL behind those methods is private to
//! the module that owns the subject:
//!
//! - [`desired`] owns the desired snapshot — reading it, and committing a new
//!   one as an atomic generation advance.
//! - [`product`] owns product metadata and the audit trail, including
//!   the one path that commits a desired mutation and its audit row together. It
//!   and [`desired`] hand each other the in-transaction readers and writers,
//!   because rewriting the desired snapshot cascades the product tables.
//! - [`convergence`] owns reconciliation evidence: attempt start, attempt
//!   result, and the guard that marks a generation converged.
//! - [`auth`] owns administrator principals and server-side sessions. It stores
//!   an already-computed Argon2 verifier and an already-hashed session digest, so
//!   a slow hash is never triggered from inside a transaction and a raw session
//!   token has no parameter it could be passed to.
//! - [`sql`] owns row decoding shared by the two, so SQLite column values are
//!   turned into domain types in exactly one place.
//!
//! The layering is one-directional (`sql` → `desired` / `convergence` → this
//! module), so a future change to the stored representation has a single owner
//! and cannot introduce a cycle.
//!
//! This store is synchronous: a caller crosses into it through a bounded
//! blocking-worker adapter rather than by making this API async.
//!
//! [`StateStore`] re-exports the [`auth`] row types so a caller reads them from
//! the store that owns them, exactly as it does for desired state.

mod auth;
mod convergence;
pub(crate) mod desired;
pub(crate) mod product;
pub(crate) mod sql;

use super::{
    error::StateError,
    schema::{self, OpenIntent},
};
use rusqlite::Connection;
use std::{
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

pub use auth::{PrincipalRecord, SessionRecord, StoredSession, MAX_LIVE_SESSIONS_PER_PRINCIPAL};

/// The read-only SQLite integrity verdict for an open state database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IntegrityVerdict {
    /// Whether `PRAGMA quick_check` returned `ok`.
    pub quick_check_ok: bool,
    /// Whether `pragma_foreign_key_check` found no unresolved references.
    pub foreign_keys_ok: bool,
}

/// The authoritative unprivileged application-state store.
pub struct StateStore {
    path: PathBuf,
    connection: Mutex<Connection>,
    /// Declared after the connection so the SQLite connection closes before
    /// this process releases its claim on the database path.
    _open_claim: OpenClaim,
}

/// Releases this process's claim on a database path when dropped.
///
/// Constructed only after the store's connection exists and declared after it,
/// so field drop order closes the connection before the path becomes reusable.
struct OpenClaim {
    path: PathBuf,
}

impl OpenClaim {
    fn new(path: &Path) -> Self {
        super::inuse::register(path);
        Self {
            path: path.to_path_buf(),
        }
    }
}

impl Drop for OpenClaim {
    fn drop(&mut self) {
        super::inuse::unregister(&self.path);
    }
}

impl std::fmt::Debug for StateStore {
    /// Deliberately opaque: the store holds secret-bearing rows.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl StateStore {
    /// Creates a new store and runs every migration.
    ///
    /// Generates the installation identity. Refuses to touch an existing file.
    pub fn initialize(path: impl AsRef<Path>) -> Result<Self, StateError> {
        Self::with_expected_owner(path.as_ref(), OpenIntent::Initialize, current_uid())
    }

    /// Opens an existing store and applies any pending migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StateError> {
        Self::with_expected_owner(path.as_ref(), OpenIntent::Reopen, current_uid())
    }

    /// Opens a store with an explicit expected owner.
    ///
    /// Exposed so tests can assert the ownership checks independently of the
    /// process uid.
    pub fn open_with_expected_owner(
        path: impl AsRef<Path>,
        expected_uid: u32,
    ) -> Result<Self, StateError> {
        Self::with_expected_owner(path.as_ref(), OpenIntent::Reopen, expected_uid)
    }

    /// Opens a restore staging copy, applying pending migrations without
    /// leaving a pre-migration recovery snapshot beside the temporary file.
    pub(crate) fn open_staging_for_restore(path: &Path) -> Result<Self, StateError> {
        let connection = schema::open_staging_connection(path, current_uid())?;
        schema::enforce_singleton(&connection)?;
        Ok(Self {
            path: path.to_path_buf(),
            connection: Mutex::new(connection),
            _open_claim: OpenClaim::new(path),
        })
    }

    fn with_expected_owner(
        path: &Path,
        intent: OpenIntent,
        expected_uid: u32,
    ) -> Result<Self, StateError> {
        let connection = schema::open_connection(path, intent, expected_uid)?;
        // Fresh initialization seeds atomically with the migrations; this
        // check holds for a brand-new store and a missing installation row
        // fails closed on reopen of an already-migrated database.
        schema::enforce_singleton(&connection)?;
        Ok(Self {
            path: path.to_path_buf(),
            connection: Mutex::new(connection),
            _open_claim: OpenClaim::new(path),
        })
    }

    /// Opens an existing store **without** running any migration.
    ///
    /// Only for building a genuine historical fixture. Every production entry
    /// point migrates on open, so a version-1 database could not otherwise be
    /// populated with real rows before something upgraded it -- and a fixture
    /// that jumped the boundary would not prove that a real upgrade preserves
    /// data. This never runs in a shipped binary.
    #[cfg(test)]
    pub(crate) fn open_without_migrating(path: impl AsRef<Path>) -> Result<Self, StateError> {
        let path = path.as_ref();
        let connection = schema::open_connection_without_migrating(path, current_uid())?;
        schema::enforce_singleton(&connection)?;
        Ok(Self {
            path: path.to_path_buf(),
            connection: Mutex::new(connection),
            _open_claim: OpenClaim::new(path),
        })
    }

    /// The schema version this database currently declares.
    pub fn schema_version(&self) -> Result<i64, StateError> {
        let connection = self.lock()?;
        connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(StateError::database)
    }

    /// Runs the read-only SQLite integrity checks against the open database.
    ///
    /// `quick_check` looks for structural corruption and `foreign_key_check`
    /// finds rows whose references no longer resolve; neither writes to the
    /// database. A check that cannot run at all reports `false` rather than
    /// `ok` so an unconfirmable verdict cannot be mistaken for a passing one.
    pub fn integrity_verdict(&self) -> Result<IntegrityVerdict, StateError> {
        let connection = self.lock()?;
        let quick_check_ok = connection
            .query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
            .is_ok_and(|verdict| verdict == "ok");
        let foreign_keys_ok = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .is_ok_and(|failures| failures == 0);
        Ok(IntegrityVerdict {
            quick_check_ok,
            foreign_keys_ok,
        })
    }

    /// The path this store was opened from.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The single synchronization boundary every query crosses.
    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, Connection>, StateError> {
        self.connection
            .lock()
            .map_err(|_| StateError::Corrupt("state store mutex poisoned"))
    }
}

/// The uid the store refuses to share a database with.
fn current_uid() -> u32 {
    // The management role runs unprivileged; the store refuses a database or
    // parent directory it does not own rather than widening access to it.
    super::privacy::current_uid()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn the_path_claim_is_released_after_the_connection_closes() {
        use std::{cell::Cell, rc::Rc};

        let root =
            std::env::temp_dir().join(format!("wg-basic-store-claim-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        super::super::privacy::restrict_directory(&root).unwrap();
        let database = root.join("state.db");
        let store = StateStore::initialize(&database).unwrap();
        let canonical = std::fs::canonicalize(&database).unwrap();

        // At the instant the in-process claim is released, the main database
        // file descriptor must already be gone from this process.
        let connection_still_open = Rc::new(Cell::new(false));
        let observed = Rc::clone(&connection_still_open);
        super::super::inuse::set_unregister_probe(move |_| {
            let open = std::fs::read_dir("/proc/self/fd")
                .map(|entries| {
                    entries.flatten().any(|entry| {
                        std::fs::read_link(entry.path())
                            .map(|target| target == canonical)
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false);
            observed.set(open);
        });
        drop(store);
        super::super::inuse::clear_unregister_probe();

        assert!(
            !connection_still_open.get(),
            "the SQLite connection must close before the path claim is released"
        );
        assert!(!crate::state::is_open_in_this_process_for_test(&database));
        let _ = std::fs::remove_dir_all(root);
    }
}
