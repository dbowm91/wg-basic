//! Schema definition and the migration runner.
//!
//! Migrations are ordered, immutable steps. A shipped migration is never
//! rewritten: a schema change is a new step, so a database's version history
//! stays replayable and the runner never has to guess what a database used to
//! look like.
//!
//! The pre-migration recovery snapshot lives here rather than in the opener
//! because it exists for exactly one reason: to protect a schema-changing
//! migration. The opener calls it and otherwise knows nothing about it.

use crate::state::error::StateError;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};

#[cfg(test)]
use super::validation::configure;
use std::{
    fs,
    path::{Path, PathBuf},
};

/// One ordered, immutable schema step.
#[derive(Clone)]
pub(crate) struct Migration {
    pub(crate) version: i64,
    pub(crate) name: &'static str,
    pub(crate) sql: &'static str,
}

/// Every migration in exact application order.
pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial",
        sql: include_str!("../migrations/001_initial.sql"),
    },
    Migration {
        version: 2,
        name: "auth_sessions",
        sql: include_str!("../migrations/002_auth_sessions.sql"),
    },
    Migration {
        version: 3,
        name: "product_management",
        sql: include_str!("../migrations/003_product_management.sql"),
    },
    Migration {
        version: 4,
        name: "enrollment_capabilities",
        sql: include_str!("../migrations/004_enrollment_capabilities.sql"),
    },
    Migration {
        version: 5,
        name: "network_operational_state",
        sql: include_str!("../migrations/005_network_operational_state.sql"),
    },
    Migration {
        version: 6,
        name: "client_ipv6_address",
        sql: include_str!("../migrations/006_client_ipv6_address.sql"),
    },
    Migration {
        version: 7,
        name: "ipv6_forwarding_policy",
        sql: include_str!("../migrations/007_ipv6_forwarding_policy.sql"),
    },
    Migration {
        version: 8,
        name: "routed_lan_mode",
        sql: include_str!("../migrations/008_routed_lan_mode.sql"),
    },
    Migration {
        version: 9,
        name: "client_expiration",
        sql: include_str!("../migrations/009_client_expiration.sql"),
    },
    Migration {
        version: 10,
        name: "client_mtu",
        sql: include_str!("../migrations/010_client_mtu.sql"),
    },
    Migration {
        version: 11,
        name: "dual_dataplane",
        sql: include_str!("../migrations/011_dual_dataplane.sql"),
    },
    Migration {
        version: 12,
        name: "interface_product_backfill",
        sql: include_str!("../migrations/012_interface_product_backfill.sql"),
    },
];

/// The schema version a current binary writes.
///
/// This is the head of the migration list, without the update-fixture
/// override: that override exists so an *old* fixture binary refuses a
/// newer state, while a rehearsal that asserts the version a migrated
/// state carries needs the version a *current* binary writes.
pub fn current_schema_version() -> i64 {
    MIGRATIONS.last().map_or(0, |m| m.version)
}

/// The highest schema version this binary understands.
pub(crate) fn supported_version() -> i64 {
    #[cfg(feature = "update-test-fixtures")]
    if let Ok(version) = std::fs::read_to_string("/var/lib/wg-basic/.update-fixture-schema-v4") {
        if version.trim() == crate::release::PACKAGE_VERSION {
            return 4;
        }
    }
    current_schema_version()
}
/// Creates a recovery snapshot before a schema-changing migration runs.
///
/// A snapshot is taken only when the database is already at a schema version
/// *and* a newer migration is pending. A brand-new initialization has nothing
/// to lose, and a database already at the newest version has nothing to migrate.
///
/// The versions are parameters rather than read internally so the behavior can
/// be qualified against a simulated upgrade without shipping a meaningless
/// production migration. The production call site passes the real ones.
///
/// Retention is deliberately bounded: the snapshot name carries the
/// pre-migration version, and an existing safe snapshot for that same version
/// is kept rather than replaced. A pre-existing path that is not a regular,
/// owner-private file fails the migration closed instead of being trusted as a
/// snapshot. wg-basic never accumulates automatic backups.
pub(super) fn recovery_snapshot(
    connection: &Connection,
    path: &Path,
    from_version: i64,
    to_version: i64,
) -> Result<(), StateError> {
    // A brand-new initialization has nothing to lose, and a database already at
    // the newest version has nothing to migrate.
    if from_version <= 0 || from_version >= to_version {
        return Ok(());
    }
    let current = from_version;

    let target = recovery_snapshot_path(path, current);
    // A snapshot that already exists corresponds to the same pre-migration
    // schema, so it is kept rather than replaced -- but only when the path is a
    // regular, owner-private file this process can trust as its snapshot.
    match crate::state::privacy::inspect(&target, crate::state::privacy::current_uid()) {
        Ok(inspection)
            if inspection.is_file
                && !inspection.is_symlink
                && inspection.owner == inspection.expected
                && inspection.mode & 0o077 == 0 =>
        {
            return Ok(());
        }
        Ok(_) => {
            return Err(StateError::Corrupt(
                "existing recovery snapshot is not a safe regular file",
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(StateError::Corrupt(
                "existing recovery snapshot could not be inspected",
            ))
        }
    }
    // Another opener may have completed the migration after the caller read
    // `from_version`. A snapshot labelled with that version must not be taken
    // from a database that has already moved past it.
    let current_on_connection: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;
    if current_on_connection != current {
        return Ok(());
    }

    let target_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state.db.pre-migration".to_owned());
    let staging = target.with_file_name(format!("{target_name}.partial.{}", uuid::Uuid::new_v4()));
    let outcome = (|| -> Result<(), StateError> {
        crate::state::privacy::create_secret_file(&staging)
            .map_err(|_| StateError::Corrupt("recovery snapshot could not be created"))?;
        let mut destination = Connection::open_with_flags(
            &staging,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(StateError::database)?;
        {
            let backup = rusqlite::backup::Backup::new(connection, &mut destination)
                .map_err(StateError::database)?;
            backup
                .run_to_completion(64, std::time::Duration::from_millis(0), None)
                .map_err(StateError::database)?;
        }
        let copied_version: i64 = destination
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(StateError::database)?;
        destination
            .close()
            .map_err(|(_, _)| StateError::Corrupt("recovery snapshot could not be finalized"))?;
        if copied_version != from_version {
            // The source migrated between the version read and the backup.
            return Ok(());
        }
        crate::state::privacy::restrict_secret(&staging)
            .map_err(|_| StateError::Corrupt("recovery snapshot permissions are unsafe"))?;
        // Install without replacing an existing snapshot; a concurrent opener
        // that got here first owns the retained artifact for this version.
        match fs::hard_link(&staging, &target) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(_) => Err(StateError::Corrupt(
                "recovery snapshot could not be installed",
            )),
        }
    })();

    // The staging link belongs to this operation alone. Removing it is safe on
    // success (the target hard link remains) and on every failure path.
    let _ = fs::remove_file(&staging);
    outcome
}

/// The deterministic location of the pre-migration recovery snapshot.
pub fn recovery_snapshot_path(database: &Path, from_version: i64) -> PathBuf {
    let parent = database.parent().unwrap_or_else(|| Path::new("."));
    let name = database
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state.db".to_owned());
    parent.join(format!("{name}.pre-migration-v{from_version}"))
}
/// Applies every production migration in order, optionally seeding a fresh
/// database's singleton rows inside the same transaction as the migrations.
pub(super) fn run_migrations(
    connection: &mut Connection,
    seed: Option<(
        &crate::domain::InstallationId,
        crate::domain::DesiredGeneration,
    )>,
) -> Result<(), StateError> {
    #[cfg(feature = "update-test-fixtures")]
    {
        let supported = supported_version();
        let count = MIGRATIONS.partition_point(|migration| migration.version <= supported);
        apply_migrations_with_seed(connection, &MIGRATIONS[..count], seed)
    }
    #[cfg(not(feature = "update-test-fixtures"))]
    apply_migrations_with_seed(connection, MIGRATIONS, seed)
}

/// Applies pending migrations in order inside one IMMEDIATE transaction.
///
/// Historical migration SQL is never rewritten to make a test pass: a new
/// schema change is a new migration. The `available` slice is a parameter only
/// so the runner mechanics can be qualified against a simulated version history.
pub(super) fn apply_migrations(
    connection: &mut Connection,
    available: &[Migration],
) -> Result<(), StateError> {
    apply_migrations_with(connection, available, |_| Ok(()))
}

/// Applies pending migrations and seeds a fresh database in the same
/// transaction, so a crash cannot leave a migrated schema without its singleton
/// installation and convergence rows.
pub(super) fn apply_migrations_with_seed(
    connection: &mut Connection,
    available: &[Migration],
    seed: Option<(
        &crate::domain::InstallationId,
        crate::domain::DesiredGeneration,
    )>,
) -> Result<(), StateError> {
    match seed {
        Some((installation_id, generation)) => {
            apply_migrations_with(connection, available, |transaction| {
                super::seed_installation(transaction, installation_id, generation)
            })
        }
        None => apply_migrations(connection, available),
    }
}

fn apply_migrations_with(
    connection: &mut Connection,
    available: &[Migration],
    after_migrations: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<(), StateError>,
) -> Result<(), StateError> {
    let supported = available.last().map_or(0, |migration| migration.version);
    let initial: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;
    if initial < 0 {
        return Err(StateError::SchemaVersionInvalid(initial));
    }
    if initial > supported {
        return Err(StateError::SchemaTooNew {
            found: initial,
            supported,
        });
    }
    if available
        .iter()
        .all(|migration| migration.version <= initial)
    {
        return Ok(());
    }

    // IMMEDIATE avoids a read-then-write snapshot upgrade race. The version
    // and pending list are recomputed inside the lock because another opener
    // may have finished the same migrations while this connection waited for
    // the write transaction.
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(StateError::database)?;
    let current: i64 = transaction
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;
    if current < 0 {
        return Err(StateError::SchemaVersionInvalid(current));
    }
    if current > supported {
        return Err(StateError::SchemaTooNew {
            found: current,
            supported,
        });
    }
    let pending: Vec<&Migration> = available
        .iter()
        .filter(|migration| migration.version > current)
        .collect();
    if pending.is_empty() {
        return transaction.commit().map_err(StateError::database);
    }

    for migration in pending {
        transaction
            .execute_batch(migration.sql)
            .map_err(|_| StateError::MigrationFailed {
                version: migration.version,
                name: migration.name,
            })?;
        transaction
            .pragma_update(None, "user_version", migration.version)
            .map_err(StateError::database)?;
        foreign_key_check(&transaction).map_err(|_| StateError::MigrationFailed {
            version: migration.version,
            name: migration.name,
        })?;
    }

    after_migrations(&transaction)?;
    transaction.commit().map_err(StateError::database)
}

/// Fails when any row violates a declared foreign key.
///
/// `PRAGMA foreign_key_check` returns one row per violation and no rows at all
/// when the schema is consistent, so it is inspected as a row stream rather
/// than with `query_row`.
fn foreign_key_check(transaction: &rusqlite::Transaction<'_>) -> Result<(), rusqlite::Error> {
    let mut statement = transaction.prepare("PRAGMA foreign_key_check")?;
    let mut rows = statement.query([])?;
    if rows.next()?.is_some() {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(())
}
/// Creates a database migrated only as far as `through_version`.
///
/// The filter runs over the **production** migration list, so the result is a
/// genuine historical database at that version rather than a simulated one.
/// `initialize_at_version(path, 1)` builds a real v1 store -- the boundary a
/// real user would be upgrading from.
#[cfg(test)]
pub(super) fn initialize_at_version(path: &Path, through_version: i64) -> Result<(), StateError> {
    // Portable: canonicalize macOS symlink components before NOFOLLOW.
    let canonical = (|| -> Result<std::path::PathBuf, StateError> {
        let parent = path.parent().ok_or(StateError::MissingPath)?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let canonical_parent =
            std::fs::canonicalize(parent).map_err(|_| StateError::DatabaseOpenFailed)?;
        let file_name = path.file_name().ok_or(StateError::MissingPath)?;
        Ok(canonical_parent.join(file_name))
    })();
    let canonical = canonical?;
    let connection = Connection::open_with_flags(
        &canonical,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| StateError::DatabaseOpenFailed)?;
    configure(&connection)?;
    let available: Vec<Migration> = MIGRATIONS
        .iter()
        .filter(|migration| migration.version <= through_version)
        .cloned()
        .collect();
    let mut connection = connection;
    apply_migrations_with_seed(
        &mut connection,
        &available,
        Some((
            &crate::domain::InstallationId::new(),
            crate::domain::INITIAL_DESIRED_GENERATION,
        )),
    )?;
    connection
        .close()
        .map_err(|(_, _)| StateError::Corrupt("historical fixture could not be finalized"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_concurrent_opener_does_not_replay_migrations_that_already_landed() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-migration-race-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let path = root.join("state.db");
        initialize_at_version(&path, 1).unwrap();

        let mut stale = Connection::open(&path).unwrap();
        configure(&stale).unwrap();
        let mut winner = Connection::open(&path).unwrap();
        configure(&winner).unwrap();

        // The winner holds an uncommitted transaction that migrates the
        // database to head, while the other opener still sees version 1.
        let transaction = winner
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        for migration in MIGRATIONS.iter().filter(|migration| migration.version > 1) {
            transaction.execute_batch(migration.sql).unwrap();
            transaction
                .pragma_update(None, "user_version", migration.version)
                .unwrap();
        }

        let handle = std::thread::spawn(move || {
            apply_migrations_with(&mut stale, MIGRATIONS, |_| {
                panic!("a database already at head must not be re-seeded")
            })
        });
        // Let the waiting opener read the pre-commit version and block on its
        // IMMEDIATE transaction before the winner commits.
        std::thread::sleep(std::time::Duration::from_millis(200));
        transaction.commit().unwrap();
        handle
            .join()
            .unwrap()
            .expect("the waiting opener must observe the committed schema");

        let connection = Connection::open(&path).unwrap();
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, MIGRATIONS.last().unwrap().version);
        drop(connection);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_seed_failure_rolls_back_the_migrations_atomically() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        let result = apply_migrations_with(&mut connection, MIGRATIONS, |_| {
            Err(StateError::IntegrityCheckFailed)
        });
        assert!(
            matches!(result, Err(StateError::IntegrityCheckFailed)),
            "the injected seed failure must surface"
        );
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            version, 0,
            "a failed seed must not leave migrations committed"
        );
        let tables: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'installation'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0, "the schema must roll back with the seed");
    }
}
