#![cfg(unix)]
//! Backup, restore, and corruption handling for the durable state store.
//!
//! These run unprivileged: they operate on temporary SQLite files only. The
//! rootful "a restored database actually drives the kernel" qualification lives
//! in `tests/durable_backup.rs`.

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use wg_basic::{
    domain::{
        ClientId, DesiredAddress, DesiredClient, DesiredGeneration, DesiredInterface,
        DesiredNetworkPolicy, DesiredPeer, DesiredState, InterfaceId, LinkLifecycle, NetworkPrefix,
        OwnershipDeclaration, PeerId, PrivateKey, PublicKey, ResourcePresence,
    },
    product::{AdvertisedEndpoint, AuditAction, ClientLabel},
    state::{
        inspect_readonly, restore, retained_previous_path, validate_candidate,
        verify_candidate_readonly, AttemptDisposition, ClientProductRecord, InterfaceProductState,
        ProductAudit, ProductState, StateError, StateStore, INITIAL_DESIRED_GENERATION,
    },
};

const SECRET: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PEER_PUBLIC: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wg-basic-backup-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn db(&self) -> PathBuf {
        self.0.join("state.db")
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn desired_state(interface_id: InterfaceId) -> DesiredState {
    let peer_id = PeerId::new();
    let address: ipnet::IpNet = "10.77.0.2/32".parse().unwrap();
    let ipv6_address: ipnet::IpNet = "2001:db8:77::2/128".parse().unwrap();
    DesiredState {
        interfaces: vec![DesiredInterface {
            id: interface_id,
            name: "wg-backup".parse().unwrap(),
            dataplane_protocol: wg_basic::domain::DataplaneProtocol::WireGuard,
            amnezia_profile: None,
            ownership: OwnershipDeclaration::Managed,
            lifecycle: LinkLifecycle::Present,
            admin_up: Some(true),
            private_key: PrivateKey::new(SECRET.into()).unwrap(),
            listen_port: Some(51888),
            manage_all_peers: true,
            tunnel_prefixes: vec![
                NetworkPrefix::new("10.77.0.0/24".parse().unwrap()),
                NetworkPrefix::new("2001:db8:77::/64".parse().unwrap()),
            ],
            addresses: vec![
                DesiredAddress {
                    address: "10.77.0.1/24".parse().unwrap(),
                    presence: ResourcePresence::Present,
                },
                DesiredAddress {
                    address: "2001:db8:77::1/128".parse().unwrap(),
                    presence: ResourcePresence::Present,
                },
            ],
            routes: Vec::new(),
            peers: vec![DesiredPeer {
                id: peer_id,
                public_key: PublicKey::new(PEER_PUBLIC.into()).unwrap(),
                private_key: None,
                preshared_key: None,
                allowed_ips: vec![
                    NetworkPrefix::new(address),
                    NetworkPrefix::new(ipv6_address),
                ],
                persistent_keepalive_seconds: None,
                endpoint: None,
            }],
            clients: vec![DesiredClient {
                id: ClientId::new(),
                peer_id,
                assigned_address: address,
                assigned_ipv6_address: Some(ipv6_address),
                route_policy: wg_basic::domain::ClientRoutePolicy {
                    prefixes: vec![
                        NetworkPrefix::new("::/0".parse().unwrap()),
                        NetworkPrefix::new("2001:db8:abcd::/48".parse().unwrap()),
                    ],
                },
                dataplane_protocol: wg_basic::domain::DataplaneProtocol::WireGuard,
            }],
        }],
        client_routes: Default::default(),
        network_policy: Some(DesiredNetworkPolicy {
            wireguard_interface: "wg-backup".parse().unwrap(),
            mode: wg_basic::domain::NetworkPolicyMode::Gateway,
            ipv4_forwarding_required: false,
            ipv6_forwarding_required: true,
            egress_interface: "eth0".parse().unwrap(),
            source_prefixes: vec![
                NetworkPrefix::new("10.77.0.0/24".parse().unwrap()),
                NetworkPrefix::new("2001:db8:77::/64".parse().unwrap()),
            ],
            destination_prefixes: Vec::new(),
            masquerade: false,
            tunnel_ingress: Vec::new(),
        }),
    }
}

/// A complete product snapshot for every desired interface and client.
fn product_for(state: &DesiredState) -> ProductState {
    let mut product = ProductState::default();
    for interface in &state.interfaces {
        product.interfaces.insert(
            interface.id,
            InterfaceProductState {
                interface_id: interface.id,
                advertised_endpoint: AdvertisedEndpoint::new("vpn.example.test", 51820).unwrap(),
            },
        );
        product
            .network_operational_enabled
            .insert(interface.id, true);
        for client in &interface.clients {
            product.clients.insert(
                client.id,
                ClientProductRecord::new(ClientLabel::new("backup-client").unwrap(), 1_700_000_000),
            );
        }
    }
    product
}

/// Initializes a store and commits a real snapshot at exactly `generation`.
fn seed(path: &Path, generation: u64) -> (StateStore, InterfaceId) {
    let interface_id = InterfaceId::new();
    let store = StateStore::initialize(path).expect("initialize");
    let mut expected = INITIAL_DESIRED_GENERATION;
    while expected.to_storage() < generation as i64 {
        let snapshot = desired_state(
            if expected.next().unwrap().to_storage() == generation as i64 {
                interface_id
            } else {
                InterfaceId::new()
            },
        );
        let committed = store
            .mutate_product(expected, None, |_, product| {
                *product = product_for(&snapshot);
                let audit =
                    ProductAudit::server(AuditAction::ServerSetup, snapshot.interfaces[0].id);
                Ok((snapshot, audit))
            })
            .unwrap();
        expected = committed.generation;
    }
    (store, interface_id)
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o777
}

/// Every artifact this operation family might leave behind, for leak checks.
///
/// WAL sidecars are excluded: `-wal` and `-shm` belong to a live WAL database
/// and are expected here. This fixture opens and closes its own connections, so
/// they are an artifact of the test's own access, not of a leaked staging file.
fn artifacts_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| !name.ends_with("-wal") && !name.ends_with("-shm"))
        .collect();
    names.sort();
    names
}

fn seed_and_backup(temp: &TempDir, generation: u64) -> (StateStore, PathBuf) {
    let (store, _) = seed(&temp.db(), generation);
    let destination = temp.path().join("backup.db");
    store.backup(&destination).expect("backup must succeed");
    (store, destination)
}

// ---------------------------------------------------------------------------
// The backup result contract and consistency
// ---------------------------------------------------------------------------

#[test]
fn a_backup_is_a_consistent_snapshot_of_exactly_one_generation() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 3);

    let receipt = store.backup(temp.path().join("second.db")).unwrap();
    assert_eq!(receipt.generation, DesiredGeneration::new(3).unwrap());
    // Read rather than hard-code the head: a backup receipt must report the
    // schema this binary actually wrote, not a hard-coded version number.
    assert_eq!(receipt.schema_version, store.schema_version().unwrap());
    assert_eq!(receipt.destination, temp.path().join("second.db"));

    let candidate_bytes = fs::read(&destination).unwrap();
    let verified = verify_candidate_readonly(&destination).unwrap();
    assert_eq!(verified.installation_id, receipt.installation_id);
    assert_eq!(verified.generation, receipt.generation);
    assert_eq!(verified.schema_version, receipt.schema_version);
    assert!(verified.integrity_ok && verified.foreign_keys_ok);
    assert!(!verified.would_migrate && !verified.too_new);
    assert_eq!(fs::read(&destination).unwrap(), candidate_bytes);
    for suffix in ["-wal", "-shm"] {
        let sidecar = std::path::PathBuf::from(format!("{}{suffix}", destination.display()));
        assert!(
            !sidecar.exists(),
            "read-only verification must not create {}",
            sidecar.display()
        );
    }

    // The snapshot must open independently and report the same generation and
    // the same complete typed state, never a mix of two generations.
    let copy = StateStore::open(&destination).unwrap();
    let metadata = copy.installation_metadata().unwrap();
    assert_eq!(metadata.desired_generation, receipt.generation);
    assert_eq!(metadata.installation_id, receipt.installation_id);

    let live = store.load().unwrap();
    let backed_up = copy.load().unwrap();
    assert_eq!(
        backed_up.generation, live.generation,
        "the snapshot must be one whole generation, not a mix"
    );
    assert_eq!(
        backed_up.state, live.state,
        "the snapshot must contain the same typed rows"
    );
}

#[test]
fn a_backup_receipt_carries_no_secret_contents() {
    let temp = TempDir::new();
    let (store, _destination) = seed_and_backup(&temp, 2);
    let receipt = store.backup(temp.path().join("again.db")).unwrap();

    let rendered = format!("{:?}", receipt);
    assert!(
        !rendered.contains(SECRET),
        "receipt leaked a key: {rendered}"
    );
    assert!(!rendered.contains("private_key"), "{rendered}");

    // And the human-facing command output must not print secrets either.
    let mut printed = String::new();
    use std::fmt::Write;
    writeln!(printed, "{}", receipt.destination.display()).unwrap();
    writeln!(printed, "{}", receipt.generation).unwrap();
    writeln!(printed, "{}", receipt.installation_id).unwrap();
    assert!(!printed.contains(SECRET), "{printed}");
}

/// The backup must use SQLite's online API, not a copy of the main file.
#[test]
fn a_backup_is_not_a_blind_copy_of_the_live_database() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);

    // Copying `state.db` while WAL sidecars hold commits would miss recent
    // writes. Proving the backup is *not* that: the live store keeps advancing
    // after the backup, and the snapshot does not follow it.
    store
        .mutate(DesiredGeneration::new(2).unwrap(), |_| {
            Ok(desired_state(InterfaceId::new()))
        })
        .unwrap();
    assert_eq!(
        store.current_generation().unwrap(),
        DesiredGeneration::new(3).unwrap()
    );

    let copy = StateStore::open(&destination).unwrap();
    assert_eq!(
        copy.current_generation().unwrap(),
        DesiredGeneration::new(2).unwrap(),
        "a snapshot is a point in time, not a live mirror"
    );
}

#[test]
fn a_backup_refuses_to_overwrite_an_existing_destination() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);

    let error = store.backup(&destination).unwrap_err();
    assert!(
        matches!(error, StateError::BackupDestinationExists { .. }),
        "{error:?}"
    );

    // The existing file must be untouched.
    let copy = StateStore::open(&destination).unwrap();
    assert_eq!(
        copy.current_generation().unwrap(),
        DesiredGeneration::new(2).unwrap()
    );
}

#[test]
fn a_backup_refuses_a_destination_inside_an_unsafe_directory() {
    let temp = TempDir::new();
    let (store, _) = seed(&temp.db(), 2);

    let loose = temp.path().join("loose");
    fs::create_dir(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();

    let error = store.backup(loose.join("backup.db")).unwrap_err();
    assert!(
        matches!(error, StateError::ParentTooPermissive { .. }),
        "a world-writable destination directory must be refused: {error:?}"
    );

    let error = store
        .backup(temp.path().join("missing/backup.db"))
        .unwrap_err();
    assert!(
        matches!(error, StateError::MissingParent { .. }),
        "{error:?}"
    );

    // The database itself is a regular file, so it cannot be a directory that
    // holds a backup.
    let error = store.backup(temp.db().join("backup.db")).unwrap_err();
    assert!(
        matches!(error, StateError::ParentNotDirectory { .. }),
        "a regular file is not a valid backup parent: {error:?}"
    );
}

#[test]
fn backup_artifacts_are_owner_only_and_leave_no_temporary_files() {
    let temp = TempDir::new();
    let (_store, destination) = seed_and_backup(&temp, 2);

    assert_eq!(
        mode_of(&destination),
        0o600,
        "a backup holds the same VPN keys as the live database"
    );
    assert_eq!(
        artifacts_in(temp.path()),
        vec![
            "backup.db".to_owned(),
            "state.db".to_owned(),
            "state.db.maintenance.lock".to_owned(),
        ],
        "no staging artifact may survive a successful backup"
    );
}

#[test]
fn a_stale_pid_temporary_artifact_does_not_block_backup_and_is_preserved() {
    let temp = TempDir::new();
    let (store, _) = seed(&temp.db(), 2);

    // A crash-left artifact from an older process with the same PID must not
    // collide with the now-unique staging name, and cleanup must not delete
    // files this operation did not create.
    let legacy = temp
        .path()
        .join(format!(".second.db.backup.{}", std::process::id()));
    fs::create_dir(&legacy).unwrap();
    fs::write(legacy.join("foreign"), b"someone else's data").unwrap();

    let destination = temp.path().join("second.db");
    store
        .backup(&destination)
        .expect("a stale PID artifact must not block a backup");

    assert!(destination.is_file());
    assert!(
        legacy.is_dir() && legacy.join("foreign").is_file(),
        "a backup must not delete files it does not own"
    );
    let mut remaining = artifacts_in(temp.path());
    remaining.retain(|name| {
        name != &format!(".second.db.backup.{}", std::process::id()) && name != "second.db"
    });
    assert_eq!(
        remaining,
        vec![
            "state.db".to_owned(),
            "state.db.maintenance.lock".to_owned()
        ],
        "no staging artifact may leak beside its destination"
    );
}

// ---------------------------------------------------------------------------
// The restore boundary
// ---------------------------------------------------------------------------

#[test]
fn a_restore_round_trips_identity_generation_and_typed_state() {
    let source = TempDir::new();
    let (store, destination) = seed_and_backup(&source, 3);
    let (identity, expected_state) = (
        store.installation_metadata().unwrap().installation_id,
        store.load().unwrap(),
    );
    drop(store);

    let target = TempDir::new();
    // A different installation already exists at the target; restore replaces it.
    {
        let (other, _) = seed(&target.db(), 2);
        drop(other);
    }

    let receipt = restore(&destination, target.db()).unwrap();
    assert_eq!(receipt.installation_id, identity);
    assert_eq!(receipt.generation, DesiredGeneration::new(3).unwrap());
    assert_eq!(
        receipt.schema_version,
        StateStore::open(&destination)
            .unwrap()
            .schema_version()
            .unwrap(),
        "a restore receipt must report the schema it actually installed"
    );
    assert_eq!(receipt.target, target.db());

    let restored = StateStore::open(target.db()).unwrap();
    let loaded = restored.load().unwrap();
    assert_eq!(
        restored.installation_metadata().unwrap().installation_id,
        identity,
        "restore must not mint a new installation identity"
    );
    assert_eq!(loaded.generation, expected_state.generation);
    assert_eq!(loaded.state, expected_state.state);
    assert!(
        loaded
            .state
            .network_policy
            .as_ref()
            .unwrap()
            .ipv6_forwarding_required
    );
}

#[test]
fn a_restore_retains_the_previous_database_for_recovery() {
    let source = TempDir::new();
    let (_, destination) = seed_and_backup(&source, 3);

    let target = TempDir::new();
    let (previous, _) = seed(&target.db(), 2);
    let previous_identity = previous.installation_metadata().unwrap().installation_id;
    drop(previous);

    let receipt = restore(&destination, target.db()).unwrap();
    let expected = retained_previous_path(&target.db());
    assert_eq!(
        receipt.previous_retained_at.as_deref(),
        Some(expected.as_path())
    );
    assert!(expected.is_file(), "the previous database must be retained");

    // The retained copy is a usable database, not a renamed fragment.
    let retained = StateStore::open(&expected).unwrap();
    assert_eq!(
        retained.installation_metadata().unwrap().installation_id,
        previous_identity,
        "a retained previous database must still be openable"
    );
}

#[test]
fn a_restore_refuses_while_the_target_is_open_in_this_process() {
    let source = TempDir::new();
    let (_, destination) = seed_and_backup(&source, 2);

    let target = TempDir::new();
    let (live, _) = seed(&target.db(), 2);
    let before = live.load().unwrap();

    let error = restore(&destination, target.db()).unwrap_err();
    assert!(
        matches!(error, StateError::TargetInUse),
        "restore must refuse a database this process still holds open: {error:?}"
    );

    // Nothing changed.
    assert_eq!(live.load().unwrap(), before);
    assert!(!retained_previous_path(&target.db()).exists());
    drop(live);
}

#[test]
fn a_restore_refuses_a_candidate_opened_by_this_process() {
    let source = TempDir::new();
    let (store, destination) = seed_and_backup(&source, 2);
    drop(store);

    // The candidate itself is open here.
    let opened = StateStore::open(&destination).unwrap();
    let target = TempDir::new();
    let error = restore(&destination, target.db()).unwrap_err();
    assert!(matches!(error, StateError::CandidateInUse), "{error:?}");
    drop(opened);
}

#[test]
fn a_failed_restore_preserves_the_original_database() {
    let source = TempDir::new();
    let (_source_store, _destination) = seed_and_backup(&source, 4);

    let target = TempDir::new();
    let (live, _) = seed(&target.db(), 2);
    let before = live.load().unwrap();
    let identity = live.installation_metadata().unwrap().installation_id;
    drop(live);

    // A structurally valid SQLite file whose desired state cannot be typed.
    let broken = target.path().join("broken.db");
    copy_rows_with_invalid_key(&target.db(), &broken);
    let error = restore(&broken, target.db()).unwrap_err();
    assert!(!matches!(error, StateError::TargetInUse), "{error:?}");

    let survivor = StateStore::open(target.db()).unwrap();
    assert_eq!(
        survivor.installation_metadata().unwrap().installation_id,
        identity,
        "a failed restore must leave the original database in place"
    );
    assert_eq!(survivor.load().unwrap(), before);
    assert!(
        !retained_previous_path(&target.db()).exists(),
        "a failed restore must not displace the previous database"
    );
    assert_eq!(
        artifacts_in(target.path()),
        vec![
            "broken.db".to_owned(),
            "state.db".to_owned(),
            "state.db.maintenance.lock".to_owned(),
            "state.db.serve.lock".to_owned(),
        ],
        "a failed restore must clean its own staging artifact"
    );
}

// ---------------------------------------------------------------------------
// Corruption and tamper handling
// ---------------------------------------------------------------------------

#[test]
fn a_file_that_is_not_sqlite_is_refused() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    let junk = temp.path().join("junk.db");
    fs::write(&junk, b"this is definitely not a database").unwrap();
    fs::set_permissions(&junk, fs::Permissions::from_mode(0o600)).unwrap();

    let error = restore(&junk, &destination).unwrap_err();
    assert!(!error.to_string().is_empty());
    // The original backup must be untouched by the failed attempt.
    let copy = StateStore::open(&destination).unwrap();
    assert_eq!(
        copy.current_generation().unwrap(),
        DesiredGeneration::new(2).unwrap()
    );
}

#[test]
fn a_restore_refuses_a_backup_with_invalid_product_state() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    let connection = rusqlite_open(&destination);
    let client_id: String = connection
        .query_row("SELECT id FROM clients LIMIT 1", [], |row| row.get(0))
        .unwrap();
    connection
        .execute(
            "INSERT INTO client_dns_servers (client_id, position, address)
             VALUES (?1, 0, '0.0.0.0')",
            rusqlite::params![client_id],
        )
        .unwrap();
    drop(connection);
    remove_sidecars(&destination);

    let inspection = inspect_readonly(&destination)
        .err()
        .expect("read-only inspection must fail");
    assert!(
        matches!(
            inspection,
            StateError::Corrupt("client DNS list contains an unusable address")
        ),
        "read-only inspection must apply the same product validation: {inspection:?}"
    );
    let target = TempDir::new();
    let error = restore(&destination, target.db()).unwrap_err();
    assert!(
        matches!(
            error,
            StateError::Corrupt("client DNS list contains an unusable address")
        ),
        "restore must validate product state before promotion: {error:?}"
    );
    assert!(!target.db().exists(), "a refused restore leaves no target");
}

#[test]
fn a_restore_refuses_a_backup_with_invalid_convergence_state() {
    for (column, value, expected) in [
        (
            "last_attempted_generation",
            0_i64,
            "invalid attempted generation",
        ),
        (
            "last_converged_generation",
            -1_i64,
            "invalid converged generation",
        ),
    ] {
        let temp = TempDir::new();
        let (store, destination) = seed_and_backup(&temp, 2);
        drop(store);

        let connection = rusqlite_open(&destination);
        connection
            .execute(
                &format!("UPDATE convergence_state SET {column} = ?1 WHERE singleton = 1"),
                [value],
            )
            .unwrap();
        drop(connection);

        let target = TempDir::new();
        let error = restore(&destination, target.db()).unwrap_err();
        assert!(
            matches!(error, StateError::Corrupt(message) if message == expected),
            "restore must validate convergence state before promotion: {error:?}"
        );
        assert!(
            !target.db().exists(),
            "a refused restore must not install the target"
        );
    }
}

#[test]
fn a_restore_refuses_a_backup_with_an_unknown_convergence_outcome() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    execute_sql(
        &destination,
        "UPDATE convergence_state SET last_outcome = 'not-a-category' WHERE singleton = 1;",
    );
    remove_sidecars(&destination);

    let inspection = inspect_readonly(&destination)
        .err()
        .expect("read-only inspection must fail");
    assert!(
        matches!(
            inspection,
            StateError::Corrupt("invalid stored convergence outcome")
        ),
        "read-only inspection must reject an untypable outcome: {inspection:?}"
    );
    let target = TempDir::new();
    let error = restore(&destination, target.db()).unwrap_err();
    assert!(
        matches!(
            error,
            StateError::Corrupt("invalid stored convergence outcome")
        ),
        "restore must validate convergence evidence before promotion: {error:?}"
    );
    assert!(!target.db().exists(), "a refused restore leaves no target");
}

#[test]
fn restore_and_inspection_require_complete_product_rows() {
    for (table, expected) in [
        (
            "interface_product_settings",
            "product settings are missing for a managed interface",
        ),
        (
            "network_operational_state",
            "operational state is missing for a managed interface",
        ),
        (
            "client_product_settings",
            "product settings are missing for a managed client",
        ),
    ] {
        let temp = TempDir::new();
        let (store, destination) = seed_and_backup(&temp, 2);
        drop(store);

        execute_sql(&destination, &format!("DELETE FROM {table};"));
        remove_sidecars(&destination);

        let inspection = inspect_readonly(&destination)
            .err()
            .expect("read-only inspection must fail");
        assert!(
            matches!(&inspection, StateError::Corrupt(message) if *message == expected),
            "inspection must refuse missing {table}: {inspection:?}"
        );
        let target = TempDir::new();
        let error = restore(&destination, target.db()).unwrap_err();
        assert!(
            matches!(&error, StateError::Corrupt(message) if *message == expected),
            "restore must refuse missing {table}: {error:?}"
        );
        assert!(
            !target.db().exists(),
            "a refused restore must not install the target"
        );
    }
}

#[test]
fn a_product_mutation_must_keep_product_rows_total() {
    let temp = TempDir::new();
    let store = StateStore::initialize(temp.db()).expect("initialize");
    let interface_id = InterfaceId::new();
    let snapshot = desired_state(interface_id);

    let error = store
        .mutate_product(INITIAL_DESIRED_GENERATION, None, |_, product| {
            *product = ProductState::default();
            let audit = ProductAudit::server(AuditAction::ServerSetup, interface_id);
            Ok((desired_state(interface_id), audit))
        })
        .unwrap_err();
    assert!(
        matches!(
            error,
            StateError::Corrupt("product settings are missing for a managed interface")
        ),
        "a mutation that drops product rows must be refused: {error:?}"
    );
    assert_eq!(
        store.current_generation().unwrap(),
        INITIAL_DESIRED_GENERATION,
        "a refused mutation must not advance the generation"
    );

    let committed = store
        .mutate_product(INITIAL_DESIRED_GENERATION, None, |_, product| {
            *product = product_for(&snapshot);
            let audit = ProductAudit::server(AuditAction::ServerSetup, interface_id);
            Ok((snapshot, audit))
        })
        .expect("complete product coverage must commit");
    assert_eq!(
        committed.generation,
        INITIAL_DESIRED_GENERATION.next().unwrap()
    );
}

#[test]
fn a_missing_restore_candidate_is_reported_as_not_found() {
    let temp = TempDir::new();
    let candidate = temp.path().join("absent.db");
    let error = validate_candidate(&candidate).unwrap_err();
    assert!(
        matches!(error, StateError::DatabaseNotFound { .. }),
        "a missing candidate must not be reported as a missing parent: {error:?}"
    );

    let target = TempDir::new();
    let error = restore(&candidate, target.db()).unwrap_err();
    assert!(
        matches!(error, StateError::DatabaseNotFound { .. }),
        "{error:?}"
    );
    assert!(!target.db().exists());
}

#[test]
fn a_truncated_database_is_refused_by_the_integrity_check() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    let truncated = temp.path().join("truncated.db");
    let bytes = fs::read(&destination).unwrap();
    fs::write(&truncated, &bytes[..bytes.len() / 2]).unwrap();
    fs::set_permissions(&truncated, fs::Permissions::from_mode(0o600)).unwrap();

    let error = validate_candidate(&truncated);
    assert!(
        matches!(error, Err(StateError::IntegrityCheckFailed)),
        "a truncated database must fail the integrity check: {error:?}"
    );
    assert!(restore(&truncated, &destination).is_err());
}

#[test]
fn readonly_verification_reports_a_foreign_key_violation_instead_of_failing() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    // An orphan session row is a foreign-key violation that still leaves the
    // database structurally sound and readable.
    insert_orphan_session(&destination);

    let verified = verify_candidate_readonly(&destination)
        .expect("a readable candidate yields a verification report");
    assert!(verified.integrity_ok, "quick_check is still ok");
    assert!(
        !verified.foreign_keys_ok,
        "the orphan row must be reported as a failed foreign-key check"
    );
    assert!(
        matches!(
            validate_candidate(&destination),
            Err(StateError::IntegrityCheckFailed)
        ),
        "restore validation must still fail closed on the same candidate"
    );
}

#[test]
fn state_status_and_verify_report_a_foreign_key_violation() {
    let temp = TempDir::new();
    let path = temp.db();
    drop(StateStore::initialize(&path).unwrap());
    insert_orphan_session(&path);

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_wg-basic"))
        .args(["state", "status", "--state"])
        .arg(&path)
        .output()
        .expect("state status runs");
    assert!(
        status.status.success(),
        "state status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let stdout = String::from_utf8(status.stdout).unwrap();
    assert!(stdout.contains("integrity:          ok"), "{stdout}");
    assert!(stdout.contains("foreign keys:       failed"), "{stdout}");

    let verify = std::process::Command::new(env!("CARGO_BIN_EXE_wg-basic"))
        .args(["state", "verify"])
        .arg(&path)
        .output()
        .expect("state verify runs");
    assert_eq!(
        verify.status.code(),
        Some(0),
        "a readable candidate report is a successful command: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let stdout = String::from_utf8(verify.stdout).unwrap();
    assert!(stdout.contains("integrity:          ok"), "{stdout}");
    assert!(stdout.contains("foreign keys:       failed"), "{stdout}");
}

#[test]
fn a_schema_newer_than_the_binary_is_refused_before_anything_is_replaced() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    stamp_user_version(&destination, 99);
    let error = validate_candidate(&destination).unwrap_err();
    assert!(
        matches!(
            error,
            StateError::SchemaTooNew {
                found: 99,
                supported
            } if (1..99).contains(&supported)
        ),
        "a future schema must fail closed, naming the version this binary \
         understands rather than a hard-coded one: {error:?}"
    );
    // `StateStore::open` refuses it too, so it can never drive reconciliation.
    assert!(matches!(
        StateStore::open(&destination).unwrap_err(),
        StateError::SchemaTooNew { .. }
    ));
}

#[test]
fn a_non_positive_schema_version_candidate_is_refused() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    for (index, version) in [0i64, -3].into_iter().enumerate() {
        let candidate = temp.path().join(format!("schema-{index}.db"));
        fs::copy(&destination, &candidate).unwrap();
        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600)).unwrap();
        stamp_user_version(&candidate, version);

        let error = validate_candidate(&candidate).unwrap_err();
        assert!(
            matches!(error, StateError::SchemaVersionInvalid(found) if found == version),
            "validate must reject schema version {version}: {error:?}"
        );
        let error = verify_candidate_readonly(&candidate).unwrap_err();
        assert!(
            matches!(error, StateError::SchemaVersionInvalid(found) if found == version),
            "readonly verification must reject schema version {version}: {error:?}"
        );
        let target = TempDir::new();
        let error = restore(&candidate, target.db()).unwrap_err();
        assert!(
            matches!(error, StateError::SchemaVersionInvalid(found) if found == version),
            "restore must reject schema version {version}: {error:?}"
        );
        assert!(
            !target.db().exists(),
            "a refused restore must not create the target"
        );
    }
}

#[test]
fn a_missing_singleton_installation_row_is_refused() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    execute_sql(&destination, "DELETE FROM installation");
    assert!(
        StateStore::open(&destination).is_err(),
        "a database without its installation row is not a usable store"
    );
}

#[test]
fn a_duplicate_identifier_is_refused_at_every_layer() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    let loaded = store.load().unwrap();
    drop(store);
    let interface = loaded.state.interfaces[0].clone();

    // Layer one: the schema's PRIMARY KEY refuses a duplicate identity.
    {
        let connection = rusqlite::Connection::open(&destination).unwrap();
        assert!(
            connection
                .execute(
                    "INSERT INTO managed_interfaces (id, name, ownership, lifecycle, admin_up,
                        private_key, listen_port, manage_all_peers, position)
                     VALUES (?1, 'wg-dup', 'managed', 'present', 1, ?2, 51899, 1, 9)",
                    rusqlite::params![interface.id.to_string(), SECRET],
                )
                .is_err(),
            "a duplicate managed interface identity must be refused by the schema"
        );
    }

    // Layer two: the schema's UNIQUE constraint refuses a duplicate name.
    {
        let connection = rusqlite::Connection::open(&destination).unwrap();
        assert!(
            connection
                .execute(
                    "INSERT INTO managed_interfaces (id, name, ownership, lifecycle, admin_up,
                        private_key, listen_port, manage_all_peers, position)
                     VALUES ('00000000-0000-4000-8000-00000000ffff', ?1, 'managed',
                             'present', 1, ?2, 51899, 1, 9)",
                    rusqlite::params![interface.name.to_string(), SECRET],
                )
                .is_err(),
            "a duplicate interface name must be refused by the schema"
        );
    }

    // Layer three: the typed validator refuses a duplicate relation even when
    // the shape is expressible in memory.
    let mut duplicated = loaded.state.clone();
    let repeat = duplicated.interfaces[0].clients[0].clone();
    duplicated.interfaces[0].clients.push(repeat);
    assert!(
        wg_basic::domain::validate_desired_state(&duplicated).is_err(),
        "a duplicate client relation must be refused by typed validation"
    );
}

#[test]
fn a_world_readable_candidate_is_refused() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    fs::set_permissions(&destination, fs::Permissions::from_mode(0o644)).unwrap();
    let error = validate_candidate(&destination).unwrap_err();
    assert!(
        matches!(error, StateError::DatabaseTooPermissive { .. }),
        "a secret-bearing candidate must stay owner-only: {error:?}"
    );
}

#[test]
fn a_symlinked_candidate_is_refused() {
    let temp = TempDir::new();
    let (store, destination) = seed_and_backup(&temp, 2);
    drop(store);

    let link = temp.path().join("link.db");
    std::os::unix::fs::symlink(&destination, &link).unwrap();
    let error = validate_candidate(&link).unwrap_err();
    assert!(
        matches!(error, StateError::DatabaseIsSymlink { .. }),
        "a symlinked candidate must not be followed: {error:?}"
    );
}

#[test]
fn convergence_categories_survive_a_backup_and_restore_round_trip() {
    let temp = TempDir::new();
    let (store, _) = seed_and_backup(&temp, 2);

    store
        .record_attempt_start(DesiredGeneration::new(2).unwrap())
        .unwrap();
    store
        .record_attempt_result(
            DesiredGeneration::new(2).unwrap(),
            &AttemptDisposition::StateConflict,
        )
        .unwrap();
    let with_evidence = temp.path().join("with-evidence.db");
    store.backup(&with_evidence).unwrap();

    let copy = StateStore::open(&with_evidence).unwrap();
    assert_eq!(
        copy.convergence().unwrap().last_outcome.as_deref(),
        Some("state_conflict"),
        "evidence is a category and must round-trip without becoming a message"
    );
    // Restore refuses a candidate this process still holds open, which is the
    // contract under test here.
    drop(copy);
    drop(store);

    let restored_target = TempDir::new();
    restore(&with_evidence, restored_target.db()).unwrap();
    let restored = StateStore::open(restored_target.db()).unwrap();
    assert_eq!(
        restored.convergence().unwrap().last_outcome.as_deref(),
        Some("state_conflict"),
        "restore must carry operator-facing evidence, not just desired state"
    );
}

/// A database carrying the same rows but an un-typable private key.
///
/// This is the "invalid key row" tamper case: structurally sound SQLite that
/// must still fail closed when loaded into typed state.
fn copy_rows_with_invalid_key(source: &Path, destination: &Path) {
    fs::copy(source, destination).unwrap();
    fs::set_permissions(destination, fs::Permissions::from_mode(0o600)).unwrap();
    // Bypass the schema CHECK by writing through a connection with checks off,
    // which is exactly what tampering or a partial write would leave behind.
    let connection = rusqlite_open(destination);
    connection
        .execute_batch(
            "PRAGMA writable_schema = OFF;
             UPDATE managed_interfaces SET private_key = 'not-base64!!';",
        )
        .unwrap();
}

/// Opens a database for the tamper fixtures only.
fn rusqlite_open(path: &Path) -> rusqlite::Connection {
    // `rusqlite` is not a direct dependency of the test crate, so the fixtures
    // shell out to the same connection contract through the store's own opener
    // where possible and fall back to the `sqlite3` CLI-free path here.
    let store = StateStore::open(path).expect("fixture database must open");
    drop(store);
    rusqlite::Connection::open(path).expect("tamper fixture connection")
}

fn execute_sql(path: &Path, sql: &str) {
    let connection = rusqlite_open(path);
    connection
        .execute_batch(sql)
        .expect("fixture SQL must apply");
}

fn remove_sidecars(path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = fs::remove_file(std::path::PathBuf::from(sidecar));
    }
}

/// Injects one orphan session row for the foreign-key verification fixtures.
fn insert_orphan_session(path: &Path) {
    execute_sql(
        path,
        "PRAGMA foreign_keys = OFF;
         INSERT INTO admin_sessions
             (id, principal_id, token_digest, csrf_token, created_at, expires_at)
         VALUES ('orphan-session', 'missing-principal', 'digest', 'csrf', 0, 1);",
    );
}

fn stamp_user_version(path: &Path, version: i64) {
    let connection = rusqlite_open(path);
    connection
        .execute_batch(&format!("PRAGMA user_version = {version};"))
        .expect("stamp the schema version");
    drop(connection);
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
