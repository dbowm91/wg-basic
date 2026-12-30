//! Product-owned native system installation contracts.
//!
//! This module contains immutable systemd/sysusers material and the small,
//! typed pieces of installation identity shared by the CLI and tests.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub const BINARY_PATH: &str = "/usr/local/bin/wg-basic";
pub const NETD_UNIT_PATH: &str = "/etc/systemd/system/wg-basic-netd.service";
pub const SERVE_UNIT_PATH: &str = "/etc/systemd/system/wg-basic.service";
pub const SYSUSERS_PATH: &str = "/etc/sysusers.d/wg-basic.conf";
pub const SYSTEM_DIR: &str = "/var/lib/wg-basic-system";
pub const STATE_DIR: &str = "/var/lib/wg-basic";
pub const STATE_PATH: &str = "/var/lib/wg-basic/state.db";
pub const RUNTIME_DIR: &str = "/run/wg-basic";
pub const SOCKET_PATH: &str = "/run/wg-basic/netd.sock";
pub const PRODUCT_ID: &str = "wg-basic";

pub fn current_executable() -> io::Result<PathBuf> {
    std::env::current_exe()
}

pub const SYSUSERS: &str = "# Managed by wg-basic. Local changes prevent owned refresh.\ng wg-basic -\nu wg-basic - \"wg-basic\" /var/lib/wg-basic -\nu wg-basic-netd - \"wg-basic\" / -\n";

pub const NETD_UNIT: &str = "[Unit]\nDescription=wg-basic privileged network service\nAfter=local-fs.target\nStartLimitIntervalSec=60s\nStartLimitBurst=5\n\n[Service]\nType=simple\nUser=wg-basic-netd\nGroup=wg-basic\nExecStart=/usr/local/bin/wg-basic netd --socket /run/wg-basic/netd.sock --allow-user wg-basic\nRuntimeDirectory=wg-basic\nRuntimeDirectoryMode=0750\nRuntimeDirectoryUser=wg-basic-netd\nRuntimeDirectoryGroup=wg-basic\nCapabilityBoundingSet=CAP_NET_ADMIN\nAmbientCapabilities=CAP_NET_ADMIN\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\nReadWritePaths=/run/wg-basic /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding\nLimitCORE=0\nTasksMax=32\nMemoryMax=128M\nRestart=on-failure\nRestartSec=2s\n\n[Install]\nWantedBy=multi-user.target\n";

pub const SERVE_UNIT: &str = "[Unit]\nDescription=wg-basic management service\nRequires=wg-basic-netd.service\nAfter=wg-basic-netd.service network-online.target\nWants=network-online.target\nStartLimitIntervalSec=60s\nStartLimitBurst=5\n\n[Service]\nType=simple\nUser=wg-basic\nGroup=wg-basic\nExecStartPre=/usr/local/bin/wg-basic state init --state /var/lib/wg-basic/state.db\nExecStartPre=/usr/local/bin/wg-basic doctor --state /var/lib/wg-basic/state.db --socket /run/wg-basic/netd.sock --json --allow-warnings\nExecStart=/usr/local/bin/wg-basic serve --state /var/lib/wg-basic/state.db --socket /run/wg-basic/netd.sock\nNoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nReadWritePaths=/var/lib/wg-basic /run/wg-basic\nStateDirectory=wg-basic\nStateDirectoryMode=0700\nLimitCORE=0\nTasksMax=64\nMemoryMax=256M\nRestart=on-failure\nRestartSec=2s\n\n[Install]\nWantedBy=multi-user.target\n";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallMetadata {
    pub schema: u32,
    pub product_id: String,
    pub version: String,
    pub target: String,
    pub binary_path: PathBuf,
    pub binary_sha256: String,
    pub netd_unit_path: PathBuf,
    pub netd_unit_sha256: String,
    pub serve_unit_path: PathBuf,
    pub serve_unit_sha256: String,
    pub sysusers_path: PathBuf,
    pub sysusers_sha256: String,
    pub state_dir: PathBuf,
    pub state_path: PathBuf,
    pub system_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub socket_path: PathBuf,
    pub netd_service_id: String,
    pub serve_service_id: String,
    pub source_release: Option<String>,
    pub release_manifest_sha256: Option<String>,
    pub signing_key_id: Option<String>,
    #[serde(default)]
    pub last_doctor_disposition: Option<String>,
}

impl InstallMetadata {
    pub fn new(version: String, target: String, binary_sha256: String) -> Self {
        Self {
            schema: 1,
            product_id: PRODUCT_ID.into(),
            version,
            target,
            binary_path: BINARY_PATH.into(),
            binary_sha256,
            netd_unit_path: NETD_UNIT_PATH.into(),
            netd_unit_sha256: sha256(NETD_UNIT.as_bytes()),
            serve_unit_path: SERVE_UNIT_PATH.into(),
            serve_unit_sha256: sha256(SERVE_UNIT.as_bytes()),
            sysusers_path: SYSUSERS_PATH.into(),
            sysusers_sha256: sha256(SYSUSERS.as_bytes()),
            state_dir: STATE_DIR.into(),
            state_path: STATE_PATH.into(),
            system_dir: SYSTEM_DIR.into(),
            runtime_dir: RUNTIME_DIR.into(),
            socket_path: SOCKET_PATH.into(),
            netd_service_id: "wg-basic-netd.service".into(),
            serve_service_id: "wg-basic.service".into(),
            source_release: None,
            release_manifest_sha256: None,
            signing_key_id: None,
            last_doctor_disposition: None,
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.schema != 1
            || self.product_id != PRODUCT_ID
            || self.binary_path != Path::new(BINARY_PATH)
            || self.netd_unit_path != Path::new(NETD_UNIT_PATH)
            || self.serve_unit_path != Path::new(SERVE_UNIT_PATH)
            || self.sysusers_path != Path::new(SYSUSERS_PATH)
            || self.state_dir != Path::new(STATE_DIR)
            || self.state_path != Path::new(STATE_PATH)
            || self.system_dir != Path::new(SYSTEM_DIR)
            || self.runtime_dir != Path::new(RUNTIME_DIR)
            || self.socket_path != Path::new(SOCKET_PATH)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "install metadata identity or layout mismatch",
            ));
        }
        crate::release::parse_stable_version(&self.version).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "install metadata version is not stable SemVer",
            )
        })?;
        if !crate::release::LinuxTarget::ALL
            .iter()
            .any(|target| target.triple() == self.target)
            || self.netd_service_id != "wg-basic-netd.service"
            || self.serve_service_id != "wg-basic.service"
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "install metadata target or service identity mismatch",
            ));
        }
        for digest in [
            &self.binary_sha256,
            &self.netd_unit_sha256,
            &self.serve_unit_sha256,
            &self.sysusers_sha256,
        ] {
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "install metadata contains an invalid digest",
                ));
            }
        }
        if self.netd_unit_sha256 != sha256(NETD_UNIT.as_bytes())
            || self.serve_unit_sha256 != sha256(SERVE_UNIT.as_bytes())
            || self.sysusers_sha256 != sha256(SYSUSERS.as_bytes())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "install metadata product material digest mismatch",
            ));
        }
        if self
            .last_doctor_disposition
            .as_deref()
            .is_some_and(|value| !matches!(value, "pass" | "warn" | "unknown"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "install metadata contains an invalid doctor disposition",
            ));
        }
        Ok(())
    }
}

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn owned_file_digest(path: &Path, expected_uid: u32) -> io::Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != expected_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed file ownership or mode is unsafe",
        ));
    }
    Ok(sha256(&fs::read(path)?))
}

pub fn verify_owned_file(path: &Path, expected_sha256: &str, expected_uid: u32) -> io::Result<()> {
    if owned_file_digest(path, expected_uid)? != expected_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed file bytes were modified",
        ));
    }
    Ok(())
}

/// Verifies a managed file only if it is still present.
///
/// A missing file is accepted so an interrupted uninstall can be retried; a
/// present file must still match its receipt exactly.
fn verify_owned_file_if_present(
    path: &Path,
    expected_sha256: &str,
    expected_uid: u32,
) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => verify_owned_file(path, expected_sha256, expected_uid),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Removes a managed file if it is still present, verifying it first.
fn remove_owned_file_if_present(
    path: &Path,
    expected_sha256: &str,
    expected_uid: u32,
) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            verify_owned_file(path, expected_sha256, expected_uid)?;
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "managed file has no parent"))?;
    File::open(parent)?.sync_all()
}

/// Accepts a file whose bytes match any of the known digests.
///
/// A crash-recovery precheck may find either the previous receipt's file or
/// the new definition already in place; both are owned, unmodified states.
fn verify_owned_file_one_of(
    path: &Path,
    expected_sha256: &[&str],
    expected_uid: u32,
) -> io::Result<()> {
    let actual = owned_file_digest(path, expected_uid)?;
    if !expected_sha256.contains(&actual.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed file bytes were modified",
        ));
    }
    Ok(())
}

pub fn write_metadata(directory: &Path, metadata: &InstallMetadata) -> io::Result<()> {
    metadata.validate()?;
    create_private_root_dir(directory)?;
    let destination = directory.join("install.json");
    let temporary = directory.join(format!(".install.json.{}.tmp", uuid::Uuid::new_v4()));
    let bytes = serde_json::to_vec_pretty(metadata).map_err(io::Error::other)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, &destination)?;
        File::open(directory)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub fn create_private_root_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.file_type().is_dir() && meta.uid() == 0 && meta.mode() & 0o777 == 0o700 =>
        {
            Ok(())
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "system metadata directory is not root-owned mode 0700",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if nix::unistd::geteuid().as_raw() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "system metadata directory requires effective root",
                ));
            }
            fs::create_dir(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            File::open(path)?.sync_all()?;
            File::open(path.parent().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "metadata directory has no parent",
                )
            })?)?
            .sync_all()
        }
        Err(error) => Err(error),
    }
}

/// Ensures the root-owned transaction lock exists before a system operation.
///
/// Creation is exclusive, so a concurrent creator or a pre-existing unsafe
/// path is left for `InstallLock::acquire` to validate. The parent directory is
/// synced after creating the file so the lock binding is durable.
fn ensure_install_lock_exists(system_dir: &Path) -> io::Result<()> {
    let lock_path = system_dir.join("install.lock");
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock_path)
    {
        Ok(_) => File::open(system_dir)?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// Crash-released lock for install/update/uninstall orchestration.
#[derive(Debug)]
pub struct InstallLock {
    _file: nix::fcntl::Flock<File>,
}

impl InstallLock {
    pub fn acquire(path: &Path) -> io::Result<Self> {
        Self::acquire_owned_by(path, 0)
    }

    fn acquire_owned_by(path: &Path, expected_uid: u32) -> io::Result<Self> {
        use nix::fcntl::{Flock, FlockArg};
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file()
            || metadata.uid() != expected_uid
            || metadata.mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "system transaction lock is not root-owned and private",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(path)?;
        let locked = Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, _)| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "another system transaction is active",
            )
        })?;
        Ok(Self { _file: locked })
    }
}

pub fn resolve_username_uid(name: &str) -> io::Result<u32> {
    resolve_username_uid_with(name, |name| {
        nix::unistd::User::from_name(name)
            .map_err(io::Error::other)
            .map(|user| user.map(|entry| entry.uid.as_raw()))
    })
}

pub fn resolve_username_uid_with(
    name: &str,
    lookup: impl FnOnce(&str) -> io::Result<Option<u32>>,
) -> io::Result<u32> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "username must be 1–32 ASCII letters, digits, '_' or '-'",
        ));
    }
    lookup(name)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "configured local user does not exist",
        )
    })
}

pub fn resolve_allowed_user_uids(names: &[String]) -> io::Result<Vec<u32>> {
    let mut uids = std::collections::BTreeSet::new();
    for name in names {
        uids.insert(resolve_username_uid(name)?);
    }
    Ok(uids.into_iter().collect())
}

pub fn install_status() -> Result<(), String> {
    use eggup_service::{
        LifecycleState, Ownership, ServiceId, ServiceManager, ServiceSpec, SystemExecutor,
        SystemdInstall, SystemdManager, SystemdScope,
    };
    let Some(receipt) = read_metadata(Path::new(SYSTEM_DIR))? else {
        println!("installation: absent");
        return Err("wg-basic system installation is not registered".into());
    };
    verify_owned_file(Path::new(BINARY_PATH), &receipt.binary_sha256, 0)
        .map_err(|_| "installed executable is modified or unsafe")?;
    verify_owned_file(Path::new(NETD_UNIT_PATH), &receipt.netd_unit_sha256, 0)
        .map_err(|_| "netd unit is modified or unsafe")?;
    verify_owned_file(Path::new(SERVE_UNIT_PATH), &receipt.serve_unit_sha256, 0)
        .map_err(|_| "serve unit is modified or unsafe")?;
    verify_owned_file(Path::new(SYSUSERS_PATH), &receipt.sysusers_sha256, 0)
        .map_err(|_| "sysusers definition is modified or unsafe")?;
    println!("installation: owned");
    println!("version:       {}", receipt.version);
    println!("target:        {}", receipt.target);
    println!(
        "binary:        {} ({})",
        receipt.binary_path.display(),
        receipt.binary_sha256
    );
    for (name, path, definition, args) in [
        (
            "wg-basic-netd.service",
            NETD_UNIT_PATH,
            NETD_UNIT,
            vec![
                "netd".into(),
                "--socket".into(),
                SOCKET_PATH.into(),
                "--allow-user".into(),
                "wg-basic".into(),
            ],
        ),
        (
            "wg-basic.service",
            SERVE_UNIT_PATH,
            SERVE_UNIT,
            vec![
                "serve".into(),
                "--state".into(),
                STATE_PATH.into(),
                "--socket".into(),
                SOCKET_PATH.into(),
            ],
        ),
    ] {
        let install = SystemdInstall::new(
            name.into(),
            SystemdScope::System,
            path.into(),
            definition.as_bytes().to_vec(),
            false,
            false,
            std::time::Duration::from_secs(5),
        )
        .map_err(|_| "invalid product systemd definition")?;
        let id = ServiceId::new(name).map_err(|_| "invalid service id")?;
        let spec = ServiceSpec::new(id, BINARY_PATH.into(), args, None)
            .map_err(|_| "invalid service specification")?;
        let manager = SystemdManager::new(SystemExecutor::default(), install);
        let snapshot = manager
            .inspect(&spec)
            .map_err(|_| "systemd service inspection failed")?;
        println!(
            "service {name}: ownership={:?} state={:?}",
            snapshot.ownership, snapshot.state
        );
        if snapshot.ownership != Ownership::Owned || snapshot.state != LifecycleState::Running {
            return Err("one or more managed systemd services need attention".into());
        }
    }
    let state_meta = fs::symlink_metadata(STATE_DIR).map_err(|_| "state directory is missing")?;
    let management = nix::unistd::User::from_name("wg-basic")
        .map_err(|_| "management account lookup failed")?
        .ok_or("management account is missing")?;
    if !state_meta.file_type().is_dir()
        || state_meta.uid() != management.uid.as_raw()
        || state_meta.mode() & 0o777 != 0o700
    {
        return Err("state directory ownership or mode needs attention".into());
    }
    println!("state directory: owned mode 0700");
    let database = fs::symlink_metadata(STATE_PATH).map_err(|_| "state database is missing")?;
    if !database.file_type().is_file()
        || database.uid() != management.uid.as_raw()
        || database.mode() & 0o777 != 0o600
    {
        return Err("state database ownership or mode needs attention".into());
    }
    let netd = nix::unistd::User::from_name("wg-basic-netd")
        .map_err(|_| "netd account lookup failed")?
        .ok_or("netd account is missing")?;
    let group = nix::unistd::Group::from_name("wg-basic")
        .map_err(|_| "service group lookup failed")?
        .ok_or("service group is missing")?;
    let runtime = fs::symlink_metadata(RUNTIME_DIR).map_err(|_| "runtime directory is missing")?;
    if !runtime.file_type().is_dir()
        || runtime.uid() != netd.uid.as_raw()
        || runtime.gid() != group.gid.as_raw()
        || runtime.mode() & 0o777 != 0o750
    {
        return Err("runtime directory ownership or mode needs attention".into());
    }
    let socket = fs::symlink_metadata(SOCKET_PATH).map_err(|_| "netd socket is missing")?;
    use std::os::unix::fs::FileTypeExt;
    if !socket.file_type().is_socket()
        || socket.uid() != netd.uid.as_raw()
        || socket.gid() != group.gid.as_raw()
        || socket.mode() & 0o777 != 0o660
    {
        return Err("netd socket ownership or mode needs attention".into());
    }
    println!("state database: owned mode 0600");
    println!("runtime/socket: owned mode 0750/0660");
    check_health_endpoint()?;
    println!(
        "doctor (last install): {}",
        receipt
            .last_doctor_disposition
            .as_deref()
            .unwrap_or("unknown")
    );
    println!("health:          /healthz returned HTTP 200");
    Ok(())
}

/// Removes only the registered wg-basic program and service material.
///
/// The secret-bearing state database and its service identities are preserved;
/// destructive state removal remains the separate, guarded `state purge`
/// operation.
pub fn uninstall_local() -> Result<(), String> {
    use eggup_service::{
        LifecycleState, Ownership, ServiceId, ServiceManager, ServiceSpec, SystemExecutor,
        SystemdInstall, SystemdManager, SystemdScope,
    };
    use std::time::Duration;

    require_effective_root(nix::unistd::geteuid().as_raw())?;
    if !Path::new("/run/systemd/system").is_dir() {
        return Err("system uninstall requires the systemd system manager".into());
    }
    create_private_root_dir(Path::new(SYSTEM_DIR))
        .map_err(|_| "system metadata directory ownership or mode is unsafe")?;
    ensure_install_lock_exists(Path::new(SYSTEM_DIR))
        .map_err(|_| "could not create the system transaction lock")?;
    let lock_path = Path::new(SYSTEM_DIR).join("install.lock");
    let _lock = InstallLock::acquire(&lock_path)
        .map_err(|_| "another system transaction is active or the lock is unsafe")?;

    let endpoint = |name: &str| -> Result<_, String> {
        let (unit_path, definition, args) = match name {
            "wg-basic.service" => (
                SERVE_UNIT_PATH,
                SERVE_UNIT,
                vec![
                    "serve".into(),
                    "--state".into(),
                    STATE_PATH.into(),
                    "--socket".into(),
                    SOCKET_PATH.into(),
                ],
            ),
            "wg-basic-netd.service" => (
                NETD_UNIT_PATH,
                NETD_UNIT,
                vec![
                    "netd".into(),
                    "--socket".into(),
                    SOCKET_PATH.into(),
                    "--allow-user".into(),
                    "wg-basic".into(),
                ],
            ),
            _ => return Err("unknown wg-basic service".into()),
        };
        let install = SystemdInstall::new(
            name.into(),
            SystemdScope::System,
            unit_path.into(),
            definition.as_bytes().to_vec(),
            true,
            true,
            Duration::from_secs(20),
        )
        .map_err(|_| "invalid product systemd definition")?;
        let id = ServiceId::new(name).map_err(|_| "invalid product service identity")?;
        let spec = ServiceSpec::new(id, BINARY_PATH.into(), args, None)
            .map_err(|_| "invalid product service specification")?;
        Ok((
            SystemdManager::new(SystemExecutor::default(), install),
            spec,
        ))
    };

    let Some(receipt) = read_metadata(Path::new(SYSTEM_DIR))? else {
        // The receipt is removed last, so its absence means a completed
        // uninstall unless some owned object survived a partial attempt. The
        // receipt is the only proof of ownership, so anything left behind is
        // refused rather than adopted.
        for (manager, spec) in [
            endpoint("wg-basic.service")?,
            endpoint("wg-basic-netd.service")?,
        ] {
            let observed = manager
                .inspect(&spec)
                .map_err(|_| "product service ownership could not be inspected")?;
            if observed.ownership != Ownership::Absent {
                return Err(
                    "installation receipt is missing but installation objects exist; refusing uninstall"
                        .into(),
                );
            }
        }
        for path in [
            Path::new(SYSUSERS_PATH),
            Path::new(BINARY_PATH),
            Path::new(NETD_UNIT_PATH),
            Path::new(SERVE_UNIT_PATH),
        ] {
            if symlink_metadata_exists(path)? {
                return Err(
                    "installation receipt is missing but installation objects exist; refusing uninstall"
                        .into(),
                );
            }
        }
        println!("no wg-basic system installation is registered; nothing removed");
        return Ok(());
    };

    // Verify every removable product file that is still present before
    // stopping services or changing systemd state. A missing file is
    // tolerated so a partially completed uninstall can be retried; a modified
    // or foreign file must leave the installation running and untouched.
    verify_owned_file_if_present(Path::new(SYSUSERS_PATH), &receipt.sysusers_sha256, 0)
        .map_err(|_| "modified sysusers definition refused; no file removed")?;
    verify_owned_file_if_present(Path::new(BINARY_PATH), &receipt.binary_sha256, 0)
        .map_err(|_| "modified executable refused; no file removed")?;
    verify_owned_file_if_present(Path::new(NETD_UNIT_PATH), &receipt.netd_unit_sha256, 0)
        .map_err(|_| "modified netd unit refused; no file removed")?;
    verify_owned_file_if_present(Path::new(SERVE_UNIT_PATH), &receipt.serve_unit_sha256, 0)
        .map_err(|_| "modified serve unit refused; no file removed")?;
    if symlink_metadata_exists(Path::new(BINARY_PATH))? {
        verify_installed_binary_version(&receipt.version)?;
    }

    let management = nix::unistd::User::from_name("wg-basic")
        .map_err(|_| "management account lookup failed")?
        .ok_or("management account is missing")?;
    let group = nix::unistd::Group::from_name("wg-basic")
        .map_err(|_| "management group lookup failed")?
        .ok_or("management group is missing")?;
    let state_dir = fs::symlink_metadata(STATE_DIR).map_err(|_| "state directory is missing")?;
    let state_db = match fs::symlink_metadata(STATE_PATH) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err("state database cannot be inspected".into()),
    };
    if !state_dir.file_type().is_dir()
        || state_dir.uid() != management.uid.as_raw()
        || state_dir.gid() != group.gid.as_raw()
        || state_dir.mode() & 0o777 != 0o700
        || state_db.as_ref().is_some_and(|database| {
            !database.file_type().is_file()
                || database.uid() != management.uid.as_raw()
                || database.gid() != group.gid.as_raw()
                || database.mode() & 0o777 != 0o600
        })
    {
        return Err("secret state ownership or mode is unsafe; uninstall refused".into());
    }

    // Establish exact ownership of both registrations before changing either.
    // An absent registration is already gone (an interrupted uninstall may
    // have removed it); foreign or unknown registrations are refused.
    let mut serve = endpoint("wg-basic.service")?;
    let mut netd = endpoint("wg-basic-netd.service")?;
    let serve_owned = {
        let observed = serve
            .0
            .inspect(&serve.1)
            .map_err(|_| "product service ownership could not be inspected")?;
        match observed.ownership {
            Ownership::Owned => true,
            Ownership::Absent => false,
            _ => return Err("foreign or ambiguous service registration; uninstall refused".into()),
        }
    };
    let netd_owned = {
        let observed = netd
            .0
            .inspect(&netd.1)
            .map_err(|_| "product service ownership could not be inspected")?;
        match observed.ownership {
            Ownership::Owned => true,
            Ownership::Absent => false,
            _ => return Err("foreign or ambiguous service registration; uninstall refused".into()),
        }
    };

    let stop = |manager: &mut SystemdManager<SystemExecutor>, spec: &ServiceSpec| {
        manager
            .stop(spec, Duration::from_secs(60))
            .map(|result| result.completed)
            .map_err(|_| "owned service could not be stopped")
    };
    if serve_owned && !stop(&mut serve.0, &serve.1)? {
        return Err("management service stop could not be proven".into());
    }
    if netd_owned && !stop(&mut netd.0, &netd.1)? {
        if serve_owned {
            let _ = serve.0.start(&serve.1, Duration::from_secs(20));
        }
        return Err(if serve_owned {
            "network service stop could not be proven; management restart was attempted".into()
        } else {
            "network service stop could not be proven".into()
        });
    }
    if fs::symlink_metadata(SOCKET_PATH).is_ok() {
        if netd_owned {
            let _ = netd.0.start(&netd.1, Duration::from_secs(20));
        }
        if serve_owned {
            let _ = serve.0.start(&serve.1, Duration::from_secs(20));
        }
        return Err("network socket remains after service stop; uninstall refused".into());
    }

    let remove_unit = |manager: &mut SystemdManager<SystemExecutor>, spec: &ServiceSpec| {
        manager
            .uninstall(spec)
            .map(|result| result.completed)
            .map_err(|_| "owned service unit could not be removed")
    };
    if serve_owned && !remove_unit(&mut serve.0, &serve.1)? {
        let _ = serve.0.start(&serve.1, Duration::from_secs(20));
        if netd_owned {
            let _ = netd.0.start(&netd.1, Duration::from_secs(20));
        }
        return Err("management service removal was incomplete; restart was attempted".into());
    }
    if netd_owned && !remove_unit(&mut netd.0, &netd.1)? {
        // Restore the first unit from its embedded canonical definition before
        // returning. State and the installed executable remain untouched.
        if serve_owned {
            let _ = serve.0.install(&serve.1);
            let _ = serve.0.start(&serve.1, Duration::from_secs(20));
        }
        let _ = netd.0.start(&netd.1, Duration::from_secs(20));
        return Err("network service removal was incomplete; restoration was attempted".into());
    }
    for (manager, spec) in [&serve, &netd] {
        let observed = manager
            .inspect(spec)
            .map_err(|_| "removed service registration could not be verified")?;
        if observed.ownership != Ownership::Absent || observed.state == LifecycleState::Running {
            return Err("service registration remains after uninstall".into());
        }
    }

    remove_owned_file_if_present(Path::new(SYSUSERS_PATH), &receipt.sysusers_sha256, 0)
        .map_err(|_| "owned sysusers definition could not be removed")?;
    remove_owned_file_if_present(Path::new(NETD_UNIT_PATH), &receipt.netd_unit_sha256, 0)
        .map_err(|_| "owned netd unit could not be removed")?;
    remove_owned_file_if_present(Path::new(SERVE_UNIT_PATH), &receipt.serve_unit_sha256, 0)
        .map_err(|_| "owned serve unit could not be removed")?;
    // The executable is deliberately removed before the receipt. The receipt
    // stays until every other object is gone so an interrupted attempt can be
    // retried. The system lock and state-owner identities remain for
    // race-free reinstall.
    remove_owned_file_if_present(Path::new(BINARY_PATH), &receipt.binary_sha256, 0)
        .map_err(|_| "owned executable could not be removed")?;
    if let Ok(runtime) = fs::symlink_metadata(RUNTIME_DIR) {
        let netd = nix::unistd::User::from_name("wg-basic-netd")
            .map_err(|_| "network service account lookup failed")?
            .ok_or("network service account is missing")?;
        if runtime.file_type().is_dir()
            && runtime.uid() == netd.uid.as_raw()
            && runtime.mode() & 0o777 == 0o750
        {
            let _ = fs::remove_dir(RUNTIME_DIR);
        }
    }
    let receipt_path = Path::new(SYSTEM_DIR).join("install.json");
    match fs::remove_file(&receipt_path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("installation receipt could not be removed".into()),
    }
    File::open(SYSTEM_DIR)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "installation receipt removal could not be persisted")?;
    println!("wg-basic system files and services removed");
    if state_db.is_some() {
        println!("state preserved: {STATE_PATH}");
    } else {
        println!("state database is absent after the separate guarded purge operation");
    }
    println!("service identities preserved to retain state ownership: wg-basic, wg-basic-netd, group wg-basic");
    println!("run `wg-basic system install --candidate PATH` to reinstall; state purge remains a separate guarded operation");
    Ok(())
}

/// Applies the installed executable's exact mode and persists both the file
/// and its directory entry.
///
/// This also runs when the candidate is already the installed path, so a
/// same-path reinstall repairs an executable whose mode drifted.
fn normalize_executable_permissions(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|_| "could not set installed executable mode")?;
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| "could not persist installed executable mode")?;
    let parent = path.parent().ok_or("invalid executable path")?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "could not persist installed executable directory entry".to_owned())
}

/// Performs the local, explicitly privileged installation transaction.
/// Release authenticity is supplied only by a future release-aware entry point;
/// this command identifies its source honestly as a local candidate.
pub fn install_local(candidate: &Path) -> Result<(), String> {
    use eggup_core::{
        AbsentPolicy, AllValidators, ArtifactMember, ArtifactSet, CommitOwnership,
        ExactDigestVerifier, InstallPlan, IntegrityRequirement, MemberId, PermissionsIntent,
        ProductId, ReleaseId,
    };
    use std::time::Duration;

    require_effective_root(nix::unistd::geteuid().as_raw())?;
    if !Path::new("/run/systemd/system").is_dir() {
        return Err("system installation requires the systemd system manager".into());
    }
    for directory in [
        "/usr/local/bin",
        "/etc/systemd/system",
        "/etc",
        "/var/lib",
        "/run",
    ] {
        verify_root_directory(Path::new(directory)).map_err(|error| {
            format!("canonical system destination parent {directory} is unsafe: {error}")
        })?;
    }
    ensure_system_directory(Path::new("/etc/sysusers.d"), 0o755)?;
    let candidate_meta =
        fs::symlink_metadata(candidate).map_err(|_| "candidate is not readable")?;
    if !candidate_meta.file_type().is_file() || candidate_meta.mode() & 0o111 == 0 {
        return Err("candidate must be a regular executable file".into());
    }
    let candidate = fs::canonicalize(candidate).map_err(|_| "candidate path is invalid")?;
    let version_output = eggup_core::run_bounded(
        &eggup_core::CommandSpec::new(&candidate)
            .arg("--version")
            .timeout(Duration::from_secs(3))
            .max_output_bytes(1024),
    )
    .map_err(|_| "candidate identity check failed")?;
    let identity = String::from_utf8(version_output.stdout().to_vec())
        .map_err(|_| "candidate identity is invalid")?;
    let version = identity
        .trim()
        .strip_prefix("wg-basic ")
        .ok_or("candidate product identity mismatch")?;
    if !version_output.success() || version != crate::release::PACKAGE_VERSION {
        return Err("candidate version does not match this installer's release identity".into());
    }
    crate::release::parse_stable_version(version).map_err(str::to_owned)?;
    let target =
        crate::release::LinuxTarget::from_host(std::env::consts::OS, std::env::consts::ARCH)
            .map_err(str::to_owned)?
            .triple();

    let system_dir = Path::new(SYSTEM_DIR);
    if !system_dir.exists() {
        fs::create_dir(system_dir).map_err(|_| "could not create system metadata directory")?;
        fs::set_permissions(system_dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| "could not secure system metadata directory")?;
    }
    create_private_root_dir(system_dir)
        .map_err(|_| "system metadata directory ownership or mode is unsafe")?;
    ensure_install_lock_exists(system_dir)
        .map_err(|_| "could not create the system transaction lock")?;
    let lock_path = system_dir.join("install.lock");
    let _lock = InstallLock::acquire(&lock_path).map_err(|error| error.to_string())?;

    let binary_sha256 = sha256(&fs::read(&candidate).map_err(|_| "candidate cannot be read")?);
    let old = read_metadata(system_dir)?;
    if let Some(previous) = &old {
        check_install_version(
            &previous.version,
            &previous.binary_sha256,
            version,
            &binary_sha256,
        )?;
    }
    // An existing destination is replaceable only after the receipt and the
    // current bytes agree, or when an interrupted first install left the exact
    // same root-owned candidate bytes in place.
    let current_binary = Path::new(BINARY_PATH);
    if symlink_metadata_exists(current_binary)? {
        let mut allowed = vec![binary_sha256.as_str()];
        if let Some(previous) = &old {
            allowed.push(previous.binary_sha256.as_str());
        }
        verify_owned_file_one_of(current_binary, &allowed, 0)
            .map_err(|_| "installed binary is foreign or modified")?;
    }
    let state_existed_before_install = symlink_metadata_exists(Path::new(STATE_PATH))?;
    let mut metadata =
        InstallMetadata::new(version.to_owned(), target.to_owned(), binary_sha256.clone());
    let new_netd_digest = sha256(NETD_UNIT.as_bytes());
    let new_serve_digest = sha256(SERVE_UNIT.as_bytes());
    let new_sysusers_digest = sha256(SYSUSERS.as_bytes());
    if let Some(previous) = &old {
        for (path, previous_digest, current_digest) in [
            (
                Path::new(NETD_UNIT_PATH),
                previous.netd_unit_sha256.as_str(),
                new_netd_digest.as_str(),
            ),
            (
                Path::new(SERVE_UNIT_PATH),
                previous.serve_unit_sha256.as_str(),
                new_serve_digest.as_str(),
            ),
            (
                Path::new(SYSUSERS_PATH),
                previous.sysusers_sha256.as_str(),
                new_sysusers_digest.as_str(),
            ),
        ] {
            verify_owned_file_one_of(path, &[previous_digest, current_digest], 0)
                .map_err(|_| "an installed product definition was modified or replaced")?;
        }
    } else {
        for (path, expected) in [
            (Path::new(NETD_UNIT_PATH), new_netd_digest.as_str()),
            (Path::new(SERVE_UNIT_PATH), new_serve_digest.as_str()),
            (Path::new(SYSUSERS_PATH), new_sysusers_digest.as_str()),
        ] {
            if symlink_metadata_exists(path)? {
                verify_owned_file(path, expected, 0)
                    .map_err(|_| "a product destination is occupied by an unowned file")?;
            }
        }
    }

    install_definition(
        Path::new(SYSUSERS_PATH),
        SYSUSERS.as_bytes(),
        old.as_ref().map(|m| m.sysusers_sha256.as_str()),
    )?;
    let sysusers = ["/usr/bin/systemd-sysusers", "/bin/systemd-sysusers"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or("systemd-sysusers is unavailable")?;
    let result = eggup_core::run_bounded(
        &eggup_core::CommandSpec::new(sysusers)
            .arg(SYSUSERS_PATH)
            .timeout(Duration::from_secs(10))
            .max_output_bytes(4096),
    )
    .map_err(|_| "system identity setup failed")?;
    if !result.success() {
        return Err("system identity setup failed; systemd-sysusers returned an error".into());
    }
    let management = nix::unistd::User::from_name("wg-basic")
        .map_err(|_| "management account lookup failed")?
        .ok_or("management account was not created")?;
    let netd = nix::unistd::User::from_name("wg-basic-netd")
        .map_err(|_| "netd account lookup failed")?
        .ok_or("netd account was not created")?;
    let group = nix::unistd::Group::from_name("wg-basic")
        .map_err(|_| "service group lookup failed")?
        .ok_or("service group was not created")?;
    ensure_owned_dir(
        Path::new(STATE_DIR),
        management.uid.as_raw(),
        group.gid.as_raw(),
        0o700,
    )?;

    let bin_dir = Path::new(BINARY_PATH)
        .parent()
        .ok_or("invalid binary path")?;
    if !bin_dir.is_dir() {
        return Err("/usr/local/bin must exist before installation".into());
    }
    if candidate != Path::canonicalize(current_binary).unwrap_or_default() {
        let member = ArtifactMember::new(
            MemberId::new("main").map_err(|_| "invalid binary member id")?,
            &candidate,
            "wg-basic",
        )
        .map_err(|_| "invalid binary install member")?
        .with_permissions(PermissionsIntent::Executable)
        .with_integrity(IntegrityRequirement::Sha256(
            eggup_core::hash_file(&candidate).map_err(|_| "candidate digest failed")?,
        ));
        let plan = InstallPlan::new(
            ProductId::new(PRODUCT_ID).map_err(|_| "invalid product id")?,
            ReleaseId::new(version).map_err(|_| "invalid release id")?,
            bin_dir,
            ArtifactSet::single(member).map_err(|_| "invalid binary artifact set")?,
        )
        .map_err(|_| "invalid binary installation plan")?;
        if old.is_some() {
            let digest = eggup_core::hash_file(current_binary)
                .map_err(|_| "installed binary digest failed")?;
            let verifier = ExactDigestVerifier::new(vec![(
                MemberId::new("main").map_err(|_| "invalid binary member id")?,
                digest,
            )]);
            plan.prepare()
                .map_err(|_| "binary installation preparation failed")?
                .verify_integrity()
                .map_err(|_| "binary integrity verification failed")?
                .validate(&AllValidators::new())
                .map_err(|_| "binary candidate validation failed")?
                .commit(CommitOwnership::new(&verifier, AbsentPolicy::DenyCreate))
                .map_err(|_| "owned binary refresh failed")?;
        } else {
            let digest =
                eggup_core::hash_file(&candidate).map_err(|_| "candidate digest failed")?;
            let verifier = ExactDigestVerifier::new(vec![(
                MemberId::new("main").map_err(|_| "invalid binary member id")?,
                digest,
            )]);
            plan.prepare()
                .map_err(|_| "binary installation preparation failed")?
                .verify_integrity()
                .map_err(|_| "binary integrity verification failed")?
                .validate(&AllValidators::new())
                .map_err(|_| "binary candidate validation failed")?
                .commit(CommitOwnership::new(&verifier, AbsentPolicy::AllowCreate))
                .map_err(|_| "binary installation failed")?;
        }
    }
    normalize_executable_permissions(current_binary)?;

    install_unit(
        NETD_UNIT_PATH,
        "wg-basic-netd.service",
        NETD_UNIT,
        vec![
            "netd".into(),
            "--socket".into(),
            SOCKET_PATH.into(),
            "--allow-user".into(),
            "wg-basic".into(),
        ],
        symlink_metadata_exists(Path::new(NETD_UNIT_PATH))?,
        old.as_ref().map(|m| m.netd_unit_sha256.as_str()),
    )?;
    install_unit(
        SERVE_UNIT_PATH,
        "wg-basic.service",
        SERVE_UNIT,
        vec![
            "serve".into(),
            "--state".into(),
            STATE_PATH.into(),
            "--socket".into(),
            SOCKET_PATH.into(),
        ],
        symlink_metadata_exists(Path::new(SERVE_UNIT_PATH))?,
        old.as_ref().map(|m| m.serve_unit_sha256.as_str()),
    )?;
    run_install_health_smoke()?;
    metadata.last_doctor_disposition = Some(
        if state_existed_before_install {
            "unknown"
        } else {
            "pass"
        }
        .into(),
    );
    write_metadata(system_dir, &metadata)
        .map_err(|_| "could not durably write the installation receipt")?;
    println!("wg-basic {} installed for {target}", version);
    println!("Management UI: http://127.0.0.1:8000");
    println!("Create/reset admin:\n  sudo -u wg-basic /usr/local/bin/wg-basic admin set-password --password-stdin");
    let _ = netd;
    Ok(())
}

fn run_install_health_smoke() -> Result<(), String> {
    use eggup_service::{
        ServiceId, ServiceManager, ServiceSpec, SystemExecutor, SystemdInstall, SystemdManager,
        SystemdScope,
    };
    use std::time::Duration;

    // The service's ExecStartPre runs doctor as the management UID against a
    // quiescent database. Restarting serve reruns that check without weakening
    // the state ownership rules or running it as root.
    let install = SystemdInstall::new(
        "wg-basic.service".into(),
        SystemdScope::System,
        SERVE_UNIT_PATH.into(),
        SERVE_UNIT.as_bytes().to_vec(),
        false,
        false,
        Duration::from_secs(15),
    )
    .map_err(|_| "invalid serve systemd definition")?;
    let id = ServiceId::new("wg-basic.service").map_err(|_| "invalid serve service identity")?;
    let spec = ServiceSpec::new(
        id,
        BINARY_PATH.into(),
        vec![
            "serve".into(),
            "--state".into(),
            STATE_PATH.into(),
            "--socket".into(),
            SOCKET_PATH.into(),
        ],
        None,
    )
    .map_err(|_| "invalid serve service specification")?;
    let mut manager = SystemdManager::new(SystemExecutor::default(), install);
    require_completed_transition(
        manager.stop(&spec, Duration::from_secs(15)),
        "quiescing serve for read-only doctor inspection",
    )?;
    require_completed_transition(
        manager.start(&spec, Duration::from_secs(20)),
        "doctor preflight or serve restart",
    )?;
    check_health_endpoint()
}

/// Requires one Eggup transition to report success and its own completion.
///
/// A returned error and a transition that did not reach its desired state are
/// both failures. The detail is product-generated and bounded, but it is
/// truncated here as well so an error line stays bounded.
fn require_completed_transition(
    transition: Result<eggup_service::TransitionResult, eggup_service::ServiceError>,
    action: &str,
) -> Result<(), String> {
    let transition = transition.map_err(|error| format!("{action} failed: {error}"))?;
    if transition.completed() {
        return Ok(());
    }
    let detail: String = transition.detail.chars().take(160).collect();
    let detail = detail.trim();
    if detail.is_empty() {
        Err(format!("{action} could not be proven"))
    } else {
        Err(format!("{action} could not be proven: {detail}"))
    }
}

/// Reads one bounded HTTP response from a stream, through the end of its body.
///
/// A `Content-Length` header bounds the read to that exact body; without one,
/// the response ends at EOF as with `Connection: close`. A response larger
/// than `limit` bytes, a malformed header, or a truncated body is an error so
/// a split TCP read can never be mistaken for a bad health answer.
pub(crate) fn read_http_response(
    reader: &mut impl std::io::Read,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let mut response = Vec::new();
    let mut buffer = [0u8; 1024];
    let header_end = loop {
        if let Some(position) = response.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if response.len() >= limit {
            return Err("response headers exceed the response bound".into());
        }
        let wanted = (limit - response.len()).min(buffer.len());
        let read = reader
            .read(&mut buffer[..wanted])
            .map_err(|_| "response read failed")?;
        if read == 0 {
            return Err("response ended before the headers were complete".into());
        }
        response.extend_from_slice(&buffer[..read]);
    };
    let headers = std::str::from_utf8(&response[..header_end])
        .map_err(|_| "response headers were not valid UTF-8")?;
    let content_length = headers
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| {
            value
                .trim()
                .parse::<usize>()
                .map_err(|_| "response carried an invalid Content-Length".to_owned())
        })
        .transpose()?;
    if let Some(length) = content_length {
        let total = header_end
            .checked_add(length)
            .ok_or_else(|| "response length overflow".to_owned())?;
        if total > limit {
            return Err("response exceeds the response bound".into());
        }
        if response.len() > total {
            response.truncate(total);
        }
        let mut remaining = total - response.len();
        while remaining > 0 {
            let wanted = remaining.min(buffer.len());
            let read = reader
                .read(&mut buffer[..wanted])
                .map_err(|_| "response read failed")?;
            if read == 0 {
                return Err("response body ended before Content-Length".into());
            }
            response.extend_from_slice(&buffer[..read]);
            remaining -= read;
        }
    } else {
        loop {
            let remaining = limit - response.len();
            if remaining == 0 {
                let mut extra = [0u8; 1];
                match reader
                    .read(&mut extra)
                    .map_err(|_| "response read failed")?
                {
                    0 => break,
                    _ => return Err("response exceeds the response bound".into()),
                }
            }
            let wanted = remaining.min(buffer.len());
            let read = reader
                .read(&mut buffer[..wanted])
                .map_err(|_| "response read failed")?;
            if read == 0 {
                break;
            }
            response.extend_from_slice(&buffer[..read]);
        }
    }
    Ok(response)
}

fn check_health_endpoint() -> Result<(), String> {
    use std::{
        io::Write,
        net::{SocketAddr, TcpStream},
        thread,
        time::{Duration, Instant},
    };
    let address = SocketAddr::from(([127, 0, 0, 1], 8000));
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut stream = loop {
        match TcpStream::connect_timeout(&address, Duration::from_millis(500)) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(250)),
            Err(_) => return Err("post-install management health endpoint is unavailable".into()),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| "could not bound management health read")?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nConnection: close\r\n\r\n")
        .map_err(|_| "post-install health request failed")?;
    let response = read_http_response(&mut stream, 4096)
        .map_err(|error| format!("post-install health response failed: {error}"))?;
    let response =
        std::str::from_utf8(&response).map_err(|_| "post-install health response was invalid")?;
    if !response.starts_with("HTTP/1.1 200") && !response.starts_with("HTTP/1.0 200") {
        return Err("post-install management health endpoint did not return HTTP 200".into());
    }
    Ok(())
}

/// Applies the local install version policy against an existing receipt.
///
/// A newer release is accepted. The same release is accepted only for the
/// byte-identical binary, so a same-version install repairs owned files
/// instead of silently replacing one build with another under the same
/// version. A downgrade is refused.
fn check_install_version(
    previous_version: &str,
    previous_binary_sha256: &str,
    candidate_version: &str,
    candidate_binary_sha256: &str,
) -> Result<(), String> {
    if previous_version == candidate_version {
        if previous_binary_sha256 == candidate_binary_sha256 {
            Ok(())
        } else {
            Err("same-version install requires the byte-identical installed binary; replacing it with another artifact under the same version is refused".into())
        }
    } else {
        crate::release::require_newer(previous_version, candidate_version).map_err(|_| {
            "installed version is newer than the candidate; downgrade is not supported".to_owned()
        })
    }
}

fn require_effective_root(uid: u32) -> Result<(), String> {
    if uid == 0 {
        Ok(())
    } else {
        Err("system install requires effective root; no automatic sudo is performed".into())
    }
}

pub(crate) fn read_metadata(directory: &Path) -> Result<Option<InstallMetadata>, String> {
    let path = directory.join("install.json");
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("installation receipt cannot be inspected".into()),
    };
    if !meta.file_type().is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o600 {
        return Err("installation receipt ownership or mode is unsafe".into());
    }
    let receipt: InstallMetadata =
        serde_json::from_slice(&fs::read(path).map_err(|_| "installation receipt cannot be read")?)
            .map_err(|_| "installation receipt is invalid")?;
    receipt
        .validate()
        .map_err(|_| "installation receipt identity is invalid")?;
    Ok(Some(receipt))
}

/// Read the installation receipt and revalidate every product-owned file
/// without requiring the services to be running or mutating host state.
pub fn validate_owned_installation() -> Result<InstallMetadata, String> {
    let receipt = read_metadata(Path::new(SYSTEM_DIR))?
        .ok_or_else(|| "wg-basic system installation is not registered".to_owned())?;
    verify_owned_file(Path::new(BINARY_PATH), &receipt.binary_sha256, 0)
        .map_err(|_| "installed executable is modified or unsafe")?;
    verify_owned_file(Path::new(NETD_UNIT_PATH), &receipt.netd_unit_sha256, 0)
        .map_err(|_| "netd unit is modified or unsafe")?;
    verify_owned_file(Path::new(SERVE_UNIT_PATH), &receipt.serve_unit_sha256, 0)
        .map_err(|_| "serve unit is modified or unsafe")?;
    verify_owned_file(Path::new(SYSUSERS_PATH), &receipt.sysusers_sha256, 0)
        .map_err(|_| "sysusers definition is modified or unsafe")?;
    verify_installed_binary_version(&receipt.version)?;
    Ok(receipt)
}

fn verify_installed_binary_version(version: &str) -> Result<(), String> {
    let output = eggup_core::run_bounded(
        &eggup_core::CommandSpec::new(BINARY_PATH)
            .arg("--version")
            .timeout(std::time::Duration::from_secs(5))
            .max_output_bytes(1024),
    )
    .map_err(|_| "installed executable identity check failed")?;
    if !output.success()
        || !output.stderr().is_empty()
        || output.stdout() != format!("wg-basic {}\n", version).as_bytes()
    {
        return Err("installed executable version does not match its receipt".into());
    }
    Ok(())
}

fn install_definition(
    path: &Path,
    contents: &[u8],
    previous_digest: Option<&str>,
) -> Result<(), String> {
    install_definition_owned(path, contents, previous_digest, 0)
}

fn install_definition_owned(
    path: &Path,
    contents: &[u8],
    previous_digest: Option<&str>,
    expected_uid: u32,
) -> Result<(), String> {
    let current_digest = sha256(contents);
    if !symlink_metadata_exists(path)? {
        return atomic_root_file(path, contents, 0o644);
    }
    let actual = owned_file_digest(path, expected_uid)
        .map_err(|_| "product definition was modified or is unsafe")?;
    if actual != current_digest && previous_digest != Some(actual.as_str()) {
        return Err("product definition was modified".into());
    }
    if actual != current_digest {
        atomic_root_file(path, contents, 0o644)?;
    }
    Ok(())
}

fn symlink_metadata_exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("destination cannot be safely inspected".into()),
    }
}

fn atomic_root_file(path: &Path, contents: &[u8], mode: u32) -> Result<(), String> {
    let parent = path.parent().ok_or("invalid product file path")?;
    let temp = parent.join(format!(".wg-basic-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temp)
        .map_err(|_| "could not create a product definition")?;
    fs::set_permissions(&temp, fs::Permissions::from_mode(mode))
        .map_err(|_| "could not set product definition mode")?;
    let result = (|| -> io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
        return Err("could not durably install a product definition".into());
    }
    Ok(())
}

fn install_unit(
    path: &str,
    name: &str,
    definition: &str,
    args: Vec<String>,
    refresh: bool,
    previous_digest: Option<&str>,
) -> Result<(), String> {
    use eggup_service::{
        ServiceId, ServiceManager, ServiceSpec, SystemExecutor, SystemdInstall, SystemdManager,
        SystemdScope,
    };
    let install = SystemdInstall::new(
        name.into(),
        SystemdScope::System,
        PathBuf::from(path),
        definition.as_bytes().to_vec(),
        true,
        true,
        std::time::Duration::from_secs(15),
    )
    .map_err(|_| "invalid product systemd definition")?;
    let id = ServiceId::new(name).map_err(|_| "invalid systemd service identity")?;
    let spec = ServiceSpec::new(id, PathBuf::from(BINARY_PATH), args, None)
        .map_err(|_| "invalid systemd service specification")?;
    let mut manager = SystemdManager::new(SystemExecutor::default(), install);
    if refresh {
        let current_digest = sha256(definition.as_bytes());
        let mut allowed = vec![current_digest.as_str()];
        if let Some(previous) = previous_digest {
            allowed.push(previous);
        }
        verify_owned_file_one_of(Path::new(path), &allowed, 0)
            .map_err(|_| "modified systemd unit refused")?;
        require_completed_transition(
            manager.stop(&spec, std::time::Duration::from_secs(15)),
            "stopping the owned service for refresh",
        )?;
    }
    require_completed_transition(manager.install(&spec), "installing the owned systemd unit")?;
    require_completed_transition(
        manager.start(&spec, std::time::Duration::from_secs(20)),
        "starting the product service",
    )?;
    Ok(())
}

fn ensure_owned_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), String> {
    if !symlink_metadata_exists(path)? {
        fs::create_dir(path).map_err(|_| "could not create product state directory")?;
        nix::unistd::chown(
            path,
            Some(nix::unistd::Uid::from_raw(uid)),
            Some(nix::unistd::Gid::from_raw(gid)),
        )
        .map_err(|_| "could not assign product state ownership")?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|_| "could not secure product state directory")?;
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "product state directory cannot be inspected")?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != uid
        || metadata.gid() != gid
        || metadata.mode() & 0o777 != mode
    {
        return Err("product state directory ownership or mode is unsafe".into());
    }
    Ok(())
}

fn verify_root_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "expected root-owned non-writable directory, observed uid={} mode={:o}",
                metadata.uid(),
                metadata.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

fn ensure_system_directory(path: &Path, mode: u32) -> Result<(), String> {
    if !symlink_metadata_exists(path)? {
        fs::create_dir(path).map_err(|_| "could not create a system definition directory")?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|_| "could not secure a system definition directory")?;
        File::open(path)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "could not persist a system definition directory")?;
        File::open(path.parent().ok_or("invalid system definition directory")?)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "could not persist system definition directory entry")?;
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "system definition directory cannot be inspected")?;
    if !metadata.file_type().is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err("system definition directory ownership or mode is unsafe".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_material_pins_hardening_and_identity() {
        assert!(NETD_UNIT.contains("CapabilityBoundingSet=CAP_NET_ADMIN\n"));
        assert!(NETD_UNIT.contains("AmbientCapabilities=CAP_NET_ADMIN\n"));
        assert!(NETD_UNIT.contains("RestrictAddressFamilies=AF_UNIX AF_NETLINK\n"));
        assert!(NETD_UNIT.contains("/proc/sys/net/ipv6/conf/all/forwarding"));
        assert!(!NETD_UNIT.contains("ProtectKernelTunables=yes"));
        assert!(SERVE_UNIT.contains("CapabilityBoundingSet=\n"));
        assert!(SERVE_UNIT.contains("ExecStartPre=/usr/local/bin/wg-basic state init"));
        assert!(SYSUSERS.contains("wg-basic-netd"));
    }

    #[test]
    fn metadata_rejects_digest_or_layout_tampering() {
        let mut data = InstallMetadata::new(
            "0.1.0".into(),
            "x86_64-unknown-linux-gnu".into(),
            "a".repeat(64),
        );
        assert!(data.validate().is_ok());
        data.netd_unit_sha256 = "b".repeat(64);
        assert!(data.validate().is_err());
    }

    #[test]
    fn username_syntax_is_bounded_before_lookup() {
        assert!(resolve_username_uid("bad\nname").is_err());
        assert!(resolve_username_uid(&"a".repeat(33)).is_err());
        assert!(resolve_username_uid("root").is_ok());
    }

    #[test]
    fn username_lookup_seam_handles_fixture_and_missing_accounts() {
        assert_eq!(
            resolve_username_uid_with("fixture-user", |_| Ok(Some(4242))).unwrap(),
            4242
        );
        assert_eq!(
            resolve_username_uid_with("fixture-user", |_| Ok(None))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn username_uid_resolution_deduplicates_aliases() {
        let names = vec!["root".to_owned(), "root".to_owned()];
        assert_eq!(resolve_allowed_user_uids(&names).unwrap().len(), 1);
    }

    #[test]
    fn install_lock_is_exclusive_and_released_on_drop() {
        let path =
            std::env::temp_dir().join(format!("wg-basic-install-lock-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let uid = nix::unistd::geteuid().as_raw();
        let first = InstallLock::acquire_owned_by(&path, uid).unwrap();
        assert_eq!(
            InstallLock::acquire_owned_by(&path, uid)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(first);
        assert!(InstallLock::acquire_owned_by(&path, uid).is_ok());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn exact_file_ownership_rejects_changed_bytes_and_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let parent =
            std::env::temp_dir().join(format!("wg-basic-owned-file-{}", std::process::id()));
        let _ = fs::remove_dir_all(&parent);
        fs::create_dir(&parent).unwrap();
        let path = parent.join("unit.service");
        fs::write(&path, b"unit bytes").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let uid = nix::unistd::geteuid().as_raw();
        assert!(verify_owned_file(&path, &sha256(b"unit bytes"), uid).is_ok());
        assert!(verify_owned_file(&path, &sha256(b"modified"), uid).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(parent.join("missing"), &path).unwrap();
        assert!(verify_owned_file(&path, &sha256(b"unit bytes"), uid).is_err());
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn install_definition_replaces_previous_and_accepts_new() {
        use std::os::unix::fs::PermissionsExt;
        let parent =
            std::env::temp_dir().join(format!("wg-basic-definition-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&parent).unwrap();
        let path = parent.join("definition.conf");
        let uid = nix::unistd::geteuid().as_raw();
        let old = b"old contents";
        let new = b"new contents";

        install_definition_owned(&path, new, None, uid).unwrap();
        assert_eq!(fs::read(&path).unwrap(), new);

        install_definition_owned(&path, new, Some(&sha256(old)), uid).unwrap();
        assert_eq!(fs::read(&path).unwrap(), new);

        fs::write(&path, old).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        install_definition_owned(&path, new, Some(&sha256(old)), uid).unwrap();
        assert_eq!(fs::read(&path).unwrap(), new);

        fs::write(&path, b"operator modified").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(install_definition_owned(&path, new, Some(&sha256(old)), uid).is_err());

        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn known_digests_accept_previous_or_new_and_refuse_modified() {
        use std::os::unix::fs::PermissionsExt;
        let parent =
            std::env::temp_dir().join(format!("wg-basic-known-digests-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&parent).unwrap();
        let path = parent.join("unit.service");
        fs::write(&path, b"old unit").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let uid = nix::unistd::geteuid().as_raw();
        let old = sha256(b"old unit");
        let new = sha256(b"new unit");
        assert!(verify_owned_file_one_of(&path, &[old.as_str(), new.as_str()], uid).is_ok());
        fs::write(&path, b"modified unit").unwrap();
        assert!(verify_owned_file_one_of(&path, &[old.as_str(), new.as_str()], uid).is_err());
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn normalize_executable_permissions_repairs_mode_without_changing_contents() {
        use std::os::unix::fs::PermissionsExt;
        let parent = std::env::temp_dir().join(format!(
            "wg-basic-normalize-executable-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&parent).unwrap();
        let path = parent.join("wg-basic");
        fs::write(&path, b"executable contents").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();

        normalize_executable_permissions(&path).unwrap();

        let metadata = fs::symlink_metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o755);
        assert_eq!(fs::read(&path).unwrap(), b"executable contents");
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn non_root_install_refuses_before_any_install_action() {
        assert!(require_effective_root(1000).is_err());
        assert!(require_effective_root(0).is_ok());
    }

    struct ChunkedReader {
        chunks: Vec<Vec<u8>>,
        index: usize,
        offset: usize,
    }

    impl std::io::Read for ChunkedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            loop {
                let Some(chunk) = self.chunks.get(self.index) else {
                    return Ok(0);
                };
                if self.offset >= chunk.len() {
                    self.index += 1;
                    self.offset = 0;
                    continue;
                }
                let count = (chunk.len() - self.offset).min(buf.len());
                if count == 0 {
                    return Ok(0);
                }
                buf[..count].copy_from_slice(&chunk[self.offset..self.offset + count]);
                self.offset += count;
                return Ok(count);
            }
        }
    }

    fn chunked(bytes: &[u8], size: usize) -> ChunkedReader {
        ChunkedReader {
            chunks: bytes.chunks(size).map(<[u8]>::to_vec).collect(),
            index: 0,
            offset: 0,
        }
    }

    #[test]
    fn reads_http_response_across_split_tcp_reads_and_honours_content_length() {
        let body = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ndegraded";
        for chunk_size in [1usize, 3, 7, 64] {
            let mut reader = chunked(body, chunk_size);
            assert_eq!(read_http_response(&mut reader, 4096).unwrap(), body);
        }

        // Bytes after Content-Length belong to a later response, not this one.
        let trailing = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA";
        let mut reader = chunked(trailing, 1);
        assert_eq!(
            read_http_response(&mut reader, 4096).unwrap(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        );

        // Without Content-Length the close-delimited body ends at EOF.
        let close_delimited = b"HTTP/1.0 200 OK\r\n\r\nok";
        let mut reader = chunked(close_delimited, 2);
        assert_eq!(
            read_http_response(&mut reader, 4096).unwrap(),
            close_delimited
        );
    }

    #[test]
    fn rejects_malformed_or_oversized_http_responses() {
        let invalid_length = b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n";
        assert!(read_http_response(&mut chunked(invalid_length, 1), 4096).is_err());

        let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nok";
        assert!(read_http_response(&mut chunked(truncated, 1), 4096).is_err());

        let oversized = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n";
        assert!(read_http_response(&mut chunked(oversized, 1), 4096).is_err());

        let mut too_long_body = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
        too_long_body.extend(std::iter::repeat_n(b'x', 100));
        assert!(read_http_response(&mut chunked(&too_long_body, 8), 64).is_err());

        let incomplete_headers = b"HTTP/1.1 200 OK\r\nContent-Length: 2";
        assert!(read_http_response(&mut chunked(incomplete_headers, 2), 4096).is_err());
    }

    #[test]
    fn install_version_policy_requires_newer_or_byte_identical_same_version() {
        let digest = "a".repeat(64);
        let other = "b".repeat(64);
        assert!(check_install_version("0.1.0", &digest, "0.2.0", &other).is_ok());
        assert!(check_install_version("0.1.0", &digest, "0.1.0", &digest).is_ok());
        assert!(check_install_version("0.1.0", &digest, "0.1.0", &other).is_err());
        assert!(check_install_version("0.2.0", &digest, "0.1.0", &other).is_err());
    }
}
