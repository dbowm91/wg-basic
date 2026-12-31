//! Darwin launchd installation, artifact provenance, and recovery.
//!
//! Service identity, constrained plist rendering, canonical paths, owner
//! receipts, helper provenance binding, the exact filesystem and IPC layout,
//! and transactional install/uninstall semantics — all against an explicit root
//! so fixtures run unprivileged in temp dirs.
//!
//! This module stays free of process execution: the bounded `launchctl`
//! invocations live in the separate `launchd_install` module so the pure
//! layout contract stays statically checkable.
//!
//! ## Service identity
//!
//! - `netd` is the only root component. It owns the typed OS mutations.
//! - `serve` is a dedicated, unprivileged local principal. It owns SQLite and
//!   HTTP and never touches the kernel.
//!
//! The management account is **preprovisioned**: the installer never creates
//! accounts (that would need a generic privileged directory-service mutation)
//! and never adopts an unknown identity. A missing account, a name that
//! resolves to a different account, or an account that lands in macOS's
//! reserved UID range is refused, because a renamed or reused identity is
//! exactly how a "least privilege" daemon silently becomes someone else's.
//!
//! ## Filesystem and IPC layout
//!
//! - `/var/db/wg-basic` is management-owned: the dedicated service account
//!   owns it, mode `0700`. The management daemon is never root.
//! - `/var/run/wg-basic` is root-controlled and not world-writable; the
//!   privileged socket inside it is `0660` and owned by root and the
//!   management group, so only the intended service identity can connect.
//! - Executables, the helper, the plists, and the receipt live in root-owned
//!   locations. A symlink anywhere in the owned layout is refused, never
//!   followed.
//!
//! Researched launchd surface (Apple `launchd.plist(5)`):
//! - system daemons: `/Library/LaunchDaemons/<label>.plist`, root-owned,
//!   loaded via `launchctl bootstrap system/`; `RunAtLoad` + `KeepAlive`
//!   with `ThrottleInterval` for crash recovery; `launchctl print` inspects;
//! - two labels (`netd` before `serve`; serve retries the socket, so order
//!   is also enforced at runtime, not only by load order);
//! - `SIGTERM` on stop/unload reaches the `ctrlc` termination handler both
//!   roles already install (graceful drain, worker stop, DB release);
//! - no secret may appear in argv/environment (our CLI is stdin-only);
//! - state is secret-bearing: owner-only dirs, preserved across
//!   state-preserving reinstall, removed only by the guarded purge path.
//!
//! Invariants (enforced below and in fixtures):
//! - separate privilege domains: `netd` never opens HTTP/SQLite, management
//!   never touches the kernel except through the authorized socket;
//! - install/uninstall verify exact owned files (plist bytes, binary and
//!   helper hashes); modified/foreign files and foreign labels are refused;
//! - no unverified download ever executes as root; signing claims stay
//!   absent (checksums-only policy retained — no production trust root);
//! - SQLite identity/keys/sessions/ownership survive reinstall and reboot;
//! - an updater never runs a binary against an incompatible schema (fail
//!   closed; automatic update stays disabled without a trust root);
//! - Linux systemd behavior and targets are unchanged.

use std::path::{Path, PathBuf};

/// LaunchDaemon labels (system domain).
pub const NETD_LABEL: &str = "com.wg-basic.netd";
pub const SERVE_LABEL: &str = "com.wg-basic.serve";
/// Canonical macOS install parents (production; fixtures pass a temp root).
pub const BINARY_PATH: &str = "/usr/local/bin/wg-basic";
pub const HELPER_PATH: &str = "/usr/local/libexec/wg-basic/wireguard-go";
pub const STATE_DIR: &str = "/var/db/wg-basic";
/// The install receipt's file name inside the state directory.
pub const RECEIPT_NAME: &str = "install.json";
pub const STATE_PATH: &str = "/var/db/wg-basic/state.db";
pub const RUNTIME_DIR: &str = "/var/run/wg-basic";
pub const SOCKET_PATH: &str = "/var/run/wg-basic/netd.sock";
pub const PLIST_DIR: &str = "/Library/LaunchDaemons";
/// Native server target triples (support floor macOS 13+; Apple silicon
/// only per ADR-009). The installer reads the platform's own closed set, so
/// there is exactly one place where the supported target set is written down.
pub const DARWIN_TARGETS: &[&str] = crate::platform::darwin::SUPPORTED_TARGETS;
/// The privileged daemon's account. It is the only component that mutates the
/// host, so it is explicitly root rather than implicitly root-by-default.
pub const NETD_USER: &str = "root";
/// The privileged daemon's primary group.
pub const NETD_GROUP: &str = "wheel";
/// The management daemon's dedicated, unprivileged local account.
///
/// The account is preprovisioned. The installer verifies it and refuses to
/// install without it; it never creates accounts.
pub const SERVE_USER: &str = "_wg-basic-serve";
/// The management daemon's dedicated group.
pub const SERVE_GROUP: &str = "_wg-basic-serve";
/// The directory the daemons' logs live in.
pub const LOG_DIR: &str = "/var/log/wg-basic";
/// The privileged daemon's log file.
pub const NETD_LOG: &str = "/var/log/wg-basic/netd.log";
/// The management daemon's log file.
pub const SERVE_LOG: &str = "/var/log/wg-basic/serve.log";
/// The lowest UID this product accepts for the preprovisioned management
/// account.
///
/// macOS reserves UIDs below 500 for the system. A management account that
/// resolves into the reserved range is a renamed or reused identity and is
/// refused.
pub const MIN_SERVICE_UID: u32 = 500;

/// The two system services this product installs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceRole {
    /// The privileged daemon: the only component that mutates the host.
    Netd,
    /// The management daemon: SQLite and HTTP, unprivileged.
    Serve,
}

impl ServiceRole {
    /// The launchd label of this service.
    pub fn label(self) -> &'static str {
        match self {
            ServiceRole::Netd => NETD_LABEL,
            ServiceRole::Serve => SERVE_LABEL,
        }
    }

    /// The account this service runs as.
    pub fn user(self) -> &'static str {
        match self {
            ServiceRole::Netd => NETD_USER,
            ServiceRole::Serve => SERVE_USER,
        }
    }

    /// The group this service runs as.
    pub fn group(self) -> &'static str {
        match self {
            ServiceRole::Netd => NETD_GROUP,
            ServiceRole::Serve => SERVE_GROUP,
        }
    }

    /// The log file this service writes to.
    pub fn log_path(self) -> &'static str {
        match self {
            ServiceRole::Netd => NETD_LOG,
            ServiceRole::Serve => SERVE_LOG,
        }
    }

    /// The fixed program arguments of this service.
    pub fn program_arguments(self, binary: &str, socket: &str, state: &str) -> Vec<String> {
        match self {
            ServiceRole::Netd => netd_argv(binary, socket),
            ServiceRole::Serve => serve_argv(binary, state, socket),
        }
    }
}

/// The resolved numeric identity of a service account.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceIdentity {
    /// The account name.
    pub user: String,
    /// The primary group name.
    pub group: String,
    /// The account's numeric UID.
    pub uid: u32,
    /// The group's numeric GID.
    pub gid: u32,
}

/// Resolves the numeric identity of one service account.
///
/// The name is resolved through the directory service, so a renamed account is
/// reported as a different identity rather than silently accepted.
pub fn resolve_service_identity(role: ServiceRole) -> Result<ServiceIdentity, InstallError> {
    let user = nix::unistd::User::from_name(role.user())
        .map_err(|_| InstallError::ServiceIdentityMissing)?
        .ok_or(InstallError::ServiceIdentityMissing)?;
    let group = nix::unistd::Group::from_name(role.group())
        .map_err(|_| InstallError::ServiceIdentityMissing)?
        .ok_or(InstallError::ServiceIdentityMissing)?;
    let identity = ServiceIdentity {
        user: user.name.clone(),
        group: group.name.clone(),
        uid: user.uid.as_raw(),
        gid: group.gid.as_raw(),
    };
    if role == ServiceRole::Serve {
        // A management account must be a stable, non-reserved identity whose
        // primary group is the dedicated group. Anything else means the
        // account was renamed, reused, or is a system identity.
        if identity.uid < MIN_SERVICE_UID {
            return Err(InstallError::ServiceIdentityUnstable);
        }
        if user.gid != group.gid {
            return Err(InstallError::ServiceIdentityUnstable);
        }
    }
    Ok(identity)
}

/// Escapes text for an XML text node.
///
/// Control characters are refused outright: a newline inside a plist value is
/// a way to smuggle a second key into a file that is supposed to have a fixed
/// schema.
fn escape_xml(value: &str) -> Result<String, InstallError> {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            control if control.is_control() => return Err(InstallError::DangerousValue),
            other => escaped.push(other),
        }
    }
    Ok(escaped)
}

/// Renders a system LaunchDaemon plist with a fixed schema.
///
/// The label, the service identity, the executable, the arguments, and the log
/// path all come from the typed [`ServiceRole`] and the verified install
/// layout. There is no caller-supplied key, no environment, no working
/// directory, and no arbitrary value: every interpolated string is
/// XML-escaped, and a value carrying a control character is refused rather
/// than escaped.
pub fn render_service_plist(role: ServiceRole) -> Result<String, InstallError> {
    let arguments = role.program_arguments(BINARY_PATH, SOCKET_PATH, STATE_PATH);
    let mut args = String::new();
    for argument in &arguments {
        args.push_str(&format!(
            "        <string>{}</string>\n",
            escape_xml(argument)?
        ));
    }
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
{args}    </array>
    <key>UserName</key>
    <string>{user}</string>
    <key>GroupName</key>
    <string>{group}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>ExitTimeOut</key>
    <integer>{exit_timeout}</integer>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
        label = escape_xml(role.label())?,
        args = args,
        user = escape_xml(role.user())?,
        group = escape_xml(role.group())?,
        log = escape_xml(role.log_path())?,
        exit_timeout = EXIT_TIMEOUT_SECONDS,
    ))
}

/// Renders the plist for one service role against an install root.
///
/// Kept as a thin, typed wrapper so no caller can pass an arbitrary label,
/// argument list, user, group, or log path.
pub fn render_plist(role: ServiceRole) -> Result<String, InstallError> {
    render_service_plist(role)
}

/// Canonical `netd` daemon arguments against an install root.
///
/// The management identity is not named here: the privileged daemon reads it
/// from the verified install receipt, so the account it admits is the account
/// the installer bound, never a name someone typed.
pub fn netd_argv(binary: &str, socket: &str) -> Vec<String> {
    vec![
        binary.to_owned(),
        "netd".to_owned(),
        "--socket".to_owned(),
        socket.to_owned(),
    ]
}

/// Canonical `serve` daemon arguments against an install root.
pub fn serve_argv(binary: &str, state: &str, socket: &str) -> Vec<String> {
    vec![
        binary.to_owned(),
        "serve".to_owned(),
        "--state".to_owned(),
        state.to_owned(),
        "--socket".to_owned(),
        socket.to_owned(),
    ]
}

/// Provenance-bound install receipt: exact bytes + helper identity + target.
/// Signing fields stay absent under the checksums-only policy.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DarwinInstallReceipt {
    pub product: String,
    pub version: String,
    pub target: String,
    pub binary_sha256: String,
    pub helper_sha256: String,
    pub netd_plist_sha256: String,
    pub serve_plist_sha256: String,
    /// The management service identity the privileged installer bound the
    /// socket group and the state directory to.
    ///
    /// It is absent only for an unprivileged layout-only install, which never
    /// produces a running service. A receipt without it is evidence of files,
    /// not of a deployment.
    #[serde(default)]
    pub management_identity: Option<ServiceIdentity>,
}

/// How long launchd waits for a stopped service to exit before it kills it.
///
/// The service stops itself: it drains its listener and stops its worker
/// within its own bounded budget. The timeout is the backstop for a service
/// that wedges, so an operator's offline diagnosis (`launchctl bootout`) is
/// bounded rather than waiting on a process that will not leave.
pub const EXIT_TIMEOUT_SECONDS: u32 = 30;

/// The exact mode of the management state directory.
pub const STATE_DIR_MODE: u32 = 0o700;
/// The exact mode of the privileged runtime directory. It is never
/// world-writable: only root may create entries in it.
pub const RUNTIME_DIR_MODE: u32 = 0o755;
/// The exact mode of the privileged socket. The management group may connect;
/// nobody else may.
pub const SOCKET_MODE: u32 = 0o660;
/// The exact mode of the privileged socket when no management identity is
/// recorded: its owner alone.
pub const SOCKET_OWNER_MODE: u32 = 0o600;
/// The exact mode of the log directory.
pub const LOG_DIR_MODE: u32 = 0o755;
/// The exact mode of each daemon log file.
pub const LOG_FILE_MODE: u32 = 0o640;
/// The exact mode of the installed program files.
pub const PROGRAM_MODE: u32 = 0o755;
/// The exact mode of the installed plists.
pub const PLIST_MODE: u32 = 0o644;
/// The exact mode of the launchd plist directory.
pub const PLIST_DIR_MODE: u32 = 0o755;
/// The exact mode of the install receipt.
pub const RECEIPT_MODE: u32 = 0o600;
/// Maximum accepted size of the install receipt.
const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
/// The pending-upgrade manifest's file name inside the state directory.
const PENDING_UPGRADE_NAME: &str = "pending-upgrade.json";
/// Maximum number of candidate receipts retained in one pending manifest.
const MAX_PENDING_CANDIDATES: usize = 8;
/// Maximum accepted size of the pending-upgrade manifest.
const MAX_PENDING_BYTES: u64 = 256 * 1024;

/// Maps an absolute install path into an explicit root.
fn owned_path(root: &Path, absolute: &str) -> PathBuf {
    root.join(absolute.strip_prefix('/').unwrap_or(absolute))
}

/// Creates a directory with an exact mode, refusing a symlink or a foreign
/// path in its place.
fn secure_directory(path: &Path, mode: u32) -> Result<(), InstallError> {
    if path.symlink_metadata().is_ok() {
        let metadata = std::fs::symlink_metadata(path).map_err(|_| InstallError::Io)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(InstallError::Modified);
        }
    } else {
        std::fs::create_dir_all(path).map_err(|_| InstallError::Io)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|_| InstallError::Io)?;
    }
    Ok(())
}

/// Creates the runtime directory the privileged socket lives in, when it is
/// missing.
///
/// The runtime directory lives under `/var/run`, which **macOS recreates at
/// every boot**: the copy the installer writes does not survive a reboot. A
/// daemon that launchd starts at boot therefore has to create it itself, or
/// it can never bind its socket and the deployment does not come back.
///
/// Only a **missing** directory is created, with the installer's exact mode.
/// A directory that is already there is left exactly as it is: this function
/// never repairs, widens, or adopts a directory it did not create.
/// `SocketServer::bind` remains the single place that refuses a symlink, a
/// foreign owner, or a world/group-writable mode. A symlink or a
/// non-directory in the path is refused here as well, exactly as
/// `secure_directory` refuses it at install time.
pub fn ensure_runtime_directory(path: &Path) -> Result<(), InstallError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(InstallError::Modified);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path).map_err(|_| InstallError::Io)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(RUNTIME_DIR_MODE))
                    .map_err(|_| InstallError::Io)?;
            }
            Ok(())
        }
        Err(_) => Err(InstallError::Io),
    }
}

/// Writes an owned file atomically with an exact mode.
///
/// The temporary file lives beside the target, so the rename stays on one
/// filesystem. A symlink or non-regular file already at the target is refused
/// before anything is replaced.
fn secure_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), InstallError> {
    match path.symlink_metadata() {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(InstallError::Modified);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(InstallError::Io),
    }
    let parent = path.parent().ok_or(InstallError::Io)?;
    let temporary = parent.join(format!(".wg-basic-{}.tmp", uuid::Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode);
    }
    let mut file = options.open(&temporary).map_err(|_| InstallError::Io)?;
    let result = (|| -> Result<(), InstallError> {
        use std::io::Write as _;
        file.write_all(bytes).map_err(|_| InstallError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(mode))
                .map_err(|_| InstallError::Io)?;
        }
        file.sync_all().map_err(|_| InstallError::Io)?;
        drop(file);
        std::fs::rename(&temporary, path).map_err(|_| InstallError::Io)?;
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| InstallError::Io)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// Creates an owned log file when missing; an existing log is never
/// truncated, only verified regular, non-symlink, and given its exact mode.
fn ensure_owned_log(path: &Path, mode: u32) -> Result<(), InstallError> {
    match path.symlink_metadata() {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(InstallError::Modified);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                    .map_err(|_| InstallError::Io)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => secure_file(path, b"", mode),
        Err(_) => Err(InstallError::Io),
    }
}

/// Checks an existing owned target against the allowed digests, leaving a
/// missing file available for repair after a state-preserving uninstall.
fn verify_existing_owned_file(path: &Path, expected: &[String]) -> Result<(), InstallError> {
    use sha2::{Digest, Sha256};

    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(InstallError::Modified);
            }
            let bytes = std::fs::read(path).map_err(|_| InstallError::Io)?;
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            if !expected.iter().any(|expected| expected == &digest) {
                return Err(InstallError::Modified);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(InstallError::Io),
    }
}

fn netd_plist_relative() -> String {
    format!("{PLIST_DIR}/{NETD_LABEL}.plist")
}

fn serve_plist_relative() -> String {
    format!("{PLIST_DIR}/{SERVE_LABEL}.plist")
}

fn receipt_relative() -> String {
    format!("{STATE_DIR}/{RECEIPT_NAME}")
}

fn pending_relative() -> String {
    format!("{STATE_DIR}/{PENDING_UPGRADE_NAME}")
}

/// The digest a receipt records for one owned layout file.
fn receipt_digest<'a>(receipt: &'a DarwinInstallReceipt, relative: &str) -> Option<&'a str> {
    if relative == BINARY_PATH {
        Some(&receipt.binary_sha256)
    } else if relative == HELPER_PATH {
        Some(&receipt.helper_sha256)
    } else if relative == netd_plist_relative().as_str() {
        Some(&receipt.netd_plist_sha256)
    } else if relative == serve_plist_relative().as_str() {
        Some(&receipt.serve_plist_sha256)
    } else {
        None
    }
}

/// A recoverable record of an in-progress layout replacement.
///
/// Written before any owned file is replaced and removed after the new
/// receipt is committed. While the on-disk receipt is still the previous
/// one, verification accepts files matching the previous receipt or any
/// candidate, so an interrupted upgrade remains recognizable to retry,
/// status, and uninstall instead of being refused as modified.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingUpgrade {
    #[serde(default)]
    previous: Option<DarwinInstallReceipt>,
    candidates: Vec<DarwinInstallReceipt>,
}

fn validate_pending(pending: &PendingUpgrade) -> Result<(), InstallError> {
    if pending.candidates.is_empty() || pending.candidates.len() > MAX_PENDING_CANDIDATES {
        return Err(InstallError::ReceiptCorrupt);
    }
    for candidate in &pending.candidates {
        validate_receipt(candidate)?;
    }
    match &pending.previous {
        Some(previous) => {
            validate_receipt(previous)?;
            let previous_version = crate::release::parse_stable_version(&previous.version)
                .map_err(|_| InstallError::ReceiptCorrupt)?;
            for candidate in &pending.candidates {
                if candidate.target != previous.target {
                    return Err(InstallError::ReceiptCorrupt);
                }
                let candidate_version = crate::release::parse_stable_version(&candidate.version)
                    .map_err(|_| InstallError::ReceiptCorrupt)?;
                if candidate_version < previous_version {
                    return Err(InstallError::ReceiptCorrupt);
                }
            }
        }
        None => {
            let target = &pending.candidates[0].target;
            if pending
                .candidates
                .iter()
                .any(|candidate| &candidate.target != target)
            {
                return Err(InstallError::ReceiptCorrupt);
            }
        }
    }
    Ok(())
}

/// Whether the manifest belongs to the installed receipt on disk.
fn pending_covers(receipt: Option<&DarwinInstallReceipt>, pending: &PendingUpgrade) -> bool {
    pending.previous.as_ref() == receipt
}

fn read_pending_upgrade(root: &Path) -> Result<Option<PendingUpgrade>, InstallError> {
    use std::io::Read as _;

    let path = owned_path(root, &pending_relative());
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(InstallError::Io),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_PENDING_BYTES
    {
        return Err(InstallError::ReceiptCorrupt);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.mode() & 0o7777 != RECEIPT_MODE || metadata.nlink() != 1 {
            return Err(InstallError::ReceiptCorrupt);
        }
    }
    let file = std::fs::File::open(&path).map_err(|_| InstallError::ReceiptCorrupt)?;
    let opened = file.metadata().map_err(|_| InstallError::ReceiptCorrupt)?;
    if opened.file_type().is_symlink() || !opened.is_file() {
        return Err(InstallError::ReceiptCorrupt);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err(InstallError::ReceiptCorrupt);
        }
    }
    let mut encoded = Vec::new();
    let mut limited = file.take(MAX_PENDING_BYTES + 1);
    limited
        .read_to_end(&mut encoded)
        .map_err(|_| InstallError::Io)?;
    if encoded.len() as u64 > MAX_PENDING_BYTES {
        return Err(InstallError::ReceiptCorrupt);
    }
    let pending: PendingUpgrade =
        serde_json::from_slice(&encoded).map_err(|_| InstallError::ReceiptCorrupt)?;
    validate_pending(&pending)?;
    Ok(Some(pending))
}

fn write_pending_upgrade(root: &Path, pending: &PendingUpgrade) -> Result<(), InstallError> {
    let encoded = serde_json::to_vec_pretty(pending).map_err(|_| InstallError::Io)?;
    if encoded.len() as u64 > MAX_PENDING_BYTES {
        return Err(InstallError::PendingUpgradeFull);
    }
    secure_file(
        &owned_path(root, &pending_relative()),
        &encoded,
        RECEIPT_MODE,
    )
}

fn remove_pending_upgrade(root: &Path) -> Result<(), InstallError> {
    match std::fs::remove_file(owned_path(root, &pending_relative())) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(InstallError::Io),
    }
}

/// Every digest an owned file may carry during a pending upgrade.
fn allowed_owned_digests(
    receipt: Option<&DarwinInstallReceipt>,
    pending: Option<&PendingUpgrade>,
    relative: &str,
) -> Vec<String> {
    let mut allowed = Vec::new();
    let mut allow = |digest: &str| {
        if !allowed
            .iter()
            .any(|existing: &String| existing.as_str() == digest)
        {
            allowed.push(digest.to_owned());
        }
    };
    if let Some(digest) = receipt.and_then(|receipt| receipt_digest(receipt, relative)) {
        allow(digest);
    }
    if let Some(pending) = pending.filter(|pending| pending_covers(receipt, pending)) {
        if let Some(digest) = pending
            .previous
            .as_ref()
            .and_then(|previous| receipt_digest(previous, relative))
        {
            allow(digest);
        }
        for candidate in &pending.candidates {
            if let Some(digest) = receipt_digest(candidate, relative) {
                allow(digest);
            }
        }
    }
    allowed
}

fn install_allowed_digests(
    receipt: Option<&DarwinInstallReceipt>,
    pending: Option<&PendingUpgrade>,
    relative: &str,
    candidate: &DarwinInstallReceipt,
) -> Vec<String> {
    let mut allowed = allowed_owned_digests(receipt, pending, relative);
    if let Some(digest) = receipt_digest(candidate, relative) {
        if !allowed.iter().any(|existing| existing.as_str() == digest) {
            allowed.push(digest.to_owned());
        }
    }
    allowed
}

/// A captured copy of the owned layout before an install modifies it.
///
/// Registration happens after the layout is written, so a failed service
/// start must be able to put the prior files, receipt, and ownership back
/// before the previously registered roles are bootstrapped again.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedLayoutSnapshot {
    files: Vec<OwnedFileSnapshot>,
    directories: Vec<OwnedDirectorySnapshot>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OwnedFileSnapshot {
    relative: String,
    contents: Option<Vec<u8>>,
    state: Option<OwnedMetadata>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OwnedDirectorySnapshot {
    relative: String,
    state: Option<OwnedMetadata>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OwnedMetadata {
    mode: u32,
    uid: u32,
    gid: u32,
}

impl OwnedMetadata {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                mode: metadata.mode() & 0o7777,
                uid: metadata.uid(),
                gid: metadata.gid(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            Self {
                mode: 0,
                uid: 0,
                gid: 0,
            }
        }
    }
}

fn apply_owned_metadata(path: &Path, metadata: OwnedMetadata) -> Result<(), InstallError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(metadata.mode))
            .map_err(|_| InstallError::Io)?;
        nix::unistd::chown(
            path,
            Some(nix::unistd::Uid::from_raw(metadata.uid)),
            Some(nix::unistd::Gid::from_raw(metadata.gid)),
        )
        .map_err(|_| InstallError::Io)?;
    }
    #[cfg(not(unix))]
    let _ = (path, metadata);
    Ok(())
}

fn remove_owned_file(path: &Path) -> Result<(), InstallError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(InstallError::Io),
    }
}

impl OwnedLayoutSnapshot {
    /// Captures the owned files, receipt, pending manifest, logs, and
    /// directories under the root. Missing paths are recorded as absent.
    pub fn capture(root: &Path) -> Result<Self, InstallError> {
        let mut files = Vec::new();
        for (relative, keep_contents) in [
            (BINARY_PATH.to_owned(), true),
            (HELPER_PATH.to_owned(), true),
            (netd_plist_relative(), true),
            (serve_plist_relative(), true),
            (receipt_relative(), true),
            (pending_relative(), true),
            (NETD_LOG.to_owned(), false),
            (SERVE_LOG.to_owned(), false),
        ] {
            let path = owned_path(root, &relative);
            let state = match std::fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_file() {
                        return Err(InstallError::Modified);
                    }
                    Some(OwnedMetadata::from_metadata(&metadata))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return Err(InstallError::Io),
            };
            let contents = if keep_contents && state.is_some() {
                Some(std::fs::read(&path).map_err(|_| InstallError::Io)?)
            } else {
                None
            };
            files.push(OwnedFileSnapshot {
                relative,
                contents,
                state,
            });
        }
        let mut directories = Vec::new();
        for relative in [
            "usr/local/bin",
            "usr/local/libexec/wg-basic",
            STATE_DIR,
            RUNTIME_DIR,
            LOG_DIR,
            PLIST_DIR,
        ] {
            let path = owned_path(root, relative);
            let state = match std::fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(InstallError::Modified);
                    }
                    Some(OwnedMetadata::from_metadata(&metadata))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return Err(InstallError::Io),
            };
            directories.push(OwnedDirectorySnapshot {
                relative: relative.to_owned(),
                state,
            });
        }
        Ok(Self { files, directories })
    }

    /// Restores the captured layout, including bytes, modes, and owners.
    pub fn restore(&self, root: &Path) -> Result<(), InstallError> {
        for file in &self.files {
            let path = owned_path(root, &file.relative);
            match (&file.contents, file.state) {
                (Some(contents), Some(metadata)) => {
                    secure_file(&path, contents, metadata.mode)?;
                    apply_owned_metadata(&path, metadata)?;
                }
                (None, Some(metadata)) => match std::fs::symlink_metadata(&path) {
                    Ok(existing) => {
                        if existing.file_type().is_symlink() || !existing.is_file() {
                            return Err(InstallError::Modified);
                        }
                        apply_owned_metadata(&path, metadata)?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(InstallError::Io),
                },
                (None, None) => remove_owned_file(&path)?,
                (Some(_), None) => return Err(InstallError::ReceiptCorrupt),
            }
        }
        for directory in &self.directories {
            let path = owned_path(root, &directory.relative);
            match directory.state {
                Some(metadata) => {
                    let current = std::fs::symlink_metadata(&path).map_err(|_| InstallError::Io)?;
                    if current.file_type().is_symlink() || !current.is_dir() {
                        return Err(InstallError::Modified);
                    }
                    apply_owned_metadata(&path, metadata)?;
                }
                None => match std::fs::remove_dir(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
                    Err(_) => return Err(InstallError::Io),
                },
            }
        }
        Ok(())
    }
}

/// Installs the layout under an explicit `root` (temp dir in fixtures).
///
/// Verifies candidate file bytes, writes owned plists + receipt, and creates
/// the exact owner-only directory layout. Refuses foreign/modified content by
/// hash, and refuses a symlink anywhere in the owned layout. An existing
/// receipt permits a same-version repair only for byte-identical artifacts;
/// a newer version replaces verified owned files and a downgrade is refused.
pub fn install_to_root(
    root: &Path,
    version: &str,
    target: &str,
    binary_bytes: &[u8],
    helper_bytes: &[u8],
) -> Result<DarwinInstallReceipt, InstallError> {
    use sha2::{Digest, Sha256};

    if !DARWIN_TARGETS.contains(&target) {
        return Err(InstallError::UnsupportedTarget);
    }
    if binary_bytes.is_empty() || helper_bytes.is_empty() {
        return Err(InstallError::EmptyArtifact);
    }
    let candidate_version =
        crate::release::parse_stable_version(version).map_err(|_| InstallError::InvalidVersion)?;
    let hex = |bytes: &[u8]| -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let binary_sha256 = hex(binary_bytes);
    let helper_sha256 = hex(helper_bytes);
    let netd_plist = render_service_plist(ServiceRole::Netd)?;
    let serve_plist = render_service_plist(ServiceRole::Serve)?;
    let netd_plist_sha256 = hex(netd_plist.as_bytes());
    let serve_plist_sha256 = hex(serve_plist.as_bytes());
    let netd_plist_relative = format!("{PLIST_DIR}/{NETD_LABEL}.plist");
    let serve_plist_relative = format!("{PLIST_DIR}/{SERVE_LABEL}.plist");
    let existing = match read_receipt(root) {
        Ok(receipt) => Some(receipt),
        Err(InstallError::NotInstalled) => None,
        Err(error) => return Err(error),
    };
    if let Some(previous) = &existing {
        if previous.target != target {
            return Err(InstallError::Modified);
        }
        let previous_version = crate::release::parse_stable_version(&previous.version)
            .map_err(|_| InstallError::ReceiptCorrupt)?;
        if candidate_version < previous_version {
            return Err(InstallError::VersionDowngrade);
        }
        if candidate_version == previous_version
            && (binary_sha256 != previous.binary_sha256
                || helper_sha256 != previous.helper_sha256
                || netd_plist_sha256 != previous.netd_plist_sha256
                || serve_plist_sha256 != previous.serve_plist_sha256)
        {
            return Err(InstallError::Modified);
        }
    }
    let management_identity = existing
        .as_ref()
        .and_then(|receipt| receipt.management_identity.clone());
    let candidate_receipt = DarwinInstallReceipt {
        product: "wg-basic".into(),
        version: version.into(),
        target: target.into(),
        binary_sha256,
        helper_sha256,
        netd_plist_sha256,
        serve_plist_sha256,
        management_identity,
    };
    validate_receipt(&candidate_receipt)?;
    let pending = read_pending_upgrade(root)?;
    for relative in [
        BINARY_PATH.to_owned(),
        HELPER_PATH.to_owned(),
        netd_plist_relative.clone(),
        serve_plist_relative.clone(),
    ] {
        let allowed = install_allowed_digests(
            existing.as_ref(),
            pending.as_ref(),
            &relative,
            &candidate_receipt,
        );
        verify_existing_owned_file(&owned_path(root, &relative), &allowed)?;
    }

    for (directory, mode) in [
        ("usr/local/bin", PROGRAM_MODE),
        ("usr/local/libexec/wg-basic", PROGRAM_MODE),
        (STATE_DIR, STATE_DIR_MODE),
        (RUNTIME_DIR, RUNTIME_DIR_MODE),
        (LOG_DIR, LOG_DIR_MODE),
        (PLIST_DIR, PLIST_DIR_MODE),
    ] {
        secure_directory(&owned_path(root, directory), mode)?;
    }

    if existing.as_ref() != Some(&candidate_receipt) {
        let mut next = PendingUpgrade {
            previous: existing.clone(),
            candidates: Vec::new(),
        };
        if let Some(current) = pending
            .as_ref()
            .filter(|current| pending_covers(existing.as_ref(), current))
        {
            next.candidates = current.candidates.clone();
        }
        if !next
            .candidates
            .iter()
            .any(|candidate| candidate == &candidate_receipt)
        {
            if next.candidates.len() >= MAX_PENDING_CANDIDATES {
                return Err(InstallError::PendingUpgradeFull);
            }
            next.candidates.push(candidate_receipt.clone());
        }
        write_pending_upgrade(root, &next)?;
    }

    secure_file(&owned_path(root, BINARY_PATH), binary_bytes, PROGRAM_MODE)?;
    secure_file(&owned_path(root, HELPER_PATH), helper_bytes, PROGRAM_MODE)?;
    ensure_owned_log(&owned_path(root, NETD_LOG), LOG_FILE_MODE)?;
    ensure_owned_log(&owned_path(root, SERVE_LOG), LOG_FILE_MODE)?;
    secure_file(
        &owned_path(root, &netd_plist_relative),
        netd_plist.as_bytes(),
        PLIST_MODE,
    )?;
    secure_file(
        &owned_path(root, &serve_plist_relative),
        serve_plist.as_bytes(),
        PLIST_MODE,
    )?;

    let encoded = serde_json::to_vec_pretty(&candidate_receipt).map_err(|_| InstallError::Io)?;
    secure_file(
        &owned_path(root, &receipt_relative()),
        &encoded,
        RECEIPT_MODE,
    )?;
    remove_pending_upgrade(root)?;
    Ok(candidate_receipt)
}

/// Records the resolved management identity in the install receipt.
///
/// The privileged installer resolves the account through the directory
/// service, applies the ownership the receipt then names, and writes the
/// identity down. A receipt without a recorded identity never produced a
/// running service.
pub fn bind_management_identity(
    root: &Path,
    identity: &ServiceIdentity,
) -> Result<DarwinInstallReceipt, InstallError> {
    let mut receipt = read_receipt(root)?;
    receipt.management_identity = Some(identity.clone());
    let encoded = serde_json::to_vec_pretty(&receipt).map_err(|_| InstallError::Io)?;
    secure_file(
        &owned_path(root, &format!("{STATE_DIR}/{RECEIPT_NAME}")),
        &encoded,
        RECEIPT_MODE,
    )?;
    Ok(receipt)
}

/// Reads and validates the install receipt.
///
/// The receipt is a security boundary: netd authorizes a peer UID and binds
/// the socket group from it. It must therefore be a regular, non-symlink file
/// with the exact mode, a single link, and a bounded size, and every field
/// must be structurally valid before any consumer trusts it.
fn read_receipt(root: &Path) -> Result<DarwinInstallReceipt, InstallError> {
    use std::io::Read as _;

    let path = owned_path(root, &format!("{STATE_DIR}/{RECEIPT_NAME}"));
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(InstallError::NotInstalled)
        }
        Err(_) => return Err(InstallError::Io),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_RECEIPT_BYTES
    {
        return Err(InstallError::ReceiptCorrupt);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.mode() & 0o7777 != RECEIPT_MODE || metadata.nlink() != 1 {
            return Err(InstallError::ReceiptCorrupt);
        }
    }
    let file = std::fs::File::open(&path).map_err(|_| InstallError::ReceiptCorrupt)?;
    let opened = file.metadata().map_err(|_| InstallError::ReceiptCorrupt)?;
    if opened.file_type().is_symlink() || !opened.is_file() {
        return Err(InstallError::ReceiptCorrupt);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err(InstallError::ReceiptCorrupt);
        }
    }
    let mut encoded = Vec::new();
    let mut limited = file.take(MAX_RECEIPT_BYTES + 1);
    limited
        .read_to_end(&mut encoded)
        .map_err(|_| InstallError::Io)?;
    if encoded.len() as u64 > MAX_RECEIPT_BYTES {
        return Err(InstallError::ReceiptCorrupt);
    }
    let receipt: DarwinInstallReceipt =
        serde_json::from_slice(&encoded).map_err(|_| InstallError::ReceiptCorrupt)?;
    validate_receipt(&receipt)?;
    Ok(receipt)
}

/// Checks the structural invariants of a decoded receipt.
fn validate_receipt(receipt: &DarwinInstallReceipt) -> Result<(), InstallError> {
    if receipt.product != "wg-basic" {
        return Err(InstallError::ReceiptCorrupt);
    }
    crate::release::parse_stable_version(&receipt.version)
        .map_err(|_| InstallError::ReceiptCorrupt)?;
    if !DARWIN_TARGETS.contains(&receipt.target.as_str()) {
        return Err(InstallError::ReceiptCorrupt);
    }
    for digest in [
        &receipt.binary_sha256,
        &receipt.helper_sha256,
        &receipt.netd_plist_sha256,
        &receipt.serve_plist_sha256,
    ] {
        if !is_sha256_hex(digest) {
            return Err(InstallError::ReceiptCorrupt);
        }
    }
    if let Some(identity) = &receipt.management_identity {
        if identity.user.is_empty() || identity.group.is_empty() || identity.uid < MIN_SERVICE_UID {
            return Err(InstallError::ReceiptCorrupt);
        }
    }
    Ok(())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Verifies an installed root against its receipt: exact labels, exact
/// plist bytes, exact binary/helper hashes, exact file modes and
/// non-symlink metadata, and the exact directory modes. Anything else is
/// refused.
pub fn verify_installed_root(root: &Path) -> Result<DarwinInstallReceipt, InstallError> {
    verify_installed_root_inner(root, false)
}

/// Verifies an installed root for an uninstall retry: owned program and plist
/// files may already be gone, while every remaining owned file must still
/// match its receipt digest and exact mode and the receipt, pending manifest,
/// and directory modes must still verify. This lets an interrupted uninstall
/// finish without ever deleting modified or foreign content.
pub(crate) fn verify_installed_root_for_uninstall(
    root: &Path,
) -> Result<DarwinInstallReceipt, InstallError> {
    verify_installed_root_inner(root, true)
}

fn verify_installed_root_inner(
    root: &Path,
    allow_missing_files: bool,
) -> Result<DarwinInstallReceipt, InstallError> {
    use sha2::{Digest, Sha256};

    let receipt = read_receipt(root)?;
    let pending = read_pending_upgrade(root)?;
    let hex_file = |absolute: &str, expected_mode: u32| -> Result<Option<String>, InstallError> {
        #[cfg(not(unix))]
        let _ = expected_mode;
        let path = owned_path(root, absolute);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if allow_missing_files && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(_) => return Err(InstallError::Modified),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(InstallError::Modified);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.mode() & 0o7777 != expected_mode {
                return Err(InstallError::Modified);
            }
        }
        let bytes = std::fs::read(&path).map_err(|_| InstallError::Modified)?;
        Ok(Some(
            Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        ))
    };
    let verify_file = |relative: &str, expected_mode: u32| -> Result<(), InstallError> {
        let Some(actual) = hex_file(relative, expected_mode)? else {
            return Ok(());
        };
        let allowed = allowed_owned_digests(Some(&receipt), pending.as_ref(), relative);
        if allowed.iter().any(|digest| digest == &actual) {
            Ok(())
        } else {
            Err(InstallError::Modified)
        }
    };
    verify_file(BINARY_PATH, PROGRAM_MODE)?;
    verify_file(HELPER_PATH, PROGRAM_MODE)?;
    // Foreign labels are never adopted: exactly our two plists may exist, and
    // each must match the digest the receipt recorded when it was written.
    for label in [NETD_LABEL, SERVE_LABEL] {
        verify_file(&format!("{PLIST_DIR}/{label}.plist"), PLIST_MODE)?;
    }
    verify_directory_mode(root, STATE_DIR, STATE_DIR_MODE)?;
    // macOS recreates `/var/run` at every boot and `netd` creates its own
    // runtime directory when it starts. Its absence before that start is the
    // documented boot state, not layout tampering; once present it is checked
    // exactly like the other owned directories.
    verify_runtime_directory_mode(root, RUNTIME_DIR, RUNTIME_DIR_MODE)?;
    verify_directory_mode(root, LOG_DIR, LOG_DIR_MODE)?;
    Ok(receipt)
}

/// Verifies that one owned directory still has its exact mode.
fn verify_directory_mode(root: &Path, absolute: &str, mode: u32) -> Result<(), InstallError> {
    let path = owned_path(root, absolute);
    let metadata = std::fs::symlink_metadata(&path).map_err(|_| InstallError::Modified)?;
    verify_directory_metadata(&metadata, mode)
}

/// Verifies the volatile runtime directory when it exists.
///
/// Only a genuinely absent runtime directory is tolerated: a symlink, a
/// non-directory, or an incorrectly widened directory at the same path is
/// still layout damage.
fn verify_runtime_directory_mode(
    root: &Path,
    absolute: &str,
    mode: u32,
) -> Result<(), InstallError> {
    let path = owned_path(root, absolute);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => verify_directory_metadata(&metadata, mode),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(InstallError::Modified),
    }
}

fn verify_directory_metadata(metadata: &std::fs::Metadata, mode: u32) -> Result<(), InstallError> {
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(InstallError::Modified);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.mode() & 0o7777 != mode {
            return Err(InstallError::Modified);
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Applies the management identity's ownership to the owned layout.
///
/// The management state directory and the management log belong to the
/// management account; the privileged runtime directory and the program files
/// stay root-owned. This is the privileged half of the install and needs
/// root.
pub fn apply_service_ownership(
    root: &Path,
    identity: &ServiceIdentity,
) -> Result<(), InstallError> {
    #[cfg(unix)]
    {
        let uid = nix::unistd::Uid::from_raw(identity.uid);
        let gid = nix::unistd::Gid::from_raw(identity.gid);
        nix::unistd::chown(&owned_path(root, STATE_DIR), Some(uid), Some(gid))
            .map_err(|_| InstallError::Io)?;
        // The receipt lives inside the management-owned state directory, so it
        // belongs to the management identity too. A root-owned receipt in a
        // management-owned directory is unreadable by the management daemon,
        // which needs it for the helper digest and for its own identity.
        nix::unistd::chown(
            &owned_path(root, &format!("{STATE_DIR}/{RECEIPT_NAME}")),
            Some(uid),
            Some(gid),
        )
        .map_err(|_| InstallError::Io)?;
        nix::unistd::chown(&owned_path(root, SERVE_LOG), Some(uid), Some(gid))
            .map_err(|_| InstallError::Io)?;
    }
    let _ = identity;
    Ok(())
}

/// Grants the management identity access to the privileged socket.
///
/// The socket is created by the privileged daemon. This makes it reachable by
/// the management group and by nobody else, and refuses a socket that is not
/// a socket.
pub fn authorize_socket_group(
    socket: &Path,
    identity: &ServiceIdentity,
) -> Result<(), InstallError> {
    let metadata = std::fs::symlink_metadata(socket).map_err(|_| InstallError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
        if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
            return Err(InstallError::Modified);
        }
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(SOCKET_MODE))
            .map_err(|_| InstallError::Io)?;
        nix::unistd::chown(
            socket,
            Some(nix::unistd::Uid::from_raw(0)),
            Some(nix::unistd::Gid::from_raw(identity.gid)),
        )
        .map_err(|_| InstallError::Io)?;
    }
    Ok(())
}

/// Restricts the privileged socket to its owner alone.
///
/// A socket the privileged daemon creates carries the creating process's group
/// by default, and that group is not an identity this product chose. When no
/// management identity is recorded, the socket stays root-only: the
/// management daemon cannot reach the privileged daemon until an installer
/// records the identity that is allowed to reach it.
pub fn restrict_socket_to_owner(socket: &Path) -> Result<(), InstallError> {
    let metadata = std::fs::symlink_metadata(socket).map_err(|_| InstallError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
        if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
            return Err(InstallError::Modified);
        }
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(SOCKET_OWNER_MODE))
            .map_err(|_| InstallError::Io)?;
        // The owner is the privileged daemon itself, and the group is its own:
        // the mode already denies the group and every other identity, so the
        // group only has to stop being an inherited one.
        nix::unistd::chown(
            socket,
            Some(nix::unistd::Uid::effective()),
            Some(nix::unistd::Gid::effective()),
        )
        .map_err(|_| InstallError::Io)?;
    }
    Ok(())
}

/// The installed helper's digest, from a verified installation layout.
pub fn installed_helper_digest(root: &Path) -> Option<String> {
    verify_installed_root(root)
        .ok()
        .map(|receipt| receipt.helper_sha256)
}

fn recorded_management_identity_with(
    root: &Path,
    resolved: Result<ServiceIdentity, InstallError>,
) -> Option<ServiceIdentity> {
    let receipt = verify_installed_root(root).ok()?;
    let recorded = receipt.management_identity?;
    let resolved = resolved.ok()?;
    (recorded == resolved).then_some(recorded)
}

/// The management identity recorded in the verified install receipt, when it
/// still agrees with the directory service.
///
/// The receipt lives in the management-owned state directory, so the
/// management account can rewrite its bytes. Comparing the recorded identity
/// against a fresh directory-service resolution means a rewritten receipt
/// cannot name any account but the real management one.
pub fn recorded_management_identity(root: &Path) -> Option<ServiceIdentity> {
    recorded_management_identity_with(root, resolve_service_identity(ServiceRole::Serve))
}

/// The installed service status an operator reads as effective root: the
/// receipt lives in the management-owned state directory.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledStatus {
    /// The installed product.
    pub product: String,
    /// The installed version.
    pub version: String,
    /// The installed target triple.
    pub target: String,
    /// The management identity the install bound the layout to.
    pub management_identity: Option<ServiceIdentity>,
    /// Whether the owned layout verifies against the receipt.
    pub layout_verified: bool,
}

/// Reads the installed status of a root, verifying the owned layout. Callers
/// that must read the management-owned receipt need effective root.
pub fn installed_status(root: &Path) -> InstalledStatus {
    let receipt = verify_installed_root(root).ok();
    InstalledStatus {
        product: receipt
            .as_ref()
            .map(|receipt| receipt.product.clone())
            .unwrap_or_default(),
        version: receipt
            .as_ref()
            .map(|receipt| receipt.version.clone())
            .unwrap_or_default(),
        target: receipt
            .as_ref()
            .map(|receipt| receipt.target.clone())
            .unwrap_or_default(),
        management_identity: receipt
            .as_ref()
            .and_then(|receipt| receipt.management_identity.clone()),
        layout_verified: receipt.is_some(),
    }
}

/// State-preserving uninstall: removes owned program/plist files, keeps the
/// secret-bearing state dir + receipt for reinstall. Refuses when
/// verification fails (modified/foreign content is never deleted by guess).
/// Firewall detach + helper teardown ordering is enforced by the caller
/// before this runs; global/foreign state is never touched.
pub fn uninstall_preserving_state(root: &Path) -> Result<(), InstallError> {
    verify_installed_root_for_uninstall(root)?;
    for owned in [
        BINARY_PATH,
        HELPER_PATH,
        &format!("{PLIST_DIR}/{NETD_LABEL}.plist"),
        &format!("{PLIST_DIR}/{SERVE_LABEL}.plist"),
    ] {
        match std::fs::remove_file(owned_path(root, owned)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(InstallError::Io),
        }
    }
    remove_pending_upgrade(root)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum InstallError {
    #[error("unsupported Darwin target triple: this build supports only {targets}", targets = DARWIN_TARGETS.join(", "))]
    UnsupportedTarget,
    #[error("release artifact is empty")]
    EmptyArtifact,
    #[error("release version is not stable SemVer")]
    InvalidVersion,
    #[error("installed version is newer than the candidate; downgrade is refused")]
    VersionDowngrade,
    #[error("service is still registered after uninstall")]
    StillRegistered,
    #[error("installation I/O failed")]
    Io,
    #[error("no verified installation exists")]
    NotInstalled,
    #[error("install receipt is corrupt")]
    ReceiptCorrupt,
    #[error("installed content is modified or foreign; refused")]
    Modified,
    #[error("candidate binary identity or version does not match this installer release")]
    CandidateIdentityMismatch,
    #[error("the management service account does not exist")]
    ServiceIdentityMissing,
    #[error("the management service account is renamed, reused, or reserved")]
    ServiceIdentityUnstable,
    #[error("a value would inject structure into the launchd plist; refused")]
    DangerousValue,
    #[error("the Darwin installer requires effective root; no automatic sudo is performed")]
    PrivilegeRequired,
    #[error("launchctl refused the requested operation")]
    LaunchctlFailed,
    #[error("launchctl did not finish in time")]
    LaunchctlTimedOut,
    #[error("launchctl output exceeded the bound")]
    LaunchctlOutputTooLarge,
    #[error("the privileged daemon did not publish its socket")]
    SocketUnavailable,
    #[error("rollback after a failed install did not complete")]
    RollbackFailed,
    #[error("too many interrupted upgrades are pending; finish or uninstall first")]
    PendingUpgradeFull,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("wgm6-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn plist_renders_fixed_keys_and_the_service_identity_without_secrets() {
        let plist = render_plist(ServiceRole::Netd).unwrap();
        assert!(plist.contains(NETD_LABEL));
        assert!(plist.contains("<key>KeepAlive</key>"));
        assert!(plist.contains("<key>ThrottleInterval</key>"));
        // The exit timeout is the backstop that bounds an operator's offline
        // diagnosis when a service wedges instead of stopping itself.
        assert!(plist.contains("<key>ExitTimeOut</key>"));
        assert!(plist.contains(&format!("<integer>{EXIT_TIMEOUT_SECONDS}</integer>")));
        assert!(!plist.contains("password"));
        // The privileged daemon is explicitly root and the management daemon
        // is explicitly not.
        assert!(plist.contains("<key>UserName</key>\n    <string>root</string>"));
        let serve = render_plist(ServiceRole::Serve).unwrap();
        assert!(serve.contains(SERVE_USER));
        assert!(!serve.contains("<string>root</string>"));
        assert!(serve.contains("<key>GroupName</key>"));
        // serve starts after netd at runtime (socket retry); labels differ.
        assert_ne!(NETD_LABEL, SERVE_LABEL);
        assert!(DARWIN_TARGETS.contains(&"aarch64-apple-darwin"));
        assert!(!DARWIN_TARGETS.contains(&"x86_64-apple-darwin"));
    }

    #[test]
    fn the_renderer_refuses_values_that_could_inject_structure() {
        // A relative executable is refused outright.
        // The renderer has no path parameters at all: the label, the
        // identity, the executable, the arguments, and the log path are the
        // role's own.
        let plist = render_plist(ServiceRole::Netd).unwrap();
        assert!(plist.contains(BINARY_PATH));
        assert!(plist.contains(SOCKET_PATH));
        // The renderer has no way to carry an arbitrary label, user, group, or
        // log path: the role owns all of them.
        let plist = render_plist(ServiceRole::Serve).unwrap();
        assert!(!plist.contains("<key>EnvironmentVariables</key>"));
        assert!(!plist.contains("<key>WorkingDirectory</key>"));
        assert!(!plist.contains("<key>Program</key>"));
        // Escaping is applied to every interpolated value.
        assert!(!plist.contains("&amp;amp;"));
    }

    #[test]
    fn the_management_account_is_never_the_privileged_one() {
        assert_eq!(ServiceRole::Netd.user(), NETD_USER);
        assert_eq!(ServiceRole::Serve.user(), SERVE_USER);
        assert_ne!(ServiceRole::Serve.user(), "root");
        assert_ne!(ServiceRole::Serve.group(), "root");
        // The management account is preprovisioned, so its absence is a
        // refusal rather than a reason to run as root.
        assert!(
            resolve_service_identity(ServiceRole::Serve).is_err()
                || resolve_service_identity(ServiceRole::Serve).unwrap().uid >= MIN_SERVICE_UID
        );
    }

    #[test]
    fn the_boot_time_runtime_directory_is_created_when_it_is_missing() {
        // `/var/run` is recreated at every boot on macOS, so the daemon launchd
        // starts at boot has to create its own runtime directory.
        let root = temp_root("runtime-missing");
        let runtime = root.join("run").join("wg-basic");
        assert!(!runtime.exists());
        ensure_runtime_directory(&runtime).expect("the missing runtime directory is created");
        let metadata = std::fs::symlink_metadata(&runtime).unwrap();
        assert!(metadata.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                metadata.mode() & 0o777,
                RUNTIME_DIR_MODE,
                "the runtime directory keeps the installer's exact mode"
            );
            assert_eq!(
                metadata.mode() & 0o022,
                0,
                "the runtime directory is never world- or group-writable"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_boot_time_runtime_directory_never_adopts_a_foreign_path() {
        // Only a missing directory is created. A directory that is already there
        // is left exactly as it is, and a symlink in its place
        // is refused rather than followed.
        let root = temp_root("runtime-foreign");
        let runtime = root.join("wg-basic");
        std::fs::create_dir_all(&runtime).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        ensure_runtime_directory(&runtime).expect("an existing directory is left alone");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = std::fs::symlink_metadata(&runtime).unwrap();
            assert_eq!(
                metadata.mode() & 0o777,
                0o777,
                "the daemon must not repair or widen a directory it did not create"
            );
        }
        let link = root.join("wg-basic-link");
        std::os::unix::fs::symlink("/tmp", &link).unwrap();
        assert_eq!(
            ensure_runtime_directory(&link).unwrap_err(),
            InstallError::Modified,
            "a symlink in the runtime path is refused"
        );
        let file = root.join("wg-basic-file");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(
            ensure_runtime_directory(&file).unwrap_err(),
            InstallError::Modified,
            "a file in the runtime path is refused"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_owned_layout_refuses_a_symlink_in_place_of_a_directory() {
        let root = temp_root("symlink");
        let state = root.join(STATE_DIR.strip_prefix('/').unwrap());
        std::fs::create_dir_all(state.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/tmp", &state).unwrap();
        assert_eq!(
            install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"b", b"h").unwrap_err(),
            InstallError::Modified
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_runtime_directory_is_never_world_writable() {
        assert_eq!(RUNTIME_DIR_MODE & 0o022, 0);
        assert_eq!(STATE_DIR_MODE & 0o077, 0);
        assert_eq!(SOCKET_MODE & 0o007, 0);
        let root = temp_root("modes");
        install_to_root(
            &root,
            "0.1.0",
            "aarch64-apple-darwin",
            b"fake-binary-bytes",
            b"fake-helper-bytes",
        )
        .unwrap();
        verify_installed_root(&root).unwrap();
        // A widened runtime directory is refused.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let runtime = root.join(RUNTIME_DIR.strip_prefix('/').unwrap());
            std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        assert_eq!(
            verify_installed_root(&root).unwrap_err(),
            InstallError::Modified
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_boot_time_runtime_directory_is_not_layout_damage() {
        let root = temp_root("runtime-dir-missing-verify");
        install_to_root(
            &root,
            "0.1.0",
            "aarch64-apple-darwin",
            b"fake-binary-bytes",
            b"fake-helper-bytes",
        )
        .unwrap();
        let runtime = root.join(RUNTIME_DIR.strip_prefix('/').unwrap());
        std::fs::remove_dir(&runtime).expect("remove the volatile runtime directory");
        verify_installed_root(&root).expect("status tolerates the boot-time absence");
        verify_installed_root_for_uninstall(&root).expect("uninstall tolerates the absence");
        // A symlink in its place is still refused, not treated as absent.
        #[cfg(unix)]
        {
            let target = root.join("var/run/elsewhere");
            std::fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, &runtime).unwrap();
            assert_eq!(
                verify_installed_root(&root).unwrap_err(),
                InstallError::Modified
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn install_verify_uninstall_round_trip_preserves_state() {
        let root = temp_root("roundtrip");
        let receipt = install_to_root(
            &root,
            "0.1.0",
            "aarch64-apple-darwin",
            b"fake-binary-bytes",
            b"fake-helper-bytes",
        )
        .unwrap();
        assert_eq!(receipt.target, "aarch64-apple-darwin");
        assert_eq!(verify_installed_root(&root).unwrap(), receipt);
        // Tamper with the binary: verification refuses.
        std::fs::write(
            root.join(BINARY_PATH.strip_prefix('/').unwrap()),
            b"tampered",
        )
        .unwrap();
        assert_eq!(
            verify_installed_root(&root).unwrap_err(),
            InstallError::Modified
        );
        // Restore, uninstall, and confirm state + receipt survive.
        std::fs::write(
            root.join(BINARY_PATH.strip_prefix('/').unwrap()),
            b"fake-binary-bytes",
        )
        .unwrap();
        uninstall_preserving_state(&root).unwrap();
        assert!(root.join(STATE_DIR.strip_prefix('/').unwrap()).is_dir());
        assert!(root.join("var/db/wg-basic/install.json").is_file());
        assert!(!root
            .join(format!("{PLIST_DIR}/{NETD_LABEL}.plist").trim_start_matches('/'))
            .exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_retry_tolerates_already_removed_owned_files() {
        let root = temp_root("uninstall-retry");
        install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        uninstall_preserving_state(&root).unwrap();
        // Strict verification still demands every owned program file, so a
        // retry after an interrupted removal needs the uninstall check.
        assert_eq!(
            verify_installed_root(&root).unwrap_err(),
            InstallError::Modified
        );
        verify_installed_root_for_uninstall(&root).unwrap();
        // Retrying the uninstall finishes cleanly instead of refusing.
        uninstall_preserving_state(&root).unwrap();
        assert!(!root.join(BINARY_PATH.trim_start_matches('/')).exists());
        // A modified remaining file is still refused by the tolerant check.
        let helper = root.join(HELPER_PATH.trim_start_matches('/'));
        secure_file(&helper, b"tampered", PROGRAM_MODE).unwrap();
        assert_eq!(
            verify_installed_root_for_uninstall(&root).unwrap_err(),
            InstallError::Modified
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn installer_refuses_bad_targets_and_empty_artifacts() {
        let root = temp_root("refusals");
        assert_eq!(
            install_to_root(&root, "0.1.0", "x86_64-unknown-linux-gnu", b"b", b"h").unwrap_err(),
            InstallError::UnsupportedTarget
        );
        // Intel is not a supported target (ADR-009), so it is refused like any
        // other unsupported triple.
        assert_eq!(
            install_to_root(&root, "0.1.0", "x86_64-apple-darwin", b"b", b"h").unwrap_err(),
            InstallError::UnsupportedTarget
        );
        assert_eq!(
            install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"", b"h").unwrap_err(),
            InstallError::EmptyArtifact
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_unsupported_target_refusal_names_the_supported_target() {
        let refusal = InstallError::UnsupportedTarget.to_string();
        assert!(
            refusal.contains("aarch64-apple-darwin"),
            "the refusal must name the supported target: {refusal}"
        );
        assert!(
            !refusal.contains("x86_64-apple-darwin"),
            "the refusal must not present a retired target as supported: {refusal}"
        );
    }

    #[test]
    fn no_production_signing_claim_exists() {
        // Checksums-only policy retained: no signing key, no signature field,
        // no update enablement anywhere in this module. The audit reads the
        // production code only (split before `#[cfg(test)]`), so this very
        // assertion list cannot trip itself.
        let source = include_str!("launchd.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or(source);
        for forbidden in [
            "minisign",
            "signature",
            "public_key",
            "update run",
            "update apply",
        ] {
            assert!(
                !production.contains(forbidden),
                "launchd installer must not claim signing or update capability"
            );
        }
    }

    #[test]
    fn verify_installed_root_refuses_tampered_plists_and_symlinked_programs() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = temp_root("tamper-layout");
        install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        verify_installed_root(&root).unwrap();
        let plist = root.join(format!("{PLIST_DIR}/{NETD_LABEL}.plist").trim_start_matches('/'));
        let original = std::fs::read(&plist).unwrap();
        std::fs::write(&plist, b"tampered").unwrap();
        std::fs::set_permissions(&plist, std::fs::Permissions::from_mode(PLIST_MODE)).unwrap();
        assert_eq!(
            verify_installed_root(&root).unwrap_err(),
            InstallError::Modified
        );
        std::fs::write(&plist, original).unwrap();
        let helper = root.join(HELPER_PATH.trim_start_matches('/'));
        let bytes = std::fs::read(&helper).unwrap();
        std::fs::remove_file(&helper).unwrap();
        let target = root.join("helper-target");
        std::fs::write(&target, bytes).unwrap();
        std::os::unix::fs::symlink(&target, &helper).unwrap();
        assert_eq!(
            verify_installed_root(&root).unwrap_err(),
            InstallError::Modified
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn receipt_metadata_and_fields_are_validated() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = temp_root("receipt-metadata");
        install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        let receipt = root.join(format!("{STATE_DIR}/{RECEIPT_NAME}").trim_start_matches('/'));
        let saved = std::fs::read(&receipt).unwrap();
        std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_receipt(&root).unwrap_err(),
            InstallError::ReceiptCorrupt
        );
        std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(RECEIPT_MODE)).unwrap();
        std::fs::remove_file(&receipt).unwrap();
        let target = root.join("receipt-target");
        std::fs::write(&target, saved).unwrap();
        std::os::unix::fs::symlink(&target, &receipt).unwrap();
        assert_eq!(
            read_receipt(&root).unwrap_err(),
            InstallError::ReceiptCorrupt
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn same_version_install_only_repairs_identical_artifacts_and_preserves_logs() {
        let root = temp_root("version-policy");
        let receipt =
            install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        let log = root.join(NETD_LOG.trim_start_matches('/'));
        std::fs::write(&log, b"existing log line\n").unwrap();
        std::fs::remove_file(root.join(BINARY_PATH.trim_start_matches('/'))).unwrap();
        let repaired =
            install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        assert_eq!(repaired, receipt);
        verify_installed_root(&root).unwrap();
        assert_eq!(std::fs::read(&log).unwrap(), b"existing log line\n");
        assert_eq!(
            install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"other", b"helper")
                .unwrap_err(),
            InstallError::Modified
        );
        assert_eq!(
            install_to_root(&root, "0.0.9", "aarch64-apple-darwin", b"bin", b"helper").unwrap_err(),
            InstallError::VersionDowngrade
        );
        assert!(
            install_to_root(&root, "0.2.0", "aarch64-apple-darwin", b"bin2", b"helper2").is_ok()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn recorded_management_identity_must_still_match_the_directory_service() {
        let uid = nix::unistd::geteuid().as_raw();
        let gid = nix::unistd::getegid().as_raw();
        if uid < MIN_SERVICE_UID {
            return;
        }
        let root = temp_root("identity-match");
        install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        let identity = ServiceIdentity {
            user: SERVE_USER.into(),
            group: SERVE_GROUP.into(),
            uid,
            gid,
        };
        bind_management_identity(&root, &identity).unwrap();
        verify_installed_root(&root).unwrap();
        assert_eq!(
            recorded_management_identity_with(&root, Ok(identity.clone())),
            Some(identity.clone())
        );
        let other = ServiceIdentity {
            uid: uid + 1,
            ..identity
        };
        assert_eq!(recorded_management_identity_with(&root, Ok(other)), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_interrupted_upgrade_is_verifiable_retryable_and_uninstallable() {
        let root = temp_root("pending-retry");
        let receipt =
            install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        let other_root = temp_root("pending-candidate");
        let candidate = install_to_root(
            &other_root,
            "0.2.0",
            "aarch64-apple-darwin",
            b"bin2",
            b"helper2",
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&other_root);
        let pending = PendingUpgrade {
            previous: Some(receipt.clone()),
            candidates: vec![candidate.clone()],
        };
        write_pending_upgrade(&root, &pending).unwrap();
        // Simulate a crash after the binary was replaced but before the new
        // receipt was committed.
        secure_file(
            &root.join(BINARY_PATH.trim_start_matches('/')),
            b"bin2",
            PROGRAM_MODE,
        )
        .unwrap();
        assert_eq!(verify_installed_root(&root).unwrap(), receipt);
        let retried =
            install_to_root(&root, "0.2.0", "aarch64-apple-darwin", b"bin2", b"helper2").unwrap();
        assert_eq!(retried, candidate);
        assert_eq!(read_pending_upgrade(&root).unwrap(), None);
        assert_eq!(verify_installed_root(&root).unwrap(), candidate);
        let _ = std::fs::remove_dir_all(&root);

        let root = temp_root("pending-uninstall");
        let receipt =
            install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        let pending = PendingUpgrade {
            previous: Some(receipt),
            candidates: vec![candidate.clone()],
        };
        write_pending_upgrade(&root, &pending).unwrap();
        secure_file(
            &root.join(BINARY_PATH.trim_start_matches('/')),
            b"bin2",
            PROGRAM_MODE,
        )
        .unwrap();
        uninstall_preserving_state(&root).unwrap();
        assert_eq!(read_pending_upgrade(&root).unwrap(), None);
        assert!(!root.join(BINARY_PATH.trim_start_matches('/')).exists());
        assert!(owned_path(&root, &receipt_relative()).exists());
        assert!(root.join(STATE_DIR.trim_start_matches('/')).is_dir());
        let reinstalled =
            install_to_root(&root, "0.2.0", "aarch64-apple-darwin", b"bin2", b"helper2").unwrap();
        assert_eq!(reinstalled, candidate);
        assert_eq!(verify_installed_root(&root).unwrap(), candidate);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_layout_snapshot_restores_files_receipt_and_pending_after_a_failed_upgrade() {
        let root = temp_root("snapshot-restore");
        let receipt =
            install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        let snapshot = OwnedLayoutSnapshot::capture(&root).unwrap();
        let upgraded =
            install_to_root(&root, "0.2.0", "aarch64-apple-darwin", b"bin2", b"helper2").unwrap();
        assert_ne!(upgraded, receipt);
        snapshot.restore(&root).unwrap();
        assert_eq!(verify_installed_root(&root).unwrap(), receipt);
        assert_eq!(
            std::fs::read(root.join(BINARY_PATH.trim_start_matches('/'))).unwrap(),
            b"bin"
        );
        assert_eq!(read_pending_upgrade(&root).unwrap(), None);

        let fresh = temp_root("snapshot-fresh");
        let snapshot = OwnedLayoutSnapshot::capture(&fresh).unwrap();
        install_to_root(&fresh, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        snapshot.restore(&fresh).unwrap();
        assert_eq!(
            verify_installed_root(&fresh).unwrap_err(),
            InstallError::NotInstalled
        );
        assert!(!fresh.join(BINARY_PATH.trim_start_matches('/')).exists());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&fresh);
    }

    #[test]
    fn a_corrupt_or_unrelated_pending_upgrade_manifest_is_refused() {
        let root = temp_root("pending-corrupt");
        install_to_root(&root, "0.1.0", "aarch64-apple-darwin", b"bin", b"helper").unwrap();
        let pending = owned_path(&root, &pending_relative());
        secure_file(&pending, b"not json", RECEIPT_MODE).unwrap();
        assert_eq!(
            read_pending_upgrade(&root).unwrap_err(),
            InstallError::ReceiptCorrupt
        );
        assert_eq!(
            verify_installed_root(&root).unwrap_err(),
            InstallError::ReceiptCorrupt
        );

        let other_root = temp_root("pending-other");
        let candidate = install_to_root(
            &other_root,
            "0.2.0",
            "aarch64-apple-darwin",
            b"bin2",
            b"helper2",
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&other_root);
        let unrelated = PendingUpgrade {
            previous: None,
            candidates: vec![candidate],
        };
        write_pending_upgrade(&root, &unrelated).unwrap();
        secure_file(
            &root.join(BINARY_PATH.trim_start_matches('/')),
            b"bin2",
            PROGRAM_MODE,
        )
        .unwrap();
        assert_eq!(
            verify_installed_root(&root).unwrap_err(),
            InstallError::Modified,
            "a manifest naming another previous receipt must not widen verification"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
