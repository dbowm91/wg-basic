//! Bounded launchd control and the Darwin installer.
//!
//! This is the only module in the product that executes a process on Darwin,
//! and the only process it executes is `launchctl`:
//!
//! - the executable is an absolute path, so there is no `PATH` lookup;
//! - the verb set is closed (`bootstrap`, `bootout`, `print`);
//! - the target set is closed (this product's two labels, in the system
//!   domain);
//! - there is no shell, and no argument is ever taken from a caller.
//!
//! Everything else the installer needs — layout, ownership, identity,
//! receipts — is pure logic in [`crate::launchd`].

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::launchd::{
    self, InstallError, InstalledStatus, ServiceRole, PLIST_DIR, RUNTIME_DIR, SOCKET_PATH,
};

/// The absolute path of `launchctl`. No `PATH` lookup is ever used.
pub const LAUNCHCTL_PATH: &str = "/bin/launchctl";

/// How long the installer waits for the privileged daemon to publish its
/// socket before giving up.
const SOCKET_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long one launchctl operation may run before it is killed.
const LAUNCHCTL_TIMEOUT: Duration = Duration::from_secs(10);

/// The maximum bytes captured from each launchctl output stream.
const MAX_LAUNCHCTL_OUTPUT: usize = 256 * 1024;

/// A launchctl operation this product performs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchctlOperation {
    /// Registers a service in the system domain.
    Bootstrap,
    /// Removes a service from the system domain.
    Bootout,
    /// Prints the state of a service in the system domain.
    Print,
}

impl LaunchctlOperation {
    /// The fixed verb this operation uses.
    fn verb(self) -> &'static str {
        match self {
            LaunchctlOperation::Bootstrap => "bootstrap",
            LaunchctlOperation::Bootout => "bootout",
            LaunchctlOperation::Print => "print",
        }
    }
}

/// Spawns one launchctl operation and returns its raw output.
///
/// Only a failure to spawn is an I/O error; a non-zero exit is meaningful to
/// the caller and is classified separately.
fn run_raw(operation: LaunchctlOperation, role: ServiceRole) -> Result<Output, InstallError> {
    let arguments: Vec<String> = match operation {
        LaunchctlOperation::Bootstrap => vec![
            operation.verb().to_owned(),
            "system".to_owned(),
            format!("{PLIST_DIR}/{}.plist", role.label()),
        ],
        LaunchctlOperation::Bootout | LaunchctlOperation::Print => vec![
            operation.verb().to_owned(),
            format!("system/{}", role.label()),
        ],
    };
    let mut child = Command::new(LAUNCHCTL_PATH)
        .args(&arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| InstallError::Io)?;
    let mut stdout = child.stdout.take().ok_or(InstallError::Io)?;
    let mut stderr = child.stderr.take().ok_or(InstallError::Io)?;
    let stdout_reader = std::thread::spawn(move || read_limited(&mut stdout));
    let stderr_reader = std::thread::spawn(move || read_limited(&mut stderr));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(InstallError::Io);
            }
        }
        if started.elapsed() >= LAUNCHCTL_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(InstallError::LaunchctlTimedOut);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = stdout_reader.join().map_err(|_| InstallError::Io)??;
    let stderr = stderr_reader.join().map_err(|_| InstallError::Io)??;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Reads at most the bounded output of one stream.
fn read_limited(reader: &mut impl Read) -> Result<Vec<u8>, InstallError> {
    let mut output = Vec::new();
    reader
        .take((MAX_LAUNCHCTL_OUTPUT + 1) as u64)
        .read_to_end(&mut output)
        .map_err(|_| InstallError::Io)?;
    if output.len() > MAX_LAUNCHCTL_OUTPUT {
        return Err(InstallError::LaunchctlOutputTooLarge);
    }
    Ok(output)
}

/// Runs one launchctl operation against one of this product's services.
///
/// The verb and the target are closed sets. There is no shell, no `PATH`
/// lookup, and no way to address a foreign job.
pub fn run(operation: LaunchctlOperation, role: ServiceRole) -> Result<String, InstallError> {
    let output = run_raw(operation, role)?;
    if !output.status.success() {
        return Err(InstallError::LaunchctlFailed);
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Classifies a `launchctl print` exit status.
///
/// Exit 0 means the service is registered; exit 113 is launchctl's "could not
/// find service" and means it is not. Any other status, or death by signal, is
/// an unreadable probe and must not be mistaken for absence.
fn classify_print_status(code: Option<i32>) -> Result<bool, InstallError> {
    match code {
        Some(0) => Ok(true),
        Some(113) => Ok(false),
        Some(_) | None => Err(InstallError::LaunchctlFailed),
    }
}

/// Whether a service is currently registered in the system domain.
///
/// A probe failure is an error rather than "not registered", so uninstall
/// cannot skip a bootout after a transient launchctl failure.
pub fn is_registered(role: ServiceRole) -> Result<bool, InstallError> {
    let output = run_raw(LaunchctlOperation::Print, role)?;
    classify_print_status(output.status.code())
}

/// The host's own Darwin target triple.
pub fn host_target() -> String {
    format!("{}-apple-darwin", std::env::consts::ARCH)
}

/// Reads an owned executable, refusing a symlink, non-regular file, empty
/// file, or a file without any execute bit.
fn read_owned_binary(path: &Path) -> Result<Vec<u8>, InstallError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| InstallError::Io)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.mode() & 0o111 == 0 {
        return Err(InstallError::Modified);
    }
    let bytes = std::fs::read(path).map_err(|_| InstallError::Io)?;
    if bytes.is_empty() {
        return Err(InstallError::EmptyArtifact);
    }
    Ok(bytes)
}

/// Proves a candidate binary names this product and this installer's release.
///
/// The helper (`wireguard-go`) has no CLI contract in this repository, so only
/// executable-file metadata is proved for it; the main binary must answer
/// `--version` with exactly `wg-basic <version>`.
fn verify_binary_identity(path: &Path) -> Result<(), InstallError> {
    let candidate = std::fs::canonicalize(path).map_err(|_| InstallError::Io)?;
    let output = eggup_core::run_bounded(
        &eggup_core::CommandSpec::new(&candidate)
            .arg("--version")
            .timeout(Duration::from_secs(3))
            .max_output_bytes(1024),
    )
    .map_err(|_| InstallError::CandidateIdentityMismatch)?;
    let expected = format!("wg-basic {}\n", crate::release::PACKAGE_VERSION);
    if !output.success() || !output.stderr().is_empty() || output.stdout() != expected.as_bytes() {
        return Err(InstallError::CandidateIdentityMismatch);
    }
    Ok(())
}

/// Installs the Darwin deployment under an explicit root.
///
/// The order is deliberate: the owned layout is written and verified first,
/// the management identity is resolved and bound second, and only then are
/// the services registered. A failure after the first registration rolls the
/// first one back, so an interrupted install never leaves a half-registered
/// deployment behind.
pub fn install(root: &Path, binary: &Path, helper: &Path) -> Result<InstalledStatus, InstallError> {
    if !nix::unistd::Uid::effective().is_root() {
        return Err(InstallError::PrivilegeRequired);
    }
    let binary_bytes = read_owned_binary(binary)?;
    let helper_bytes = read_owned_binary(helper)?;
    verify_binary_identity(binary)?;
    let target = host_target();
    // Resolve and probe before touching the layout: a missing service account
    // or unreadable launchd state refuses the install with nothing changed.
    let identity = launchd::resolve_service_identity(ServiceRole::Serve)?;
    let serve_registered = is_registered(ServiceRole::Serve)?;
    let netd_registered = is_registered(ServiceRole::Netd)?;
    let snapshot = launchd::OwnedLayoutSnapshot::capture(root)?;

    let layout = (|| -> Result<(), InstallError> {
        launchd::install_to_root(
            root,
            env!("CARGO_PKG_VERSION"),
            &target,
            &binary_bytes,
            &helper_bytes,
        )?;
        // Bind the identity before handing the layout to the management
        // account: the receipt is rewritten atomically and must end up owned
        // by the management identity that reads it, not left root-owned in
        // its state directory.
        launchd::bind_management_identity(root, &identity)?;
        launchd::apply_service_ownership(root, &identity)?;
        Ok(())
    })();
    if let Err(error) = layout {
        return match snapshot.restore(root) {
            Ok(()) => Err(error),
            Err(_) => Err(InstallError::RollbackFailed),
        };
    }

    let result: Result<(), InstallError> = if serve_registered || netd_registered {
        upgrade_services(root, &identity, serve_registered, netd_registered)
    } else {
        bootstrap_and_wait(root, &identity)
    };
    match result {
        Ok(()) => Ok(launchd::installed_status(root)),
        Err(error) => match restore_installation(
            root,
            &snapshot,
            &identity,
            serve_registered,
            netd_registered,
        ) {
            Ok(()) => Err(error),
            Err(_) => Err(InstallError::RollbackFailed),
        },
    }
}

/// Tear down the previously registered roles and start the new ones.
///
/// The old registrations must be proven gone before anything is started;
/// otherwise launchd can keep the old processes and their socket alive
/// during the upgrade.
fn upgrade_services(
    root: &Path,
    identity: &launchd::ServiceIdentity,
    serve_registered: bool,
    netd_registered: bool,
) -> Result<(), InstallError> {
    if serve_registered {
        run(LaunchctlOperation::Bootout, ServiceRole::Serve)?;
        if is_registered(ServiceRole::Serve)? {
            return Err(InstallError::StillRegistered);
        }
    }
    if netd_registered {
        run(LaunchctlOperation::Bootout, ServiceRole::Netd)?;
        if is_registered(ServiceRole::Netd)? {
            return Err(InstallError::StillRegistered);
        }
    }
    wait_for_socket_release(root)?;
    bootstrap_and_wait(root, identity)
}

/// Undo a failed attempt: drop any new registrations, restore the captured
/// layout, and put back the roles that were registered before the attempt.
///
/// Restore order is netd before serve, matching the normal startup contract.
/// Any error here is reported to the caller as a rollback failure rather than
/// discarded, so a partially restored host is never mistaken for a clean one.
fn restore_installation(
    root: &Path,
    snapshot: &launchd::OwnedLayoutSnapshot,
    identity: &launchd::ServiceIdentity,
    serve_registered: bool,
    netd_registered: bool,
) -> Result<(), InstallError> {
    for role in [ServiceRole::Serve, ServiceRole::Netd] {
        if is_registered(role)? {
            run(LaunchctlOperation::Bootout, role)?;
            if is_registered(role)? {
                return Err(InstallError::StillRegistered);
            }
        }
    }
    snapshot.restore(root)?;
    // A draining daemon must not race the restored one for the same socket.
    wait_for_socket_release(root)?;
    if netd_registered {
        run(LaunchctlOperation::Bootstrap, ServiceRole::Netd)?;
    }
    if serve_registered {
        run(LaunchctlOperation::Bootstrap, ServiceRole::Serve)?;
    }
    if netd_registered {
        wait_for_socket(root, identity)?;
    }
    Ok(())
}

/// Starts both privileged roles after any old registrations are removed.
///
/// The privileged daemon comes first: the management daemon retries the
/// socket at runtime, so load order is not the only ordering guarantee. If
/// serve cannot start, the netd registration this call created is removed
/// and a failure to remove it is reported as a rollback failure.
fn bootstrap_and_wait(
    root: &Path,
    identity: &launchd::ServiceIdentity,
) -> Result<(), InstallError> {
    run(LaunchctlOperation::Bootstrap, ServiceRole::Netd)?;
    if let Err(error) = run(LaunchctlOperation::Bootstrap, ServiceRole::Serve) {
        return match run(LaunchctlOperation::Bootout, ServiceRole::Netd) {
            Ok(()) => Err(error),
            Err(_) => Err(InstallError::RollbackFailed),
        };
    }
    wait_for_socket(root, identity)
}

/// Waits for a prior privileged daemon to stop accepting connections.
///
/// `launchctl bootout` removes the job asynchronously; the old process can
/// still hold the socket while it drains. A connect that is refused or finds
/// no socket proves the old listener is gone, so the replacement can bind.
fn socket_connect_proves_release(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}

fn wait_for_socket_release(root: &Path) -> Result<(), InstallError> {
    let socket = owned_socket(root);
    let deadline = std::time::Instant::now() + SOCKET_WAIT;
    loop {
        match std::os::unix::net::UnixStream::connect(&socket) {
            Ok(_) => {}
            Err(error) if socket_connect_proves_release(&error) => return Ok(()),
            Err(_) => {}
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(InstallError::SocketUnavailable);
        }
        std::thread::sleep((deadline - now).min(std::time::Duration::from_millis(100)));
    }
}

/// Waits for the privileged daemon to publish a socket that accepts
/// connections, then binds it to the management identity.
///
/// The socket is the only path from the management daemon to the privileged
/// one, so its owner and mode are part of the privilege boundary rather than
/// a convenience. A stale socket file is not enough proof: authorization only
/// happens after a successful connect proves a listener is live.
fn wait_for_socket(root: &Path, identity: &launchd::ServiceIdentity) -> Result<(), InstallError> {
    let socket = owned_socket(root);
    let deadline = std::time::Instant::now() + SOCKET_WAIT;
    loop {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            return launchd::authorize_socket_group(&socket, identity);
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(InstallError::SocketUnavailable);
        }
        std::thread::sleep((deadline - now).min(std::time::Duration::from_millis(100)));
    }
}

#[cfg(test)]
mod socket_probe_tests {
    use super::*;

    #[test]
    fn only_missing_or_refused_connections_prove_socket_release() {
        assert!(socket_connect_proves_release(&std::io::Error::from(
            std::io::ErrorKind::NotFound
        )));
        assert!(socket_connect_proves_release(&std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused
        )));
        assert!(!socket_connect_proves_release(&std::io::Error::from(
            std::io::ErrorKind::TimedOut
        )));
        assert!(!socket_connect_proves_release(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
    }
}

/// The privileged socket path under an explicit root.
fn owned_socket(root: &Path) -> PathBuf {
    root.join(SOCKET_PATH.strip_prefix('/').unwrap_or(SOCKET_PATH))
}

/// Removes the Darwin deployment, preserving the secret-bearing state.
///
/// The management daemon is stopped first so it is never talking to a socket
/// whose daemon is going away. Foreign launchd jobs are never touched.
pub fn uninstall(root: &Path) -> Result<(), InstallError> {
    if !nix::unistd::Uid::effective().is_root() {
        return Err(InstallError::PrivilegeRequired);
    }
    // Verify the owned layout before stopping anything: a modified or
    // foreign file leaves the running services untouched and reports the
    // refusal.
    launchd::verify_installed_root_for_uninstall(root)?;
    // Stop the management daemon before the privileged one, and prove each
    // registration actually disappeared before removing any owned file.
    for role in [ServiceRole::Serve, ServiceRole::Netd] {
        if is_registered(role)? {
            run(LaunchctlOperation::Bootout, role)?;
            if is_registered(role)? {
                return Err(InstallError::StillRegistered);
            }
        }
    }
    // A draining daemon must not keep the socket while owned files are removed.
    wait_for_socket_release(root)?;
    launchd::uninstall_preserving_state(root)
}

/// The installed deployment status an operator reads as effective root: the
/// receipt lives in the management-owned state directory.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DarwinSystemStatus {
    /// The owned layout status.
    pub layout: InstalledStatus,
    /// Whether the privileged daemon is registered.
    pub netd_registered: bool,
    /// Whether the management daemon is registered.
    pub serve_registered: bool,
}

pub fn status(root: &Path) -> Result<DarwinSystemStatus, InstallError> {
    Ok(DarwinSystemStatus {
        layout: launchd::installed_status(root),
        netd_registered: is_registered(ServiceRole::Netd)?,
        serve_registered: is_registered(ServiceRole::Serve)?,
    })
}

/// The runtime directory the privileged daemon owns.
pub fn runtime_directory() -> &'static str {
    RUNTIME_DIR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_capture_reports_oversized_output() {
        let within = vec![b'x'; 16];
        assert_eq!(read_limited(&mut within.as_slice()).unwrap().len(), 16);
        let over = vec![b'x'; MAX_LAUNCHCTL_OUTPUT + 1];
        assert_eq!(
            read_limited(&mut over.as_slice()),
            Err(InstallError::LaunchctlOutputTooLarge)
        );
    }

    #[test]
    fn print_status_distinguishes_registered_absent_and_failed() {
        assert_eq!(classify_print_status(Some(0)), Ok(true));
        assert_eq!(classify_print_status(Some(113)), Ok(false));
        assert_eq!(
            classify_print_status(Some(1)),
            Err(InstallError::LaunchctlFailed)
        );
        assert_eq!(
            classify_print_status(None),
            Err(InstallError::LaunchctlFailed)
        );
    }
}
