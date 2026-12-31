//! Audited Windows control surface for wg-basic.
//!
//! Unsafe is confined to [`ffi`]. Every public function is safe, borrows no
//! caller-supplied command line, and refuses a path or a name that is not the
//! one this product derived.

#![cfg(windows)]
#![deny(unsafe_code)]

mod ffi;

use std::fs::File;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

pub use ffi::{OsFacts, ServiceControl, SysError};

/// Canonical SID string, for example `S-1-5-21-...`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sid(String);

impl Sid {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Rebuilds a SID this process already resolved. The string is not a path
    /// and is not taken from a protocol request.
    pub fn from_canonical(value: &str) -> Result<Self, SysError> {
        if !value.starts_with("S-1-") || value.len() > 184 || value.contains('\\') {
            return Err(SysError::invalid("sid"));
        }
        Ok(Self(value.to_string()))
    }
}

impl std::fmt::Display for Sid {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The user SID of this process.
pub fn current_user_sid() -> Result<Sid, SysError> {
    ffi::current_user_sid().map(Sid)
}

/// Resolves a local account name to its user SID. The name is a host lookup,
/// never a value taken from a protocol request.
pub fn lookup_account_sid(account: &str) -> Result<Sid, SysError> {
    if account.is_empty() || account.contains('\\') || account.contains('/') || account.len() > 64 {
        return Err(SysError::invalid("account name"));
    }
    ffi::lookup_account_sid(account).map(Sid)
}

/// A named-pipe listener this process created.
pub struct PipeListener {
    inner: ffi::PipeHandle,
}

/// One accepted connection plus the kernel peer identity.
pub struct AcceptedPipe {
    pub io: File,
    pub peer_sid: Sid,
    /// High or system integrity. Medium fails closed.
    pub high_integrity: bool,
}

impl PipeListener {
    /// Binds `name` so only `serve` and this process's user can open it.
    ///
    /// `FILE_FLAG_FIRST_PIPE_INSTANCE` makes a pipe someone else already
    /// created a conflict. This function does not close that pipe.
    pub fn bind(name: &str, serve: &Sid) -> Result<Self, SysError> {
        if !crate_pipe_name_ok(name) {
            return Err(SysError::invalid("pipe name"));
        }
        let own = current_user_sid()?;
        Ok(Self {
            inner: ffi::create_pipe(name, serve.as_str(), own.as_str())?,
        })
    }

    pub fn disconnect(&self) {
        ffi::disconnect_pipe(&self.inner);
    }

    /// Accepts one connection.
    ///
    /// `None` means a peer connected but its process identity could not be
    /// read. The connection was disconnected and the pipe is reusable, so the
    /// caller rejects that request without terminating the listener.
    pub fn accept(&self) -> Result<Option<AcceptedPipe>, SysError> {
        let Some(accepted) = ffi::accept_pipe(&self.inner)? else {
            return Ok(None);
        };
        Ok(Some(AcceptedPipe {
            io: accepted.io,
            peer_sid: Sid(accepted.peer_sid),
            high_integrity: accepted.high_integrity,
        }))
    }
}

impl Drop for PipeListener {
    fn drop(&mut self) {
        ffi::close_pipe(&mut self.inner);
    }
}

fn crate_pipe_name_ok(name: &str) -> bool {
    let Some(segment) = name.strip_prefix(r"\\.\pipe\wg-basic-") else {
        return false;
    };
    !segment.is_empty()
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Bytes currently readable from `pipe`.
///
/// `None` means the peer closed the pipe. Polling this before a blocking read
/// lets the protocol layer keep its inactivity timeout without consuming a
/// partial message.
pub fn peek_pipe(pipe: &File) -> Result<Option<u32>, SysError> {
    ffi::peek_pipe(pipe)
}

/// Connects to a pipe this product is allowed to name.
///
/// The returned handle is opened for overlapped I/O, so reads and writes must
/// go through [`read_pipe`] and [`write_pipe`] instead of blocking handle
/// operations.
pub fn connect_pipe(name: &str) -> io::Result<File> {
    if !crate_pipe_name_ok(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe name is outside the wg-basic prefix",
        ));
    }
    ffi::connect_pipe(name)
}

/// Connects to a pipe this product is allowed to name, bounding the wait for a
/// busy pipe instance by `timeout`.
pub fn connect_pipe_within(name: &str, timeout: Duration) -> io::Result<File> {
    if !crate_pipe_name_ok(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe name is outside the wg-basic prefix",
        ));
    }
    ffi::connect_pipe_within(name, timeout)
}

/// Reads from a connected pipe, waiting at most `timeout` for the read.
///
/// A closed write end is reported as `Ok(0)`, matching a stream at EOF.
pub fn read_pipe(file: &File, buffer: &mut [u8], timeout: Duration) -> io::Result<usize> {
    ffi::read_pipe(file, buffer, timeout)
}

/// Writes to a connected pipe, waiting at most `timeout` for the write.
pub fn write_pipe(file: &File, buffer: &[u8], timeout: Duration) -> io::Result<usize> {
    ffi::write_pipe(file, buffer, timeout)
}

/// True when a pipe instance already exists. Does not close it.
pub fn pipe_exists(name: &str) -> Result<bool, SysError> {
    if !crate_pipe_name_ok(name) {
        return Err(SysError::invalid("pipe name"));
    }
    ffi::pipe_exists(name)
}

/// Replaces a file or directory owner and DACL with a protected DACL granting
/// full control to the current user, LocalSystem, and Administrators. A NULL
/// or inherited DACL is not left in place.
pub fn restrict_to_current_user(path: &Path) -> Result<(), SysError> {
    let path = path_string(path)?;
    ffi::restrict_to_current_user(&path)
}

/// Replaces the owner and DACL with a protected DACL granting full control to
/// `sid`, LocalSystem, and Administrators. The SID is a host identity, never a
/// protocol field. Assigning an owner other than the current user enables
/// `SeRestorePrivilege` for the call.
pub fn restrict_to_sid(path: &Path, sid: &Sid) -> Result<(), SysError> {
    let path = path_string(path)?;
    ffi::restrict_to_sid(&path, sid.as_str())
}

/// A non-reparse file or directory owned by the current user whose protected
/// DACL admits only that user, LocalSystem, and Administrators, and grants
/// full control to the owner on the object itself.
pub fn is_private(path: &Path) -> Result<bool, SysError> {
    let path = path_string(path)?;
    ffi::is_private(&path)
}

/// Creates a new file and restricts it before returning the handle.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let path =
        path_string(path).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    ffi::create_private_file(&path)
}

/// Creates a new private file whose handle permits other opens to share it.
///
/// Used for advisory lock files that a probe or nested maintenance lease must
/// be able to open while the holding handle remains alive.
pub fn create_private_file_shared(path: &Path) -> io::Result<File> {
    let path =
        path_string(path).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    ffi::create_private_file_shared(&path)
}

/// Atomically replaces `destination` with `source` on the same volume.
///
/// Both paths are host paths the caller derived, never protocol input.
pub fn replace_file(source: &Path, destination: &Path) -> Result<(), SysError> {
    let source = path_string(source)?;
    let destination = path_string(destination)?;
    ffi::replace_file(&source, &destination)
}

fn path_string(path: &Path) -> Result<String, SysError> {
    let text = path
        .to_str()
        .ok_or_else(|| SysError::invalid("path is not valid Unicode"))?;
    if text.is_empty() || text.len() > 32_000 {
        return Err(SysError::invalid("path"));
    }
    Ok(text.to_owned())
}

/// Advisory lock that the kernel releases when the handle closes, including
/// on process death.
pub struct FileLock {
    file: File,
}

impl FileLock {
    pub fn try_exclusive(file: File) -> Result<Self, LockError> {
        ffi::lock_exclusive(&file).map_err(LockError::from_ffi)?;
        Ok(Self { file })
    }

    pub fn try_shared(file: File) -> Result<Self, LockError> {
        ffi::lock_shared(&file).map_err(LockError::from_ffi)?;
        Ok(Self { file })
    }

    /// The locked handle, for post-acquisition annotation by the lease owner.
    pub fn file(&self) -> &File {
        &self.file
    }
}

pub enum LockError {
    Busy,
    Io,
}

impl LockError {
    fn from_ffi(busy: bool) -> Self {
        if busy {
            Self::Busy
        } else {
            Self::Io
        }
    }
}

/// OS facts used for the SKU check and doctor. Read-only.
pub fn os_facts() -> Result<OsFacts, SysError> {
    ffi::os_facts()
}

/// Loads `wireguard.dll` from an absolute path.
///
/// The search flags are fixed: the DLL's own directory and System32. The
/// process working directory is not searched.
pub fn load_wireguard(path: &Path) -> Result<(), SysError> {
    let path = path_string(path)?;
    let file_name = Path::new(&path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if file_name != "wireguard.dll" || !Path::new(&path).is_absolute() {
        return Err(SysError::invalid("wireguard.dll path"));
    }
    ffi::load_wireguard(&path)
}

#[derive(Clone, Debug)]
pub struct DeviceConfig {
    pub private_key: Option<[u8; 32]>,
    pub public_key: Option<[u8; 32]>,
    pub listen_port: u16,
    pub peers: Vec<PeerConfig>,
}

#[derive(Clone, Debug)]
pub struct PeerConfig {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub persistent_keepalive: u16,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<(std::net::IpAddr, u8)>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    /// 100ns intervals since 1601-01-01 UTC. Zero means no handshake.
    pub last_handshake: u64,
}

pub struct Adapter {
    /// Integer form of the driver handle so the value can move between threads.
    /// The pointer is only passed back into the driver.
    handle: usize,
    pub luid: u64,
    pub guid: [u8; 16],
}

impl Adapter {
    pub fn create(name: &str, guid: &[u8; 16]) -> Result<Self, SysError> {
        validate_adapter_name(name)?;
        let (handle, luid) = ffi::create_adapter(name, guid)?;
        Ok(Self {
            handle: handle as usize,
            luid,
            guid: *guid,
        })
    }

    pub fn open(name: &str) -> Result<Self, SysError> {
        validate_adapter_name(name)?;
        let (handle, luid, guid) = ffi::open_adapter(name)?;
        Ok(Self {
            handle: handle as usize,
            luid,
            guid,
        })
    }

    fn raw(&self) -> ffi::AdapterHandle {
        self.handle as ffi::AdapterHandle
    }

    pub fn set_config(&self, config: &DeviceConfig) -> Result<(), SysError> {
        ffi::set_config(self.raw(), config)
    }

    pub fn get_config(&self) -> Result<DeviceConfig, SysError> {
        ffi::get_config(self.raw())
    }

    pub fn set_up(&self, up: bool) -> Result<(), SysError> {
        ffi::set_adapter_state(self.raw(), up)
    }

    pub fn is_up(&self) -> Result<bool, SysError> {
        ffi::get_adapter_state(self.raw())
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        ffi::close_adapter(self.handle as ffi::AdapterHandle);
    }
}

/// Removes an existing adapter through SetupAPI by its adapter name.
///
/// An adopted adapter (opened with `Adapter::open` when this process did not
/// create it) is not removed by closing its handle, so teardown removes the
/// device instance explicitly. An absent adapter is success.
pub fn remove_adapter(name: &str) -> Result<(), SysError> {
    validate_adapter_name(name)?;
    ffi::remove_adapter(name)
}

/// Whether `name` is accepted by the Windows adapter create/open/remove
/// boundary: non-empty, at most 40 bytes, and ASCII alphanumeric, `-`, or `_`.
///
/// Product setup checks this before committing durable state so an accepted
/// logical interface name cannot fail only when the adapter is created.
pub fn is_valid_adapter_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn validate_adapter_name(name: &str) -> Result<(), SysError> {
    if !is_valid_adapter_name(name) {
        return Err(SysError::invalid("adapter name"));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostAddress {
    pub addr: std::net::IpAddr,
    pub prefix_len: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostRoute {
    pub destination: std::net::IpAddr,
    pub prefix_len: u8,
    pub gateway: Option<std::net::IpAddr>,
    pub luid: u64,
    pub metric: u32,
}

pub fn interface_index(luid: u64) -> Result<u32, SysError> {
    ffi::interface_index(luid)
}

pub fn addresses_on(luid: u64) -> Result<Vec<HostAddress>, SysError> {
    ffi::addresses_on(luid)
}

pub fn add_address(luid: u64, address: &HostAddress) -> Result<(), SysError> {
    ffi::add_address(luid, address)
}

pub fn delete_address(luid: u64, address: &HostAddress) -> Result<(), SysError> {
    ffi::delete_address(luid, address)
}

pub fn routes() -> Result<Vec<HostRoute>, SysError> {
    ffi::routes()
}

pub fn routes_on(luid: u64) -> Result<Vec<HostRoute>, SysError> {
    ffi::routes_on(luid)
}

pub fn add_route(route: &HostRoute) -> Result<(), SysError> {
    if route.prefix_len == 0 {
        return Err(SysError::invalid(
            "a default route is not an owned tunnel route",
        ));
    }
    ffi::add_route(route)
}

pub fn delete_route(route: &HostRoute) -> Result<(), SysError> {
    if route.prefix_len == 0 {
        return Err(SysError::invalid(
            "a default route is not an owned tunnel route",
        ));
    }
    ffi::delete_route(route)
}

pub fn ipv4_forwarding_enabled() -> Result<bool, SysError> {
    ffi::ipv4_forwarding_enabled()
}

pub fn set_ipv4_forwarding(enabled: bool) -> Result<(), SysError> {
    ffi::set_ipv4_forwarding(enabled)
}

pub fn ipv6_forwarding_enabled() -> Result<Option<bool>, SysError> {
    ffi::ipv6_forwarding_enabled()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NatObject {
    pub name: String,
    pub internal_prefix: String,
}

pub fn list_nats() -> Result<Vec<NatObject>, SysError> {
    ffi::list_nats()
}

pub fn create_nat(name: &str, prefix: &str) -> Result<(), SysError> {
    owned_name(name)?;
    if !prefix_ok(prefix) {
        return Err(SysError::invalid("nat prefix"));
    }
    ffi::create_nat(name, prefix)
}

pub fn delete_nat(name: &str) -> Result<(), SysError> {
    owned_name(name)?;
    ffi::delete_nat(name)
}

pub fn install_filter(name: &str, listen_port: u16) -> Result<(), SysError> {
    owned_name(name)?;
    ffi::install_filter(name, listen_port)
}

pub fn delete_filter(name: &str) -> Result<(), SysError> {
    owned_name(name)?;
    ffi::delete_filter(name)
}

/// Whether the owned firewall filter is present and enabled for this UDP port.
pub fn filter_installed(name: &str, listen_port: u16) -> Result<bool, SysError> {
    owned_name(name)?;
    ffi::filter_installed(name, listen_port)
}

/// Whether any firewall rule with this owned display name exists, even if it
/// is disabled or has drifted from the installed configuration.
pub fn filter_present(name: &str) -> Result<bool, SysError> {
    owned_name(name)?;
    ffi::filter_present(name)
}

fn owned_name(name: &str) -> Result<(), SysError> {
    let Some(rest) = name.strip_prefix("wg-basic-") else {
        return Err(SysError::invalid("object name"));
    };
    if rest.is_empty()
        || rest.contains('"')
        || rest.contains('\\')
        || rest.contains(' ')
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(SysError::invalid("object name"));
    }
    Ok(())
}

fn prefix_ok(prefix: &str) -> bool {
    let Some((addr, len)) = prefix.split_once('/') else {
        return false;
    };
    addr.parse::<std::net::Ipv4Addr>().is_ok()
        && len.parse::<u8>().ok().is_some_and(|len| len <= 32)
}

pub fn default_route_luids() -> Result<Vec<u64>, SysError> {
    ffi::default_route_luids()
}

#[derive(Clone, Debug)]
pub struct ServiceSpec {
    pub name: &'static str,
    pub display: &'static str,
    pub command: String,
    /// `None` runs as LocalSystem. `Some` is an unprivileged account.
    pub account: Option<(String, String)>,
}

fn owned_service_name(name: &str) -> Result<(), SysError> {
    if name == "wg-basic" || name == "wg-basic-netd" {
        Ok(())
    } else {
        Err(SysError::invalid("service name"))
    }
}

pub fn install_service(spec: &ServiceSpec) -> Result<(), SysError> {
    owned_service_name(spec.name)?;
    ffi::install_service(spec)
}

pub fn service_exists(name: &str) -> Result<bool, SysError> {
    owned_service_name(name)?;
    ffi::service_exists(name)
}

/// The binary command line registered for the named service.
///
/// Only the product's two service names are accepted, matching the other
/// SCM wrappers.
pub fn service_command(name: &str) -> Result<String, SysError> {
    owned_service_name(name)?;
    ffi::service_command(name)
}

/// Whether the named service is in any state other than stopped.
///
/// A service that is stopping still holds its executable open, so only
/// `SERVICE_STOPPED` counts as not running.
pub fn service_running(name: &str) -> Result<bool, SysError> {
    owned_service_name(name)?;
    ffi::service_running(name)
}

pub fn delete_service(name: &str) -> Result<(), SysError> {
    owned_service_name(name)?;
    ffi::delete_service(name)
}

/// Starts the named service and waits for it to report running.
pub fn start_service(name: &str) -> Result<(), SysError> {
    owned_service_name(name)?;
    ffi::start_service(name)
}

/// Stops the named service and waits for it to report stopped.
pub fn stop_service(name: &str) -> Result<(), SysError> {
    owned_service_name(name)?;
    ffi::stop_service(name)
}

/// Runs one product role under the SCM, or in the console fallback.
///
/// `name` must be one of this product's two service names; a foreign name is
/// refused before the dispatcher is called.
pub fn run_service_or_interactive(
    name: &str,
    work: impl FnOnce(ServiceControl) -> Result<(), String> + Send + 'static,
) -> Result<(), String> {
    owned_service_name(name).map_err(|error| error.to_string())?;
    ffi::run_service_or_interactive(name, work)
}

/// Creates a local user that is not added to Administrators, or converges an
/// existing account with the given password and flags.
///
/// Returns `true` only when the account was created by this call.
pub fn create_local_user(name: &str, password: &str) -> Result<bool, SysError> {
    if name != "wg-basic" || password.len() < 16 || password.len() > 64 {
        return Err(SysError::invalid("local user"));
    }
    ffi::create_local_user(name, password)
}

pub fn delete_local_user(name: &str) -> Result<(), SysError> {
    if name != "wg-basic" {
        return Err(SysError::invalid("local user"));
    }
    ffi::delete_local_user(name)
}

/// Whether the local wg-basic account exists, without modifying it.
pub fn local_user_exists(name: &str) -> Result<bool, SysError> {
    if name != "wg-basic" {
        return Err(SysError::invalid("local user"));
    }
    ffi::local_user_exists(name)
}

pub fn account_in_administrators(account: &str) -> Result<bool, SysError> {
    ffi::account_in_administrators(account)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_name_predicate_matches_the_ffi_boundary() {
        assert!(is_valid_adapter_name("wg0"));
        assert!(is_valid_adapter_name("wg-basic_1"));
        assert!(!is_valid_adapter_name(""));
        assert!(!is_valid_adapter_name("wg.0"));
        assert!(!is_valid_adapter_name("wg 0"));
        assert!(!is_valid_adapter_name(&"a".repeat(41)));
    }

    #[test]
    fn foreign_service_names_are_refused_before_the_scm_is_called() {
        let error = run_service_or_interactive("wg-basic-other", |_| Ok(()))
            .expect_err("a name outside the product's services is refused");
        assert!(error.contains("service name"), "{error}");
        let error = service_running("WinNat").expect_err("a foreign service name is refused");
        assert!(error.to_string().contains("service name"), "{error}");
    }
}
