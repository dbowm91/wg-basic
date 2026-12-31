//! The production Darwin WireGuard backend.
//!
//! Darwin has no kernel WireGuard interface. A managed tunnel is a supervised
//! `wireguard-go` helper that owns one kernel-assigned `utunN` device and
//! serves the WireGuard UAPI protocol on a Unix socket.
//!
//! That shape creates the ownership problem this module solves. On Linux the
//! durable owner tag lives in the kernel's interface alias. On Darwin there is
//! no such field, so the durable proof lives in a **protected receipt** that
//! netd writes into an owner-only managed-runtime directory, and the receipt is
//! only ever a *claim*:
//!
//! - [`RuntimeRegistry`] stores one receipt per managed tunnel, bound to the
//!   installation, the logical interface, the kernel-assigned `utunN`, the
//!   helper pid and executable hash, and the UAPI socket path;
//! - [`prove_ownership`] re-observes the helper process, the helper
//!   executable, the UAPI socket, and the kernel device *jointly* before any
//!   mutation or teardown;
//! - a receipt that cannot be re-proven is treated as **absent**, never as
//!   permission to act. A foreign `utun`, a reused pid, or a replaced socket
//!   fails closed.
//!
//! The observation contract matches the Linux backend exactly: the same
//! [`ObservedWireGuardDevice`] shape, the same `set`/`get` UAPI protocol, and
//! the same apply-then-re-observe receipt.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::domain::{
    derive_public_key, InstallationId, InterfaceId, InterfaceName, NetworkPrefix, OwnerTag,
    PrivateKey, PublicKey,
};
use crate::wireguard::{
    ApplyDisposition, DesiredWireGuardPeer, FieldUpdate, ObservedWireGuardDevice,
    ObservedWireGuardPeer, PeerMutation, WireGuardApplyReceipt, WireGuardDevicePatch,
    WireGuardPeerPatch, WireGuardValidationError,
};

pub use super::darwin::SupervisedHelper;

use super::darwin::{
    base64_key_to_hex, is_utun_name, parse_uapi_get, uapi_round_trip, HelperArgv, HelperError,
    UapiDevice,
};

/// The managed-runtime directory holds the protected ownership receipts.
///
/// It is a subdirectory of the protected runtime directory, so it inherits the
/// same owner-only rules (see [`crate::launchd`]).
pub const MANAGED_RUNTIME_SUBDIR: &str = "managed";

/// The suffix of a managed-runtime receipt file.
pub const RECEIPT_SUFFIX: &str = "receipt";

/// How long the backend waits for the helper to publish its `utunN` device.
const HELPER_DEVICE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the backend waits for the helper to publish its UAPI socket once
/// the device is up.
const HELPER_SOCKET_TIMEOUT: Duration = Duration::from_secs(5);

/// The durable receipt for one managed tunnel.
///
/// The receipt is the durable ownership claim. It is never sufficient on its
/// own: [`prove_ownership`] re-observes the live host before anything is
/// changed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedRuntime {
    /// The installation that owns this tunnel.
    pub installation_id: InstallationId,
    /// The logical interface that owns this tunnel.
    pub interface_id: InterfaceId,
    /// The logical managed interface name.
    pub interface: String,
    /// The kernel-assigned `utunN` device backing this tunnel.
    pub utun_name: String,
    /// The helper process that created the device.
    pub helper_pid: u32,
    /// The absolute path of the helper executable.
    pub helper_path: String,
    /// The SHA-256 of the helper executable.
    pub helper_sha256: String,
    /// The UAPI socket the helper serves.
    pub uapi_socket: String,
    /// When the receipt was written (milliseconds since the Unix epoch).
    pub created_unix_ms: u128,
}

impl ManagedRuntime {
    /// The owner tag this receipt claims.
    pub fn owner_tag(&self) -> OwnerTag {
        OwnerTag::new(self.installation_id, self.interface_id)
    }

    /// The logical managed interface this receipt belongs to.
    pub fn interface_name(&self) -> Option<InterfaceName> {
        InterfaceName::new(self.interface.clone()).ok()
    }
}

/// Whether a receipt's interface and kernel device names are both valid.
///
/// A receipt naming an unparseable logical interface or a non-`utunN` /
/// oversized device cannot be used by the firewall or ownership proof, so it is
/// rejected on load and before it is written instead of being repaired by a
/// guessed fallback.
fn validate_runtime(runtime: &ManagedRuntime) -> Result<(), RegistryError> {
    if runtime.interface_name().is_none()
        || !is_utun_name(&runtime.utun_name)
        || InterfaceName::new(runtime.utun_name.as_str()).is_err()
    {
        return Err(RegistryError::ReceiptRejected);
    }
    Ok(())
}

/// Why a managed-runtime receipt could not be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RegistryError {
    /// The managed-runtime directory is not an owner-only directory.
    #[error("the managed runtime directory is not a safe owner-only directory")]
    UnsafeRuntimeDirectory,
    /// A receipt was missing, foreign, or modified.
    #[error("a managed runtime receipt was rejected")]
    ReceiptRejected,
    /// Managed-runtime storage failed.
    #[error("managed runtime storage failed")]
    Io,
}

/// netd's durable registry of managed tunnels.
///
/// The registry is the single owner of the mapping from a logical managed
/// interface to the kernel device that backs it. It survives a netd restart
/// so a restarted netd re-proves ownership instead of adopting a device by
/// name.
pub struct RuntimeRegistry {
    root: PathBuf,
    entries: Mutex<BTreeMap<String, ManagedRuntime>>,
}

/// What a receipt that claims one owner tag means.
///
/// A receipt is a claim about a helper that is expected to still exist. Only
/// a claim the live host still proves is a claim; one it does not prove names
/// something that is gone, and a tunnel may be recreated over it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnerClaim {
    /// No receipt claims the owner tag.
    Absent,
    /// A receipt claims it and the live host still proves it: a tunnel is
    /// already carrying this owner tag.
    Live,
    /// A receipt claims it, but the live host does not prove it.
    ///
    /// `device_present` distinguishes a device that still exists (but lacks
    /// provable ownership) from one that is already gone: only a present device
    /// still needs a helper stop and bounded teardown wait before the receipt
    /// can be dropped.
    Stale {
        runtime: ManagedRuntime,
        device_present: bool,
    },
    /// A receipt claims it and the host's device inventory could not be
    /// read, so the claim is neither proven nor disproven. It is not stale
    /// either, and a stale claim is dropped: dropping a receipt because of a
    /// transient read failure would destroy a valid proof. The caller
    /// refuses to act and retries instead.
    Unreadable,
}

impl RuntimeRegistry {
    /// Opens the protected managed-runtime directory and loads every receipt.
    ///
    /// The directory is created owner-only when missing. An existing directory
    /// that is not an owner-only directory is refused: a receipt is only a
    /// durable ownership proof when nobody else can rewrite it.
    pub fn open(root: &Path) -> Result<Self, RegistryError> {
        ensure_protected_directory(root)?;
        let mut entries: BTreeMap<String, ManagedRuntime> = BTreeMap::new();
        let directory = std::fs::read_dir(root).map_err(|_| RegistryError::Io)?;
        for entry in directory {
            let entry = entry.map_err(|_| RegistryError::Io)?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some(RECEIPT_SUFFIX) {
                continue;
            }
            let runtime = read_protected_receipt(&path)?;
            validate_runtime(&runtime)?;
            if entries.contains_key(&runtime.interface)
                || entries
                    .values()
                    .any(|existing| existing.owner_tag() == runtime.owner_tag())
            {
                return Err(RegistryError::ReceiptRejected);
            }
            entries.insert(runtime.interface.clone(), runtime);
        }
        Ok(Self {
            root: root.to_path_buf(),
            entries: Mutex::new(entries),
        })
    }

    /// The directory the receipts live in.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The receipt that claims one owner tag, re-proved against the live host.
    ///
    /// This is the only way to decide whether a claim may be refused: a
    /// receipt's existence says nothing on its own.
    pub fn claim(&self, owner_tag: &OwnerTag) -> OwnerClaim {
        match self.find_by_owner_tag(owner_tag) {
            Some(runtime) => Self::classify_claim(runtime),
            None => OwnerClaim::Absent,
        }
    }

    /// The receipt that claims one logical managed interface, re-proved
    /// against the live host.
    ///
    /// A create must resolve a stale receipt occupying its target interface
    /// even when that receipt carries an older owner tag; otherwise the insert
    /// refuses the new receipt after the helper has already spawned.
    pub fn claim_interface(&self, interface: &InterfaceName) -> OwnerClaim {
        match self.get(interface) {
            Some(runtime) => Self::classify_claim(runtime),
            None => OwnerClaim::Absent,
        }
    }

    fn classify_claim(runtime: ManagedRuntime) -> OwnerClaim {
        match classify_device_observation(observe_utun_interfaces(), &runtime.utun_name) {
            DeviceObservation::Present => {
                if prove_ownership(&runtime, true).is_proven() {
                    OwnerClaim::Live
                } else {
                    OwnerClaim::Stale {
                        runtime,
                        device_present: true,
                    }
                }
            }
            DeviceObservation::Absent => OwnerClaim::Stale {
                runtime,
                device_present: false,
            },
            // The inventory could not be read. The claim is not proven, and it
            // is not disproven either, so it is not stale and it is not
            // dropped: the caller refuses to act and retries.
            DeviceObservation::Unreadable => OwnerClaim::Unreadable,
        }
    }

    /// The receipt for one logical managed interface, if it has one.
    pub fn get(&self, interface: &InterfaceName) -> Option<ManagedRuntime> {
        self.entries.lock().ok()?.get(interface.as_str()).cloned()
    }

    /// The receipt that claims one owner tag, if any.
    pub fn find_by_owner_tag(&self, owner_tag: &OwnerTag) -> Option<ManagedRuntime> {
        let entries = self.entries.lock().ok()?;
        entries
            .values()
            .find(|runtime| {
                runtime.installation_id == owner_tag.installation_id()
                    && runtime.interface_id == owner_tag.interface_id()
            })
            .cloned()
    }

    /// Every receipt, for operator-facing reporting.
    pub fn entries(&self) -> Vec<ManagedRuntime> {
        self.entries
            .lock()
            .map(|entries| entries.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Writes (or replaces) the receipt for one managed tunnel.
    ///
    /// One logical interface may only ever be claimed by one owner, and one
    /// owner tag may only ever back one logical interface. Replacing is
    /// limited to the identical owner; a conflicting receipt is refused so a
    /// reload cannot silently drop one of two claims.
    pub fn insert(&self, runtime: ManagedRuntime) -> Result<(), RegistryError> {
        validate_runtime(&runtime)?;
        let name = receipt_name(&runtime.installation_id, &runtime.interface_id);
        let encoded = serde_json::to_vec_pretty(&runtime).map_err(|_| RegistryError::Io)?;
        let mut entries = self.entries.lock().map_err(|_| RegistryError::Io)?;
        if let Some(existing) = entries.get(&runtime.interface) {
            if existing.installation_id != runtime.installation_id
                || existing.interface_id != runtime.interface_id
            {
                return Err(RegistryError::ReceiptRejected);
            }
        }
        let owner_tag = runtime.owner_tag();
        if entries
            .iter()
            .any(|(key, existing)| key != &runtime.interface && existing.owner_tag() == owner_tag)
        {
            return Err(RegistryError::ReceiptRejected);
        }
        let temporary = self.root.join(format!(".{name}.tmp"));
        std::fs::write(&temporary, &encoded).map_err(|_| RegistryError::Io)?;
        if let Err(error) = set_owner_only_permissions(&temporary) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        if std::fs::rename(&temporary, self.root.join(&name)).is_err() {
            let _ = std::fs::remove_file(&temporary);
            return Err(RegistryError::Io);
        }
        entries.insert(runtime.interface.clone(), runtime);
        Ok(())
    }

    /// Removes the receipt for one managed tunnel.
    ///
    /// The in-memory entry is forgotten only after the durable receipt is
    /// gone: a failed removal must not make a stale claim disappear from the
    /// registry while its file can still be reloaded.
    pub fn remove(&self, interface: &InterfaceName) -> Result<(), RegistryError> {
        let mut entries = self.entries.lock().map_err(|_| RegistryError::Io)?;
        let Some(runtime) = entries.get(interface.as_str()).cloned() else {
            return Ok(());
        };
        let path = self.root.join(receipt_name(
            &runtime.installation_id,
            &runtime.interface_id,
        ));
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(RegistryError::Io),
        }
        entries.remove(interface.as_str());
        Ok(())
    }
}

/// The file name of one receipt.
fn receipt_name(installation_id: &InstallationId, interface_id: &InterfaceId) -> String {
    format!("{installation_id}.{interface_id}.{RECEIPT_SUFFIX}")
}

/// Creates or verifies the owner-only managed-runtime directory.
fn ensure_protected_directory(root: &Path) -> Result<(), RegistryError> {
    if !root.exists() {
        std::fs::create_dir_all(root).map_err(|_| RegistryError::Io)?;
        set_protected_directory_permissions(root)?;
    }
    let metadata = std::fs::symlink_metadata(root).map_err(|_| RegistryError::Io)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(RegistryError::UnsafeRuntimeDirectory);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let euid = nix::unistd::geteuid().as_raw();
        if metadata.uid() != euid || metadata.mode() & 0o077 != 0 {
            return Err(RegistryError::UnsafeRuntimeDirectory);
        }
    }
    Ok(())
}

/// Reads one receipt, refusing anything that is not an owner-only regular file.
fn read_protected_receipt(path: &Path) -> Result<ManagedRuntime, RegistryError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| RegistryError::Io)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(RegistryError::ReceiptRejected);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let euid = nix::unistd::geteuid().as_raw();
        if metadata.uid() != euid || metadata.mode() & 0o077 != 0 {
            return Err(RegistryError::ReceiptRejected);
        }
    }
    let bytes = std::fs::read(path).map_err(|_| RegistryError::Io)?;
    serde_json::from_slice(&bytes).map_err(|_| RegistryError::ReceiptRejected)
}

/// Restricts a runtime directory to owner-only read, write, and traversal.
fn set_protected_directory_permissions(path: &Path) -> Result<(), RegistryError> {
    set_owner_permissions(path, 0o700)
}

/// Restricts a receipt file to owner-only permissions.
fn set_owner_only_permissions(path: &Path) -> Result<(), RegistryError> {
    set_owner_permissions(path, 0o600)
}

fn set_owner_permissions(path: &Path, mode: u32) -> Result<(), RegistryError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|_| RegistryError::Io)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

/// The pinned helper identity netd is allowed to execute.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HelperIdentity {
    /// The absolute path of the helper executable.
    pub path: PathBuf,
    /// The SHA-256 the installed helper must have.
    pub sha256: String,
}

/// The outcome of proving ownership of a recorded tunnel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnershipOutcome {
    /// The receipt is proven by the live host.
    Proven,
    /// The helper process is gone or is no longer the pinned executable.
    HelperMismatch,
    /// The UAPI socket is gone, foreign, or does not answer.
    SocketMismatch,
    /// The kernel no longer exposes the recorded device.
    InterfaceAbsent,
    /// The host's interface inventory could not be read, so the device's
    /// presence is unknown. This is not the same as absence: an unreadable
    /// inventory never proves anything, in either direction.
    InterfaceUnreadable,
}

impl OwnershipOutcome {
    /// Whether the outcome proves ownership.
    pub fn is_proven(self) -> bool {
        matches!(self, OwnershipOutcome::Proven)
    }
}

/// What one observation of the host's device inventory said about a device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceObservation {
    /// The inventory was read and the device is in it.
    Present,
    /// The inventory was read and the device is not in it.
    Absent,
    /// The inventory could not be read at all.
    Unreadable,
}

/// Classifies one observation of the host's device inventory.
///
/// The three outcomes are kept apart on purpose. A caller that cannot look
/// must not conclude that what it would have found is absent: on this path
/// that conclusion destroys a receipt for a device that is still there.
pub fn classify_device_observation(
    observation: Result<Vec<String>, HelperError>,
    device: &str,
) -> DeviceObservation {
    match observation {
        Ok(names) if names.iter().any(|name| name == device) => DeviceObservation::Present,
        Ok(_) => DeviceObservation::Absent,
        Err(_) => DeviceObservation::Unreadable,
    }
}

/// Whether two paths name the same file.
///
/// The kernel reports the **canonical** path of a running executable, while
/// the receipt records the path the helper was installed at. Those are two
/// spellings of one file whenever a directory on the way is a symlink, and on
/// macOS `/tmp` is `/private/tmp` on every host. Comparing the strings would
/// report a live, correct helper as a mismatch, and an installation whose
/// helper lives under such a directory could never hold a managed tunnel: the
/// claim would read as stale, the receipt would be dropped, and the tunnel
/// would be recreated into the same verdict. The two are therefore compared
/// as the files they name.
///
/// A path that cannot be resolved names nothing, so it matches nothing.
fn same_file(left: &Path, right: &Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// Whether a recorded helper pid still names the recorded executable.
///
/// A pid is reused by the kernel, so the pid alone is never evidence that the
/// process is ours: signalling a reused pid would hit an unrelated process.
/// Pid zero is rejected explicitly because `kill(0, ...)` signals the whole
/// process group and `process_executable_path(0)` names no process.
pub fn recorded_helper_matches(runtime: &ManagedRuntime) -> bool {
    if runtime.helper_pid == 0 {
        return false;
    }
    let Some(executable) = wg_basic_darwin_sys::process_executable_path(runtime.helper_pid) else {
        return false;
    };
    same_file(&executable, Path::new(&runtime.helper_path))
}

/// Proves that a recorded tunnel still exists and is still ours.
///
/// The proof is joint: the recorded helper pid must still be alive *and* still
/// be running the recorded executable, the recorded executable must still
/// hash to the recorded digest, the UAPI socket must still be an owner-only
/// socket that answers, and the caller must have observed the recorded
/// `utunN` device in the kernel.
pub fn prove_ownership(runtime: &ManagedRuntime, device_present: bool) -> OwnershipOutcome {
    if !device_present {
        return OwnershipOutcome::InterfaceAbsent;
    }
    if !recorded_helper_matches(runtime) {
        return OwnershipOutcome::HelperMismatch;
    }
    if super::darwin::verify_helper_sha256(Path::new(&runtime.helper_path), &runtime.helper_sha256)
        .is_err()
    {
        return OwnershipOutcome::HelperMismatch;
    }
    if owned_uapi_socket(&runtime.uapi_socket).is_err() {
        return OwnershipOutcome::SocketMismatch;
    }
    let mut stream = match std::os::unix::net::UnixStream::connect(&runtime.uapi_socket) {
        Ok(stream) => stream,
        Err(_) => return OwnershipOutcome::SocketMismatch,
    };
    match uapi_round_trip(&mut stream, "get=1\n\n") {
        Ok(response) if response.errno == 0 => OwnershipOutcome::Proven,
        _ => OwnershipOutcome::SocketMismatch,
    }
}

/// Verifies that a UAPI socket path is an owner-only socket of this user.
fn owned_uapi_socket(path: &str) -> Result<PathBuf, OwnershipOutcome> {
    let path = PathBuf::from(path);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(_) => return Err(OwnershipOutcome::SocketMismatch),
    };
    {
        use std::os::unix::fs::FileTypeExt as _;
        if !metadata.file_type().is_socket() {
            return Err(OwnershipOutcome::SocketMismatch);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let euid = nix::unistd::geteuid().as_raw();
        if metadata.uid() != euid {
            return Err(OwnershipOutcome::SocketMismatch);
        }
    }
    Ok(path)
}

/// A managed tunnel the product just created, with the observation it was
/// identified from.
#[derive(Debug)]
pub struct ManagedTunnel {
    /// The supervised helper that owns the device.
    pub helper: SupervisedHelper,
    /// The kernel-assigned device name.
    pub utun: String,
    /// The `utun` inventory observed immediately before the helper was spawned.
    ///
    /// The managed device is absent from this set. That is the product's own
    /// evidence that it created the device rather than adopting one that was
    /// already there, and it is the only observation the decision was made
    /// from. A caller proves "not an adopted foreign device" against *this*
    /// set: macOS recycles `utun` indices, so an inventory snapshotted at
    /// some other moment can name the very same device and prove nothing.
    pub devices_before_spawn: Vec<String>,
}

/// Spawns the pinned helper and returns the supervised child with the
/// kernel-assigned device it created.
///
/// Exactly one new `utunN` must appear: zero or several is a fail-closed
/// conflict, never an adoption by numeric guess. The two are reported
/// differently, because they are different facts: zero means the helper
/// never published a device, while several means the host's device namespace
/// was not quiescent, which the caller may retry.
pub fn spawn_managed_tunnel(helper: &HelperIdentity) -> Result<ManagedTunnel, HelperError> {
    super::darwin::validate_helper_path(&helper.path)?;
    super::darwin::verify_helper_sha256(&helper.path, &helper.sha256)?;
    // The inventory the identification is made from. If it cannot be read,
    // the managed device cannot be identified at all, and saying so is the
    // honest answer.
    let before = observe_utun_interfaces()?;
    let argv = HelperArgv::new(helper.path.clone())?;
    let child = SupervisedHelper::spawn(&argv)?;
    let deadline = std::time::Instant::now() + HELPER_DEVICE_TIMEOUT;
    let name = loop {
        let outcome = match observe_utun_interfaces() {
            Ok(after) => super::darwin::interface_delta(&before, &after),
            Err(error) => Err(error),
        };
        match outcome {
            Ok(name) => break name,
            Err(error) => {
                if std::time::Instant::now() >= deadline {
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    };
    // The helper publishes its UAPI socket a moment after the kernel hands it
    // the device. A tunnel is not usable until that control socket exists, so
    // the spawn does not return before it does: an ownership proof taken in
    // that window would fail closed on a socket that is merely late, and a
    // receipt written in that window would claim a tunnel nobody can configure
    // yet.
    let socket = super::darwin::uapi_socket_path(&name);
    let socket_deadline = std::time::Instant::now() + HELPER_SOCKET_TIMEOUT;
    while !socket.exists() {
        if std::time::Instant::now() >= socket_deadline {
            return Err(HelperError::StartupFailed);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(ManagedTunnel {
        helper: child,
        utun: name,
        devices_before_spawn: before,
    })
}

/// The host's `utun` inventory, or the failure that stopped it being read.
///
/// An unreadable inventory is not an empty one. A caller that must tell
/// "the device is gone" from "I could not look" uses this form; the
/// best-effort [`utun_interface_names`] is for the presence checks that fail
/// closed either way.
pub fn observe_utun_interfaces() -> Result<Vec<String>, HelperError> {
    let interfaces =
        wg_basic_darwin_sys::interfaces().map_err(|_| HelperError::ObservationFailed)?;
    Ok(interfaces
        .into_iter()
        .map(|interface| interface.name)
        .filter(|name| is_utun_name(name))
        .collect())
}

/// Every `utunN` interface currently present in the kernel.
///
/// Best-effort: a host whose interface inventory cannot be read reports no
/// interfaces. Use [`observe_utun_interfaces`] where the *reason* matters —
/// a teardown that concluded "the device is gone" from an unreadable
/// inventory would destroy a receipt for a device that is still there.
pub fn utun_interface_names() -> Vec<String> {
    observe_utun_interfaces().unwrap_or_default()
}

/// The production Darwin WireGuard backend.
///
/// It owns no helper process itself: the reconciliation backend supervises the
/// helper and records the receipt, and this backend configures and observes
/// the device through the UAPI socket that receipt names.
#[derive(Clone)]
pub struct DarwinWireGuardBackend {
    registry: Result<Arc<RuntimeRegistry>, RegistryError>,
}

impl DarwinWireGuardBackend {
    /// Builds the backend over a managed-runtime registry.
    pub fn new(registry: Arc<RuntimeRegistry>) -> Self {
        Self {
            registry: Ok(registry),
        }
    }

    /// Builds a backend that can never act, because the managed-runtime
    /// directory could not be opened safely.
    pub fn unavailable(reason: RegistryError) -> Self {
        Self {
            registry: Err(reason),
        }
    }

    /// The registry this backend reads its ownership claims from.
    pub fn registry(&self) -> Option<&Arc<RuntimeRegistry>> {
        self.registry.as_ref().ok()
    }

    /// The managed-runtime registry netd shares between the protocol dispatch
    /// and the aggregate coordinator.
    ///
    /// One process owns one registry: two registries would disagree about which
    /// `utunN` device belongs to which managed interface.
    pub fn shared_registry() -> Result<Arc<RuntimeRegistry>, RegistryError> {
        static SHARED: std::sync::OnceLock<Result<Arc<RuntimeRegistry>, RegistryError>> =
            std::sync::OnceLock::new();
        SHARED
            .get_or_init(|| {
                RuntimeRegistry::open(&crate::wireguard::production_runtime_root()).map(Arc::new)
            })
            .clone()
    }

    /// Observes the managed device for one logical interface.
    ///
    /// Fails closed when there is no proven managed tunnel: an unrecorded or
    /// unprovable device is never observed as ours.
    pub fn observe_device(
        &self,
        interface: &InterfaceName,
    ) -> Result<ObservedWireGuardDevice, WireGuardValidationError> {
        let registry = self
            .registry
            .as_ref()
            .map_err(|_| WireGuardValidationError::BackendFailure)?;
        let runtime = registry
            .get(interface)
            .ok_or(WireGuardValidationError::InterfaceUnavailable)?;
        prove_recorded_runtime(&runtime).map_err(|(error, _)| error)?;
        read_managed_device(&runtime, interface).map_err(classify_helper_error)
    }

    /// Applies one device patch to the managed device.
    pub fn apply_patch(
        &self,
        interface: &InterfaceName,
        patch: WireGuardDevicePatch,
    ) -> Result<WireGuardApplyReceipt, WireGuardValidationError> {
        crate::operational::emit(
            "netd.device_patch_started",
            crate::operational::Severity::Info,
            "netd",
            "wireguard",
            "started",
            Some(("interface", interface.as_str())),
            None,
            Some("patch"),
        );
        crate::wireguard::validate_device_patch(&patch).inspect_err(|error| {
            report_validation_failure(interface, error);
        })?;
        let registry = self.registry.as_ref().map_err(|_| {
            report_helper_failure(interface, &HelperError::StartupFailed);
            WireGuardValidationError::BackendFailure
        })?;
        let runtime = registry.get(interface).ok_or_else(|| {
            report_helper_failure(interface, &HelperError::NotFound);
            WireGuardValidationError::InterfaceUnavailable
        })?;
        prove_recorded_runtime(&runtime).map_err(|(error, helper_error)| {
            report_helper_failure(interface, &helper_error);
            error
        })?;
        let before = read_managed_device(&runtime, interface).map_err(|error| {
            report_helper_failure(interface, &error);
            classify_helper_error(error)
        })?;
        crate::wireguard::validate_patch_against_observed_device(&patch, &before)
            .inspect_err(|error| report_validation_failure(interface, error))?;
        let command = Zeroizing::new(render_uapi_patch(&patch).map_err(|error| {
            report_helper_failure(interface, &error);
            classify_helper_error(error)
        })?);
        let mut stream =
            std::os::unix::net::UnixStream::connect(&runtime.uapi_socket).map_err(|error| {
                report_helper_failure(interface, &HelperError::UapiTransport);
                let _ = error;
                WireGuardValidationError::InterfaceUnavailable
            })?;
        let response = uapi_round_trip(&mut stream, command.as_str()).map_err(|error| {
            report_helper_failure(interface, &error);
            classify_helper_error(error)
        })?;
        if response.errno != 0 {
            // The helper's own errno is the only thing that says *why* the
            // helper refused: a port that is already bound reads as
            // `EADDRINUSE` and nothing else names the port.
            let errno = response.errno.to_string();
            crate::operational::emit(
                "netd.device_patch_refused",
                crate::operational::Severity::Warn,
                "netd",
                "wireguard",
                "kernel_rejected",
                Some(("errno", errno.as_str())),
                None,
                Some("patch"),
            );
            return Err(WireGuardValidationError::KernelRejected);
        }
        let after = read_managed_device(&runtime, interface).map_err(|error| {
            report_helper_failure(interface, &error);
            classify_helper_error(error)
        })?;
        Ok(WireGuardApplyReceipt {
            interface: interface.clone(),
            disposition: if crate::wireguard::same_observed_configuration(&before, &after) {
                ApplyDisposition::NoChange
            } else {
                ApplyDisposition::Applied
            },
        })
    }
}

/// Re-proves that the recorded tunnel still exists and is still ours before
/// the backend reaches its UAPI socket directly.
///
/// The receipt alone is not authority: a recycled `utunN` or a stale socket
/// must not let a direct patch or observation reach a device that another
/// owner now holds.
fn prove_recorded_runtime(
    runtime: &ManagedRuntime,
) -> Result<(), (WireGuardValidationError, HelperError)> {
    match classify_device_observation(observe_utun_interfaces(), &runtime.utun_name) {
        DeviceObservation::Present => match prove_ownership(runtime, true) {
            OwnershipOutcome::Proven => Ok(()),
            OwnershipOutcome::HelperMismatch => Err((
                WireGuardValidationError::InterfaceUnavailable,
                HelperError::IdentityMismatch,
            )),
            OwnershipOutcome::SocketMismatch => Err((
                WireGuardValidationError::InterfaceUnavailable,
                HelperError::UapiTransport,
            )),
            OwnershipOutcome::InterfaceAbsent => Err((
                WireGuardValidationError::InterfaceUnavailable,
                HelperError::NotFound,
            )),
            OwnershipOutcome::InterfaceUnreadable => Err((
                WireGuardValidationError::BackendFailure,
                HelperError::ObservationFailed,
            )),
        },
        DeviceObservation::Absent => Err((
            WireGuardValidationError::InterfaceUnavailable,
            HelperError::NotFound,
        )),
        DeviceObservation::Unreadable => Err((
            WireGuardValidationError::BackendFailure,
            HelperError::ObservationFailed,
        )),
    }
}

/// Reads and maps the device behind one receipt.
fn read_managed_device(
    runtime: &ManagedRuntime,
    interface: &InterfaceName,
) -> Result<ObservedWireGuardDevice, HelperError> {
    let mut stream = std::os::unix::net::UnixStream::connect(&runtime.uapi_socket)
        .map_err(|_| HelperError::UapiTransport)?;
    let response = uapi_round_trip(&mut stream, "get=1\n\n")?;
    parse_uapi_device(interface, &response)
}

/// Maps a helper failure onto the portable backend failure vocabulary.
fn classify_helper_error(error: HelperError) -> WireGuardValidationError {
    match error {
        HelperError::UapiMalformed => WireGuardValidationError::InvalidBackendInput,
        HelperError::UapiRefused => WireGuardValidationError::KernelRejected,
        HelperError::UapiTransport => WireGuardValidationError::BackendFailure,
        _ => WireGuardValidationError::BackendFailure,
    }
}

/// Reports the helper failure that made a device configuration fail.
///
/// The helper failure is otherwise folded into a category, which leaves an
/// operator with a refusal they cannot act on. The event names the failure.
fn report_helper_failure(interface: &InterfaceName, error: &HelperError) {
    crate::operational::emit(
        "netd.helper_call_failed",
        crate::operational::Severity::Warn,
        "netd",
        "wireguard",
        error.as_str(),
        Some(("interface", interface.as_str())),
        None,
        Some("uapi"),
    );
}

/// Reports a patch that the product itself rejected before it reached the
/// helper.
///
/// The rejection is otherwise folded into a category, which leaves an
/// operator with a refusal they cannot act on. The event names the rejection.
fn report_validation_failure(interface: &InterfaceName, error: &WireGuardValidationError) {
    crate::operational::emit(
        "netd.device_patch_rejected",
        crate::operational::Severity::Warn,
        "netd",
        "wireguard",
        validation_failure_name(error),
        Some(("interface", interface.as_str())),
        None,
        Some("patch"),
    );
}

/// The stable, lowercase name of a patch rejection.
fn validation_failure_name(error: &WireGuardValidationError) -> &'static str {
    match error {
        WireGuardValidationError::EmptyPatch => "empty_patch",
        WireGuardValidationError::InvalidListenPort => "invalid_listen_port",
        WireGuardValidationError::InvalidKeepalive => "invalid_keepalive",
        WireGuardValidationError::EmptyPeerPatch => "empty_peer_patch",
        WireGuardValidationError::TooManyAllowedIps => "too_many_allowed_ips",
        WireGuardValidationError::DuplicateAllowedIp => "duplicate_allowed_ip",
        WireGuardValidationError::ConflictingAllowedIps => "conflicting_allowed_ips",
        WireGuardValidationError::InvalidEndpoint => "invalid_endpoint",
        WireGuardValidationError::PeerAlreadyExists => "peer_already_exists",
        WireGuardValidationError::PeerNotFound => "peer_not_found",
        WireGuardValidationError::InterfaceUnavailable => "interface_unavailable",
        WireGuardValidationError::InvalidKey => "invalid_key",
        WireGuardValidationError::KernelRejected => "kernel_rejected",
        WireGuardValidationError::PermissionDenied => "permission_denied",
        WireGuardValidationError::UnsupportedBackend => "unsupported_backend",
        WireGuardValidationError::InvalidBackendInput => "invalid_backend_input",
        WireGuardValidationError::BackendFailure => "backend_failure",
    }
}

/// Maps one helper `get=1` dump onto the portable observed device.
/// The helper reports the device private key; it is a secret. It is converted
/// to the device public key and dropped immediately. A per-peer preshared key
/// is reduced to a presence flag and the bytes are not stored.
pub fn parse_uapi_device(
    interface: &InterfaceName,
    device: &UapiDevice,
) -> Result<ObservedWireGuardDevice, HelperError> {
    if device.errno != 0 {
        return Err(HelperError::UapiRefused);
    }
    let mut public_key = None;
    let mut listen_port = None;
    let mut peers: Vec<ObservedWireGuardPeer> = Vec::new();
    let mut current: Option<PeerObservation> = None;
    for (key, value) in &device.pairs {
        match key.as_str() {
            "private_key" if public_key.is_none() && current.is_none() => {
                let secret = PrivateKey::new(hex_to_base64(value)?)
                    .map_err(|_| HelperError::UapiMalformed)?;
                public_key =
                    Some(derive_public_key(&secret).map_err(|_| HelperError::UapiMalformed)?);
            }
            "listen_port" => {
                let port: u16 = value.parse().map_err(|_| HelperError::UapiMalformed)?;
                match current.as_mut() {
                    Some(peer) => peer.listen_port = Some(port),
                    None => listen_port = Some(port),
                }
            }
            "public_key" => {
                if let Some(peer) = current.take() {
                    peers.push(peer.build());
                }
                current = Some(PeerObservation {
                    public_key: PublicKey::new(hex_to_base64(value)?)
                        .map_err(|_| HelperError::UapiMalformed)?,
                    allowed_ips: Vec::new(),
                    persistent_keepalive_seconds: None,
                    endpoint: None,
                    listen_port: None,
                    handshake_seconds: 0,
                    handshake_nanos: 0,
                    tx_bytes: None,
                    rx_bytes: None,
                    preshared_key_configured: false,
                });
            }
            "endpoint" => {
                if let Some(peer) = current.as_mut() {
                    peer.endpoint = normalize_endpoint(value);
                }
            }
            "allowed_ip" => {
                if let Some(peer) = current.as_mut() {
                    let network = value.parse().map_err(|_| HelperError::UapiMalformed)?;
                    peer.allowed_ips.push(NetworkPrefix::new(network));
                }
            }
            "persistent_keepalive_interval" => {
                if let Some(peer) = current.as_mut() {
                    let seconds: u16 = value.parse().map_err(|_| HelperError::UapiMalformed)?;
                    peer.persistent_keepalive_seconds = (seconds != 0).then_some(seconds);
                }
            }
            "last_handshake_time_sec" => {
                if let Some(peer) = current.as_mut() {
                    let seconds: u64 = value.parse().map_err(|_| HelperError::UapiMalformed)?;
                    peer.handshake_seconds = seconds;
                }
            }
            "last_handshake_time_nsec" => {
                if let Some(peer) = current.as_mut() {
                    let nanos: u32 = value.parse().map_err(|_| HelperError::UapiMalformed)?;
                    peer.handshake_nanos = nanos;
                }
            }
            "tx_bytes" => {
                if let Some(peer) = current.as_mut() {
                    peer.tx_bytes = value.parse().ok();
                }
            }
            "rx_bytes" => {
                if let Some(peer) = current.as_mut() {
                    peer.rx_bytes = value.parse().ok();
                }
            }
            // The key bytes are a secret and are never stored. Presence of a
            // non-zero key is the only fact the planner can compare.
            "preshared_key" => {
                if let Some(peer) = current.as_mut() {
                    let trimmed = value.trim();
                    peer.preshared_key_configured = trimmed.len() == 64
                        && trimmed
                            .chars()
                            .all(|character| character.is_ascii_hexdigit())
                        && trimmed.chars().any(|character| character != '0');
                }
            }
            _ => {}
        }
    }
    if let Some(peer) = current.take() {
        peers.push(peer.build());
    }
    let device = ObservedWireGuardDevice {
        interface: interface.clone(),
        public_key,
        listen_port,
        peers,
    };
    super::validate_observed_bounds(&device).map_err(|_| HelperError::UapiMalformed)?;
    Ok(device)
}

/// One peer's observation while the dump is being parsed.
#[derive(Debug)]
struct PeerObservation {
    public_key: PublicKey,
    allowed_ips: Vec<NetworkPrefix>,
    persistent_keepalive_seconds: Option<u16>,
    endpoint: Option<SocketAddr>,
    listen_port: Option<u16>,
    handshake_seconds: u64,
    handshake_nanos: u32,
    tx_bytes: Option<u64>,
    rx_bytes: Option<u64>,
    preshared_key_configured: bool,
}

impl PeerObservation {
    fn build(self) -> ObservedWireGuardPeer {
        let latest_handshake = (self.handshake_seconds != 0)
            .then(|| Duration::new(self.handshake_seconds, self.handshake_nanos));
        ObservedWireGuardPeer {
            public_key: self.public_key,
            allowed_ips: self.allowed_ips,
            persistent_keepalive_seconds: self.persistent_keepalive_seconds,
            endpoint: self.endpoint,
            latest_handshake,
            rx_bytes: self.rx_bytes,
            tx_bytes: self.tx_bytes,
            preshared_key_configured: self.preshared_key_configured,
        }
    }
}

/// Normalizes a reported endpoint: an unspecified address means "no endpoint".
fn normalize_endpoint(value: &str) -> Option<SocketAddr> {
    let endpoint: SocketAddr = value.parse().ok()?;
    let unspecified = match endpoint.ip() {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_unspecified(),
    };
    if unspecified && endpoint.port() == 0 {
        None
    } else {
        Some(endpoint)
    }
}

/// Decodes the helper's lowercase hex key form into the portable base64 form.
pub fn hex_to_base64(hex: &str) -> Result<String, HelperError> {
    if hex.is_empty() || hex.len() % 2 != 0 {
        return Err(HelperError::UapiMalformed);
    }
    let raw = hex.as_bytes();
    let mut bytes = Zeroizing::new(Vec::with_capacity(raw.len() / 2));
    for pair in raw.chunks(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or(HelperError::UapiMalformed)?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or(HelperError::UapiMalformed)?;
        bytes.push(((high << 4) | low) as u8);
    }
    Ok(STANDARD.encode(&bytes[..]))
}

/// Renders one portable device patch as a UAPI `set` command.
///
/// The wire form is the helper's own: `set=1`, then the device fields, then at
/// most one peer section. Every value is typed and rendered here; no raw
/// caller text reaches the socket.
/// Writes one formatted line into a string without allocating an
/// intermediate secret-bearing `format!` string.
fn append_fmt(out: &mut String, args: std::fmt::Arguments<'_>) {
    use std::fmt::Write as _;

    out.write_fmt(args)
        .expect("writing to a String cannot fail");
}

pub fn render_uapi_patch(patch: &WireGuardDevicePatch) -> Result<String, HelperError> {
    let mut out = Zeroizing::new(String::from("set=1\n"));
    match &patch.private_key {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => {
            append_fmt(&mut out, format_args!("private_key={}\n", "0".repeat(64)))
        }
        FieldUpdate::Set(key) => {
            let hex = Zeroizing::new(base64_key_to_hex(key.expose_secret())?);
            append_fmt(&mut out, format_args!("private_key={}\n", hex.as_str()));
        }
    }
    match patch.listen_port {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => out.push_str("listen_port=0\n"),
        FieldUpdate::Set(port) => append_fmt(&mut out, format_args!("listen_port={port}\n")),
    }
    if let Some(peer) = &patch.peer {
        render_peer_mutation(&mut out, peer)?;
    }
    out.push('\n');
    if out.len() > super::darwin::MAX_UAPI_REQUEST {
        return Err(HelperError::UapiMalformed);
    }
    Ok(std::mem::take(&mut *out))
}

/// Renders one peer mutation into a UAPI peer section.
fn render_peer_mutation(out: &mut String, mutation: &PeerMutation) -> Result<(), HelperError> {
    match mutation {
        PeerMutation::Add(peer) => {
            append_fmt(
                out,
                format_args!(
                    "public_key={}\n",
                    base64_key_to_hex(peer.public_key.expose())?
                ),
            );
            if let Some(preshared) = &peer.preshared_key {
                let hex = Zeroizing::new(base64_key_to_hex(preshared.expose_secret())?);
                append_fmt(out, format_args!("preshared_key={}\n", hex.as_str()));
            }
            render_allowed_ips(out, &peer.allowed_ips);
            if let Some(keepalive) = peer.persistent_keepalive_seconds {
                append_fmt(
                    out,
                    format_args!("persistent_keepalive_interval={keepalive}\n"),
                );
            }
            if let Some(endpoint) = peer.endpoint {
                append_fmt(out, format_args!("endpoint={endpoint}\n"));
            }
        }
        PeerMutation::Update(peer) => {
            render_peer_update(out, peer)?;
        }
        PeerMutation::Remove { public_key } => {
            append_fmt(
                out,
                format_args!("public_key={}\n", base64_key_to_hex(public_key.expose())?),
            );
            out.push_str("remove=true\n");
        }
    }
    Ok(())
}

/// Renders one partial peer update into a UAPI peer section.
fn render_peer_update(out: &mut String, peer: &WireGuardPeerPatch) -> Result<(), HelperError> {
    append_fmt(
        out,
        format_args!(
            "public_key={}\n",
            base64_key_to_hex(peer.public_key.expose())?
        ),
    );
    out.push_str("update_only=true\n");
    match &peer.preshared_key {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => append_fmt(out, format_args!("preshared_key={}\n", "0".repeat(64))),
        FieldUpdate::Set(key) => {
            let hex = Zeroizing::new(base64_key_to_hex(key.expose_secret())?);
            append_fmt(out, format_args!("preshared_key={}\n", hex.as_str()));
        }
    }
    match &peer.allowed_ips {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => out.push_str("replace_allowed_ips=true\n"),
        FieldUpdate::Set(prefixes) => render_allowed_ips(out, prefixes),
    }
    match peer.persistent_keepalive_seconds {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => out.push_str("persistent_keepalive_interval=0\n"),
        FieldUpdate::Set(seconds) => {
            append_fmt(
                out,
                format_args!("persistent_keepalive_interval={seconds}\n"),
            );
        }
    }
    match peer.endpoint {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => out.push_str("endpoint=0.0.0.0:0\n"),
        FieldUpdate::Set(endpoint) => append_fmt(out, format_args!("endpoint={endpoint}\n")),
    }
    Ok(())
}

/// Renders the allowed-IP section of a peer, replacing the peer's set.
fn render_allowed_ips(out: &mut String, prefixes: &[crate::domain::NetworkPrefix]) {
    out.push_str("replace_allowed_ips=true\n");
    for prefix in prefixes {
        append_fmt(out, format_args!("allowed_ip={}\n", prefix.network()));
    }
}

/// Whether the desired peer set is already satisfied by the observation.
pub fn peer_matches(observed: &ObservedWireGuardPeer, desired: &DesiredWireGuardPeer) -> bool {
    observed.public_key == desired.public_key
        && observed.allowed_ips == desired.allowed_ips
        && observed.persistent_keepalive_seconds == desired.persistent_keepalive_seconds
        && observed.endpoint == desired.endpoint
}

/// Reads one UAPI `get` response into a typed device dump.
pub fn read_uapi_get(response: &str) -> Result<UapiDevice, HelperError> {
    parse_uapi_get(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface() -> InterfaceName {
        InterfaceName::new("wg-test").unwrap()
    }

    fn dump(pairs: &[(&str, &str)]) -> UapiDevice {
        UapiDevice {
            errno: 0,
            pairs: pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn a_helper_under_a_symlinked_directory_is_still_the_pinned_executable() {
        // The kernel reports the canonical path of a running executable, and
        // the receipt records the path the helper was installed at. On macOS
        // `/tmp` is `/private/tmp` on every host, so a helper installed there
        // would be reported as a mismatch: the claim would read as stale, the
        // receipt would be dropped, and the tunnel would be recreated into
        // the same verdict. The two are compared as the files they name.
        let dir = std::env::temp_dir().join(format!("wg-same-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let real = dir.join("helper");
        std::fs::write(&real, b"helper").expect("helper file");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(
            same_file(&link, &real),
            "a symlinked path names the same file"
        );
        assert!(
            !same_file(&link, &dir.join("other")),
            "a different file is not the same file"
        );
        assert!(
            !same_file(&link, &dir.join("missing")),
            "an unresolvable path names nothing"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_receipt_without_a_helper_pid_never_matches() {
        let runtime = receipt_runtime(InstallationId::new(), InterfaceId::new(), "wg-zero");
        assert_eq!(runtime.helper_pid, 0);
        assert!(
            !recorded_helper_matches(&runtime),
            "pid zero names no process and would signal the process group"
        );
    }

    #[test]
    fn an_unreadable_inventory_is_not_an_absent_device() {
        // The observation failed. It did not come back empty, and the two
        // must never be the same value: a teardown that concluded "the
        // device is gone" from an unreadable inventory would drop a receipt
        // for a device that is still there.
        let unreadable = Err(HelperError::ObservationFailed);
        assert_eq!(
            classify_device_observation(unreadable.clone(), "utun4"),
            DeviceObservation::Unreadable
        );
        assert_eq!(
            classify_device_observation(Ok(vec!["utun4".to_owned()]), "utun4"),
            DeviceObservation::Present
        );
        assert_eq!(
            classify_device_observation(Ok(vec!["utun0".to_owned()]), "utun4"),
            DeviceObservation::Absent
        );
        // And the two absent-ish outcomes are not the same claim.
        assert_ne!(
            DeviceObservation::Unreadable,
            DeviceObservation::Absent,
            "an unreadable inventory proves nothing about the device"
        );
    }

    #[test]
    fn a_device_dump_maps_onto_the_portable_observation() {
        let device = parse_uapi_device(
            &interface(),
            &dump(&[
                (
                    "private_key",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                ),
                ("listen_port", "51820"),
                (
                    "public_key",
                    "1111111111111111111111111111111111111111111111111111111111111111",
                ),
                (
                    "preshared_key",
                    "2222222222222222222222222222222222222222222222222222222222222222",
                ),
                ("protocol_version", "1"),
                ("endpoint", "192.0.2.10:51821"),
                ("last_handshake_time_sec", "12"),
                ("last_handshake_time_nsec", "500"),
                ("tx_bytes", "100"),
                ("rx_bytes", "200"),
                ("persistent_keepalive_interval", "25"),
                ("allowed_ip", "10.0.0.2/32"),
            ]),
        )
        .unwrap();
        assert_eq!(device.listen_port, Some(51820));
        assert_eq!(device.peers.len(), 1);
        let peer = &device.peers[0];
        assert_eq!(peer.allowed_ips.len(), 1);
        assert_eq!(peer.persistent_keepalive_seconds, Some(25));
        assert_eq!(peer.endpoint, Some("192.0.2.10:51821".parse().unwrap()));
        assert_eq!(peer.latest_handshake, Some(Duration::new(12, 500)));
        assert_eq!(peer.tx_bytes, Some(100));
        assert_eq!(peer.rx_bytes, Some(200));
    }

    #[test]
    fn a_zero_endpoint_is_reported_as_no_endpoint() {
        let device = parse_uapi_device(
            &interface(),
            &dump(&[
                (
                    "public_key",
                    "1111111111111111111111111111111111111111111111111111111111111111",
                ),
                ("endpoint", "0.0.0.0:0"),
            ]),
        )
        .unwrap();
        assert_eq!(device.peers[0].endpoint, None);
    }

    #[test]
    fn a_refused_dump_is_not_an_observation() {
        let refused = UapiDevice {
            errno: 1,
            pairs: Vec::new(),
        };
        assert!(parse_uapi_device(&interface(), &refused).is_err());
    }

    #[test]
    fn a_peer_update_renders_only_the_changed_fields() {
        let patch = WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Update(WireGuardPeerPatch {
                public_key: PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into())
                    .unwrap(),
                preshared_key: FieldUpdate::Keep,
                allowed_ips: FieldUpdate::Set(vec!["10.0.0.0/24".parse().unwrap()]),
                persistent_keepalive_seconds: FieldUpdate::Keep,
                endpoint: FieldUpdate::Keep,
            })),
        };
        let rendered = render_uapi_patch(&patch).unwrap();
        assert!(rendered.starts_with("set=1\n"));
        assert!(rendered.contains("update_only=true\n"));
        assert!(rendered.contains("replace_allowed_ips=true\n"));
        assert!(rendered.contains("allowed_ip=10.0.0.0/24\n"));
        assert!(!rendered.contains("endpoint="));
        assert!(!rendered.contains("persistent_keepalive_interval="));
        assert!(rendered.ends_with("\n\n"));
    }

    #[test]
    fn preshared_key_set_and_clear_are_rendered_and_only_presence_is_parsed() {
        let public_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let key =
            crate::domain::PresharedKey::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into())
                .unwrap();
        let set = render_uapi_patch(&WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Update(WireGuardPeerPatch {
                public_key: public_key.clone(),
                preshared_key: FieldUpdate::Set(key),
                allowed_ips: FieldUpdate::Keep,
                persistent_keepalive_seconds: FieldUpdate::Keep,
                endpoint: FieldUpdate::Keep,
            })),
        })
        .unwrap();
        // The fixture's public key is all zeros, so the clear marker is
        // matched on its own line instead of across the whole document.
        assert!(set.contains(&format!("preshared_key={}\n", "01".repeat(32))));
        assert!(!set.contains(&format!("preshared_key={}\n", "0".repeat(64))));
        let clear = render_uapi_patch(&WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Update(WireGuardPeerPatch {
                public_key,
                preshared_key: FieldUpdate::Clear,
                allowed_ips: FieldUpdate::Keep,
                persistent_keepalive_seconds: FieldUpdate::Keep,
                endpoint: FieldUpdate::Keep,
            })),
        })
        .unwrap();
        assert!(clear.contains(&format!("preshared_key={}\n", "0".repeat(64))));
        let present = parse_uapi_device(
            &interface(),
            &dump(&[
                ("public_key", &"ab".repeat(32)),
                ("preshared_key", &"01".repeat(32)),
            ]),
        )
        .unwrap();
        assert!(present.peers[0].preshared_key_configured);
        assert!(!format!("{present:?}").contains(&"01".repeat(8)));
        let absent = parse_uapi_device(
            &interface(),
            &dump(&[
                ("public_key", &"ab".repeat(32)),
                ("preshared_key", &"00".repeat(32)),
            ]),
        )
        .unwrap();
        assert!(!absent.peers[0].preshared_key_configured);
    }

    #[test]
    fn hex_keys_decode_into_the_portable_base64_form() {
        let encoded = hex_to_base64("00ff10").unwrap();
        assert_eq!(encoded, "AP8Q");
        assert!(hex_to_base64("0g").is_err());
        assert!(hex_to_base64("").is_err());
    }

    fn receipt_runtime(
        installation_id: InstallationId,
        interface_id: InterfaceId,
        interface: &str,
    ) -> ManagedRuntime {
        ManagedRuntime {
            installation_id,
            interface_id,
            interface: interface.to_owned(),
            utun_name: "utun7".to_owned(),
            helper_pid: 0,
            helper_path: "/nonexistent/helper".to_owned(),
            helper_sha256: "0".repeat(64),
            uapi_socket: "/nonexistent/utun7.sock".to_owned(),
            created_unix_ms: 0,
        }
    }

    fn protected_registry_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "wg-registry-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("the registry root");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("an owner-only registry root");
        root
    }

    #[test]
    fn creating_a_missing_runtime_directory_applies_owner_only_traversal() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = protected_registry_root("missing-dir");
        let target = root.join("runtime");
        let registry = RuntimeRegistry::open(&target).expect("create the runtime directory");
        assert_eq!(registry.root(), target);
        let mode = std::fs::symlink_metadata(&target)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_receipts_are_rejected_and_insert_does_not_overwrite_another_owner() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = protected_registry_root("duplicate-load");
        let installation = InstallationId::new();
        let first = receipt_runtime(installation, InterfaceId::new(), "wg-dup");
        let second = receipt_runtime(installation, InterfaceId::new(), "wg-dup");
        for runtime in [&first, &second] {
            let path = root.join(receipt_name(
                &runtime.installation_id,
                &runtime.interface_id,
            ));
            std::fs::write(&path, serde_json::to_vec(runtime).unwrap()).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            RuntimeRegistry::open(&root),
            Err(RegistryError::ReceiptRejected)
        ));
        let _ = std::fs::remove_dir_all(&root);

        let root = protected_registry_root("duplicate-insert");
        let registry = RuntimeRegistry::open(&root).expect("open the registry");
        registry
            .insert(first.clone())
            .expect("insert the first owner");
        let conflicting_interface =
            receipt_runtime(first.installation_id, InterfaceId::new(), "wg-dup");
        assert!(matches!(
            registry.insert(conflicting_interface),
            Err(RegistryError::ReceiptRejected)
        ));
        let conflicting_tag =
            receipt_runtime(first.installation_id, first.interface_id, "wg-other");
        assert!(matches!(
            registry.insert(conflicting_tag),
            Err(RegistryError::ReceiptRejected)
        ));
        let mut replacement = first.clone();
        replacement.utun_name = "utun8".to_owned();
        registry
            .insert(replacement.clone())
            .expect("the identical owner replaces its own receipt");
        let entries = registry.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], replacement);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn invalid_receipt_interface_and_tunnel_names_are_rejected() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = protected_registry_root("invalid-receipt");
        let registry = RuntimeRegistry::open(&root).expect("open the registry");
        let installation = InstallationId::new();

        let mut bad_interface = receipt_runtime(installation, InterfaceId::new(), "bad/name");
        assert!(matches!(
            registry.insert(bad_interface.clone()),
            Err(RegistryError::ReceiptRejected)
        ));
        bad_interface.interface = "..".to_owned();
        assert!(matches!(
            registry.insert(bad_interface),
            Err(RegistryError::ReceiptRejected)
        ));

        for bad_utun in ["utun", "eth0", "utun123456789012"] {
            let mut runtime = receipt_runtime(installation, InterfaceId::new(), "wg-ok");
            runtime.utun_name = bad_utun.to_owned();
            assert!(
                matches!(
                    registry.insert(runtime),
                    Err(RegistryError::ReceiptRejected)
                ),
                "{bad_utun} must be rejected"
            );
        }
        assert!(registry.entries().is_empty());

        // A receipt persisted by an older build is validated on open too.
        let persisted = receipt_runtime(installation, InterfaceId::new(), "wg-old");
        let path = root.join(receipt_name(
            &persisted.installation_id,
            &persisted.interface_id,
        ));
        std::fs::write(&path, serde_json::to_vec(&persisted).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let opened = RuntimeRegistry::open(&root).expect("a valid receipt opens");
        assert_eq!(opened.entries().len(), 1);

        let mut invalid = persisted;
        invalid.utun_name = "utun".to_owned();
        std::fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(matches!(
            RuntimeRegistry::open(&root),
            Err(RegistryError::ReceiptRejected)
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}
