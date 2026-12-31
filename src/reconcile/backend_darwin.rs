//! The Darwin network backend for the portable reconciliation service.
//!
//! Linux mutates the host through RTNETLINK. Darwin mutates it through the
//! audited kernel boundary in [`wg_basic_darwin_sys`]: `getifaddrs` and the
//! routing-table dump to observe, and `ioctl`/`AF_ROUTE` messages to change
//! addresses, routes, and link state.
//!
//! Two Darwin facts shape this backend:
//!
//! 1. **There is no kernel interface alias.** The durable owner tag lives in a
//!    protected receipt (see [`crate::wireguard::darwin_backend`]). The
//!    observation reports that tag as the link's ownership alias *only* after
//!    the receipt has been re-proven against the live host. An unproven or
//!    foreign device is reported as unproven, never adopted.
//! 2. **The device name is ephemeral.** The kernel assigns `utunN`; netd
//!    records which number it owns and re-proves it. Nothing is ever selected
//!    by numeric guess.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::domain::{InterfaceName, LinkLifecycle, OwnerTag};
use crate::reconcile::model::{
    ApplyReceipt, DesiredManagedInterface, ObservedLinkKind, ObservedManagedInterface,
    ObservedRoute, ReconcileError,
};
use crate::reconcile::planner::Mutation;
use crate::wireguard::darwin_backend::{
    classify_device_observation, observe_utun_interfaces, prove_ownership, recorded_helper_matches,
    spawn_managed_tunnel, DeviceObservation, HelperIdentity, ManagedRuntime, OwnerClaim,
    OwnershipOutcome, RegistryError, RuntimeRegistry, SupervisedHelper,
};
use crate::wireguard::WireGuardBackend;

use super::apply::apply_with_backend_and_cache;
use super::psk_cache::PresharedKeyApplyCache;
use super::ReconcileBackend;

/// The maximum number of observed addresses on one managed interface.
const MAX_OBSERVED_ADDRESSES: usize = 64;

/// The maximum number of observed routes on one managed interface.
const MAX_OBSERVED_ROUTES: usize = 256;

/// The maximum number of supported routes on other interfaces observed for
/// conflict detection.
const MAX_OBSERVED_FOREIGN_ROUTES: usize = 65_536;

/// How long the backend waits for a deleted helper's device to disappear.
const DEVICE_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a signalled helper is given to exit before it is killed.
const HELPER_STOP_GRACE: Duration = Duration::from_millis(500);

/// How often the recorded helper is re-checked during the grace period.
const HELPER_STOP_POLL: Duration = Duration::from_millis(25);

/// How often the helper monitor checks whether a supervised helper is alive.
const HELPER_MONITOR_INTERVAL: Duration = Duration::from_secs(1);

/// How many times a recovery re-apply is attempted before it is given up on.
///
/// The first attempt can lose a race with the kernel releasing the dead
/// helper's device, so the recovery is not a single shot.
const HELPER_RECOVERY_ATTEMPTS: usize = 3;

/// Darwin route flags that are not managed unicast routes.
const RTF_REJECT: u32 = 0x8;
const RTF_BLACKHOLE: u32 = 0x1000;
const RTF_LOCAL: u32 = 0x200_000;
const RTF_BROADCAST: u32 = 0x400_000;
const RTF_MULTICAST: u32 = 0x800_000;

/// The state a Darwin backend shares with its helper monitor.
///
/// The monitor thread owns a copy of the backend, so the supervised helpers,
/// the retained desired state, and the apply lock are shared rather than
/// copied.
struct Supervision {
    /// The supervised helper children, keyed by the logical interface.
    helpers: Mutex<HashMap<String, SupervisedHelper>>,
    /// The last desired interface successfully applied, keyed by the logical
    /// interface. A recovery re-applies exactly this and nothing else.
    retained: Mutex<HashMap<String, DesiredManagedInterface>>,
    /// Serializes whole apply sequences, including a recovery re-apply.
    apply_lock: Mutex<()>,
    /// Unobservable kernel writes already applied (preshared keys and the
    /// AmneziaWG profile), shared with the monitor so a recovery does not
    /// repeat writes that already succeeded.
    psk_cache: PresharedKeyApplyCache,
    /// Whether the helper monitor has been started.
    monitor_started: AtomicBool,
}

/// The Darwin network backend.
///
/// It owns the supervised helper processes and the managed-runtime registry,
/// and it is the only place that turns a portable mutation into a Darwin
/// kernel operation.
pub struct DarwinNetworkBackend {
    registry: Result<Arc<RuntimeRegistry>, RegistryError>,
    helper: Result<HelperIdentity, RegistryError>,
    supervision: Arc<Supervision>,
    wireguard: WireGuardBackend,
    /// The flag that tells the helper monitor to stop.
    stopping: Arc<AtomicBool>,
}

impl Drop for DarwinNetworkBackend {
    /// Stops the helper monitor when the last backend copy is gone.
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
    }
}

impl DarwinNetworkBackend {
    /// Builds the backend over a managed-runtime registry and a pinned helper.
    pub fn new(
        registry: Result<Arc<RuntimeRegistry>, RegistryError>,
        helper: Result<HelperIdentity, RegistryError>,
    ) -> Self {
        let wireguard = match registry.as_ref() {
            Ok(registry) => WireGuardBackend::with_registry(Arc::clone(registry)),
            Err(reason) => WireGuardBackend::unavailable(*reason),
        };
        Self {
            registry,
            helper,
            supervision: Arc::new(Supervision {
                helpers: Mutex::new(HashMap::new()),
                retained: Mutex::new(HashMap::new()),
                apply_lock: Mutex::new(()),
                psk_cache: PresharedKeyApplyCache::default(),
                monitor_started: AtomicBool::new(false),
            }),
            wireguard,
            stopping: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Builds the backend over the production installation and registry.
    pub fn production() -> Self {
        let registry = crate::wireguard::darwin_backend::DarwinWireGuardBackend::shared_registry();
        let helper = installed_helper_identity();
        Self::new(registry, helper)
    }

    /// The WireGuard backend this network backend configures devices through.
    pub fn wireguard(&self) -> &WireGuardBackend {
        &self.wireguard
    }

    /// The cache of unobservable kernel writes shared with the helper monitor.
    pub(crate) fn psk_cache(&self) -> &PresharedKeyApplyCache {
        &self.supervision.psk_cache
    }

    /// Applies one desired interface and remembers it for a helper recovery.
    ///
    /// The whole sequence is serialized against a recovery re-apply, so the
    /// two can never interleave their mutations.
    pub fn apply_desired(
        &self,
        desired: &DesiredManagedInterface,
    ) -> Result<ApplyReceipt, ReconcileError> {
        let _guard = self
            .supervision
            .apply_lock
            .lock()
            .map_err(|_| ReconcileError::BackendFailure)?;
        let receipt =
            apply_with_backend_and_cache(desired, self, Some(&self.supervision.psk_cache))?;
        self.remember(desired);
        Ok(receipt)
    }

    /// Remembers the desired state a recovery would restore.
    ///
    /// A present interface is retained so a helper that dies can be replaced.
    /// An absent interface drops the retained state: the operator asked for
    /// the tunnel to go away, and a recovery must not bring it back.
    fn remember(&self, desired: &DesiredManagedInterface) {
        let Ok(mut retained) = self.supervision.retained.lock() else {
            return;
        };
        match desired.lifecycle {
            LinkLifecycle::Present => {
                retained.insert(desired.interface.as_str().to_owned(), desired.clone());
            }
            LinkLifecycle::Absent => {
                retained.remove(desired.interface.as_str());
            }
        }
    }

    /// The desired state retained for one logical interface.
    fn retained_desired(&self, interface: &str) -> Option<DesiredManagedInterface> {
        self.supervision
            .retained
            .lock()
            .ok()
            .and_then(|retained| retained.get(interface).cloned())
    }

    /// Stops supervising the helper of one logical interface.
    ///
    /// Dropping the child kills it when it is still running.
    fn stop_supervised(&self, interface: &str) -> Result<bool, ReconcileError> {
        let mut helpers = self
            .supervision
            .helpers
            .lock()
            .map_err(|_| ReconcileError::BackendFailure)?;
        Ok(helpers.remove(interface).is_some())
    }

    /// Starts the helper monitor, once.
    ///
    /// The monitor is the only automatic recovery this backend performs: it
    /// watches the helpers it owns and recreates a tunnel whose helper died.
    fn ensure_monitor(&self) {
        // The flag is shared, so the monitor's own copy of the backend never
        // starts a second monitor when a recovery re-applies the tunnel.
        if self
            .supervision
            .monitor_started
            .swap(true, Ordering::AcqRel)
        {
            return;
        }
        let backend = self.for_monitor();
        let stopping = Arc::clone(&self.stopping);
        let started = std::thread::Builder::new()
            .name("wg-basic-helper-monitor".to_owned())
            .spawn(move || monitor_loop(backend, stopping));
        if started.is_err() {
            self.supervision
                .monitor_started
                .store(false, Ordering::Release);
        }
    }

    /// Builds the copy of this backend that the helper monitor drives.
    ///
    /// The copy shares the registry, the supervised helpers, the retained
    /// desired state, and the apply lock. It is not a public clone: an
    /// unrelated caller dropping a copy must not stop the monitor.
    fn for_monitor(&self) -> Self {
        Self {
            registry: self.registry.clone(),
            helper: self.helper.clone(),
            supervision: Arc::clone(&self.supervision),
            wireguard: self.wireguard.clone(),
            stopping: Arc::clone(&self.stopping),
        }
    }

    /// Recreates the managed tunnels whose helper is gone.
    ///
    /// A helper that exits on its own leaves the managed tunnel gone: the
    /// kernel releases its device, and the receipt that named it becomes a
    /// claim about nothing. The recovery re-applies the retained desired
    /// state, which recreates the tunnel and its configuration.
    fn recover_dead_helpers(&self) {
        let dead: Vec<String> = {
            let Ok(mut helpers) = self.supervision.helpers.lock() else {
                return;
            };
            let mut dead = Vec::new();
            for (name, helper) in helpers.iter_mut() {
                if !helper.is_alive() {
                    dead.push(name.clone());
                }
            }
            dead
        };
        for interface in dead {
            self.recover_helper(&interface);
        }
    }

    /// Recreates one managed tunnel whose helper died.
    fn recover_helper(&self, interface: &str) {
        let Some(desired) = self.retained_desired(interface) else {
            // Nothing was retained for this interface, so there is no desired
            // state to restore: the helper is simply forgotten.
            let _ = self.stop_supervised(interface);
            return;
        };
        crate::operational::emit(
            "netd.helper_recovery_started",
            crate::operational::Severity::Warn,
            "netd",
            "helper_recovery",
            "started",
            Some(("interface", interface)),
            None,
            Some("helper"),
        );
        // The helper is gone, so it is no longer supervised. The stale claim
        // is dropped by the create path, which re-proves it before refusing.
        let _ = self.stop_supervised(interface);
        for attempt in 1..=HELPER_RECOVERY_ATTEMPTS {
            match self.apply_desired(&desired) {
                // The receipt carries the outcome, not just the absence of an
                // error: an apply that stopped at a failed mutation or failed
                // its verification is not a recovery.
                Ok(receipt) if receipt.status.converged() => {
                    crate::operational::emit(
                        "netd.helper_recovery_completed",
                        crate::operational::Severity::Warn,
                        "netd",
                        "helper_recovery",
                        "recovered",
                        Some(("interface", interface)),
                        None,
                        Some("helper"),
                    );
                    return;
                }
                Ok(receipt) => {
                    if attempt == HELPER_RECOVERY_ATTEMPTS {
                        crate::operational::emit(
                            "netd.helper_recovery_failed",
                            crate::operational::Severity::Error,
                            "netd",
                            "helper_recovery",
                            "failed",
                            Some(("interface", interface)),
                            None,
                            Some("helper"),
                        );
                        let _ = receipt;
                        return;
                    }
                    std::thread::sleep(HELPER_MONITOR_INTERVAL);
                }
                Err(error) => {
                    if attempt == HELPER_RECOVERY_ATTEMPTS {
                        crate::operational::emit(
                            "netd.helper_recovery_failed",
                            crate::operational::Severity::Error,
                            "netd",
                            "helper_recovery",
                            "failed",
                            Some(("interface", interface)),
                            None,
                            Some("helper"),
                        );
                        let _ = error;
                        return;
                    }
                    std::thread::sleep(HELPER_MONITOR_INTERVAL);
                }
            }
        }
    }

    /// The registry this backend records ownership claims in.
    fn registry(&self) -> Result<&Arc<RuntimeRegistry>, ReconcileError> {
        self.registry
            .as_ref()
            .map_err(|_| ReconcileError::BackendFailure)
    }

    /// The pinned helper identity this backend is allowed to execute.
    fn helper(&self) -> Result<&HelperIdentity, ReconcileError> {
        self.helper
            .as_ref()
            .map_err(|_| ReconcileError::BackendFailure)
    }

    /// Observes one managed interface.
    ///
    /// A managed interface exists only when the registry records it *and* the
    /// live host still proves it. An unproven record is reported as absent so
    /// the planner recreates the tunnel, never as a foreign device to destroy.
    fn observe_managed(
        &self,
        interface: &InterfaceName,
        owner_tag: &OwnerTag,
    ) -> Result<ObservedManagedInterface, ReconcileError> {
        let registry = self.registry()?;
        let Some(runtime) = registry.get(interface) else {
            return observe_absent(interface);
        };
        let interfaces =
            wg_basic_darwin_sys::interfaces().map_err(|_| ReconcileError::BackendFailure)?;
        let device = interfaces
            .iter()
            .find(|candidate| candidate.name == runtime.utun_name);
        let Some(device) = device else {
            return observe_absent(interface);
        };
        if !prove_ownership(&runtime, true).is_proven() {
            return observe_absent(interface);
        }
        // The recorded receipt must belong to the requested owner tag. A
        // foreign receipt is reported as a foreign alias so the planner
        // refuses to mutate it.
        let recorded_tag = runtime.owner_tag();
        let alias = recorded_tag.as_str();

        let routes = wg_basic_darwin_sys::routes().map_err(|_| ReconcileError::BackendFailure)?;
        let (observed_routes, unsupported_route_count) =
            classify_routes(&routes, Some(device.index), &device.addresses)?;
        // The duplicate check is against the *requested* owner tag: it is the
        // tag the planner is asking about, and another receipt claiming it
        // means two devices would carry the same durable proof.
        let duplicate_owner_tag = registry
            .entries()
            .iter()
            .filter(|entry| entry.owner_tag() == *owner_tag)
            .count()
            > 1;

        let wireguard = Some(
            self.wireguard
                .observe_device(interface, crate::domain::DataplaneProtocol::WireGuard)
                .map_err(ReconcileError::WireGuard)?,
        );

        Ok(ObservedManagedInterface {
            interface: interface.clone(),
            ifindex: Some(device.index),
            link_kind: Some(ObservedLinkKind::WireGuard),
            admin_up: Some(device.is_up()),
            link_mtu: None,
            addresses: device.addresses.clone(),
            routes: observed_routes,
            unsupported_route_count,
            // The recorded receipt's tag is reported verbatim: a foreign tag
            // stays foreign so the planner classifies it as a conflict instead
            // of silently adopting it.
            interface_alias: Some(alias),
            duplicate_owner_tag,
            wireguard,
        })
    }

    /// Applies one planned mutation.
    fn apply_mutation(
        &self,
        interface: &InterfaceName,
        mutation: Mutation,
    ) -> Result<(), ReconcileError> {
        match mutation {
            Mutation::CreateWireGuardLink { owner_tag } => {
                self.create_managed_tunnel(interface, &owner_tag)
            }
            Mutation::ConfigureWireGuard(patch) => self
                .wireguard
                .apply_patch(
                    interface,
                    crate::domain::DataplaneProtocol::WireGuard,
                    patch,
                )
                .map(|_| ())
                .map_err(ReconcileError::WireGuard),
            Mutation::AddAddress(address) => {
                let utun = self.managed_device(interface)?;
                wg_basic_darwin_sys::add_address(&utun, address)
                    .map_err(|_| ReconcileError::BackendFailure)
            }
            Mutation::RemoveAddress(address) => {
                let utun = self.managed_device(interface)?;
                wg_basic_darwin_sys::remove_address(&utun, address)
                    .map_err(|_| ReconcileError::BackendFailure)
            }
            Mutation::AddRoute(route) => {
                let utun = self.managed_device(interface)?;
                wg_basic_darwin_sys::add_route(route.destination.network(), route.gateway, &utun)
                    .map_err(|_| ReconcileError::BackendFailure)
            }
            Mutation::RemoveRoute(route) => {
                let utun = self.managed_device(interface)?;
                wg_basic_darwin_sys::remove_route(route.destination.network(), route.gateway, &utun)
                    .map_err(|_| ReconcileError::BackendFailure)
            }
            Mutation::SetLinkUp(up) => {
                let utun = self.managed_device(interface)?;
                wg_basic_darwin_sys::set_link_up(&utun, up)
                    .map_err(|_| ReconcileError::BackendFailure)
            }
            Mutation::DeleteLink => self.delete_managed_tunnel(interface),
            Mutation::SetLinkMtu(_) => Err(ReconcileError::BackendFailure),
            Mutation::CreateAmneziaWireGuardLink { .. } | Mutation::ConfigureAmneziaProfile(_) => {
                Err(ReconcileError::WireGuard(
                    crate::wireguard::WireGuardValidationError::UnsupportedBackend,
                ))
            }
        }
    }

    /// The kernel device name backing one managed interface.
    fn managed_device(&self, interface: &InterfaceName) -> Result<String, ReconcileError> {
        let registry = self.registry()?;
        let runtime = registry
            .get(interface)
            .ok_or(ReconcileError::BackendFailure)?;
        Ok(runtime.utun_name)
    }

    /// Creates the managed tunnel: spawn the pinned helper, adopt exactly one
    /// new device, and record the durable ownership receipt.
    fn create_managed_tunnel(
        &self,
        interface: &InterfaceName,
        owner_tag: &OwnerTag,
    ) -> Result<(), ReconcileError> {
        let registry = self.registry()?;
        let helper = self.helper()?;
        self.resolve_owner_claim(interface, owner_tag)?;
        // A helper that is still supervised for this interface is stopped
        // first: the tunnel it backed is gone, and a second helper would
        // leak the first one.
        self.stop_supervised(interface.as_str())?;
        let tunnel = spawn_managed_tunnel(helper).map_err(|_| ReconcileError::BackendFailure)?;
        let utun_name = tunnel.utun.clone();
        let runtime = ManagedRuntime {
            installation_id: owner_tag.installation_id(),
            interface_id: owner_tag.interface_id(),
            interface: interface.as_str().to_owned(),
            utun_name: utun_name.clone(),
            helper_pid: tunnel.helper.pid,
            helper_path: helper.path.to_string_lossy().into_owned(),
            helper_sha256: helper.sha256.clone(),
            uapi_socket: crate::wireguard::darwin::uapi_socket_path(&utun_name)
                .to_string_lossy()
                .into_owned(),
            created_unix_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_millis())
                .unwrap_or_default(),
        };
        registry
            .insert(runtime)
            .map_err(|_| ReconcileError::BackendFailure)?;
        self.supervision
            .helpers
            .lock()
            .map_err(|_| ReconcileError::BackendFailure)?
            .insert(interface.as_str().to_owned(), tunnel.helper);
        // From here the backend owns a live helper, so the monitor that
        // replaces a helper that dies must be running.
        self.ensure_monitor();
        Ok(())
    }

    /// Resolves the receipt that claims the owner tag.
    ///
    /// A live claim refuses the create: two devices must never carry the same
    /// durable proof. A stale claim is cleared rather than refused: it no
    /// longer proves ownership, so the tunnel must be able to be recreated
    /// over it. Clearing is immediate only when the claimed device is already
    /// gone; a device still present is released by stopping a supervised or
    /// receipt-matched helper and waiting boundedly for teardown, and a
    /// timeout fails closed with the receipt kept. Refusing every stale claim
    /// would leave the installation unable to bring its tunnel back at all.
    fn resolve_owner_claim(
        &self,
        interface: &InterfaceName,
        owner_tag: &OwnerTag,
    ) -> Result<(), ReconcileError> {
        let registry = self.registry()?;
        // The owner tag and the target interface are independent claims. A
        // receipt carrying this owner tag may sit on another interface, and a
        // stale receipt with an older owner tag may occupy the target
        // interface. Both must be resolved before a spawn; otherwise the
        // insert refuses the new receipt after the helper is already running.
        let owner_claim = registry.claim(owner_tag);
        self.resolve_claim(&registry, owner_claim)?;
        if let Some(runtime) = registry.get(interface) {
            if runtime.owner_tag() != *owner_tag {
                let interface_claim = registry.claim_interface(interface);
                self.resolve_claim(&registry, interface_claim)?;
            }
        }
        Ok(())
    }

    fn resolve_claim(
        &self,
        registry: &RuntimeRegistry,
        claim: OwnerClaim,
    ) -> Result<(), ReconcileError> {
        match claim {
            OwnerClaim::Absent => Ok(()),
            OwnerClaim::Live => Err(ReconcileError::Conflict),
            // The host's device inventory could not be read. The claim is
            // neither proven nor disproven, so the receipt is neither obeyed
            // nor dropped: the reconcile refuses and retries rather than
            // destroying a proof it could not read.
            OwnerClaim::Unreadable => Err(ReconcileError::BackendFailure),
            OwnerClaim::Stale {
                runtime,
                device_present,
            } => {
                let stale = runtime
                    .interface_name()
                    .ok_or(ReconcileError::BackendFailure)?;
                if !device_present {
                    // The device the receipt claimed is already gone, so the
                    // receipt is only a claim about nothing. Drop it.
                    registry
                        .remove(&stale)
                        .map_err(|_| ReconcileError::BackendFailure)?;
                    self.forget(stale.as_str());
                    return Ok(());
                }
                // A stale claim can still name a live device. The supervised
                // helper, or the helper recorded in the receipt after a netd
                // restart, is what releases it: stop that helper and wait
                // boundedly for the kernel device to disappear before
                // dropping the only proof that the device is ours. A device
                // that outlives the wait fails closed with the receipt kept;
                // dropping it would let the next apply create a second tunnel
                // beside it.
                let supervised = self.stop_supervised(stale.as_str())?;
                if !supervised {
                    stop_helper_by_receipt(&runtime)?;
                }
                self.wait_for_teardown(registry, &stale, &runtime.utun_name)
            }
        }
    }

    /// Waits boundedly for a kernel device to disappear, then drops the
    /// ownership receipt and retained desired state.
    ///
    /// An unreadable inventory is not an absent device: keep waiting rather
    /// than concluding that the device is gone and dropping a receipt for a
    /// device that is still there.
    fn wait_for_teardown(
        &self,
        registry: &RuntimeRegistry,
        interface: &InterfaceName,
        utun_name: &str,
    ) -> Result<(), ReconcileError> {
        let deadline = std::time::Instant::now() + DEVICE_TEARDOWN_TIMEOUT;
        while std::time::Instant::now() < deadline {
            if let Ok(names) = observe_utun_interfaces() {
                if !names.iter().any(|name| name == utun_name) {
                    registry
                        .remove(interface)
                        .map_err(|_| ReconcileError::BackendFailure)?;
                    self.forget(interface.as_str());
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(ReconcileError::BackendFailure)
    }

    /// Removes the managed tunnel: stop the helper, wait for the kernel
    /// device to disappear, then drop the ownership receipt.
    fn delete_managed_tunnel(&self, interface: &InterfaceName) -> Result<(), ReconcileError> {
        let registry = self.registry()?;
        let runtime = registry
            .get(interface)
            .ok_or(ReconcileError::BackendFailure)?;
        let device_present =
            match classify_device_observation(observe_utun_interfaces(), &runtime.utun_name) {
                DeviceObservation::Present => true,
                DeviceObservation::Absent => false,
                DeviceObservation::Unreadable => return Err(ReconcileError::BackendFailure),
            };
        if !device_present {
            // The kernel device is already gone. No helper can still back it,
            // so the receipt is a claim about nothing and can be dropped.
            registry
                .remove(interface)
                .map_err(|_| ReconcileError::BackendFailure)?;
            self.forget(interface.as_str());
            return Ok(());
        }
        if !self.stop_supervised(interface.as_str())? {
            stop_helper_by_receipt(&runtime)?;
        }
        // The device was observed present, so the receipt may be dropped only
        // after the kernel device is observed to disappear. Even when no
        // matching helper remains to signal, the receipt is the only durable
        // ownership proof and must be kept for retry on timeout.
        self.wait_for_teardown(registry, interface, &runtime.utun_name)
    }

    /// Forgets the retained desired state of one logical interface.
    ///
    /// The tunnel is gone, so a recovery must not bring it back.
    fn forget(&self, interface: &str) {
        if let Ok(mut retained) = self.supervision.retained.lock() {
            retained.remove(interface);
        }
    }
}

/// Stops a helper recorded in a receipt when it still runs the recorded
/// executable.
///
/// Returns whether a matching helper was signalled. Pid reuse is why the
/// executable is compared before any signal is sent: signalling a reused pid
/// would hit an unrelated process, and pid zero would signal the whole
/// process group.
fn stop_helper_by_receipt(runtime: &ManagedRuntime) -> Result<bool, ReconcileError> {
    if !recorded_helper_matches(runtime) {
        return Ok(false);
    }
    let raw = i32::try_from(runtime.helper_pid).map_err(|_| ReconcileError::BackendFailure)?;
    if raw <= 0 {
        return Ok(false);
    }
    let pid = nix::unistd::Pid::from_raw(raw);
    match nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM) {
        Ok(()) => {}
        Err(nix::errno::Errno::ESRCH) => return Ok(false),
        Err(_) => return Err(ReconcileError::BackendFailure),
    }
    let deadline = std::time::Instant::now() + HELPER_STOP_GRACE;
    while std::time::Instant::now() < deadline {
        if !recorded_helper_matches(runtime) {
            return Ok(true);
        }
        std::thread::sleep(HELPER_STOP_POLL);
    }
    if recorded_helper_matches(runtime) {
        match nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
            Err(_) => return Err(ReconcileError::BackendFailure),
        }
    }
    Ok(true)
}

impl ReconcileBackend for DarwinNetworkBackend {
    fn observe(
        &self,
        interface: &InterfaceName,
        owner_tag: &OwnerTag,
    ) -> Result<ObservedManagedInterface, ReconcileError> {
        self.observe_managed(interface, owner_tag)
    }

    fn apply(&self, interface: &InterfaceName, mutation: Mutation) -> Result<(), ReconcileError> {
        self.apply_mutation(interface, mutation)
    }
}

/// Watches the supervised helpers and recovers the tunnels they backed.
///
/// The monitor is the privileged authority's own supervision of a process it
/// spawned: it does not poll the host for desired-state drift, and it never
/// decides that the desired state changed. It only notices that a helper it
/// owns is gone and re-applies the state it already applied.
fn monitor_loop(backend: DarwinNetworkBackend, stopping: Arc<AtomicBool>) {
    while !stopping.load(Ordering::Acquire) {
        std::thread::sleep(HELPER_MONITOR_INTERVAL);
        if stopping.load(Ordering::Acquire) {
            break;
        }
        backend.recover_dead_helpers();
    }
}

/// The observation of an interface that does not exist.
fn absent(interface: &InterfaceName, routes: Vec<ObservedRoute>) -> ObservedManagedInterface {
    ObservedManagedInterface {
        interface: interface.clone(),
        ifindex: None,
        link_kind: None,
        admin_up: None,
        link_mtu: None,
        addresses: Vec::new(),
        routes,
        unsupported_route_count: 0,
        interface_alias: None,
        duplicate_owner_tag: false,
        wireguard: None,
    }
}

/// Observes an absent interface while still collecting the host's supported
/// routes.
///
/// Creating the interface will add the desired routes, and a same-destination
/// route on another interface conflicts with that addition. No route can
/// select an interface that does not exist, so no unsupported shape blocks a
/// delete or a create.
fn observe_absent(interface: &InterfaceName) -> Result<ObservedManagedInterface, ReconcileError> {
    let routes = wg_basic_darwin_sys::routes().map_err(|_| ReconcileError::BackendFailure)?;
    let (observed_routes, _) = classify_routes(&routes, None, &[])?;
    Ok(absent(interface, observed_routes))
}

/// Splits the routing table into supported observed routes and unsupported
/// ones.
///
/// Supported unicast routes are observed on every interface, with their own
/// output interface, so a same-destination route elsewhere is visible to the
/// planner as a conflict. Kernel-derived routes are skipped. Unsupported
/// shapes are counted only when they use the managed interface so a delete
/// refuses rather than silently orphaning a route the operator did not list;
/// unsupported shapes on other interfaces are unrelated. `None` means the
/// managed interface is absent, so no route selects it.
///
/// Supported routes are bounded per scope: routes on the managed interface
/// and routes on other interfaces have separate caps, and exceeding either is
/// an explicit `ResourceLimitExceeded` rather than a silent truncation that
/// could hide a foreign route.
fn classify_routes(
    routes: &[wg_basic_darwin_sys::RouteInfo],
    interface_index: Option<u32>,
    addresses: &[ipnet::IpNet],
) -> Result<(Vec<ObservedRoute>, usize), ReconcileError> {
    classify_routes_with_limits(
        routes,
        interface_index,
        addresses,
        MAX_OBSERVED_ROUTES,
        MAX_OBSERVED_FOREIGN_ROUTES,
    )
}

fn classify_routes_with_limits(
    routes: &[wg_basic_darwin_sys::RouteInfo],
    interface_index: Option<u32>,
    addresses: &[ipnet::IpNet],
    managed_limit: usize,
    foreign_limit: usize,
) -> Result<(Vec<ObservedRoute>, usize), ReconcileError> {
    let mut observed = Vec::new();
    let mut unsupported = 0usize;
    let mut managed_route_count = 0usize;
    let mut foreign_route_count = 0usize;
    for route in routes {
        let on_managed_interface =
            interface_index.is_some_and(|index| route.interface_index == index);
        if route.flags & RTF_LOCAL != 0
            || route.flags & RTF_BROADCAST != 0
            || route.flags & RTF_MULTICAST != 0
        {
            // Address-derived and multicast routes belong to the kernel.
            continue;
        }
        if route.flags & (RTF_REJECT | RTF_BLACKHOLE) != 0 {
            if on_managed_interface {
                unsupported += 1;
            }
            continue;
        }
        if on_managed_interface
            && route.gateway.is_none()
            && addresses
                .iter()
                .any(|address| address.trunc() == route.destination)
        {
            // The connected network the kernel derives from the address.
            continue;
        }
        if on_managed_interface {
            managed_route_count = managed_route_count.saturating_add(1);
            if managed_route_count > managed_limit {
                return Err(ReconcileError::ResourceLimitExceeded);
            }
        } else {
            foreign_route_count = foreign_route_count.saturating_add(1);
            if foreign_route_count > foreign_limit {
                return Err(ReconcileError::ResourceLimitExceeded);
            }
        }
        observed.push(ObservedRoute {
            destination: crate::domain::NetworkPrefix::new(route.destination),
            gateway: route.gateway,
            output_interface: Some(route.interface_index),
        });
    }
    observed.sort_by_key(|route| {
        (
            route.destination.to_string(),
            route.output_interface,
            route.gateway,
        )
    });
    Ok((observed, unsupported))
}

/// Reads the pinned helper identity from the installed launchd receipt.
///
/// The helper netd executes must be the helper the installer placed and
/// hashed; a helper that is not the installed one is never spawned.
pub fn installed_helper_identity() -> Result<HelperIdentity, RegistryError> {
    installed_helper_identity_at(Path::new("/"))
}

/// Reads the pinned helper identity from an install root.
pub fn installed_helper_identity_at(
    root: &std::path::Path,
) -> Result<HelperIdentity, RegistryError> {
    let receipt = crate::launchd::verify_installed_root(root).map_err(|_| RegistryError::Io)?;
    Ok(HelperIdentity {
        path: PathBuf::from(crate::launchd::HELPER_PATH),
        sha256: receipt.helper_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{InstallationId, InterfaceId};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A protected directory that only this test's owner may enter.
    fn protected_root(name: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "wg-basic-{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("the registry root");
        std::fs::set_permissions(
            &path,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .expect("an owner-only registry root");
        path
    }

    /// A receipt that names a helper that is not running.
    fn stale_runtime(owner: &OwnerTag, interface: &InterfaceName) -> ManagedRuntime {
        ManagedRuntime {
            installation_id: owner.installation_id(),
            interface_id: owner.interface_id(),
            interface: interface.as_str().to_owned(),
            utun_name: "utun9999".to_owned(),
            helper_pid: 0,
            helper_path: "/nonexistent/wireguard-go".to_owned(),
            helper_sha256: "0".repeat(64),
            uapi_socket: "/nonexistent/utun9999.sock".to_owned(),
            created_unix_ms: 0,
        }
    }

    #[test]
    fn a_stale_claim_is_dropped_so_the_tunnel_can_be_recreated() {
        // The claim is re-proved before it can refuse a create. A receipt that
        // names a helper that is gone describes nothing that exists, and
        // refusing to recreate the tunnel would leave the installation unable
        // to bring it back at all.
        let root = protected_root("stale-claim");
        let registry = Arc::new(RuntimeRegistry::open(&root).expect("open the registry"));
        let backend = DarwinNetworkBackend::new(Ok(Arc::clone(&registry)), Err(RegistryError::Io));
        let owner = OwnerTag::new(InstallationId::new(), InterfaceId::new());
        let interface = InterfaceName::new("wg-stale").expect("interface name");
        registry
            .insert(stale_runtime(&owner, &interface))
            .expect("record the stale receipt");

        backend
            .resolve_owner_claim(&interface, &owner)
            .expect("a stale claim is dropped, not refused");
        assert!(
            registry.get(&interface).is_none(),
            "the stale claim is gone, so a create may proceed"
        );
    }

    #[test]
    fn a_stale_receipt_under_another_owner_tag_does_not_wedge_creation() {
        // The interface, not only the owner tag, carries a claim. A receipt
        // left behind under an older installation must be cleared before a
        // create, or the insert refuses the new receipt after the helper has
        // already spawned and every retry repeats the spawn.
        let root = protected_root("stale-interface-claim");
        let registry = Arc::new(RuntimeRegistry::open(&root).expect("open the registry"));
        let backend = DarwinNetworkBackend::new(Ok(Arc::clone(&registry)), Err(RegistryError::Io));
        let old_owner = OwnerTag::new(InstallationId::new(), InterfaceId::new());
        let new_owner = OwnerTag::new(InstallationId::new(), InterfaceId::new());
        let interface = InterfaceName::new("wg-receipt").expect("interface name");
        registry
            .insert(stale_runtime(&old_owner, &interface))
            .expect("record the stale receipt under the older owner");

        backend
            .resolve_owner_claim(&interface, &new_owner)
            .expect("a stale receipt on the target interface is dropped");
        assert!(
            registry.get(&interface).is_none(),
            "the interface is free for the new owner"
        );
        registry
            .insert(stale_runtime(&new_owner, &interface))
            .expect("the new owner can insert its receipt");
    }

    #[test]
    fn the_psk_cache_is_shared_with_the_helper_monitor() {
        let root = protected_root("psk-cache");
        let registry = Arc::new(RuntimeRegistry::open(&root).expect("open the registry"));
        let backend = DarwinNetworkBackend::new(Ok(registry), Err(RegistryError::Io));
        let monitor = backend.for_monitor();
        assert!(
            std::ptr::eq(backend.psk_cache(), monitor.psk_cache()),
            "the monitor re-applies with the same unobservable-write cache"
        );
    }

    #[test]
    fn a_present_interface_is_retained_for_a_recovery() {
        let root = protected_root("retained");
        let registry = Arc::new(RuntimeRegistry::open(&root).expect("open the registry"));
        let backend = DarwinNetworkBackend::new(Ok(registry), Err(RegistryError::Io));
        let interface = InterfaceName::new("wg-retained").expect("interface name");
        let desired = DesiredManagedInterface {
            interface: interface.clone(),
            ownership: crate::domain::OwnershipDeclaration::Managed,
            lifecycle: LinkLifecycle::Present,
            admin_up: Some(true),
            link_mtu: None,
            owner_tag: OwnerTag::new(InstallationId::new(), InterfaceId::new()),
            dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
            amnezia_profile: None,
            wireguard: None,
            addresses: Vec::new(),
            routes: Vec::new(),
        };

        backend.remember(&desired);
        assert!(
            backend.retained_desired(interface.as_str()).is_some(),
            "a present interface is retained so a dead helper can be replaced"
        );

        let mut removed = desired.clone();
        removed.lifecycle = LinkLifecycle::Absent;
        removed.admin_up = None;
        backend.remember(&removed);
        assert!(
            backend.retained_desired(interface.as_str()).is_none(),
            "an absent interface is not retained: a recovery must not bring it back"
        );
    }

    fn route(
        destination: &str,
        gateway: Option<&str>,
        interface_index: u32,
        flags: u32,
    ) -> wg_basic_darwin_sys::RouteInfo {
        wg_basic_darwin_sys::RouteInfo {
            destination: destination.parse().unwrap(),
            gateway: gateway.map(|value| value.parse().unwrap()),
            interface_index,
            interface_name: format!("if{interface_index}"),
            flags,
        }
    }

    #[test]
    fn an_interface_with_no_receipt_is_observed_as_absent() {
        let observed = absent(&InterfaceName::new("wg-test").unwrap(), Vec::new());
        assert_eq!(observed.ifindex, None);
        assert_eq!(observed.interface_alias, None);
        assert_eq!(observed.link_kind, None);
    }

    #[test]
    fn classify_routes_accepts_an_absent_interface_without_counting_unsupported_shapes() {
        let routes = vec![
            route("10.1.0.0/16", None, 20, 0),
            route("10.9.0.0/24", None, 20, RTF_REJECT),
        ];
        let (observed, unsupported) = classify_routes(&routes, None, &[]).unwrap();
        assert_eq!(unsupported, 0);
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].destination.to_string(), "10.1.0.0/16");
    }

    #[test]
    fn route_caps_are_scoped_and_overflow_is_an_explicit_error() {
        let managed = vec![route("10.0.0.0/24", None, 19, 0)];
        let foreign = vec![
            route("10.1.0.0/16", None, 20, 0),
            route("10.2.0.0/16", None, 20, 0),
        ];
        let mut combined = managed.clone();
        combined.extend(foreign.clone());
        // Foreign routes do not consume the managed-interface allowance.
        let (observed, unsupported) =
            classify_routes_with_limits(&combined, Some(19), &[], 1, 2).unwrap();
        assert_eq!(observed.len(), 3);
        assert_eq!(unsupported, 0);
        // Overflow in either scope is an explicit complete-observation error,
        // never a silent truncation.
        assert_eq!(
            classify_routes_with_limits(&foreign, Some(19), &[], 10, 1),
            Err(ReconcileError::ResourceLimitExceeded)
        );
        assert_eq!(
            classify_routes_with_limits(&managed, Some(19), &[], 0, 10),
            Err(ReconcileError::ResourceLimitExceeded)
        );
    }

    #[test]
    fn address_derived_routes_are_not_counted_as_unsupported() {
        let routes = vec![
            wg_basic_darwin_sys::RouteInfo {
                destination: "10.0.0.0/24".parse().unwrap(),
                gateway: None,
                interface_index: 19,
                interface_name: "utun7".to_owned(),
                flags: RTF_LOCAL,
            },
            wg_basic_darwin_sys::RouteInfo {
                destination: "10.0.0.0/24".parse().unwrap(),
                gateway: None,
                interface_index: 19,
                interface_name: "utun7".to_owned(),
                flags: 0,
            },
            wg_basic_darwin_sys::RouteInfo {
                destination: "10.0.0.2/32".parse().unwrap(),
                gateway: Some("10.0.0.1".parse().unwrap()),
                interface_index: 19,
                interface_name: "utun7".to_owned(),
                flags: 0,
            },
        ];
        let addresses = vec!["10.0.0.1/24".parse().unwrap()];
        let (managed, unsupported) = classify_routes(&routes, Some(19), &addresses).unwrap();
        assert_eq!(unsupported, 0);
        assert_eq!(managed.len(), 1);
        assert_eq!(managed[0].destination.to_string(), "10.0.0.2/32");
    }

    #[test]
    fn a_route_on_another_interface_is_observed_for_conflict_detection() {
        let routes = vec![
            wg_basic_darwin_sys::RouteInfo {
                destination: "10.1.0.0/16".parse().unwrap(),
                gateway: None,
                interface_index: 20,
                interface_name: "en0".to_owned(),
                flags: 0,
            },
            wg_basic_darwin_sys::RouteInfo {
                destination: "10.0.0.0/24".parse().unwrap(),
                gateway: None,
                interface_index: 20,
                interface_name: "en0".to_owned(),
                flags: 0,
            },
            wg_basic_darwin_sys::RouteInfo {
                destination: "10.9.0.0/24".parse().unwrap(),
                gateway: None,
                interface_index: 20,
                interface_name: "en0".to_owned(),
                flags: RTF_REJECT,
            },
        ];
        let addresses = vec!["10.0.0.1/24".parse().unwrap()];
        let (observed, unsupported) = classify_routes(&routes, Some(19), &addresses).unwrap();
        assert_eq!(unsupported, 0);
        assert_eq!(observed.len(), 2);
        assert!(observed.iter().any(|route| {
            route.destination.to_string() == "10.1.0.0/16" && route.output_interface == Some(20)
        }));
        assert!(observed.iter().any(|route| {
            route.destination.to_string() == "10.0.0.0/24" && route.output_interface == Some(20)
        }));
    }

    #[test]
    fn a_reject_route_on_the_managed_interface_is_unsupported() {
        let routes = vec![wg_basic_darwin_sys::RouteInfo {
            destination: "0.0.0.0/0".parse().unwrap(),
            gateway: None,
            interface_index: 19,
            interface_name: "utun7".to_owned(),
            flags: RTF_REJECT,
        }];
        let (managed, unsupported) = classify_routes(&routes, Some(19), &[]).unwrap();
        assert!(managed.is_empty());
        assert_eq!(unsupported, 1);
    }
}
