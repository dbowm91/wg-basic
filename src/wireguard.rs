use crate::domain::{InterfaceName, NetworkPrefix, PresharedKey, PrivateKey, PublicKey};
#[cfg(target_os = "linux")]
pub(crate) mod amnezia;
#[cfg(target_os = "linux")]
pub(crate) mod backend;
#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(target_os = "macos")]
pub mod darwin_backend;
#[cfg(target_os = "windows")]
pub(crate) mod windows;

#[cfg(target_os = "linux")]
pub(crate) use backend::amneziawg_family_available;
#[cfg(target_os = "linux")]
pub use backend::WireGuardBackend;

#[cfg(target_os = "macos")]
pub use darwin_backend::{HelperIdentity, ManagedRuntime, RegistryError, RuntimeRegistry};

/// The production Darwin WireGuard backend.
///
/// Darwin has no kernel WireGuard interface: a managed tunnel is a supervised
/// `wireguard-go` helper that owns one `utunN` device and serves the UAPI
/// protocol on a Unix socket. This backend configures and observes that device
/// through the managed-runtime registry that records the durable ownership
/// claim. See [`darwin_backend`] for the ownership contract.
#[cfg(target_os = "macos")]
#[derive(Clone)]
pub struct WireGuardBackend {
    inner: darwin_backend::DarwinWireGuardBackend,
}

#[cfg(target_os = "macos")]
impl WireGuardBackend {
    /// Builds the backend over an explicit managed-runtime registry.
    pub fn with_registry(registry: std::sync::Arc<RuntimeRegistry>) -> Self {
        Self {
            inner: darwin_backend::DarwinWireGuardBackend::new(registry),
        }
    }

    /// Builds the backend over the production managed-runtime directory.
    pub fn production() -> Result<Self, RegistryError> {
        let registry = RuntimeRegistry::open(&production_runtime_root())?;
        Ok(Self::with_registry(std::sync::Arc::new(registry)))
    }

    /// Builds a backend that can never act, because the managed-runtime
    /// directory could not be opened safely.
    pub fn unavailable(reason: RegistryError) -> Self {
        Self {
            inner: darwin_backend::DarwinWireGuardBackend::unavailable(reason),
        }
    }

    /// Builds the backend over the registry netd shares process-wide.
    ///
    /// A registry that cannot be opened safely yields a backend that can never
    /// act: an unreadable ownership registry is never treated as "no managed
    /// tunnels".
    pub fn shared() -> Self {
        match darwin_backend::DarwinWireGuardBackend::shared_registry() {
            Ok(registry) => Self::with_registry(registry),
            Err(reason) => Self {
                inner: darwin_backend::DarwinWireGuardBackend::unavailable(reason),
            },
        }
    }

    /// Observes the managed device for one logical interface.
    pub fn observe_device(
        &self,
        interface: &InterfaceName,
        protocol: crate::domain::DataplaneProtocol,
    ) -> Result<ObservedWireGuardDevice, WireGuardValidationError> {
        if protocol != crate::domain::DataplaneProtocol::WireGuard {
            return Err(WireGuardValidationError::UnsupportedBackend);
        }
        self.inner.observe_device(interface)
    }

    /// Applies one device patch to the managed device.
    pub fn apply_patch(
        &self,
        interface: &InterfaceName,
        protocol: crate::domain::DataplaneProtocol,
        patch: WireGuardDevicePatch,
    ) -> Result<WireGuardApplyReceipt, WireGuardValidationError> {
        if protocol != crate::domain::DataplaneProtocol::WireGuard {
            return Err(WireGuardValidationError::UnsupportedBackend);
        }
        self.inner.apply_patch(interface, patch)
    }
}

/// The production managed-runtime directory that holds the ownership receipts.
#[cfg(target_os = "macos")]
pub fn production_runtime_root() -> std::path::PathBuf {
    std::path::PathBuf::from(crate::launchd::RUNTIME_DIR)
        .join(darwin_backend::MANAGED_RUNTIME_SUBDIR)
}

/// Windows Server wireguard-nt backend. The DLL is loaded from the directory
/// of this executable. A name match is not ownership.
#[cfg(target_os = "windows")]
#[derive(Clone, Copy, Debug, Default)]
pub struct WireGuardBackend;

#[cfg(target_os = "windows")]
impl WireGuardBackend {
    pub fn observe_device(
        &self,
        interface: &InterfaceName,
        protocol: crate::domain::DataplaneProtocol,
    ) -> Result<ObservedWireGuardDevice, WireGuardValidationError> {
        if protocol != crate::domain::DataplaneProtocol::WireGuard {
            return Err(WireGuardValidationError::UnsupportedBackend);
        }
        windows::observe_device(interface)
    }

    pub fn apply_patch(
        &self,
        interface: &InterfaceName,
        protocol: crate::domain::DataplaneProtocol,
        patch: WireGuardDevicePatch,
    ) -> Result<WireGuardApplyReceipt, WireGuardValidationError> {
        if protocol != crate::domain::DataplaneProtocol::WireGuard {
            return Err(WireGuardValidationError::UnsupportedBackend);
        }
        windows::apply_patch(interface, patch)
    }
}

/// Stub for platforms that are neither Linux, macOS, nor Windows.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
#[derive(Clone, Copy, Debug, Default)]
pub struct WireGuardBackend;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl WireGuardBackend {
    pub fn observe_device(
        &self,
        _interface: &InterfaceName,
        _protocol: crate::domain::DataplaneProtocol,
    ) -> Result<ObservedWireGuardDevice, WireGuardValidationError> {
        Err(WireGuardValidationError::UnsupportedBackend)
    }

    pub fn apply_patch(
        &self,
        _interface: &InterfaceName,
        _protocol: crate::domain::DataplaneProtocol,
        patch: WireGuardDevicePatch,
    ) -> Result<WireGuardApplyReceipt, WireGuardValidationError> {
        validate_device_patch(&patch)?;
        Err(WireGuardValidationError::UnsupportedBackend)
    }
}
// Key generation itself is platform-independent and lives in `domain`, so the
// unprivileged product service can generate identities on any host. This
// re-export keeps the single obvious import path for kernel-facing callers.
pub use crate::domain::{derive_public_key, generate_keypair, WireGuardKeyPair};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "update", content = "value", rename_all = "snake_case")]
#[derive(Clone, Eq, PartialEq)]
pub enum FieldUpdate<T> {
    Keep,
    Clear,
    Set(T),
}

impl<T> Default for FieldUpdate<T> {
    fn default() -> Self {
        Self::Keep
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardDevicePatch {
    #[serde(default)]
    pub private_key: FieldUpdate<PrivateKey>,
    #[serde(default)]
    pub listen_port: FieldUpdate<u16>,
    /// At most one peer operation per request keeps each netlink change bounded and attributable.
    pub peer: Option<PeerMutation>,
}

impl WireGuardDevicePatch {
    pub fn is_empty(&self) -> bool {
        matches!(self.private_key, FieldUpdate::Keep)
            && matches!(self.listen_port, FieldUpdate::Keep)
            && self.peer.is_none()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "action", content = "peer", rename_all = "snake_case")]
pub enum PeerMutation {
    Add(DesiredWireGuardPeer),
    Update(WireGuardPeerPatch),
    Remove { public_key: PublicKey },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredWireGuardPeer {
    pub public_key: PublicKey,
    pub preshared_key: Option<PresharedKey>,
    pub allowed_ips: Vec<NetworkPrefix>,
    pub persistent_keepalive_seconds: Option<u16>,
    pub endpoint: Option<SocketAddr>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardPeerPatch {
    pub public_key: PublicKey,
    #[serde(default)]
    pub preshared_key: FieldUpdate<PresharedKey>,
    #[serde(default)]
    pub allowed_ips: FieldUpdate<Vec<NetworkPrefix>>,
    #[serde(default)]
    pub persistent_keepalive_seconds: FieldUpdate<u16>,
    #[serde(default)]
    pub endpoint: FieldUpdate<SocketAddr>,
}

impl WireGuardPeerPatch {
    pub fn is_empty(&self) -> bool {
        matches!(self.preshared_key, FieldUpdate::Keep)
            && matches!(self.allowed_ips, FieldUpdate::Keep)
            && matches!(self.persistent_keepalive_seconds, FieldUpdate::Keep)
            && matches!(self.endpoint, FieldUpdate::Keep)
    }
}

/// Bound on the peer count of one observed device.
pub(crate) const MAX_OBSERVED_PEERS: usize = 4096;
/// Bound on the total allowed-IP count across one observed device's peers.
pub(crate) const MAX_OBSERVED_ALLOWED_IPS: usize = 65_536;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedWireGuardDevice {
    pub interface: InterfaceName,
    pub public_key: Option<PublicKey>,
    pub listen_port: Option<u16>,
    pub peers: Vec<ObservedWireGuardPeer>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedWireGuardPeer {
    pub public_key: PublicKey,
    pub allowed_ips: Vec<NetworkPrefix>,
    pub persistent_keepalive_seconds: Option<u16>,
    pub endpoint: Option<SocketAddr>,
    pub latest_handshake: Option<std::time::Duration>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    /// Whether the dump reported a non-zero preshared key.
    ///
    /// The key bytes are never stored. `false` means the dump omitted the
    /// field or reported the all-zero key WireGuard uses for "no key".
    #[serde(default)]
    pub preshared_key_configured: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardApplyReceipt {
    pub interface: InterfaceName,
    pub disposition: ApplyDisposition,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyDisposition {
    Applied,
    NoChange,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WireGuardValidationError {
    #[error("device patch contains no change")]
    EmptyPatch,
    #[error("listen port must be nonzero when set")]
    InvalidListenPort,
    #[error("persistent keepalive must be nonzero when set")]
    InvalidKeepalive,
    #[error("peer operation contains no change")]
    EmptyPeerPatch,
    #[error("peer operation contains too many AllowedIPs")]
    TooManyAllowedIps,
    #[error("peer operation contains a duplicate AllowedIP")]
    DuplicateAllowedIp,
    #[error("AllowedIPs overlap a different peer's cryptokey route")]
    ConflictingAllowedIps,
    #[error("peer endpoint port must be nonzero when set")]
    InvalidEndpoint,
    #[error("peer public key already exists")]
    PeerAlreadyExists,
    #[error("peer public key does not exist")]
    PeerNotFound,
    #[error("interface does not exist or is not a WireGuard device")]
    InterfaceUnavailable,
    #[error("WireGuard key was rejected by the backend")]
    InvalidKey,
    #[error("WireGuard backend rejected the requested configuration")]
    InvalidBackendInput,
    #[error("insufficient privilege to control the WireGuard device")]
    PermissionDenied,
    #[error("kernel or backend does not support this WireGuard operation")]
    UnsupportedBackend,
    #[error("WireGuard kernel rejected the request")]
    KernelRejected,
    #[error("WireGuard backend failed")]
    BackendFailure,
}

pub fn validate_device_patch(patch: &WireGuardDevicePatch) -> Result<(), WireGuardValidationError> {
    if patch.is_empty() {
        return Err(WireGuardValidationError::EmptyPatch);
    }
    if matches!(patch.listen_port, FieldUpdate::Set(0)) {
        return Err(WireGuardValidationError::InvalidListenPort);
    }
    if let Some(peer) = &patch.peer {
        match peer {
            PeerMutation::Add(peer) => {
                validate_allowed_ips(&peer.allowed_ips)?;
                if peer.persistent_keepalive_seconds == Some(0) {
                    return Err(WireGuardValidationError::InvalidKeepalive);
                }
                if peer.endpoint.is_some_and(|endpoint| endpoint.port() == 0) {
                    return Err(WireGuardValidationError::InvalidEndpoint);
                }
            }
            PeerMutation::Update(peer) => {
                if peer.is_empty() {
                    return Err(WireGuardValidationError::EmptyPeerPatch);
                }
                if let FieldUpdate::Set(prefixes) = &peer.allowed_ips {
                    validate_allowed_ips(prefixes)?;
                }
                if matches!(peer.persistent_keepalive_seconds, FieldUpdate::Set(0)) {
                    return Err(WireGuardValidationError::InvalidKeepalive);
                }
                if matches!(peer.endpoint, FieldUpdate::Set(endpoint) if endpoint.port() == 0) {
                    return Err(WireGuardValidationError::InvalidEndpoint);
                }
            }
            PeerMutation::Remove { .. } => {}
        }
    }
    Ok(())
}

pub fn validate_allowed_ips(prefixes: &[NetworkPrefix]) -> Result<(), WireGuardValidationError> {
    const MAX_ALLOWED_IPS: usize = 256;
    if prefixes.len() > MAX_ALLOWED_IPS {
        return Err(WireGuardValidationError::TooManyAllowedIps);
    }
    for (index, prefix) in prefixes.iter().enumerate() {
        if prefixes[index + 1..]
            .iter()
            .any(|other| prefix.network() == other.network())
        {
            return Err(WireGuardValidationError::DuplicateAllowedIp);
        }
    }
    Ok(())
}

pub fn prefixes_overlap(first: &NetworkPrefix, second: &NetworkPrefix) -> bool {
    let first_net = first.network();
    let second_net = second.network();
    first_net.addr().is_ipv4() == second_net.addr().is_ipv4()
        && (first_net.contains(&second_net.addr()) || second_net.contains(&first_net.addr()))
}

/// Validates a patch's peer operation against the device observed immediately
/// before applying it.
///
/// The Linux and Windows backends derive the same expectations from their
/// pre-apply snapshot; a backend that talks to an external daemon must enforce
/// them before sending the mutation instead of relying on the daemon to reject
/// it.
pub fn validate_patch_against_observed_device(
    patch: &WireGuardDevicePatch,
    observed: &ObservedWireGuardDevice,
) -> Result<(), WireGuardValidationError> {
    let Some(mutation) = &patch.peer else {
        return Ok(());
    };
    match mutation {
        PeerMutation::Add(peer) => {
            if observed
                .peers
                .iter()
                .any(|existing| existing.public_key == peer.public_key)
            {
                return Err(WireGuardValidationError::PeerAlreadyExists);
            }
            validate_peer_prefixes_against_other_peers(
                observed,
                &peer.public_key,
                &peer.allowed_ips,
            )
        }
        PeerMutation::Update(peer) => {
            if !observed
                .peers
                .iter()
                .any(|existing| existing.public_key == peer.public_key)
            {
                return Err(WireGuardValidationError::PeerNotFound);
            }
            if let FieldUpdate::Set(prefixes) = &peer.allowed_ips {
                validate_peer_prefixes_against_other_peers(observed, &peer.public_key, prefixes)?;
            }
            Ok(())
        }
        PeerMutation::Remove { .. } => Ok(()),
    }
}

fn validate_peer_prefixes_against_other_peers(
    observed: &ObservedWireGuardDevice,
    public_key: &PublicKey,
    prefixes: &[NetworkPrefix],
) -> Result<(), WireGuardValidationError> {
    validate_allowed_ips(prefixes)?;
    for existing in &observed.peers {
        if &existing.public_key == public_key {
            continue;
        }
        if prefixes.iter().any(|prefix| {
            existing
                .allowed_ips
                .iter()
                .any(|current| prefixes_overlap(prefix, current))
        }) {
            return Err(WireGuardValidationError::ConflictingAllowedIps);
        }
    }
    Ok(())
}

/// Whether two observations describe the same device configuration.
///
/// Telemetry (latest handshake and byte counters) is excluded, and peers and
/// their AllowedIPs are compared without regard to ordering because a UAPI
/// dump does not promise either.
pub fn same_observed_configuration(
    left: &ObservedWireGuardDevice,
    right: &ObservedWireGuardDevice,
) -> bool {
    if left.interface != right.interface
        || left.public_key != right.public_key
        || left.listen_port != right.listen_port
        || left.peers.len() != right.peers.len()
    {
        return false;
    }
    left.peers.iter().all(|left_peer| {
        right
            .peers
            .iter()
            .find(|right_peer| right_peer.public_key == left_peer.public_key)
            .is_some_and(|right_peer| observed_peer_configuration_matches(left_peer, right_peer))
    })
}

fn observed_peer_configuration_matches(
    left: &ObservedWireGuardPeer,
    right: &ObservedWireGuardPeer,
) -> bool {
    left.persistent_keepalive_seconds == right.persistent_keepalive_seconds
        && left.endpoint == right.endpoint
        && left.preshared_key_configured == right.preshared_key_configured
        && left.allowed_ips.len() == right.allowed_ips.len()
        && left
            .allowed_ips
            .iter()
            .all(|prefix| right.allowed_ips.contains(prefix))
}

/// Checks that an observed device fits the bounds the protocol frame is sized
/// for, failing closed rather than emitting an unbounded observation.
pub(crate) fn validate_observed_bounds(
    device: &ObservedWireGuardDevice,
) -> Result<(), WireGuardValidationError> {
    if device.peers.len() > MAX_OBSERVED_PEERS {
        return Err(WireGuardValidationError::BackendFailure);
    }
    let total = device
        .peers
        .iter()
        .try_fold(0usize, |total, peer| {
            total.checked_add(peer.allowed_ips.len())
        })
        .ok_or(WireGuardValidationError::BackendFailure)?;
    if total > MAX_OBSERVED_ALLOWED_IPS {
        return Err(WireGuardValidationError::BackendFailure);
    }
    Ok(())
}

pub fn cleared_endpoint() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> PublicKey {
        PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap()
    }

    #[test]
    fn observed_bounds_reject_more_than_the_peer_and_allowed_ip_limits() {
        let device = |peers: Vec<ObservedWireGuardPeer>| ObservedWireGuardDevice {
            interface: "wg0".parse().unwrap(),
            public_key: None,
            listen_port: None,
            peers,
        };
        let peer = ObservedWireGuardPeer {
            public_key: key(),
            allowed_ips: Vec::new(),
            persistent_keepalive_seconds: None,
            endpoint: None,
            latest_handshake: None,
            rx_bytes: None,
            tx_bytes: None,
            preshared_key_configured: false,
        };
        let too_many_peers = device(vec![peer.clone(); MAX_OBSERVED_PEERS + 1]);
        assert_eq!(
            validate_observed_bounds(&too_many_peers),
            Err(WireGuardValidationError::BackendFailure)
        );
        let prefix: NetworkPrefix = "10.0.0.1/32".parse().unwrap();
        let mut heavy = peer;
        heavy.allowed_ips = vec![prefix; MAX_OBSERVED_ALLOWED_IPS + 1];
        let too_many_allowed = device(vec![heavy]);
        assert_eq!(
            validate_observed_bounds(&too_many_allowed),
            Err(WireGuardValidationError::BackendFailure)
        );
    }

    #[test]
    fn update_semantics_distinguish_keep_clear_and_set() {
        let keep = WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: None,
        };
        assert_eq!(
            validate_device_patch(&keep),
            Err(WireGuardValidationError::EmptyPatch)
        );
        let clear = WireGuardDevicePatch {
            private_key: FieldUpdate::Clear,
            listen_port: FieldUpdate::Keep,
            peer: None,
        };
        assert!(validate_device_patch(&clear).is_ok());
        let invalid = WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Set(0),
            peer: None,
        };
        assert_eq!(
            validate_device_patch(&invalid),
            Err(WireGuardValidationError::InvalidListenPort)
        );
        assert_eq!(
            key().expose(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
    }

    #[test]
    fn allowed_ip_validation_rejects_duplicates_and_detects_cross_peer_overlap() {
        let prefix: NetworkPrefix = "10.8.0.0/24".parse().unwrap();
        let host: NetworkPrefix = "10.8.0.2/32".parse().unwrap();
        assert_eq!(
            validate_allowed_ips(&[prefix.clone(), prefix.clone()]),
            Err(WireGuardValidationError::DuplicateAllowedIp)
        );
        assert!(prefixes_overlap(&prefix, &host));
        let other_family: NetworkPrefix = "2001:db8::/64".parse().unwrap();
        assert!(!prefixes_overlap(&prefix, &other_family));
    }

    #[test]
    fn secret_debug_is_redacted_inside_protocol_operation() {
        let secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned();
        let patch = WireGuardDevicePatch {
            private_key: FieldUpdate::Set(PrivateKey::new(secret.clone()).unwrap()),
            listen_port: FieldUpdate::Keep,
            peer: None,
        };
        assert!(!format!("{patch:?}").contains(&secret));
        let encoded = serde_json::to_string(&patch).unwrap();
        let decoded: WireGuardDevicePatch = serde_json::from_str(&encoded).unwrap();
        assert!(!format!("{decoded:?}").contains(&secret));
    }

    fn other_key() -> PublicKey {
        PublicKey::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into()).unwrap()
    }

    fn third_key() -> PublicKey {
        PublicKey::new("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into()).unwrap()
    }

    fn observed_peer(
        public_key: PublicKey,
        allowed_ips: &[&str],
        endpoint: Option<SocketAddr>,
        persistent_keepalive_seconds: Option<u16>,
    ) -> ObservedWireGuardPeer {
        ObservedWireGuardPeer {
            public_key,
            allowed_ips: allowed_ips
                .iter()
                .map(|prefix| prefix.parse().unwrap())
                .collect(),
            persistent_keepalive_seconds,
            endpoint,
            latest_handshake: None,
            rx_bytes: None,
            tx_bytes: None,
            preshared_key_configured: false,
        }
    }

    fn observed_device(peers: Vec<ObservedWireGuardPeer>) -> ObservedWireGuardDevice {
        ObservedWireGuardDevice {
            interface: "wg0".parse().unwrap(),
            public_key: Some(other_key()),
            listen_port: Some(51820),
            peers,
        }
    }

    fn peer_update(
        public_key: PublicKey,
        allowed_ips: FieldUpdate<Vec<NetworkPrefix>>,
    ) -> WireGuardDevicePatch {
        WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Update(WireGuardPeerPatch {
                public_key,
                preshared_key: FieldUpdate::Keep,
                allowed_ips,
                persistent_keepalive_seconds: FieldUpdate::Keep,
                endpoint: FieldUpdate::Keep,
            })),
        }
    }

    #[test]
    fn observed_patch_validation_enforces_peer_existence_and_overlap() {
        let existing_one = key();
        let existing_two = other_key();
        let missing = third_key();
        let device = observed_device(vec![
            observed_peer(existing_one.clone(), &["10.0.0.0/24"], None, None),
            observed_peer(existing_two.clone(), &["10.1.0.0/24"], None, None),
        ]);

        let add_existing = WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Add(DesiredWireGuardPeer {
                public_key: existing_one.clone(),
                preshared_key: None,
                allowed_ips: vec!["10.2.0.0/24".parse().unwrap()],
                persistent_keepalive_seconds: None,
                endpoint: None,
            })),
        };
        assert_eq!(
            validate_patch_against_observed_device(&add_existing, &device),
            Err(WireGuardValidationError::PeerAlreadyExists)
        );

        let update_missing = peer_update(
            missing.clone(),
            FieldUpdate::Set(vec!["10.2.0.0/24".parse().unwrap()]),
        );
        assert_eq!(
            validate_patch_against_observed_device(&update_missing, &device),
            Err(WireGuardValidationError::PeerNotFound)
        );

        let conflicting_update = peer_update(
            existing_two.clone(),
            FieldUpdate::Set(vec!["10.0.0.10/32".parse().unwrap()]),
        );
        assert_eq!(
            validate_patch_against_observed_device(&conflicting_update, &device),
            Err(WireGuardValidationError::ConflictingAllowedIps)
        );

        let self_update = peer_update(
            existing_one.clone(),
            FieldUpdate::Set(vec!["10.0.0.10/32".parse().unwrap()]),
        );
        assert!(validate_patch_against_observed_device(&self_update, &device).is_ok());

        let conflicting_add = WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Add(DesiredWireGuardPeer {
                public_key: missing.clone(),
                preshared_key: None,
                allowed_ips: vec!["10.1.0.200/32".parse().unwrap()],
                persistent_keepalive_seconds: None,
                endpoint: None,
            })),
        };
        assert_eq!(
            validate_patch_against_observed_device(&conflicting_add, &device),
            Err(WireGuardValidationError::ConflictingAllowedIps)
        );

        let valid_add = WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Add(DesiredWireGuardPeer {
                public_key: missing,
                preshared_key: None,
                allowed_ips: vec!["10.2.0.0/24".parse().unwrap()],
                persistent_keepalive_seconds: None,
                endpoint: None,
            })),
        };
        assert!(validate_patch_against_observed_device(&valid_add, &device).is_ok());
        let remove_absent = WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Remove {
                public_key: third_key(),
            }),
        };
        assert!(validate_patch_against_observed_device(&remove_absent, &device).is_ok());
    }

    #[test]
    fn observed_configuration_comparison_ignores_telemetry_and_ordering() {
        let first_key = key();
        let second_key = other_key();
        let endpoint_a: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let endpoint_b: SocketAddr = "192.0.2.2:51820".parse().unwrap();

        let first = observed_peer(
            first_key.clone(),
            &["10.0.0.2/32", "10.0.0.0/24"],
            Some(endpoint_a),
            Some(25),
        );
        let second = observed_peer(second_key.clone(), &["10.1.0.0/24"], Some(endpoint_b), None);
        let mut left = observed_device(vec![first, second]);
        left.peers[0].latest_handshake = Some(std::time::Duration::from_secs(10));
        left.peers[0].rx_bytes = Some(100);

        let mut reordered = observed_device(vec![
            observed_peer(second_key.clone(), &["10.1.0.0/24"], Some(endpoint_b), None),
            observed_peer(
                first_key.clone(),
                &["10.0.0.0/24", "10.0.0.2/32"],
                Some(endpoint_a),
                Some(25),
            ),
        ]);
        reordered.peers[1].latest_handshake = Some(std::time::Duration::from_secs(99));
        reordered.peers[1].tx_bytes = Some(999);
        assert!(same_observed_configuration(&left, &reordered));

        let mut changed = reordered.clone();
        changed.peers[0].endpoint = None;
        assert!(!same_observed_configuration(&left, &changed));

        let mut changed = reordered.clone();
        changed.peers[0].allowed_ips = vec!["10.2.0.0/24".parse().unwrap()];
        assert!(!same_observed_configuration(&left, &changed));

        let mut changed = reordered.clone();
        changed.peers[0].preshared_key_configured = true;
        assert!(!same_observed_configuration(&left, &changed));

        let mut changed = reordered.clone();
        changed.listen_port = Some(51821);
        assert!(!same_observed_configuration(&left, &changed));

        let mut changed = reordered;
        changed.peers.pop();
        assert!(!same_observed_configuration(&left, &changed));
    }
}
