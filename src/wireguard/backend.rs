use super::*;
use crate::domain::{AmneziaInterfaceProfile, DataplaneProtocol};
use crate::wireguard::amnezia::AmneziaWireguardHandle;
use base64::{engine::general_purpose::STANDARD, Engine};
use nl_wireguard::{
    new_connection, WireguardHandle, WireguardParsed, WireguardParsedPeerFlags, WireguardPeerParsed,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
};
use tokio::task::JoinHandle;
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, Default)]
pub struct WireGuardBackend;

/// Protocol-selected generic-netlink handle. Stock WireGuard uses family
/// `wireguard` version 1; AmneziaWG uses family `amneziawg` version 3.
pub(crate) enum KernelWireguardHandle {
    WireGuard(WireguardHandle),
    AmneziaWireGuard(AmneziaWireguardHandle),
}

impl KernelWireguardHandle {
    pub(crate) async fn connect(
        protocol: DataplaneProtocol,
    ) -> Result<(JoinHandle<()>, Self), WireGuardValidationError> {
        match protocol {
            DataplaneProtocol::WireGuard => {
                let (connection, handle, _) = new_connection().map_err(classify_io_error)?;
                let join = tokio::spawn(connection);
                Ok((join, Self::WireGuard(handle)))
            }
            DataplaneProtocol::AmneziaWireGuard => {
                let (join, handle) = AmneziaWireguardHandle::connect().await?;
                Ok((join, Self::AmneziaWireGuard(handle)))
            }
        }
    }

    async fn get_by_name(
        &mut self,
        interface: &str,
    ) -> Result<WireguardParsed, WireGuardValidationError> {
        match self {
            Self::WireGuard(handle) => handle
                .get_by_name(interface)
                .await
                .map_err(classify_netlink_error),
            Self::AmneziaWireGuard(handle) => handle.get_by_name(interface).await,
        }
    }

    async fn set(&mut self, parsed: WireguardParsed) -> Result<(), WireGuardValidationError> {
        match self {
            Self::WireGuard(handle) => handle.set(parsed).await.map_err(classify_netlink_error),
            Self::AmneziaWireGuard(handle) => handle.set(parsed).await,
        }
    }

    async fn set_amnezia_profile(
        &mut self,
        interface: &InterfaceName,
        profile: &AmneziaInterfaceProfile,
    ) -> Result<(), WireGuardValidationError> {
        match self {
            Self::AmneziaWireGuard(handle) => handle.set_profile(interface.as_str(), profile).await,
            Self::WireGuard(_) => Err(WireGuardValidationError::UnsupportedBackend),
        }
    }
}

impl WireGuardBackend {
    pub fn observe_device(
        &self,
        interface: &InterfaceName,
        protocol: DataplaneProtocol,
    ) -> Result<ObservedWireGuardDevice, WireGuardValidationError> {
        let runtime = backend_runtime()?;
        runtime.block_on(async {
            let (_connection, mut handle) = KernelWireguardHandle::connect(protocol).await?;
            observe_device_with_handle(interface, &mut handle).await
        })
    }

    pub fn apply_patch(
        &self,
        interface: &InterfaceName,
        protocol: DataplaneProtocol,
        patch: WireGuardDevicePatch,
    ) -> Result<WireGuardApplyReceipt, WireGuardValidationError> {
        let runtime = backend_runtime()?;
        runtime.block_on(async {
            let (_connection, mut handle) = KernelWireguardHandle::connect(protocol).await?;
            let disposition =
                apply_patches_with_handle(interface, std::slice::from_ref(&patch), &mut handle)
                    .await?;
            Ok(WireGuardApplyReceipt {
                interface: interface.clone(),
                disposition,
            })
        })
    }
}

/// Validates every patch before any kernel write, naming the failing offset.
fn validate_patches(
    patches: &[WireGuardDevicePatch],
) -> Result<(), (usize, WireGuardValidationError)> {
    for (index, patch) in patches.iter().enumerate() {
        validate_device_patch(patch).map_err(|error| (index, error))?;
    }
    Ok(())
}

/// Applies one or more device patches in order, reporting the failing patch's
/// offset when one fails.
///
/// Every patch is validated before the first kernel write, so invalid input
/// still applies nothing. A valid batch is applied one patch at a time: each
/// `set` is built against the simulated state left by the previous patches, so
/// a partial failure reports exactly which patch the kernel refused.
///
/// The caller supplies an already-connected handle. One pre-mutation device dump
/// is performed for the whole batch.
pub(crate) async fn apply_patches_with_handle_indexed(
    interface: &InterfaceName,
    patches: &[WireGuardDevicePatch],
    handle: &mut KernelWireguardHandle,
) -> Result<ApplyDisposition, (usize, WireGuardValidationError)> {
    if patches.is_empty() {
        return Ok(ApplyDisposition::NoChange);
    }
    validate_patches(patches)?;
    let mut observed = get_device(handle, interface)
        .await
        .map_err(|error| (0, error))?;
    let mut simulated = observed.clone();
    let mut applied_any = false;
    for (index, patch) in patches.iter().enumerate() {
        let mut no_change = false;
        let partial = match build_patch(interface, patch, &simulated, &mut no_change) {
            Ok(partial) => partial,
            Err(error) => {
                zeroize_kernel_secrets(&mut observed);
                zeroize_kernel_secrets(&mut simulated);
                return Err((index, error));
            }
        };
        let changed = partial.private_key.is_some()
            || partial.listen_port.is_some()
            || partial.peers.is_some()
            || !no_change;
        if !changed {
            continue;
        }
        if let Some(peers) = &partial.peers {
            for peer in peers {
                merge_simulated_peer(&mut simulated, peer);
            }
        }
        if let Err(error) = handle.set(partial).await {
            zeroize_kernel_secrets(&mut observed);
            zeroize_kernel_secrets(&mut simulated);
            return Err((index, error));
        }
        applied_any = true;
    }
    zeroize_kernel_secrets(&mut observed);
    zeroize_kernel_secrets(&mut simulated);
    Ok(if applied_any {
        ApplyDisposition::Applied
    } else {
        ApplyDisposition::NoChange
    })
}

/// Applies one or more device patches, collapsing a failure to its category.
pub(crate) async fn apply_patches_with_handle(
    interface: &InterfaceName,
    patches: &[WireGuardDevicePatch],
    handle: &mut KernelWireguardHandle,
) -> Result<ApplyDisposition, WireGuardValidationError> {
    apply_patches_with_handle_indexed(interface, patches, handle)
        .await
        .map_err(|(_, error)| error)
}

fn backend_runtime() -> Result<tokio::runtime::Runtime, WireGuardValidationError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| WireGuardValidationError::BackendFailure)
}

pub(crate) async fn observe_device_with_handle(
    interface: &InterfaceName,
    handle: &mut KernelWireguardHandle,
) -> Result<ObservedWireGuardDevice, WireGuardValidationError> {
    let mut parsed = get_device(handle, interface).await?;
    let observed = convert_observed(interface.clone(), &parsed);
    zeroize_kernel_secrets(&mut parsed);
    observed
}

/// Applies the bounded AmneziaWG profile through the AmneziaWG family.
pub(crate) async fn apply_amnezia_profile_with_handle(
    interface: &InterfaceName,
    profile: &AmneziaInterfaceProfile,
    handle: &mut KernelWireguardHandle,
) -> Result<(), WireGuardValidationError> {
    handle.set_amnezia_profile(interface, profile).await
}

pub(crate) fn amneziawg_family_available() -> Result<bool, WireGuardValidationError> {
    let runtime = backend_runtime()?;
    runtime.block_on(crate::wireguard::amnezia::family_available())
}

async fn get_device(
    handle: &mut KernelWireguardHandle,
    interface: &InterfaceName,
) -> Result<WireguardParsed, WireGuardValidationError> {
    handle.get_by_name(interface.as_str()).await
}

fn classify_io_error(error: std::io::Error) -> WireGuardValidationError {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => WireGuardValidationError::PermissionDenied,
        std::io::ErrorKind::Unsupported => WireGuardValidationError::UnsupportedBackend,
        _ => WireGuardValidationError::BackendFailure,
    }
}

fn classify_netlink_error(error: nl_wireguard::WireguardError) -> WireGuardValidationError {
    match error.kind {
        nl_wireguard::ErrorKind::InvalidKey => WireGuardValidationError::InvalidKey,
        nl_wireguard::ErrorKind::InvalidInput => WireGuardValidationError::InvalidBackendInput,
        nl_wireguard::ErrorKind::NetlinkError => {
            let message = error.msg.to_ascii_lowercase();
            if message.contains("operation not permitted") || message.contains("permission denied")
            {
                WireGuardValidationError::PermissionDenied
            } else if message.contains("operation not supported")
                || message.contains("protocol not supported")
            {
                WireGuardValidationError::UnsupportedBackend
            } else if message.contains("no such device") || message.contains("device not found") {
                WireGuardValidationError::InterfaceUnavailable
            } else {
                WireGuardValidationError::KernelRejected
            }
        }
        _ => WireGuardValidationError::BackendFailure,
    }
}

fn convert_observed(
    interface: InterfaceName,
    parsed: &WireguardParsed,
) -> Result<ObservedWireGuardDevice, WireGuardValidationError> {
    let peers = parsed.peers.as_deref().unwrap_or_default();
    if peers.len() > MAX_OBSERVED_PEERS {
        return Err(WireGuardValidationError::BackendFailure);
    }
    let mut observed_peers = Vec::with_capacity(peers.len());
    for peer in peers {
        let Some(key) = &peer.public_key else {
            continue;
        };
        let public_key =
            PublicKey::new(key.clone()).map_err(|_| WireGuardValidationError::BackendFailure)?;
        let allowed_ips = peer
            .allowed_ips
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|ip| {
                let network = match ip.ip_addr {
                    IpAddr::V4(addr) => format!("{addr}/{}", ip.prefix_length),
                    IpAddr::V6(addr) => format!("{addr}/{}", ip.prefix_length),
                };
                NetworkPrefix::from_str(&network)
                    .map_err(|_| WireGuardValidationError::BackendFailure)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let preshared_key_configured = peer
            .preshared_key
            .as_deref()
            .is_some_and(preshared_key_is_configured);
        observed_peers.push(ObservedWireGuardPeer {
            public_key,
            allowed_ips,
            persistent_keepalive_seconds: peer.persistent_keepalive.filter(|seconds| *seconds != 0),
            endpoint: peer
                .endpoint
                .filter(|endpoint| !(endpoint.ip().is_unspecified() && endpoint.port() == 0)),
            latest_handshake: peer.last_handshake,
            rx_bytes: peer.rx_bytes,
            tx_bytes: peer.tx_bytes,
            preshared_key_configured,
        });
    }
    let device = ObservedWireGuardDevice {
        interface,
        public_key: parsed
            .public_key
            .as_ref()
            .and_then(|key| PublicKey::new(key.clone()).ok()),
        listen_port: parsed.listen_port,
        peers: observed_peers,
    };
    validate_observed_bounds(&device)?;
    Ok(device)
}

fn build_patch(
    interface: &InterfaceName,
    patch: &WireGuardDevicePatch,
    observed: &WireguardParsed,
    no_change: &mut bool,
) -> Result<WireguardParsed, WireGuardValidationError> {
    let mut config = WireguardParsed::default();
    config.iface_name = Some(interface.as_str().to_owned());
    match &patch.private_key {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => config.private_key = Some(STANDARD.encode([0_u8; 32])),
        FieldUpdate::Set(key) => config.private_key = Some(key.expose_secret().to_owned()),
    }
    match patch.listen_port {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => config.listen_port = Some(0),
        FieldUpdate::Set(port) => config.listen_port = Some(port),
    }
    if let Some(peer_mutation) = &patch.peer {
        match peer_mutation {
            PeerMutation::Add(peer) => {
                if peer_exists(observed, peer.public_key.expose()) {
                    return Err(WireGuardValidationError::PeerAlreadyExists);
                }
                validate_new_peer_prefixes(observed, peer.public_key.expose(), &peer.allowed_ips)?;
                config.peers = Some(vec![make_peer(peer.clone())?]);
            }
            PeerMutation::Update(peer) => {
                if !peer_exists(observed, peer.public_key.expose()) {
                    return Err(WireGuardValidationError::PeerNotFound);
                }
                if let FieldUpdate::Set(prefixes) = &peer.allowed_ips {
                    validate_new_peer_prefixes(observed, peer.public_key.expose(), prefixes)?;
                }
                config.peers = Some(vec![update_peer(peer.clone())?]);
            }
            PeerMutation::Remove { public_key } => {
                if !peer_exists(observed, public_key.expose()) {
                    *no_change = config.private_key.is_none() && config.listen_port.is_none();
                } else {
                    config.peers = Some(vec![WireguardPeerParsed::remove(public_key.expose())]);
                }
            }
        }
    }
    if *no_change && (config.private_key.is_some() || config.listen_port.is_some()) {
        return Err(WireGuardValidationError::EmptyPatch);
    }
    Ok(config)
}

fn make_peer(peer: DesiredWireGuardPeer) -> Result<WireguardPeerParsed, WireGuardValidationError> {
    let mut parsed = WireguardPeerParsed::default();
    parsed.public_key = Some(peer.public_key.expose().to_owned());
    parsed.preshared_key = peer.preshared_key.map(|key| key.expose_secret().to_owned());
    parsed.allowed_ips = Some(to_kernel_allowed_ips(&peer.allowed_ips)?);
    parsed.persistent_keepalive = peer.persistent_keepalive_seconds;
    parsed.endpoint = peer.endpoint;
    parsed.flags = Some(vec![WireguardParsedPeerFlags::ReplaceAllowedIps]);
    Ok(parsed)
}

fn update_peer(peer: WireGuardPeerPatch) -> Result<WireguardPeerParsed, WireGuardValidationError> {
    let mut parsed = WireguardPeerParsed::default();
    parsed.public_key = Some(peer.public_key.expose().to_owned());
    match peer.preshared_key {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => parsed.preshared_key = Some(STANDARD.encode([0_u8; 32])),
        FieldUpdate::Set(key) => parsed.preshared_key = Some(key.expose_secret().to_owned()),
    }
    match peer.allowed_ips {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => {
            parsed.allowed_ips = Some(Vec::new());
            parsed.flags = Some(vec![WireguardParsedPeerFlags::ReplaceAllowedIps]);
        }
        FieldUpdate::Set(prefixes) => {
            parsed.allowed_ips = Some(to_kernel_allowed_ips(&prefixes)?);
            parsed.flags = Some(vec![WireguardParsedPeerFlags::ReplaceAllowedIps]);
        }
    }
    match peer.persistent_keepalive_seconds {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => parsed.persistent_keepalive = Some(0),
        FieldUpdate::Set(seconds) => parsed.persistent_keepalive = Some(seconds),
    }
    match peer.endpoint {
        FieldUpdate::Keep => {}
        FieldUpdate::Clear => {
            parsed.endpoint = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        }
        FieldUpdate::Set(endpoint) => parsed.endpoint = Some(endpoint),
    }
    Ok(parsed)
}

fn to_kernel_allowed_ips(
    prefixes: &[NetworkPrefix],
) -> Result<Vec<nl_wireguard::WireguardIpAddress>, WireGuardValidationError> {
    validate_allowed_ips(prefixes)?;
    prefixes
        .iter()
        .map(|prefix| {
            let network = prefix.network();
            Ok(nl_wireguard::WireguardIpAddress {
                ip_addr: network.addr(),
                prefix_length: network.prefix_len(),
                flags: None,
            })
        })
        .collect()
}

fn merge_simulated_peer(simulated: &mut WireguardParsed, peer: &WireguardPeerParsed) {
    let peers = simulated.peers.get_or_insert_with(Vec::new);
    if let Some(public_key) = peer.public_key.as_deref() {
        if let Some(existing) = peers
            .iter_mut()
            .find(|entry| entry.public_key.as_deref() == Some(public_key))
        {
            if peer.flags.as_ref().is_some_and(|flags| {
                flags
                    .iter()
                    .any(|flag| matches!(flag, WireguardParsedPeerFlags::RemoveMe))
            }) {
                peers.retain(|entry| entry.public_key.as_deref() != Some(public_key));
                return;
            }
            if let Some(allowed_ips) = &peer.allowed_ips {
                existing.allowed_ips = Some(allowed_ips.clone());
            }
            if peer.preshared_key.is_some() {
                existing.preshared_key = peer.preshared_key.clone();
            }
            if peer.persistent_keepalive.is_some() {
                existing.persistent_keepalive = peer.persistent_keepalive;
            }
            if peer.endpoint.is_some() {
                existing.endpoint = peer.endpoint;
            }
            return;
        }
    }
    peers.push(peer.clone());
}

fn peer_exists(device: &WireguardParsed, key: &str) -> bool {
    device
        .peers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|peer| peer.public_key.as_deref() == Some(key))
}

fn validate_new_peer_prefixes(
    device: &WireguardParsed,
    key: &str,
    prefixes: &[NetworkPrefix],
) -> Result<(), WireGuardValidationError> {
    validate_allowed_ips(prefixes)?;
    for existing in device.peers.as_deref().unwrap_or_default() {
        if existing.public_key.as_deref() == Some(key) {
            continue;
        }
        for current in existing.allowed_ips.as_deref().unwrap_or_default() {
            let current = match current.ip_addr {
                IpAddr::V4(addr) => format!("{addr}/{}", current.prefix_length),
                IpAddr::V6(addr) => format!("{addr}/{}", current.prefix_length),
            }
            .parse::<NetworkPrefix>()
            .map_err(|_| WireGuardValidationError::BackendFailure)?;
            if prefixes
                .iter()
                .any(|prefix| prefixes_overlap(prefix, &current))
            {
                return Err(WireGuardValidationError::ConflictingAllowedIps);
            }
        }
    }
    Ok(())
}

fn preshared_key_is_configured(value: &str) -> bool {
    STANDARD
        .decode(value)
        .ok()
        .is_some_and(|bytes| bytes.len() == 32 && bytes.iter().any(|byte| *byte != 0))
}

fn zeroize_kernel_secrets(parsed: &mut WireguardParsed) {
    if let Some(private_key) = &mut parsed.private_key {
        private_key.zeroize();
    }
    for peer in parsed.peers.iter_mut().flatten() {
        if let Some(preshared_key) = &mut peer.preshared_key {
            preshared_key.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observed_device_conversion_omits_secrets_and_preserves_telemetry() {
        let mut peer = WireguardPeerParsed::default();
        peer.public_key = Some("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into());
        peer.preshared_key = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
        peer.allowed_ips = Some(vec![nl_wireguard::WireguardIpAddress {
            ip_addr: "10.8.0.2".parse().unwrap(),
            prefix_length: 32,
            flags: None,
        }]);
        peer.persistent_keepalive = Some(25);
        peer.endpoint = Some("192.0.2.1:51820".parse().unwrap());
        peer.last_handshake = Some(std::time::Duration::from_secs(5));
        peer.rx_bytes = Some(10);
        peer.tx_bytes = Some(20);
        let mut parsed = WireguardParsed::default();
        parsed.iface_name = Some("wg0".into());
        parsed.public_key = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
        parsed.private_key = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
        parsed.listen_port = Some(51820);
        parsed.peers = Some(vec![peer]);
        let observed = convert_observed("wg0".parse().unwrap(), &parsed).unwrap();
        let display = format!("{observed:?}");
        assert!(!display.contains("preshared_key:"));
        assert!(!observed.peers[0].preshared_key_configured);
        assert!(display.contains("10"));
        assert_eq!(observed.peers[0].rx_bytes, Some(10));
    }

    #[test]
    fn malformed_batch_validation_reports_the_failing_patch_offset() {
        let valid = WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Set(51820),
            peer: None,
        };
        let invalid = WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Set(0),
            peer: None,
        };
        assert_eq!(
            validate_patches(&[valid.clone(), invalid]),
            Err((1, WireGuardValidationError::InvalidListenPort))
        );
        assert!(validate_patches(std::slice::from_ref(&valid)).is_ok());
    }

    #[test]
    fn an_observed_device_over_the_allowed_ip_bound_fails_closed() {
        fn make_peer(base: u8, count: usize) -> WireguardPeerParsed {
            let mut peer = WireguardPeerParsed::default();
            peer.public_key = Some("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into());
            peer.allowed_ips = Some(
                (0..count)
                    .map(|index| nl_wireguard::WireguardIpAddress {
                        ip_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                            10,
                            base,
                            (index / 256) as u8,
                            (index % 256) as u8,
                        )),
                        prefix_length: 32,
                        flags: None,
                    })
                    .collect(),
            );
            peer
        }
        let mut peers = (0..256)
            .map(|base| make_peer(base as u8, 256))
            .collect::<Vec<_>>();
        let mut parsed = WireguardParsed::default();
        parsed.peers = Some(peers.clone());
        assert!(convert_observed("wg0".parse().unwrap(), &parsed).is_ok());

        peers.push(make_peer(255, 1));
        parsed.peers = Some(peers);
        assert!(matches!(
            convert_observed("wg0".parse().unwrap(), &parsed),
            Err(WireGuardValidationError::BackendFailure)
        ));
    }

    #[test]
    fn a_nonzero_preshared_key_is_recorded_as_presence_and_then_wiped() {
        let mut peer = WireguardPeerParsed::default();
        peer.public_key = Some("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into());
        peer.preshared_key = Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBE=".into());
        let mut parsed = WireguardParsed::default();
        parsed.peers = Some(vec![peer]);
        let observed = convert_observed("wg0".parse().unwrap(), &parsed).unwrap();
        assert!(observed.peers[0].preshared_key_configured);
        assert!(!format!("{observed:?}").contains("BBBBBBBB"));
        let public_key =
            crate::domain::PublicKey::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into())
                .unwrap();
        let cleared = update_peer(WireGuardPeerPatch {
            public_key: public_key.clone(),
            preshared_key: FieldUpdate::Clear,
            allowed_ips: FieldUpdate::Keep,
            persistent_keepalive_seconds: FieldUpdate::Keep,
            endpoint: FieldUpdate::Keep,
        })
        .unwrap();
        assert_eq!(
            cleared.preshared_key.as_deref(),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        );
        let set = update_peer(WireGuardPeerPatch {
            public_key,
            preshared_key: FieldUpdate::Set(
                crate::domain::PresharedKey::new(
                    "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBE=".into(),
                )
                .unwrap(),
            ),
            allowed_ips: FieldUpdate::Keep,
            persistent_keepalive_seconds: FieldUpdate::Keep,
            endpoint: FieldUpdate::Keep,
        })
        .unwrap();
        assert_eq!(
            set.preshared_key.as_deref(),
            Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBE=")
        );
    }

    #[test]
    fn observed_device_normalizes_disabled_keepalive_to_none() {
        let mut peer = WireguardPeerParsed::default();
        peer.public_key = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
        peer.persistent_keepalive = Some(0);
        peer.endpoint = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let mut parsed = WireguardParsed::default();
        parsed.peers = Some(vec![peer]);
        let observed = convert_observed("wg0".parse().unwrap(), &parsed).unwrap();
        assert_eq!(observed.peers[0].persistent_keepalive_seconds, None);
        assert_eq!(observed.peers[0].endpoint, None);
    }
}
