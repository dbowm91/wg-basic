//! Deterministic projection from persistent application state into kernel intent.
//!
//! The projector is pure: it performs no I/O, opens no connection, and never
//! calls a privileged backend. Every error it returns is a state validation
//! error and therefore must be raised before any privileged call.
//!
//! Desired durable state is projected into bounded typed wire values; no raw
//! command, sysctl path, or nftables text is constructed here.

use crate::domain::{
    DesiredNetworkPolicy as DomainNetworkPolicy, DesiredState, InterfaceName, LinkLifecycle, PeerId,
};
use std::collections::BTreeSet;

use crate::{
    firewall::{DesiredNetworkPolicy, Ipv4Forwarding, Ipv6Forwarding, NatMode},
    reconcile::{
        DesiredAddress, DesiredManagedInterface, DesiredManagedPeer, DesiredWireGuardConfiguration,
        ManagedRoute, OwnershipDeclaration, ResourcePresence,
    },
};

/// A projection failure.
///
/// These are state validation problems, not backend problems, so a caller can
/// surface them without implying that the kernel was contacted.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProjectionError {
    #[error("network policy requires an IPv4 source prefix set, found none")]
    EmptyNetworkPolicyPrefixes,
    #[error("network policy source prefix {0} is unspecified")]
    UnspecifiedPolicyPrefix(String),
    #[error("interface {0} has no listen port but a present WireGuard configuration")]
    MissingListenPort(InterfaceName),
}

/// Which managed clients' peers are withheld from projected kernel intent.
///
/// Disabling a client is a *projection* decision, not a deletion: the client
/// keeps its row, its key, and its address reservation, and only its peer
/// disappears from the WireGuard configuration the kernel is asked to hold.
/// Keeping this as an explicit set of peer identifiers -- rather than reading
/// product state inside the projector -- is what keeps the projector pure and
/// its inputs inspectable.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ClientVisibility {
    /// Peers that belong to a disabled managed client.
    disabled_peer_ids: BTreeSet<PeerId>,
}

impl ClientVisibility {
    /// Every managed client's peer is projected. The pre-Phase-8 behaviour.
    pub fn all_enabled() -> Self {
        Self::default()
    }

    /// Withholds exactly the peers named here.
    pub fn withholding(mut self, peer_ids: impl IntoIterator<Item = PeerId>) -> Self {
        self.disabled_peer_ids.extend(peer_ids);
        self
    }

    /// Builds the withheld set from the product snapshot's client records.
    ///
    /// A peer with no managed client is never withheld, so unmanaged peers keep
    /// projecting exactly as they did before product semantics existed. A peer
    /// referenced by more than one managed client is withheld only when every
    /// referencing client is disabled; one enabled client still needs it.
    pub fn from_product(state: &DesiredState, product: &crate::state::ProductState) -> Self {
        let mut visibility = Self::default();
        for interface in &state.interfaces {
            for peer in &interface.peers {
                let mut referenced = false;
                let mut any_enabled = false;
                for client in &interface.clients {
                    if client.peer_id != peer.id {
                        continue;
                    }
                    referenced = true;
                    // A client missing from the product snapshot predates
                    // product settings and stays projected.
                    let disabled = product
                        .clients
                        .get(&client.id)
                        .is_some_and(|record| !record.settings.enabled.is_enabled());
                    if !disabled {
                        any_enabled = true;
                        break;
                    }
                }
                if referenced && !any_enabled {
                    visibility.disabled_peer_ids.insert(peer.id);
                }
            }
        }
        visibility
    }

    fn projects(&self, peer_id: PeerId) -> bool {
        !self.disabled_peer_ids.contains(&peer_id)
    }
}

/// The kernel intent derived from one persisted snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedNetworkIntent {
    /// One entry per managed interface, in snapshot order.
    pub interfaces: Vec<DesiredManagedInterface>,
    /// The typed dual-stack policy, when the snapshot declares one.
    pub network_policy: Option<DesiredNetworkPolicy>,
    /// The interfaces whose link should exist but which currently have no peers.
    ///
    /// Kept outside the kernel type so a caller can report a configuration that
    /// is valid but has nothing to apply.
    pub interface_names: Vec<InterfaceName>,
}

/// Projects a persisted snapshot into kernel intent.
///
/// Determinism: interface, address, route, and peer order follow the snapshot
/// order exactly, and no map iteration or clock read affects the result.
///
/// The same projection runs on Linux and Darwin. The Darwin backends
/// interpret the typed intent with their own address, route, and PF
/// implementations.
pub fn project(
    state: &DesiredState,
    installation_id: crate::domain::InstallationId,
    visibility: &ClientVisibility,
) -> Result<ResolvedNetworkIntent, ProjectionError> {
    let mut interfaces = Vec::with_capacity(state.interfaces.len());
    let mut interface_names = Vec::with_capacity(state.interfaces.len());

    for interface in &state.interfaces {
        interface_names.push(interface.name.clone());
        interfaces.push(project_interface(interface, installation_id, visibility)?);
    }

    let network_policy = match &state.network_policy {
        Some(policy) => Some(project_network_policy(policy)?),
        None => None,
    };

    Ok(ResolvedNetworkIntent {
        interfaces,
        network_policy,
        interface_names,
    })
}

fn project_interface(
    interface: &crate::domain::DesiredInterface,
    installation_id: crate::domain::InstallationId,
    visibility: &ClientVisibility,
) -> Result<DesiredManagedInterface, ProjectionError> {
    let present = interface.lifecycle == LinkLifecycle::Present;
    let listen_port = match interface.listen_port {
        Some(port) => port,
        None if present => return Err(ProjectionError::MissingListenPort(interface.name.clone())),
        None => 0,
    };

    let wireguard = if interface.lifecycle == LinkLifecycle::Absent {
        None
    } else {
        Some(DesiredWireGuardConfiguration {
            private_key: interface.private_key.clone(),
            listen_port,
            manage_all_peers: interface.manage_all_peers,
            peers: interface
                .peers
                .iter()
                // A disabled managed client's peer is withheld from kernel
                // intent while its row, key, and address stay in durable state.
                // Re-enabling restores the identical peer rather than a new one.
                .filter(|peer| visibility.projects(peer.id))
                .map(|peer| DesiredManagedPeer {
                    public_key: peer.public_key.clone(),
                    preshared_key: peer.preshared_key.clone(),
                    allowed_ips: peer.allowed_ips.clone(),
                    persistent_keepalive_seconds: peer.persistent_keepalive_seconds,
                    endpoint: peer.endpoint,
                })
                .collect(),
        })
    };

    let addresses = interface
        .addresses
        .iter()
        .map(|address| DesiredAddress {
            address: address.address,
            presence: match address.presence {
                crate::domain::ResourcePresence::Present => ResourcePresence::Present,
                crate::domain::ResourcePresence::Absent => ResourcePresence::Absent,
            },
        })
        .collect();

    let routes = interface
        .routes
        .iter()
        .map(|route| ManagedRoute {
            destination: route.destination.clone(),
            gateway: route.gateway,
            presence: match route.presence {
                crate::domain::ResourcePresence::Present => ResourcePresence::Present,
                crate::domain::ResourcePresence::Absent => ResourcePresence::Absent,
            },
        })
        .collect();

    let link_mtu = wireguard
        .as_ref()
        .map(|_| crate::reconcile::DEFAULT_WIREGUARD_LINK_MTU);
    Ok(DesiredManagedInterface {
        interface: interface.name.clone(),
        owner_tag: crate::domain::OwnerTag::new(installation_id, interface.id),
        ownership: match interface.ownership {
            crate::domain::OwnershipDeclaration::Managed => OwnershipDeclaration::Managed,
            crate::domain::OwnershipDeclaration::ObserveOnly => OwnershipDeclaration::ObserveOnly,
        },
        lifecycle: match interface.lifecycle {
            LinkLifecycle::Present => crate::reconcile::LinkLifecycle::Present,
            LinkLifecycle::Absent => crate::reconcile::LinkLifecycle::Absent,
        },
        admin_up: interface.admin_up,
        link_mtu,
        dataplane_protocol: interface.dataplane_protocol,
        amnezia_profile: interface.amnezia_profile.clone(),
        wireguard,
        addresses,
        routes,
    })
}

fn project_network_policy(
    policy: &DomainNetworkPolicy,
) -> Result<DesiredNetworkPolicy, ProjectionError> {
    if policy.source_prefixes.is_empty() {
        return Err(ProjectionError::EmptyNetworkPolicyPrefixes);
    }
    if let Some(offender) = policy
        .source_prefixes
        .iter()
        .find(|prefix| prefix.network().addr().is_unspecified())
    {
        return Err(ProjectionError::UnspecifiedPolicyPrefix(
            offender.to_string(),
        ));
    }
    if policy.ipv6_forwarding_required
        && !policy
            .source_prefixes
            .iter()
            .any(|prefix| prefix.network().addr().is_ipv6())
    {
        return Err(ProjectionError::EmptyNetworkPolicyPrefixes);
    }
    let source_prefixes: Vec<_> = policy
        .source_prefixes
        .iter()
        .filter(|prefix| prefix.network().addr().is_ipv4() || policy.ipv6_forwarding_required)
        .cloned()
        .collect();
    if source_prefixes.is_empty() {
        return Err(ProjectionError::EmptyNetworkPolicyPrefixes);
    }
    Ok(DesiredNetworkPolicy {
        mode: policy.mode,
        ipv4_forwarding: if policy.ipv4_forwarding_required {
            Ipv4Forwarding::Required
        } else {
            Ipv4Forwarding::NotRequired
        },
        ipv6_forwarding: if policy.ipv6_forwarding_required {
            Ipv6Forwarding::Required
        } else {
            Ipv6Forwarding::NotRequired
        },
        egress_interface: policy.egress_interface.clone(),
        source_prefixes,
        destination_prefixes: policy.destination_prefixes.clone(),
        nat: if policy.masquerade {
            NatMode::Masquerade
        } else {
            NatMode::Disabled
        },
        tunnel_ingress: policy.tunnel_ingress.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        ClientId, DesiredClient, DesiredInterface, DesiredPeer, NetworkPrefix, PeerId, PrivateKey,
        PublicKey,
    };
    use ipnet::IpNet;

    fn server_key() -> PrivateKey {
        PrivateKey::new("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".into()).unwrap()
    }

    fn state() -> DesiredState {
        let peer_id = PeerId::new();
        let address: IpNet = "10.8.0.2/32".parse().unwrap();
        DesiredState {
            interfaces: vec![DesiredInterface {
                id: crate::domain::InterfaceId::new(),
                name: "wg0".parse().unwrap(),
                dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
                amnezia_profile: None,
                ownership: crate::domain::OwnershipDeclaration::Managed,
                lifecycle: LinkLifecycle::Present,
                admin_up: Some(true),
                private_key: server_key(),
                listen_port: Some(51820),
                manage_all_peers: true,
                tunnel_prefixes: vec![NetworkPrefix::new("10.8.0.0/24".parse().unwrap())],
                addresses: vec![DesiredAddress {
                    address: "10.8.0.1/24".parse().unwrap(),
                    presence: crate::domain::ResourcePresence::Present,
                }],
                routes: vec![ManagedRoute {
                    destination: NetworkPrefix::new("10.9.0.0/16".parse().unwrap()),
                    gateway: None,
                    presence: crate::domain::ResourcePresence::Present,
                }],
                peers: vec![DesiredPeer {
                    id: peer_id,
                    public_key: PublicKey::new(
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                    )
                    .unwrap(),
                    private_key: None,
                    preshared_key: None,
                    allowed_ips: vec![NetworkPrefix::new(address)],
                    persistent_keepalive_seconds: Some(25),
                    endpoint: None,
                }],
                clients: vec![DesiredClient {
                    id: ClientId::new(),
                    peer_id,
                    assigned_address: address,
                    assigned_ipv6_address: None,
                    route_policy: Default::default(),
                    dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
                }],
            }],
            client_routes: Default::default(),
            network_policy: Some(DomainNetworkPolicy {
                wireguard_interface: "wg0".parse().unwrap(),
                mode: crate::domain::NetworkPolicyMode::Gateway,
                ipv4_forwarding_required: true,
                ipv6_forwarding_required: false,
                egress_interface: "eth0".parse().unwrap(),
                source_prefixes: vec![NetworkPrefix::new("10.8.0.0/24".parse().unwrap())],
                destination_prefixes: Vec::new(),
                masquerade: true,
                tunnel_ingress: Vec::new(),
            }),
        }
    }

    #[test]
    fn a_shared_peer_is_withheld_only_when_every_referencing_client_is_disabled() {
        use crate::product::{ClientEnabled, ClientLabel};
        use crate::state::ClientProductRecord;

        let mut state = state();
        let peer_id = state.interfaces[0].peers[0].id;
        let first_id = state.interfaces[0].clients[0].id;
        state.interfaces[0].clients.push(DesiredClient {
            id: ClientId::new(),
            peer_id,
            assigned_address: "10.8.0.3/32".parse().unwrap(),
            assigned_ipv6_address: None,
            route_policy: Default::default(),
            dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
        });
        let second_id = state.interfaces[0].clients[1].id;
        let mut product = crate::state::ProductState::default();
        for (index, id) in [first_id, second_id].into_iter().enumerate() {
            let mut record =
                ClientProductRecord::new(ClientLabel::new(format!("client-{index}")).unwrap(), 0);
            record.settings.enabled = if index == 0 {
                ClientEnabled::Disabled
            } else {
                ClientEnabled::Enabled
            };
            product.clients.insert(id, record);
        }

        let visibility = ClientVisibility::from_product(&state, &product);
        assert!(
            visibility.projects(peer_id),
            "an enabled client still needs the shared peer"
        );

        product
            .clients
            .get_mut(&second_id)
            .unwrap()
            .settings
            .enabled = ClientEnabled::Disabled;
        let visibility = ClientVisibility::from_product(&state, &product);
        assert!(
            !visibility.projects(peer_id),
            "with every referencing client disabled the peer is withheld"
        );
    }

    #[test]
    fn projection_is_deterministic_across_repeated_calls() {
        let state = state();
        let installation = crate::domain::InstallationId::new();
        let first = project(&state, installation, &ClientVisibility::all_enabled()).unwrap();
        let second = project(&state, installation, &ClientVisibility::all_enabled()).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.interfaces.len(), 1);
        assert_eq!(first.interface_names.len(), 1);
    }

    #[test]
    fn projected_interface_carries_exactly_the_kernel_shaped_intent() {
        let intent = project(
            &state(),
            crate::domain::InstallationId::new(),
            &ClientVisibility::all_enabled(),
        )
        .unwrap();
        let interface = &intent.interfaces[0];
        assert_eq!(interface.interface, "wg0".parse().unwrap());
        assert_eq!(interface.admin_up, Some(true));
        assert_eq!(interface.addresses.len(), 1);
        assert_eq!(interface.routes.len(), 1);
        let wireguard = interface
            .wireguard
            .as_ref()
            .expect("present link has configuration");
        assert_eq!(wireguard.listen_port, 51820);
        assert!(wireguard.manage_all_peers);
        assert_eq!(wireguard.peers.len(), 1);
        assert_eq!(wireguard.peers[0].persistent_keepalive_seconds, Some(25));

        let policy = intent.network_policy.expect("policy projected");
        assert_eq!(policy.egress_interface, "eth0".parse().unwrap());
        assert!(matches!(policy.nat, NatMode::Masquerade));
    }

    #[test]
    fn absent_links_project_without_wireguard_configuration() {
        let mut state = state();
        state.interfaces[0].lifecycle = LinkLifecycle::Absent;
        state.interfaces[0].admin_up = None;
        state.network_policy = None;
        let intent = project(
            &state,
            crate::domain::InstallationId::new(),
            &ClientVisibility::all_enabled(),
        )
        .unwrap();
        assert!(intent.interfaces[0].wireguard.is_none());
        assert!(intent.network_policy.is_none());
    }

    #[test]
    fn projection_includes_ipv6_policy_prefix_only_when_forwarding_is_opted_in() {
        let mut state = state();
        let prefix = NetworkPrefix::new("2001:db8::/64".parse().unwrap());
        state.interfaces[0].tunnel_prefixes.push(prefix.clone());
        let domain_policy = state.network_policy.as_mut().unwrap();
        domain_policy.source_prefixes = vec![prefix.clone()];
        domain_policy.ipv6_forwarding_required = true;
        let projected = project(
            &state,
            crate::domain::InstallationId::new(),
            &ClientVisibility::all_enabled(),
        )
        .unwrap();
        let policy = projected.network_policy.unwrap();
        assert_eq!(policy.ipv6_forwarding, Ipv6Forwarding::Required);
        assert_eq!(policy.source_prefixes, vec![prefix]);
    }

    #[test]
    fn projection_reports_the_unspecified_prefix_not_the_first_prefix() {
        let mut state = state();
        state.network_policy.as_mut().unwrap().source_prefixes = vec![
            NetworkPrefix::new("10.8.0.0/24".parse().unwrap()),
            NetworkPrefix::new("0.0.0.0/0".parse().unwrap()),
        ];
        let error = project(
            &state,
            crate::domain::InstallationId::new(),
            &ClientVisibility::all_enabled(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            ProjectionError::UnspecifiedPolicyPrefix("0.0.0.0/0".into())
        );
    }

    #[test]
    fn validation_agrees_with_projection_on_listen_port_and_policy_families() {
        use crate::domain::{validate_desired_state, StateValidationError};

        let valid = state();
        assert_eq!(validate_desired_state(&valid), Ok(()));
        assert!(project(
            &valid,
            crate::domain::InstallationId::new(),
            &ClientVisibility::all_enabled()
        )
        .is_ok());

        let mut missing_port = state();
        missing_port.interfaces[0].listen_port = None;
        assert_eq!(
            validate_desired_state(&missing_port),
            Err(StateValidationError::ListenPortRequiredForPresentLink)
        );

        let mut ipv6_only = state();
        let prefix = NetworkPrefix::new("2001:db8::/64".parse().unwrap());
        ipv6_only.interfaces[0].tunnel_prefixes.push(prefix.clone());
        let policy = ipv6_only.network_policy.as_mut().unwrap();
        policy.source_prefixes = vec![prefix];
        // An IPv6-only policy has no IPv4 source prefix to masquerade.
        policy.masquerade = false;
        assert_eq!(
            validate_desired_state(&ipv6_only),
            Err(StateValidationError::NetworkPolicyIpv4PrefixRequired)
        );
        ipv6_only
            .network_policy
            .as_mut()
            .unwrap()
            .ipv6_forwarding_required = true;
        assert_eq!(validate_desired_state(&ipv6_only), Ok(()));
        assert!(project(
            &ipv6_only,
            crate::domain::InstallationId::new(),
            &ClientVisibility::all_enabled()
        )
        .is_ok());
    }

    #[test]
    fn projection_requires_host_prefixes_for_client_assignments() {
        let mut state = state();
        state.interfaces[0].clients[0].assigned_address = "10.8.0.2/24".parse().unwrap();
        // The domain validator rejects this before projection is ever reached.
        assert!(matches!(
            crate::domain::validate_desired_state(&state),
            Err(crate::domain::StateValidationError::ClientAddressMustBeHostPrefix)
        ));
    }
}
