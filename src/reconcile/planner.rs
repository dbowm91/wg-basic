//! Pure desired-versus-observed planning for one explicitly managed interface.
//!
//! Planning is deterministic and side-effect free: it never touches a backend and
//! never observes the kernel. The resulting mutation order is the contract the
//! application service executes.

use super::model::{
    DesiredManagedInterface, LinkLifecycle, MutationKind, ObservedLinkKind,
    ObservedManagedInterface, ObservedRoute, OwnershipDeclaration, PlannedAction, ReconcileError,
    ReconcilePlanSummary, ResourcePresence,
};
use super::psk_cache::PresharedKeyApplyCache;
use crate::{
    domain::{AliasMatch, DataplaneProtocol, NetworkPrefix, OwnerTag, PrivateKey},
    wireguard::{
        derive_public_key, prefixes_overlap, DesiredWireGuardPeer, FieldUpdate, PeerMutation,
        WireGuardDevicePatch, WireGuardPeerPatch, WireGuardValidationError,
    },
};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Mutation {
    CreateWireGuardLink { owner_tag: OwnerTag },
    CreateAmneziaWireGuardLink { owner_tag: OwnerTag },
    ConfigureWireGuard(WireGuardDevicePatch),
    ConfigureAmneziaProfile(crate::domain::AmneziaInterfaceProfile),
    AddAddress(IpNet),
    RemoveAddress(IpNet),
    AddRoute(ObservedRoute),
    RemoveRoute(ObservedRoute),
    SetLinkUp(bool),
    SetLinkMtu(u16),
    DeleteLink,
}

impl Mutation {
    fn summary(&self) -> PlannedAction {
        let (kind, target) = match self {
            Self::CreateWireGuardLink { .. } => {
                (MutationKind::CreateWireGuardLink, "wireguard".into())
            }
            Self::CreateAmneziaWireGuardLink { .. } => {
                (MutationKind::CreateAmneziaWireGuardLink, "amneziawg".into())
            }
            Self::ConfigureWireGuard(_) => (MutationKind::ConfigureWireGuard, "wireguard".into()),
            Self::ConfigureAmneziaProfile(_) => {
                (MutationKind::ConfigureAmneziaProfile, "amneziawg".into())
            }
            Self::AddAddress(address) => (MutationKind::AddAddress, address.to_string()),
            Self::RemoveAddress(address) => (MutationKind::RemoveAddress, address.to_string()),
            Self::AddRoute(route) => (MutationKind::AddRoute, route_target(route)),
            Self::RemoveRoute(route) => (MutationKind::RemoveRoute, route_target(route)),
            Self::SetLinkUp(true) => (MutationKind::SetLinkUp, "link".into()),
            Self::SetLinkUp(false) => (MutationKind::SetLinkDown, "link".into()),
            Self::SetLinkMtu(mtu) => (MutationKind::SetLinkMtu, mtu.to_string()),
            Self::DeleteLink => (MutationKind::DeleteLink, "wireguard".into()),
        };
        PlannedAction { kind, target }
    }
}

fn expected_link_kind(protocol: DataplaneProtocol) -> ObservedLinkKind {
    match protocol {
        DataplaneProtocol::WireGuard => ObservedLinkKind::WireGuard,
        DataplaneProtocol::AmneziaWireGuard => ObservedLinkKind::AmneziaWireGuard,
    }
}

/// Proves durable ownership of an existing link.
///
/// An existing link is eligible for authoritative mutation or destruction only
/// when its alias is exactly the expected owner tag. A missing tag, a tag from
/// another installation or interface, an unrelated alias, or a duplicate tag on
/// another link all fail closed: interface name and public key are not proof.
fn require_owned(
    observed: &ObservedManagedInterface,
    owner_tag: &OwnerTag,
) -> Result<(), ReconcileError> {
    if observed.duplicate_owner_tag {
        return Err(ReconcileError::OwnerTagDuplicated);
    }
    match owner_tag.classify(observed.interface_alias.as_deref()) {
        AliasMatch::Owned => Ok(()),
        AliasMatch::Absent => Err(ReconcileError::OwnerTagMissing),
        AliasMatch::ForeignInterface | AliasMatch::ForeignInstallation => {
            Err(ReconcileError::OwnerTagForeign)
        }
        AliasMatch::Unrelated => Err(ReconcileError::OwnerTagMissing),
    }
}

fn route_target(route: &ObservedRoute) -> String {
    match route.gateway {
        Some(gateway) => format!("{} via {gateway}", route.destination),
        None => route.destination.to_string(),
    }
}

#[derive(Debug)]
pub(crate) struct ExecutionPlan {
    pub(crate) mutations: Vec<Mutation>,
    pub(crate) summary: ReconcilePlanSummary,
}

pub fn plan_managed_interface(
    desired: &DesiredManagedInterface,
    observed: &ObservedManagedInterface,
) -> Result<ReconcilePlanSummary, ReconcileError> {
    Ok(plan_execution(desired, observed, None)?.summary)
}

pub(crate) fn plan_execution(
    desired: &DesiredManagedInterface,
    observed: &ObservedManagedInterface,
    psk_cache: Option<&PresharedKeyApplyCache>,
) -> Result<ExecutionPlan, ReconcileError> {
    desired.validate()?;
    let expected_kind = expected_link_kind(desired.dataplane_protocol);
    let owner_tag = &desired.owner_tag;
    if desired.interface != observed.interface {
        return Err(ReconcileError::InvalidDesiredState);
    }
    let mut mutations = Vec::new();
    match desired.lifecycle {
        LinkLifecycle::Absent => {
            let Some(_) = observed.ifindex else {
                return Ok(execution_plan(desired, mutations));
            };
            if desired.ownership != OwnershipDeclaration::Managed {
                return Err(ReconcileError::OwnershipRequired);
            }
            if observed.link_kind != Some(expected_kind) {
                return Err(ReconcileError::WrongLinkKind);
            }
            require_owned(observed, owner_tag)?;
            let listed_addresses = desired
                .addresses
                .iter()
                .map(|entry| entry.address)
                .collect::<std::collections::HashSet<_>>();
            if observed
                .addresses
                .iter()
                .any(|address| !listed_addresses.contains(address))
            {
                return Err(ReconcileError::UnlistedResourceOnDelete);
            }
            if observed.unsupported_route_count > 0 {
                return Err(ReconcileError::UnlistedResourceOnDelete);
            }
            let listed_routes = desired
                .routes
                .iter()
                .map(|route| (&route.destination, route.gateway))
                .collect::<std::collections::HashSet<_>>();
            if observed.routes.iter().any(|route| {
                route.output_interface == observed.ifindex
                    && !listed_routes.contains(&(&route.destination, route.gateway))
            }) {
                return Err(ReconcileError::UnlistedResourceOnDelete);
            }
            let mut routes = desired.routes.iter().collect::<Vec<_>>();
            routes.sort_by_key(|route| (route.destination.to_string(), route.gateway));
            for route in routes {
                if observed.routes.iter().any(|current| {
                    current.output_interface == observed.ifindex
                        && current.destination == route.destination
                        && current.gateway == route.gateway
                }) {
                    mutations.push(Mutation::RemoveRoute(ObservedRoute {
                        destination: route.destination.clone(),
                        gateway: route.gateway,
                        output_interface: observed.ifindex,
                    }));
                }
            }
            let mut addresses = desired.addresses.iter().collect::<Vec<_>>();
            addresses.sort_by_key(|address| address.address.to_string());
            for address in addresses {
                if observed.addresses.contains(&address.address) {
                    mutations.push(Mutation::RemoveAddress(address.address));
                }
            }
            if observed.admin_up == Some(true) {
                mutations.push(Mutation::SetLinkUp(false));
            }
            mutations.push(Mutation::DeleteLink);
        }
        LinkLifecycle::Present => {
            let created = observed.ifindex.is_none();
            if created {
                if observed.duplicate_owner_tag {
                    return Err(ReconcileError::OwnerTagDuplicated);
                }
                if desired.ownership != OwnershipDeclaration::Managed {
                    return Err(ReconcileError::OwnershipRequired);
                }
                match desired.dataplane_protocol {
                    DataplaneProtocol::WireGuard => {
                        mutations.push(Mutation::CreateWireGuardLink {
                            owner_tag: owner_tag.clone(),
                        });
                    }
                    DataplaneProtocol::AmneziaWireGuard => {
                        mutations.push(Mutation::CreateAmneziaWireGuardLink {
                            owner_tag: owner_tag.clone(),
                        });
                    }
                }
            } else {
                if observed.link_kind != Some(expected_kind) {
                    return Err(ReconcileError::WrongLinkKind);
                }
                // Ownership is proven, so external drift in WireGuard config,
                // addresses, routes, or admin state is repaired back to desired.
                require_owned(observed, owner_tag)?;
            }
            plan_wireguard(desired, observed, created, psk_cache, &mut mutations)?;
            if desired.dataplane_protocol == DataplaneProtocol::AmneziaWireGuard {
                if let Some(profile) = &desired.amnezia_profile {
                    let satisfied = !created
                        && psk_cache.is_some_and(|cache| {
                            cache.profile_satisfied(&desired.interface, profile)
                        });
                    if !satisfied {
                        mutations.push(Mutation::ConfigureAmneziaProfile(profile.clone()));
                    }
                }
            }
            #[cfg(target_os = "linux")]
            plan_link_mtu(desired, observed, &mut mutations);
            plan_addresses(desired, observed, &mut mutations)?;
            plan_routes(desired, observed, &mut mutations)?;
            let mut forced_up_for_routes = false;
            if mutations
                .iter()
                .any(|mutation| matches!(mutation, Mutation::AddRoute(_)))
                && observed.admin_up != Some(true)
            {
                let route_index = mutations
                    .iter()
                    .position(|mutation| matches!(mutation, Mutation::AddRoute(_)))
                    .unwrap_or(mutations.len());
                mutations.insert(route_index, Mutation::SetLinkUp(true));
                forced_up_for_routes = true;
            }
            if let Some(admin_up) = desired.admin_up {
                let already_scheduled = mutations.iter().any(
                    |mutation| matches!(mutation, Mutation::SetLinkUp(state) if *state == admin_up),
                );
                if (admin_up || !created)
                    && observed.admin_up != Some(admin_up)
                    && !already_scheduled
                {
                    mutations.push(Mutation::SetLinkUp(admin_up));
                }
            }
            // Routes need the link up while they are installed, but the desired
            // administrative state still wins after them. This sits outside the
            // `(admin_up || !created)` guard so a link created down with routes
            // is brought back down too.
            if forced_up_for_routes
                && desired.admin_up == Some(false)
                && mutations.iter().rev().find_map(|mutation| match mutation {
                    Mutation::SetLinkUp(state) => Some(*state),
                    _ => None,
                }) == Some(true)
            {
                mutations.push(Mutation::SetLinkUp(false));
            }
        }
    }
    if desired.ownership == OwnershipDeclaration::ObserveOnly && !mutations.is_empty() {
        return Err(ReconcileError::OwnershipRequired);
    }
    Ok(execution_plan(desired, mutations))
}

fn plan_addresses(
    desired: &DesiredManagedInterface,
    observed: &ObservedManagedInterface,
    mutations: &mut Vec<Mutation>,
) -> Result<(), ReconcileError> {
    let mut addresses = desired.addresses.iter().collect::<Vec<_>>();
    addresses.sort_by_key(|address| address.address.to_string());
    for address in addresses {
        let exact = observed.addresses.contains(&address.address);
        let same_ip = observed
            .addresses
            .iter()
            .any(|current| current.addr() == address.address.addr() && current != &address.address);
        match address.presence {
            ResourcePresence::Present if exact => {}
            ResourcePresence::Present if same_ip => {
                return Err(ReconcileError::Conflict);
            }
            ResourcePresence::Present => mutations.push(Mutation::AddAddress(address.address)),
            ResourcePresence::Absent if exact => {
                mutations.push(Mutation::RemoveAddress(address.address))
            }
            ResourcePresence::Absent => {}
        }
    }
    Ok(())
}

fn plan_routes(
    desired: &DesiredManagedInterface,
    observed: &ObservedManagedInterface,
    mutations: &mut Vec<Mutation>,
) -> Result<(), ReconcileError> {
    let mut routes = desired.routes.iter().collect::<Vec<_>>();
    routes.sort_by_key(|route| (route.destination.to_string(), route.gateway));
    for route in routes {
        let same_destination = observed
            .routes
            .iter()
            .filter(|current| current.destination == route.destination)
            .collect::<Vec<_>>();
        let managed_destination = same_destination
            .iter()
            .filter(|current| {
                observed.ifindex.is_some() && current.output_interface == observed.ifindex
            })
            .collect::<Vec<_>>();
        let induced_by_desired_address = route.gateway.is_none()
            && desired.addresses.iter().any(|address| {
                address.presence == ResourcePresence::Present
                    && address.address.trunc() == route.destination.network()
            });
        // An induced route is already supplied by a desired address only when
        // the route is desired present. An address-derived route the observation
        // omits cannot satisfy an `Absent` declaration, so treating it as exact
        // there would emit a removal on every plan.
        let exact = match route.presence {
            ResourcePresence::Present => {
                induced_by_desired_address
                    || managed_destination
                        .iter()
                        .any(|current| current.gateway == route.gateway)
            }
            ResourcePresence::Absent => managed_destination
                .iter()
                .any(|current| current.gateway == route.gateway),
        };
        match route.presence {
            ResourcePresence::Present => {
                // A same-destination route anywhere else is a conflict even
                // when the managed route itself already exists. Only the
                // route that satisfies this declaration (same interface and
                // gateway, or the address-derived connected route) is exempt.
                let competing = same_destination.iter().any(|current| {
                    !(observed.ifindex.is_some()
                        && current.output_interface == observed.ifindex
                        && current.gateway == route.gateway)
                });
                if exact {
                    if competing {
                        return Err(ReconcileError::Conflict);
                    }
                } else if !same_destination.is_empty() {
                    return Err(ReconcileError::Conflict);
                } else {
                    mutations.push(Mutation::AddRoute(ObservedRoute {
                        destination: route.destination.clone(),
                        gateway: route.gateway,
                        output_interface: observed.ifindex,
                    }));
                }
            }
            ResourcePresence::Absent if exact => {
                mutations.push(Mutation::RemoveRoute(ObservedRoute {
                    destination: route.destination.clone(),
                    gateway: route.gateway,
                    output_interface: observed.ifindex,
                }))
            }
            ResourcePresence::Absent => {}
        }
    }
    Ok(())
}

fn plan_link_mtu(
    desired: &DesiredManagedInterface,
    observed: &ObservedManagedInterface,
    mutations: &mut Vec<Mutation>,
) {
    let Some(desired_mtu) = desired.link_mtu else {
        return;
    };
    if observed.link_mtu != Some(desired_mtu) {
        mutations.push(Mutation::SetLinkMtu(desired_mtu));
    }
}

fn plan_wireguard(
    desired: &DesiredManagedInterface,
    observed: &ObservedManagedInterface,
    created: bool,
    psk_cache: Option<&PresharedKeyApplyCache>,
    mutations: &mut Vec<Mutation>,
) -> Result<(), ReconcileError> {
    let Some(desired_wg) = &desired.wireguard else {
        return Ok(());
    };
    let desired_public = derive_public_key(&desired_wg.private_key)
        .map_err(|_| ReconcileError::InvalidDesiredState)?;
    let current = if created {
        None
    } else {
        observed.wireguard.as_ref()
    };
    if !created && current.is_none() {
        return Err(ReconcileError::WrongLinkKind);
    }
    let mut private_key = FieldUpdate::Keep;
    let mut listen_port = FieldUpdate::Keep;
    if current.and_then(|device| device.public_key.as_ref()) != Some(&desired_public) {
        private_key = FieldUpdate::Set(
            PrivateKey::new(desired_wg.private_key.expose_secret().to_owned())
                .map_err(|_| ReconcileError::InvalidDesiredState)?,
        );
    }
    if current.and_then(|device| device.listen_port) != Some(desired_wg.listen_port) {
        listen_port = FieldUpdate::Set(desired_wg.listen_port);
    }
    if !matches!(private_key, FieldUpdate::Keep) || !matches!(listen_port, FieldUpdate::Keep) {
        mutations.push(Mutation::ConfigureWireGuard(WireGuardDevicePatch {
            private_key,
            listen_port,
            peer: None,
        }));
    }

    let current_peers = current
        .map(|device| device.peers.as_slice())
        .unwrap_or_default();
    let desired_keys = desired_wg
        .peers
        .iter()
        .map(|peer| peer.public_key.expose())
        .collect::<std::collections::HashSet<_>>();
    if !desired_wg.manage_all_peers {
        for current_peer in current_peers
            .iter()
            .filter(|peer| !desired_keys.contains(peer.public_key.expose()))
        {
            if desired_wg.peers.iter().any(|desired_peer| {
                desired_peer.allowed_ips.iter().any(|prefix| {
                    current_peer
                        .allowed_ips
                        .iter()
                        .any(|current| prefixes_overlap(prefix, current))
                })
            }) {
                return Err(ReconcileError::WireGuard(
                    WireGuardValidationError::ConflictingAllowedIps,
                ));
            }
        }
    }
    if desired_wg.manage_all_peers {
        let mut unknown = current_peers
            .iter()
            .filter(|peer| !desired_keys.contains(peer.public_key.expose()))
            .map(|peer| peer.public_key.clone())
            .collect::<Vec<_>>();
        unknown.sort_by(|left, right| left.expose().cmp(right.expose()));
        for public_key in unknown {
            mutations.push(Mutation::ConfigureWireGuard(WireGuardDevicePatch {
                private_key: FieldUpdate::Keep,
                listen_port: FieldUpdate::Keep,
                peer: Some(PeerMutation::Remove { public_key }),
            }));
        }
    }
    // Release allowed-IP prefixes before claiming them. A desired peer's
    // current prefixes can overlap another desired peer's desired prefixes —
    // two peers swapping addresses, or a new peer taking a prefix an existing
    // peer is moving off — and the backend refuses an Add/Set that overlaps
    // any *other* peer's current prefixes. Clearing the changing peers first
    // makes every later update or add conflict-free, and the normal update
    // loop below still emits the final desired prefixes.
    let mut releasing = desired_wg
        .peers
        .iter()
        .filter_map(|peer| {
            let current = current_peers
                .iter()
                .find(|current| current.public_key == peer.public_key)?;
            let grants_prefix_elsewhere = desired_wg.peers.iter().any(|other| {
                other.public_key != peer.public_key
                    && other.allowed_ips.iter().any(|wanted| {
                        current
                            .allowed_ips
                            .iter()
                            .any(|held| prefixes_overlap(wanted, held))
                    })
            });
            (grants_prefix_elsewhere && !same_prefix_set(&current.allowed_ips, &peer.allowed_ips))
                .then(|| peer.public_key.clone())
        })
        .collect::<Vec<_>>();
    releasing.sort_by(|left, right| left.expose().cmp(right.expose()));
    for public_key in releasing {
        mutations.push(Mutation::ConfigureWireGuard(WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Update(WireGuardPeerPatch {
                public_key,
                preshared_key: FieldUpdate::Keep,
                allowed_ips: FieldUpdate::Clear,
                persistent_keepalive_seconds: FieldUpdate::Keep,
                endpoint: FieldUpdate::Keep,
            })),
        }));
    }

    let mut peers = desired_wg.peers.iter().collect::<Vec<_>>();
    peers.sort_by(|left, right| left.public_key.expose().cmp(right.public_key.expose()));
    for peer in peers {
        let current_peer = current_peers
            .iter()
            .find(|current| current.public_key == peer.public_key);
        match current_peer {
            None => mutations.push(Mutation::ConfigureWireGuard(WireGuardDevicePatch {
                private_key: FieldUpdate::Keep,
                listen_port: FieldUpdate::Keep,
                peer: Some(PeerMutation::Add(DesiredWireGuardPeer {
                    public_key: peer.public_key.clone(),
                    preshared_key: peer.preshared_key.clone(),
                    allowed_ips: peer.allowed_ips.clone(),
                    persistent_keepalive_seconds: peer.persistent_keepalive_seconds,
                    endpoint: peer.endpoint,
                })),
            })),
            Some(current) => {
                let allowed_ips = if same_prefix_set(&current.allowed_ips, &peer.allowed_ips) {
                    FieldUpdate::Keep
                } else {
                    FieldUpdate::Set(peer.allowed_ips.clone())
                };
                let keepalive =
                    if current.persistent_keepalive_seconds == peer.persistent_keepalive_seconds {
                        FieldUpdate::Keep
                    } else if peer.persistent_keepalive_seconds.is_none() {
                        FieldUpdate::Clear
                    } else {
                        FieldUpdate::Set(peer.persistent_keepalive_seconds.unwrap_or_default())
                    };
                let endpoint = if current.endpoint == peer.endpoint {
                    FieldUpdate::Keep
                } else if peer.endpoint.is_none() {
                    FieldUpdate::Clear
                } else {
                    FieldUpdate::Set(peer.endpoint.unwrap_or_else(cleared_endpoint))
                };
                // The kernel does not return preshared-key bytes. Presence is
                // the only observable fact. A stored key is always set, because
                // a replacement cannot be compared. An absent key is cleared
                // only when the observation still reports one, so a peer that
                // never had a key does not become a mutation on every plan.
                let preshared_key = match (&peer.preshared_key, current.preshared_key_configured) {
                    (Some(key), true)
                        if psk_cache.is_some_and(|cache| {
                            cache.satisfied(&desired.interface, &peer.public_key, key)
                        }) =>
                    {
                        FieldUpdate::Keep
                    }
                    (Some(key), _) => FieldUpdate::Set(key.clone()),
                    (None, true) => FieldUpdate::Clear,
                    (None, false) => FieldUpdate::Keep,
                };
                if !matches!(allowed_ips, FieldUpdate::Keep)
                    || !matches!(keepalive, FieldUpdate::Keep)
                    || !matches!(endpoint, FieldUpdate::Keep)
                    || !matches!(preshared_key, FieldUpdate::Keep)
                {
                    mutations.push(Mutation::ConfigureWireGuard(WireGuardDevicePatch {
                        private_key: FieldUpdate::Keep,
                        listen_port: FieldUpdate::Keep,
                        peer: Some(PeerMutation::Update(WireGuardPeerPatch {
                            public_key: peer.public_key.clone(),
                            preshared_key,
                            allowed_ips,
                            persistent_keepalive_seconds: keepalive,
                            endpoint,
                        })),
                    }));
                }
            }
        }
    }
    Ok(())
}

fn cleared_endpoint() -> std::net::SocketAddr {
    std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

fn same_prefix_set(first: &[NetworkPrefix], second: &[NetworkPrefix]) -> bool {
    first.len() == second.len()
        && first
            .iter()
            .all(|prefix| second.iter().any(|other| other == prefix))
}

fn execution_plan(desired: &DesiredManagedInterface, mutations: Vec<Mutation>) -> ExecutionPlan {
    let actions = mutations.iter().map(Mutation::summary).collect();
    ExecutionPlan {
        mutations,
        summary: ReconcilePlanSummary {
            interface: desired.interface.clone(),
            actions,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::model::{
        DesiredAddress, DesiredManagedPeer, DesiredWireGuardConfiguration, ManagedRoute,
    };
    use super::*;
    use crate::domain::{InstallationId, InterfaceId, InterfaceName, PresharedKey, PublicKey};
    use crate::wireguard::ObservedWireGuardDevice;

    /// A single stable tag shared by every fixture in this module, because
    /// ownership is proven by an exact match between the desired tag and the
    /// alias observed on the link.
    fn owner_tag() -> OwnerTag {
        OwnerTag::new(
            "00000000-0000-4000-8000-0000000000a1"
                .parse::<InstallationId>()
                .unwrap(),
            "00000000-0000-4000-8000-0000000000b2"
                .parse::<InterfaceId>()
                .unwrap(),
        )
    }

    fn name() -> InterfaceName {
        "wg-test".parse().unwrap()
    }

    fn observed() -> ObservedManagedInterface {
        ObservedManagedInterface {
            interface: name(),
            ifindex: Some(7),
            link_kind: Some(ObservedLinkKind::WireGuard),
            admin_up: Some(false),
            link_mtu: None,
            addresses: Vec::new(),
            routes: Vec::new(),
            unsupported_route_count: 0,
            interface_alias: Some(owner_tag().as_str()),
            duplicate_owner_tag: false,
            wireguard: None,
        }
    }

    fn desired() -> DesiredManagedInterface {
        DesiredManagedInterface {
            interface: name(),
            ownership: OwnershipDeclaration::Managed,
            lifecycle: LinkLifecycle::Present,
            admin_up: Some(true),
            link_mtu: None,
            owner_tag: owner_tag(),
            dataplane_protocol: DataplaneProtocol::WireGuard,
            amnezia_profile: None,
            wireguard: None,
            addresses: vec![DesiredAddress {
                address: "10.0.0.1/24".parse().unwrap(),
                presence: ResourcePresence::Present,
            }],
            routes: vec![ManagedRoute {
                destination: "10.1.0.0/16".parse().unwrap(),
                gateway: None,
                presence: ResourcePresence::Present,
            }],
        }
    }

    #[test]
    fn plans_in_deterministic_dependency_order() {
        let mut missing = observed();
        missing.ifindex = None;
        missing.link_kind = None;
        missing.admin_up = None;
        let plan = plan_execution(&desired(), &missing, None).unwrap();
        assert_eq!(
            plan.summary
                .actions
                .iter()
                .map(|action| action.kind)
                .collect::<Vec<_>>(),
            vec![
                MutationKind::CreateWireGuardLink,
                MutationKind::AddAddress,
                MutationKind::SetLinkUp,
                MutationKind::AddRoute,
            ]
        );
    }

    #[test]
    fn a_route_forced_up_link_is_returned_down_when_admin_up_is_false() {
        let mut wanted = desired();
        wanted.admin_up = Some(false);
        let plan = plan_execution(&wanted, &observed(), None).unwrap();
        assert!(matches!(
            plan.mutations.as_slice(),
            [
                Mutation::AddAddress(_),
                Mutation::SetLinkUp(true),
                Mutation::AddRoute(_),
                Mutation::SetLinkUp(false),
            ]
        ));
    }

    #[test]
    fn a_created_link_that_must_stay_down_is_brought_down_after_routes() {
        let mut wanted = desired();
        wanted.admin_up = Some(false);
        let mut state = observed();
        state.ifindex = None;
        state.link_kind = None;
        state.admin_up = None;
        let plan = plan_execution(&wanted, &state, None).unwrap();
        assert!(matches!(
            plan.mutations.as_slice(),
            [
                Mutation::CreateWireGuardLink { .. },
                Mutation::AddAddress(_),
                Mutation::SetLinkUp(true),
                Mutation::AddRoute(_),
                Mutation::SetLinkUp(false),
            ]
        ));
    }

    #[test]
    fn admin_up_true_keeps_a_route_forced_link_up() {
        let plan = plan_execution(&desired(), &observed(), None).unwrap();
        assert!(matches!(
            plan.mutations.as_slice(),
            [
                Mutation::AddAddress(_),
                Mutation::SetLinkUp(true),
                Mutation::AddRoute(_),
            ]
        ));
    }

    #[test]
    fn wrong_kind_and_unlisted_delete_resources_fail_closed() {
        let mut wrong_kind = observed();
        wrong_kind.link_kind = Some(ObservedLinkKind::Other);
        assert_eq!(
            plan_managed_interface(&desired(), &wrong_kind),
            Err(ReconcileError::WrongLinkKind)
        );

        let mut deleting = desired();
        deleting.lifecycle = LinkLifecycle::Absent;
        deleting.admin_up = None;
        deleting.addresses.clear();
        deleting.routes.clear();
        let with_address = ObservedManagedInterface {
            addresses: vec!["10.0.0.1/24".parse().unwrap()],
            ..observed()
        };
        assert_eq!(
            plan_managed_interface(&deleting, &with_address),
            Err(ReconcileError::UnlistedResourceOnDelete)
        );
        let with_unsupported_route = ObservedManagedInterface {
            unsupported_route_count: 1,
            interface_alias: Some(owner_tag().as_str()),
            duplicate_owner_tag: false,
            ..observed()
        };
        assert_eq!(
            plan_managed_interface(&deleting, &with_unsupported_route),
            Err(ReconcileError::UnlistedResourceOnDelete)
        );
    }

    #[test]
    fn route_conflict_on_another_interface_is_not_replaced() {
        let state = ObservedManagedInterface {
            routes: vec![ObservedRoute {
                destination: "10.1.0.0/16".parse().unwrap(),
                gateway: None,
                output_interface: Some(99),
            }],
            ..observed()
        };
        assert_eq!(
            plan_managed_interface(&desired(), &state),
            Err(ReconcileError::Conflict)
        );
    }

    #[test]
    fn a_route_conflict_is_not_bypassed_by_an_existing_managed_route() {
        let state = ObservedManagedInterface {
            routes: vec![
                ObservedRoute {
                    destination: "10.1.0.0/16".parse().unwrap(),
                    gateway: None,
                    output_interface: Some(7),
                },
                ObservedRoute {
                    destination: "10.1.0.0/16".parse().unwrap(),
                    gateway: None,
                    output_interface: Some(99),
                },
            ],
            ..observed()
        };
        assert_eq!(
            plan_managed_interface(&desired(), &state),
            Err(ReconcileError::Conflict)
        );
    }

    #[test]
    fn a_foreign_route_conflicts_when_the_managed_interface_is_absent() {
        let state = ObservedManagedInterface {
            ifindex: None,
            link_kind: None,
            admin_up: None,
            interface_alias: None,
            routes: vec![ObservedRoute {
                destination: "10.1.0.0/16".parse().unwrap(),
                gateway: None,
                output_interface: Some(99),
            }],
            ..observed()
        };
        assert_eq!(
            plan_managed_interface(&desired(), &state),
            Err(ReconcileError::Conflict)
        );
    }

    #[test]
    fn an_exact_managed_route_without_competitors_converges() {
        let state = ObservedManagedInterface {
            admin_up: Some(true),
            addresses: vec!["10.0.0.1/24".parse().unwrap()],
            routes: vec![ObservedRoute {
                destination: "10.1.0.0/16".parse().unwrap(),
                gateway: None,
                output_interface: Some(7),
            }],
            ..observed()
        };
        let plan = plan_execution(&desired(), &state, None).unwrap();
        assert!(plan.mutations.is_empty());
    }

    #[test]
    fn unknown_peers_are_removed_before_a_desired_peer_takes_over_their_addresses() {
        let keypair = crate::wireguard::generate_keypair().unwrap();
        let public_key = derive_public_key(&keypair.private_key).unwrap();
        let old_keypair = crate::wireguard::generate_keypair().unwrap();
        let old_key = derive_public_key(&old_keypair.private_key).unwrap();
        let new_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let allowed_ips: Vec<NetworkPrefix> = vec!["10.9.0.2/32".parse().unwrap()];
        let mut wanted = DesiredManagedInterface {
            addresses: Vec::new(),
            routes: Vec::new(),
            ..desired()
        };
        wanted.wireguard = Some(DesiredWireGuardConfiguration {
            private_key: keypair.private_key,
            listen_port: 51820,
            peers: vec![DesiredManagedPeer {
                public_key: new_key,
                preshared_key: None,
                allowed_ips: allowed_ips.clone(),
                persistent_keepalive_seconds: None,
                endpoint: None,
            }],
            manage_all_peers: true,
        });
        let mut state = observed();
        state.admin_up = Some(true);
        state.wireguard = Some(ObservedWireGuardDevice {
            interface: name(),
            public_key: Some(public_key),
            listen_port: Some(51820),
            peers: vec![crate::wireguard::ObservedWireGuardPeer {
                public_key: old_key,
                allowed_ips,
                persistent_keepalive_seconds: None,
                endpoint: None,
                latest_handshake: None,
                rx_bytes: None,
                tx_bytes: None,
                preshared_key_configured: false,
            }],
        });
        let planned = plan_execution(&wanted, &state, None).unwrap();
        let remove = planned
            .mutations
            .iter()
            .position(|mutation| {
                matches!(
                    mutation,
                    Mutation::ConfigureWireGuard(WireGuardDevicePatch {
                        peer: Some(PeerMutation::Remove { .. }),
                        ..
                    })
                )
            })
            .expect("the unknown peer is removed");
        let add = planned
            .mutations
            .iter()
            .position(|mutation| {
                matches!(
                    mutation,
                    Mutation::ConfigureWireGuard(WireGuardDevicePatch {
                        peer: Some(PeerMutation::Add(_)),
                        ..
                    })
                )
            })
            .expect("the desired peer is added");
        assert!(
            remove < add,
            "the old peer must release the prefix before the new peer claims it"
        );
    }

    fn desired_peer(public_key: &PublicKey, allowed_ips: &[NetworkPrefix]) -> DesiredManagedPeer {
        DesiredManagedPeer {
            public_key: public_key.clone(),
            preshared_key: None,
            allowed_ips: allowed_ips.to_vec(),
            persistent_keepalive_seconds: None,
            endpoint: None,
        }
    }

    fn observed_wireguard_peer(
        public_key: &PublicKey,
        allowed_ips: &[NetworkPrefix],
    ) -> crate::wireguard::ObservedWireGuardPeer {
        crate::wireguard::ObservedWireGuardPeer {
            public_key: public_key.clone(),
            allowed_ips: allowed_ips.to_vec(),
            persistent_keepalive_seconds: None,
            endpoint: None,
            latest_handshake: None,
            rx_bytes: None,
            tx_bytes: None,
            preshared_key_configured: false,
        }
    }

    fn wireguard_fixture(
        peers: Vec<DesiredManagedPeer>,
        observed_peers: Vec<crate::wireguard::ObservedWireGuardPeer>,
    ) -> (DesiredManagedInterface, ObservedManagedInterface) {
        let keypair = crate::wireguard::generate_keypair().unwrap();
        let public_key = derive_public_key(&keypair.private_key).unwrap();
        let mut wanted = DesiredManagedInterface {
            addresses: Vec::new(),
            routes: Vec::new(),
            ..desired()
        };
        wanted.wireguard = Some(DesiredWireGuardConfiguration {
            private_key: keypair.private_key,
            listen_port: 51820,
            peers,
            manage_all_peers: true,
        });
        let mut state = observed();
        state.admin_up = Some(true);
        state.wireguard = Some(ObservedWireGuardDevice {
            interface: name(),
            public_key: Some(public_key),
            listen_port: Some(51820),
            peers: observed_peers,
        });
        (wanted, state)
    }

    /// Applies the plan's peer patches under the backend's overlap rule so a
    /// plan that would be refused is a test failure rather than a simulation.
    fn assert_peer_patch_sequence_applies(
        planned: &[Mutation],
        initial: &[crate::wireguard::ObservedWireGuardPeer],
    ) {
        let mut peers: Vec<(PublicKey, Vec<NetworkPrefix>)> = initial
            .iter()
            .map(|peer| (peer.public_key.clone(), peer.allowed_ips.clone()))
            .collect();
        for mutation in planned {
            let Mutation::ConfigureWireGuard(patch) = mutation else {
                continue;
            };
            let Some(peer) = &patch.peer else {
                continue;
            };
            match peer {
                PeerMutation::Remove { public_key } => {
                    peers.retain(|(key, _)| key != public_key);
                }
                PeerMutation::Add(added) => {
                    assert!(peers.iter().all(|(key, _)| key != &added.public_key));
                    for (_, held) in &peers {
                        for wanted in &added.allowed_ips {
                            for current in held {
                                assert!(
                                    !prefixes_overlap(wanted, current),
                                    "{wanted} overlaps another peer's {current}"
                                );
                            }
                        }
                    }
                    peers.push((added.public_key.clone(), added.allowed_ips.clone()));
                }
                PeerMutation::Update(update) => {
                    if let FieldUpdate::Set(ips) = &update.allowed_ips {
                        for (_, held) in peers.iter().filter(|(key, _)| key != &update.public_key) {
                            for wanted in ips {
                                for current in held {
                                    assert!(
                                        !prefixes_overlap(wanted, current),
                                        "{wanted} overlaps another peer's {current}"
                                    );
                                }
                            }
                        }
                    }
                    let entry = peers
                        .iter_mut()
                        .find(|(key, _)| key == &update.public_key)
                        .expect("an update targets an existing peer");
                    match &update.allowed_ips {
                        FieldUpdate::Set(ips) => entry.1 = ips.clone(),
                        FieldUpdate::Clear => entry.1.clear(),
                        FieldUpdate::Keep => {}
                    }
                }
            }
        }
    }

    #[test]
    fn existing_desired_peers_can_swap_allowed_ip_prefixes() {
        let first_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let second_key =
            PublicKey::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into()).unwrap();
        assert!(first_key.expose() < second_key.expose());
        let first_old: Vec<NetworkPrefix> = vec!["10.9.0.2/32".parse().unwrap()];
        let second_old: Vec<NetworkPrefix> = vec!["10.9.0.3/32".parse().unwrap()];
        let (wanted, state) = wireguard_fixture(
            vec![
                desired_peer(&first_key, &second_old),
                desired_peer(&second_key, &first_old),
            ],
            vec![
                observed_wireguard_peer(&first_key, &first_old),
                observed_wireguard_peer(&second_key, &second_old),
            ],
        );
        let planned = plan_execution(&wanted, &state, None).unwrap();
        assert_peer_patch_sequence_applies(
            &planned.mutations,
            &state.wireguard.as_ref().unwrap().peers,
        );
        let applied = planned
            .mutations
            .iter()
            .filter(|mutation| {
                matches!(
                    mutation,
                    Mutation::ConfigureWireGuard(WireGuardDevicePatch {
                        peer: Some(PeerMutation::Update(patch)),
                        ..
                    }) if matches!(patch.allowed_ips, FieldUpdate::Set(_))
                )
            })
            .count();
        assert_eq!(applied, 2, "both peers receive their swapped prefixes");
    }

    #[test]
    fn a_new_peer_can_take_a_prefix_an_existing_peer_is_moving_off() {
        let new_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let existing_key =
            PublicKey::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into()).unwrap();
        assert!(new_key.expose() < existing_key.expose());
        let held: Vec<NetworkPrefix> = vec!["10.9.0.2/32".parse().unwrap()];
        let moved: Vec<NetworkPrefix> = vec!["10.9.0.4/32".parse().unwrap()];
        let (wanted, state) = wireguard_fixture(
            vec![
                desired_peer(&new_key, &held),
                desired_peer(&existing_key, &moved),
            ],
            vec![observed_wireguard_peer(&existing_key, &held)],
        );
        let planned = plan_execution(&wanted, &state, None).unwrap();
        assert_peer_patch_sequence_applies(
            &planned.mutations,
            &state.wireguard.as_ref().unwrap().peers,
        );
        let clear = planned
            .mutations
            .iter()
            .position(|mutation| {
                matches!(
                    mutation,
                    Mutation::ConfigureWireGuard(WireGuardDevicePatch {
                        peer: Some(PeerMutation::Update(patch)),
                        ..
                    }) if patch.public_key == existing_key
                        && matches!(patch.allowed_ips, FieldUpdate::Clear)
                )
            })
            .expect("the existing peer releases its prefix first");
        let add = planned
            .mutations
            .iter()
            .position(|mutation| {
                matches!(
                    mutation,
                    Mutation::ConfigureWireGuard(WireGuardDevicePatch {
                        peer: Some(PeerMutation::Add(peer)),
                        ..
                    }) if peer.public_key == new_key
                )
            })
            .expect("the new peer is added");
        assert!(clear < add);
    }

    #[test]
    fn a_route_induced_by_a_desired_address_is_already_present() {
        let mut wanted = desired();
        wanted.routes = vec![ManagedRoute {
            destination: "10.0.0.0/24".parse().unwrap(),
            gateway: None,
            presence: ResourcePresence::Present,
        }];
        let mut state = observed();
        state.admin_up = Some(true);
        state.addresses = vec!["10.0.0.1/24".parse().unwrap()];
        let plan = plan_execution(&wanted, &state, None).unwrap();
        assert!(plan.mutations.is_empty(), "{:?}", plan.mutations);

        let mut via_gateway = wanted;
        via_gateway.routes[0].gateway = Some("10.0.0.254".parse().unwrap());
        let plan = plan_execution(&via_gateway, &state, None).unwrap();
        assert!(matches!(plan.mutations.as_slice(), [Mutation::AddRoute(_)]));
    }

    #[test]
    fn an_absent_route_induced_by_a_desired_address_does_not_loop() {
        let mut wanted = desired();
        wanted.routes = vec![ManagedRoute {
            destination: "10.0.0.0/24".parse().unwrap(),
            gateway: None,
            presence: ResourcePresence::Absent,
        }];
        let mut state = observed();
        state.admin_up = Some(true);
        state.addresses = vec!["10.0.0.1/24".parse().unwrap()];
        let plan = plan_execution(&wanted, &state, None).unwrap();
        assert!(plan.mutations.is_empty(), "{:?}", plan.mutations);
    }

    #[test]
    fn telemetry_only_wireguard_changes_do_not_create_mutations() {
        let keypair = crate::wireguard::generate_keypair().unwrap();
        let public_key = derive_public_key(&keypair.private_key).unwrap();
        let peer_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let allowed_ips: Vec<NetworkPrefix> = vec!["10.9.0.2/32".parse().unwrap()];
        let mut wanted = DesiredManagedInterface {
            addresses: Vec::new(),
            routes: Vec::new(),
            ..desired()
        };
        wanted.wireguard = Some(DesiredWireGuardConfiguration {
            private_key: keypair.private_key,
            listen_port: 51820,
            peers: vec![DesiredManagedPeer {
                public_key: peer_key.clone(),
                preshared_key: None,
                allowed_ips: allowed_ips.clone(),
                persistent_keepalive_seconds: Some(25),
                endpoint: Some("198.51.100.8:51820".parse().unwrap()),
            }],
            manage_all_peers: true,
        });
        let mut state = observed();
        state.admin_up = Some(true);
        state.wireguard = Some(ObservedWireGuardDevice {
            interface: name(),
            public_key: Some(public_key),
            listen_port: Some(51820),
            peers: vec![crate::wireguard::ObservedWireGuardPeer {
                public_key: peer_key,
                allowed_ips,
                persistent_keepalive_seconds: Some(25),
                endpoint: Some("198.51.100.8:51820".parse().unwrap()),
                latest_handshake: Some(std::time::Duration::from_secs(123)),
                rx_bytes: Some(4096),
                tx_bytes: Some(8192),
                preshared_key_configured: false,
            }],
        });
        assert!(plan_managed_interface(&wanted, &state)
            .unwrap()
            .actions
            .is_empty());
    }

    #[test]
    fn a_satisfied_preshared_key_is_not_replanned_when_cached() {
        let keypair = crate::wireguard::generate_keypair().unwrap();
        let public_key = derive_public_key(&keypair.private_key).unwrap();
        let peer_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let allowed_ips: Vec<NetworkPrefix> = vec!["10.9.0.2/32".parse().unwrap()];
        let stored =
            crate::domain::PresharedKey::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into())
                .unwrap();
        let mut wanted = DesiredManagedInterface {
            addresses: Vec::new(),
            routes: Vec::new(),
            ..desired()
        };
        wanted.wireguard = Some(DesiredWireGuardConfiguration {
            private_key: keypair.private_key,
            listen_port: 51820,
            peers: vec![DesiredManagedPeer {
                public_key: peer_key.clone(),
                preshared_key: Some(stored.clone()),
                allowed_ips: allowed_ips.clone(),
                persistent_keepalive_seconds: Some(25),
                endpoint: Some("198.51.100.8:51820".parse().unwrap()),
            }],
            manage_all_peers: true,
        });
        let mut state = observed();
        state.admin_up = Some(true);
        state.wireguard = Some(ObservedWireGuardDevice {
            interface: name(),
            public_key: Some(public_key),
            listen_port: Some(51820),
            peers: vec![crate::wireguard::ObservedWireGuardPeer {
                public_key: peer_key,
                allowed_ips,
                persistent_keepalive_seconds: Some(25),
                endpoint: Some("198.51.100.8:51820".parse().unwrap()),
                latest_handshake: None,
                rx_bytes: None,
                tx_bytes: None,
                preshared_key_configured: true,
            }],
        });
        let cache = super::super::psk_cache::PresharedKeyApplyCache::default();
        cache.record_desired_interface(&wanted);
        assert!(plan_execution(&wanted, &state, Some(&cache))
            .unwrap()
            .mutations
            .is_empty());
    }

    #[test]
    fn a_stored_preshared_key_is_set_and_a_leftover_key_is_cleared() {
        let keypair = crate::wireguard::generate_keypair().unwrap();
        let public_key = derive_public_key(&keypair.private_key).unwrap();
        let peer_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let allowed_ips: Vec<NetworkPrefix> = vec!["10.9.0.2/32".parse().unwrap()];
        let stored =
            crate::domain::PresharedKey::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into())
                .unwrap();
        let mut wanted = DesiredManagedInterface {
            addresses: Vec::new(),
            routes: Vec::new(),
            ..desired()
        };
        wanted.wireguard = Some(DesiredWireGuardConfiguration {
            private_key: keypair.private_key,
            listen_port: 51820,
            peers: vec![DesiredManagedPeer {
                public_key: peer_key.clone(),
                preshared_key: Some(stored),
                allowed_ips: allowed_ips.clone(),
                persistent_keepalive_seconds: Some(25),
                endpoint: Some("198.51.100.8:51820".parse().unwrap()),
            }],
            manage_all_peers: true,
        });
        let mut state = observed();
        state.admin_up = Some(true);
        state.wireguard = Some(ObservedWireGuardDevice {
            interface: name(),
            public_key: Some(public_key),
            listen_port: Some(51820),
            peers: vec![crate::wireguard::ObservedWireGuardPeer {
                public_key: peer_key,
                allowed_ips,
                persistent_keepalive_seconds: Some(25),
                endpoint: Some("198.51.100.8:51820".parse().unwrap()),
                latest_handshake: None,
                rx_bytes: None,
                tx_bytes: None,
                preshared_key_configured: false,
            }],
        });
        let planned = plan_execution(&wanted, &state, None).unwrap();
        assert!(matches!(
            planned.mutations.as_slice(),
            [Mutation::ConfigureWireGuard(patch)]
                if matches!(
                    &patch.peer,
                    Some(PeerMutation::Update(peer))
                        if matches!(peer.preshared_key, FieldUpdate::Set(_))
                )
        ));
        wanted.wireguard.as_mut().unwrap().peers[0].preshared_key = None;
        state.wireguard.as_mut().unwrap().peers[0].preshared_key_configured = true;
        let planned = plan_execution(&wanted, &state, None).unwrap();
        assert!(matches!(
            planned.mutations.as_slice(),
            [Mutation::ConfigureWireGuard(patch)]
                if matches!(
                    &patch.peer,
                    Some(PeerMutation::Update(peer))
                        if matches!(peer.preshared_key, FieldUpdate::Clear)
                )
        ));
        state.wireguard.as_mut().unwrap().peers[0].preshared_key_configured = false;
        assert!(plan_execution(&wanted, &state, None)
            .unwrap()
            .mutations
            .is_empty());
    }

    #[test]
    fn a_failed_unconfirmable_write_is_not_converged_but_other_leftovers_are() {
        let wanted = desired();
        let unconfirmable = Mutation::ConfigureAmneziaProfile(
            crate::domain::AmneziaInterfaceProfile::recommended(),
        );
        let plan = super::execution_plan(&wanted, vec![unconfirmable.clone()]);
        let planned = &plan.mutations;
        assert!(super::super::apply::plan_reached(&plan, planned, None));
        assert!(!super::super::apply::plan_reached(
            &plan,
            planned,
            Some(&unconfirmable)
        ));
        assert!(!super::super::apply::plan_reached(&plan, &[], None));
        let other = Mutation::SetLinkUp(true);
        assert!(!super::super::apply::plan_reached(&plan, &[], Some(&other)));
        assert!(!super::super::apply::plan_reached(
            &plan,
            std::slice::from_ref(&other),
            Some(&other)
        ));
        assert!(super::super::apply::plan_reached(
            &plan,
            planned,
            Some(&other)
        ));

        let confirmable = super::execution_plan(&wanted, vec![Mutation::SetLinkUp(true)]);
        let failed = Mutation::SetLinkUp(true);
        assert!(!super::super::apply::plan_reached(
            &confirmable,
            &confirmable.mutations,
            None
        ));
        assert!(!super::super::apply::plan_reached(
            &confirmable,
            &confirmable.mutations,
            Some(&failed)
        ));
    }

    #[test]
    fn a_preshared_key_leftover_is_matched_by_its_peer_and_key() {
        let wanted = desired();
        let public_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let key = PresharedKey::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into()).unwrap();
        let leftover = Mutation::ConfigureWireGuard(WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Update(WireGuardPeerPatch {
                public_key: public_key.clone(),
                preshared_key: FieldUpdate::Set(key.clone()),
                allowed_ips: FieldUpdate::Keep,
                persistent_keepalive_seconds: FieldUpdate::Keep,
                endpoint: FieldUpdate::Keep,
            })),
        });
        let remaining = super::execution_plan(&wanted, vec![leftover.clone()]);

        let fresh_add = Mutation::ConfigureWireGuard(WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Add(DesiredWireGuardPeer {
                public_key: public_key.clone(),
                preshared_key: Some(key.clone()),
                allowed_ips: vec!["10.9.0.2/32".parse().unwrap()],
                persistent_keepalive_seconds: None,
                endpoint: None,
            })),
        });
        assert!(super::super::apply::plan_reached(
            &remaining,
            std::slice::from_ref(&fresh_add),
            None
        ));
        assert!(!super::super::apply::plan_reached(
            &remaining,
            std::slice::from_ref(&fresh_add),
            Some(&fresh_add)
        ));

        let combined_update = Mutation::ConfigureWireGuard(WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Update(WireGuardPeerPatch {
                public_key: public_key.clone(),
                preshared_key: FieldUpdate::Set(key.clone()),
                allowed_ips: FieldUpdate::Set(vec!["10.9.0.2/32".parse().unwrap()]),
                persistent_keepalive_seconds: FieldUpdate::Keep,
                endpoint: FieldUpdate::Keep,
            })),
        });
        assert!(super::super::apply::plan_reached(
            &remaining,
            std::slice::from_ref(&combined_update),
            None
        ));
        assert!(!super::super::apply::plan_reached(
            &remaining,
            std::slice::from_ref(&combined_update),
            Some(&combined_update)
        ));

        let other = Mutation::SetLinkUp(true);
        assert!(!super::super::apply::plan_reached(
            &remaining,
            std::slice::from_ref(&other),
            None
        ));
        let rotated = Mutation::ConfigureWireGuard(WireGuardDevicePatch {
            private_key: FieldUpdate::Keep,
            listen_port: FieldUpdate::Keep,
            peer: Some(PeerMutation::Update(WireGuardPeerPatch {
                public_key,
                preshared_key: FieldUpdate::Set(
                    PresharedKey::new("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBE=".into())
                        .unwrap(),
                ),
                allowed_ips: FieldUpdate::Keep,
                persistent_keepalive_seconds: FieldUpdate::Keep,
                endpoint: FieldUpdate::Keep,
            })),
        });
        assert!(!super::super::apply::plan_reached(
            &remaining,
            std::slice::from_ref(&rotated),
            None
        ));
    }

    /// AmneziaWG desired state is Linux-only; other platforms refuse it in
    /// validation before planning starts.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_applied_amnezia_profile_is_not_replanned_while_the_link_persists() {
        let mut wanted = desired();
        wanted.dataplane_protocol = DataplaneProtocol::AmneziaWireGuard;
        wanted.amnezia_profile = Some(crate::domain::AmneziaInterfaceProfile::recommended());
        let mut state = observed();
        state.link_kind = Some(ObservedLinkKind::AmneziaWireGuard);
        state.admin_up = Some(true);
        state.addresses = vec!["10.0.0.1/24".parse().unwrap()];
        state.routes = vec![ObservedRoute {
            destination: "10.1.0.0/16".parse().unwrap(),
            gateway: None,
            output_interface: Some(7),
        }];
        let planned = plan_execution(&wanted, &state, None).unwrap();
        assert!(matches!(
            planned.mutations.as_slice(),
            [Mutation::ConfigureAmneziaProfile(profile)]
                if Some(profile) == wanted.amnezia_profile.as_ref()
        ));

        let cache = super::super::psk_cache::PresharedKeyApplyCache::default();
        cache.record_desired_interface(&wanted);
        let planned = plan_execution(&wanted, &state, Some(&cache)).unwrap();
        assert!(planned.mutations.is_empty());
        assert!(super::super::apply::plan_reached(
            &planned,
            &planned.mutations,
            None
        ));

        let mut recreated = state.clone();
        recreated.ifindex = None;
        recreated.link_kind = None;
        recreated.admin_up = None;
        recreated.addresses.clear();
        recreated.routes.clear();
        recreated.interface_alias = None;
        let planned = plan_execution(&wanted, &recreated, Some(&cache)).unwrap();
        assert!(planned
            .mutations
            .iter()
            .any(|mutation| matches!(mutation, Mutation::CreateAmneziaWireGuardLink { .. })));
        assert!(planned
            .mutations
            .iter()
            .any(|mutation| matches!(mutation, Mutation::ConfigureAmneziaProfile(_))));
    }

    fn owned(desired: &DesiredManagedInterface) -> ObservedManagedInterface {
        let mut observed = observed();
        observed.ifindex = Some(7);
        observed.interface_alias = Some(desired.owner_tag.as_str());
        observed
    }

    fn with_alias(
        desired: &DesiredManagedInterface,
        alias: Option<&str>,
    ) -> ObservedManagedInterface {
        let mut observed = owned(desired);
        observed.interface_alias = alias.map(str::to_owned);
        observed
    }

    #[test]
    fn a_missing_link_is_created_and_tagged() {
        let desired = desired();
        let observed = ObservedManagedInterface {
            interface: name(),
            ifindex: None,
            link_kind: None,
            admin_up: None,
            link_mtu: None,
            addresses: Vec::new(),
            routes: Vec::new(),
            unsupported_route_count: 0,
            interface_alias: None,
            duplicate_owner_tag: false,
            wireguard: None,
        };
        let plan = plan_execution(&desired, &observed, None).unwrap();
        assert!(
            plan.mutations
                .iter()
                .any(|mutation| matches!(mutation, Mutation::CreateWireGuardLink { owner_tag } if *owner_tag == desired.owner_tag)),
            "a new link must be created carrying its durable owner tag"
        );
    }

    #[test]
    fn a_duplicate_owner_tag_prevents_creating_a_second_tagged_link() {
        let desired = desired();
        let mut observed = ObservedManagedInterface {
            interface: name(),
            ifindex: None,
            link_kind: None,
            admin_up: None,
            link_mtu: None,
            addresses: Vec::new(),
            routes: Vec::new(),
            unsupported_route_count: 0,
            interface_alias: None,
            duplicate_owner_tag: true,
            wireguard: None,
        };
        observed.duplicate_owner_tag = true;
        assert!(matches!(
            plan_execution(&desired, &observed, None),
            Err(ReconcileError::OwnerTagDuplicated)
        ));
    }

    #[test]
    fn a_matching_owner_tag_permits_full_owned_reconciliation() {
        let desired = desired();
        let observed = owned(&desired);
        // External drift in admin state is repaired because ownership is proven.
        let mut drifted = observed.clone();
        drifted.admin_up = Some(false);
        let plan =
            plan_execution(&desired, &drifted, None).expect("a matching tag proves ownership");
        assert!(!plan.mutations.is_empty());
    }

    #[test]
    fn an_absent_alias_is_a_conflict_for_an_existing_link() {
        let desired = desired();
        let observed = with_alias(&desired, None);
        assert!(matches!(
            plan_execution(&desired, &observed, None),
            Err(ReconcileError::OwnerTagMissing)
        ));
    }

    #[test]
    fn an_unrelated_alias_is_never_treated_as_ownership() {
        let desired = desired();
        for alias in ["", "my laptop uplink", "wg0"] {
            let observed = with_alias(&desired, Some(alias));
            assert!(
                matches!(
                    plan_execution(&desired, &observed, None),
                    Err(ReconcileError::OwnerTagMissing)
                ),
                "alias {alias:?} must not prove ownership"
            );
        }
    }

    #[test]
    fn a_foreign_installation_or_interface_tag_is_a_conflict() {
        let desired = desired();

        let other_installation =
            OwnerTag::new(InstallationId::new(), desired.owner_tag.interface_id());
        let observed = with_alias(&desired, Some(&other_installation.as_str()));
        assert!(matches!(
            plan_execution(&desired, &observed, None),
            Err(ReconcileError::OwnerTagForeign)
        ));

        let other_interface =
            OwnerTag::new(desired.owner_tag.installation_id(), InterfaceId::new());
        let observed = with_alias(&desired, Some(&other_interface.as_str()));
        assert!(matches!(
            plan_execution(&desired, &observed, None),
            Err(ReconcileError::OwnerTagForeign)
        ));
    }

    #[test]
    fn a_duplicate_owner_tag_elsewhere_is_a_conflict_and_survives() {
        let desired = desired();
        let mut observed = owned(&desired);
        observed.duplicate_owner_tag = true;
        assert!(matches!(
            plan_execution(&desired, &observed, None),
            Err(ReconcileError::OwnerTagDuplicated)
        ));
        assert!(
            observed.interface_alias.is_some(),
            "the conflicting link is observed, never modified"
        );
    }

    #[test]
    fn an_unowned_link_is_refused_before_destruction_too() {
        let mut desired = desired();
        desired.lifecycle = LinkLifecycle::Absent;
        desired.admin_up = None;
        desired.wireguard = None;
        desired.addresses.clear();
        desired.routes.clear();
        let observed = with_alias(&desired, Some("someone elses uplink"));
        // Deletion must be as ownership-gated as mutation.
        let error =
            plan_execution(&desired, &observed, None).expect_err("unowned deletion must fail");
        assert!(
            matches!(error, ReconcileError::OwnerTagMissing),
            "unexpected error for an unowned delete: {error:?}"
        );
    }

    #[test]
    fn a_wrong_kind_link_is_still_refused_before_ownership_is_considered() {
        let desired = desired();
        let mut observed = owned(&desired);
        observed.link_kind = Some(ObservedLinkKind::Other);
        assert!(matches!(
            plan_execution(&desired, &observed, None),
            Err(ReconcileError::WrongLinkKind)
        ));
    }
}
