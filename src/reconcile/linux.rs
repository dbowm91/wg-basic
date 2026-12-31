use super::apply::{
    failure_category, failure_status, plan_reached, MutationBatchError, ReconcileBackend,
};
use super::model::DesiredManagedInterface;
use super::psk_cache::PresharedKeyApplyCache;
use super::{Mutation, ObservedLinkKind, ObservedManagedInterface, ObservedRoute, ReconcileError};
use crate::domain::{DataplaneProtocol, InterfaceName, OwnerTag};
use crate::wireguard::backend::{
    apply_amnezia_profile_with_handle, apply_patches_with_handle,
    apply_patches_with_handle_indexed, observe_device_with_handle, KernelWireguardHandle,
};
use crate::wireguard::WireGuardDevicePatch;
use futures_util::TryStreamExt;
use ipnet::IpNet;
use rtnetlink::{
    new_connection as rtnl_new_connection,
    packet_route::{
        address::AddressAttribute,
        link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo},
        route::{RouteAddress, RouteAttribute, RouteMessage, RouteType},
        AddressFamily,
    },
    AddressMessageBuilder, Handle, LinkMessageBuilder, LinkUnspec, LinkWireguard,
    RouteMessageBuilder,
};

#[derive(Default)]
struct LinkAmnezia;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_OBSERVED_ADDRESSES: usize = 4096;
/// Maximum supported routes observed on one managed interface.
const MAX_OBSERVED_ROUTES: usize = 65_536;
/// Maximum supported routes on other interfaces observed for conflict detection.
const MAX_OBSERVED_FOREIGN_ROUTES: usize = 65_536;
/// Bound on the link enumeration used to prove owner-tag uniqueness.
const MAX_OBSERVED_LINKS: usize = 4_096;

#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxNetworkBackend;

impl LinuxNetworkBackend {
    pub(crate) fn apply_managed_interface(
        &self,
        desired: &DesiredManagedInterface,
        psk_cache: &PresharedKeyApplyCache,
    ) -> Result<super::model::ApplyReceipt, ReconcileError> {
        let runtime = backend_runtime()?;
        runtime.block_on(async {
            let mut session = LinuxNetlinkSession::connect().await?;
            session
                .run_apply_cycle(self, desired, Some(psk_cache))
                .await
        })
    }
}

impl ReconcileBackend for LinuxNetworkBackend {
    fn observe(
        &self,
        interface: &InterfaceName,
        owner_tag: &OwnerTag,
    ) -> Result<ObservedManagedInterface, ReconcileError> {
        let runtime = backend_runtime()?;
        runtime.block_on(async {
            let mut session = LinuxNetlinkSession::connect().await?;
            session.observe_interface(self, interface, owner_tag).await
        })
    }

    fn apply(&self, interface: &InterfaceName, mutation: Mutation) -> Result<(), ReconcileError> {
        let runtime = backend_runtime()?;
        runtime.block_on(async {
            let mut session = LinuxNetlinkSession::connect().await?;
            let protocol = if mutations_use_amnezia(std::slice::from_ref(&mutation)) {
                DataplaneProtocol::AmneziaWireGuard
            } else if matches!(mutation, Mutation::ConfigureWireGuard(_)) {
                session.interface_protocol(interface).await?
            } else {
                DataplaneProtocol::WireGuard
            };
            session
                .apply_mutation(self, interface, protocol, mutation)
                .await
                .map_err(|failure| failure.error)
        })
    }

    fn apply_mutations(
        &self,
        interface: &InterfaceName,
        mutations: Vec<Mutation>,
    ) -> Result<(), MutationBatchError> {
        let runtime = backend_runtime().map_err(|error| MutationBatchError {
            index: 0,
            error,
            partial_mutation: false,
        })?;
        runtime.block_on(async {
            let mut session =
                LinuxNetlinkSession::connect()
                    .await
                    .map_err(|error| MutationBatchError {
                        index: 0,
                        error,
                        partial_mutation: false,
                    })?;
            let protocol = if mutations_use_amnezia(&mutations) {
                DataplaneProtocol::AmneziaWireGuard
            } else if mutations
                .iter()
                .any(|mutation| matches!(mutation, Mutation::ConfigureWireGuard(_)))
            {
                session
                    .interface_protocol(interface)
                    .await
                    .map_err(|error| MutationBatchError {
                        index: 0,
                        error,
                        partial_mutation: false,
                    })?
            } else {
                DataplaneProtocol::WireGuard
            };
            session
                .apply_mutations_coalesced(self, interface, protocol, mutations)
                .await
        })
    }
}

/// A failed single mutation and whether it left a partial change behind.
struct MutationFailure {
    error: ReconcileError,
    partial_mutation: bool,
}

impl From<ReconcileError> for MutationFailure {
    fn from(error: ReconcileError) -> Self {
        Self {
            error,
            partial_mutation: false,
        }
    }
}

struct LinuxNetlinkSession {
    _rtnl_join: tokio::task::JoinHandle<()>,
    rtnl: Handle,
    wg: Option<WireguardNetlink>,
}

struct WireguardNetlink {
    _join: tokio::task::JoinHandle<()>,
    protocol: DataplaneProtocol,
    handle: KernelWireguardHandle,
}

impl LinuxNetlinkSession {
    async fn connect() -> Result<Self, ReconcileError> {
        let (connection, rtnl, _) =
            rtnl_new_connection().map_err(|_| ReconcileError::BackendFailure)?;
        let rtnl_join = tokio::spawn(connection);
        Ok(Self {
            _rtnl_join: rtnl_join,
            rtnl,
            wg: None,
        })
    }

    async fn wireguard(
        &mut self,
        protocol: DataplaneProtocol,
    ) -> Result<&mut KernelWireguardHandle, ReconcileError> {
        if self
            .wg
            .as_ref()
            .is_some_and(|wireguard| wireguard.protocol != protocol)
        {
            self.wg = None;
        }
        if self.wg.is_none() {
            let (join, handle) = KernelWireguardHandle::connect(protocol)
                .await
                .map_err(ReconcileError::WireGuard)?;
            self.wg = Some(WireguardNetlink {
                _join: join,
                protocol,
                handle,
            });
        }
        Ok(&mut self.wg.as_mut().expect("initialized above").handle)
    }

    async fn interface_protocol(
        &self,
        interface: &InterfaceName,
    ) -> Result<DataplaneProtocol, ReconcileError> {
        let mut links = self
            .rtnl
            .link()
            .get()
            .match_name(interface.as_str())
            .execute();
        let link = match links.try_next().await {
            Ok(link) => link,
            Err(error) if is_no_such_device(&error) => None,
            Err(_) => return Err(ReconcileError::BackendFailure),
        };
        let kind = link
            .as_ref()
            .map(|link| link_kind_from_attributes(&link.attributes))
            .unwrap_or(ObservedLinkKind::Other);
        Ok(protocol_for_link_kind(kind).unwrap_or(DataplaneProtocol::WireGuard))
    }

    async fn run_apply_cycle(
        &mut self,
        backend: &LinuxNetworkBackend,
        desired: &DesiredManagedInterface,
        psk_cache: Option<&PresharedKeyApplyCache>,
    ) -> Result<super::model::ApplyReceipt, ReconcileError> {
        use super::model::{ApplyReceipt, ApplyStatus, SafeFailureCategory};
        use super::planner::plan_execution;

        let before = self
            .observe_interface(backend, &desired.interface, &desired.owner_tag)
            .await?;
        let plan = plan_execution(desired, &before, psk_cache)?;
        if plan.mutations.is_empty() {
            return Ok(ApplyReceipt {
                interface: desired.interface.clone(),
                status: ApplyStatus::NoChange,
                planned_actions: Vec::new(),
                completed_actions: 0,
                failed_action: None,
                failure: None,
                observed_after: Some(before),
            });
        }
        let planned_actions = plan.summary.actions;
        let mutation_count = planned_actions.len();
        let planned_mutations = plan.mutations.clone();
        if let Err(error) = self
            .apply_mutations_coalesced(
                backend,
                &desired.interface,
                desired.dataplane_protocol,
                plan.mutations,
            )
            .await
        {
            let completed_actions = error.index;
            let failed = planned_mutations.get(error.index);
            let observed_after = self
                .observe_interface(backend, &desired.interface, &desired.owner_tag)
                .await
                .ok();
            let attempted = planned_mutations
                .get(..=error.index)
                .unwrap_or(planned_mutations.as_slice());
            let raced_to_desired = observed_after.as_ref().is_some_and(|observed| {
                plan_execution(desired, observed, psk_cache)
                    .is_ok_and(|remaining| plan_reached(&remaining, attempted, failed))
            });
            return Ok(ApplyReceipt {
                interface: desired.interface.clone(),
                status: failure_status(completed_actions, error.partial_mutation, raced_to_desired),
                failed_action: Some(planned_actions[error.index].clone()),
                failure: (!raced_to_desired).then_some(failure_category(&error.error)),
                planned_actions,
                completed_actions,
                observed_after,
            });
        }
        let observed_after = match self
            .observe_interface(backend, &desired.interface, &desired.owner_tag)
            .await
        {
            Ok(observed) => observed,
            Err(error) => {
                return Ok(ApplyReceipt {
                    interface: desired.interface.clone(),
                    status: ApplyStatus::VerificationFailed,
                    planned_actions,
                    completed_actions: mutation_count,
                    failed_action: None,
                    failure: Some(failure_category(&error)),
                    observed_after: None,
                })
            }
        };
        let converged = plan_execution(desired, &observed_after, psk_cache)
            .is_ok_and(|remaining| plan_reached(&remaining, &planned_mutations, None));
        if converged {
            if let Some(cache) = psk_cache {
                cache.record_desired_interface(desired);
            }
        }
        Ok(ApplyReceipt {
            interface: desired.interface.clone(),
            status: if converged {
                ApplyStatus::Applied
            } else {
                ApplyStatus::VerificationFailed
            },
            planned_actions,
            completed_actions: mutation_count,
            failed_action: None,
            failure: (!converged).then_some(SafeFailureCategory::KernelRejected),
            observed_after: Some(observed_after),
        })
    }

    async fn observe_interface(
        &mut self,
        _backend: &LinuxNetworkBackend,
        interface: &InterfaceName,
        owner_tag: &OwnerTag,
    ) -> Result<ObservedManagedInterface, ReconcileError> {
        let handle = &self.rtnl;
        let mut links = handle.link().get().match_name(interface.as_str()).execute();
        let link = match links.try_next().await {
            Ok(link) => link,
            Err(error) if is_no_such_device(&error) => None,
            Err(_) => return Err(ReconcileError::BackendFailure),
        };
        let Some(link) = link else {
            let duplicate_owner_tag =
                duplicate_owner_tag_elsewhere(handle, owner_tag, None).await?;
            // The managed interface does not exist yet, but a same-destination
            // route on another interface still conflicts with a route the
            // planner would add while creating it. No route can select this
            // absent interface, so no unsupported shape blocks deletion.
            let collected = collect_routes(handle, None).await?;
            let mut routes = collected.routes;
            sort_routes(&mut routes);
            return Ok(ObservedManagedInterface {
                interface: interface.clone(),
                ifindex: None,
                link_kind: None,
                admin_up: None,
                link_mtu: None,
                addresses: Vec::new(),
                routes,
                unsupported_route_count: 0,
                interface_alias: None,
                duplicate_owner_tag,
                wireguard: None,
            });
        };

        let ifindex = link.header.index;
        let duplicate_owner_tag =
            duplicate_owner_tag_elsewhere(handle, owner_tag, Some(ifindex)).await?;
        let interface_alias = link
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::IfAlias(alias) => Some(alias.clone()),
                _ => None,
            });
        let link_mtu = link
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::Mtu(mtu) => u16::try_from(*mtu).ok(),
                _ => None,
            });
        let link_kind = link_kind_from_attributes(&link.attributes);
        let protocol = protocol_for_link_kind(link_kind);
        let mut addresses = Vec::new();
        let mut address_stream = handle
            .address()
            .get()
            .set_link_index_filter(ifindex)
            .execute();
        while let Some(message) = address_stream
            .try_next()
            .await
            .map_err(|_| ReconcileError::BackendFailure)?
        {
            if let Some(address) = address_from_message(&message) {
                if !addresses.contains(&address) {
                    addresses.push(address);
                    if addresses.len() > MAX_OBSERVED_ADDRESSES {
                        return Err(ReconcileError::ResourceLimitExceeded);
                    }
                }
            }
        }
        addresses.sort_by_key(ToString::to_string);

        let collected = collect_routes(handle, Some(ifindex)).await?;
        let mut routes = collected.routes;
        let unsupported_route_count = collected.unsupported_route_count;
        sort_routes(&mut routes);
        routes.retain(|route| {
            !(route.output_interface == Some(ifindex)
                && route.gateway.is_none()
                && addresses
                    .iter()
                    .any(|address| address.trunc() == route.destination.network()))
        });

        let mut observed = ObservedManagedInterface {
            interface: interface.clone(),
            ifindex: Some(ifindex),
            link_kind: Some(link_kind),
            admin_up: Some(link.header.flags.contains(LinkFlags::Up)),
            link_mtu,
            addresses,
            routes,
            unsupported_route_count,
            interface_alias,
            duplicate_owner_tag,
            wireguard: None,
        };
        if let Some(protocol) = protocol {
            let wg_handle = self.wireguard(protocol).await?;
            observed.wireguard = Some(
                observe_device_with_handle(interface, wg_handle)
                    .await
                    .map_err(ReconcileError::WireGuard)?,
            );
        }
        Ok(observed)
    }

    async fn apply_mutations_coalesced(
        &mut self,
        backend: &LinuxNetworkBackend,
        interface: &InterfaceName,
        protocol: DataplaneProtocol,
        mutations: Vec<Mutation>,
    ) -> Result<(), MutationBatchError> {
        let mut index = 0usize;
        while index < mutations.len() {
            if matches!(mutations[index], Mutation::ConfigureWireGuard(_)) {
                let start = index;
                while index < mutations.len()
                    && matches!(mutations[index], Mutation::ConfigureWireGuard(_))
                {
                    index += 1;
                }
                let batch = mutations[start..index]
                    .iter()
                    .filter_map(|mutation| match mutation {
                        Mutation::ConfigureWireGuard(patch) => Some(patch.clone()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                if let Err((offset, error)) = self
                    .apply_wireguard_batch(backend, interface, protocol, &batch)
                    .await
                {
                    return Err(batch_error(start, offset, error));
                }
                continue;
            }
            let mutation = mutations[index].clone();
            if let Err(failure) = self
                .apply_mutation(backend, interface, protocol, mutation)
                .await
            {
                return Err(MutationBatchError {
                    index,
                    error: failure.error,
                    partial_mutation: failure.partial_mutation,
                });
            }
            index += 1;
        }
        Ok(())
    }

    async fn apply_wireguard_batch(
        &mut self,
        backend: &LinuxNetworkBackend,
        interface: &InterfaceName,
        protocol: DataplaneProtocol,
        patches: &[WireGuardDevicePatch],
    ) -> Result<(), (usize, ReconcileError)> {
        let handle = self.wireguard(protocol).await.map_err(|error| (0, error))?;
        apply_patches_with_handle_indexed(interface, patches, handle)
            .await
            .map_err(|(offset, error)| (offset, ReconcileError::WireGuard(error)))?;
        let _ = backend;
        Ok(())
    }

    async fn apply_mutation(
        &mut self,
        backend: &LinuxNetworkBackend,
        interface: &InterfaceName,
        protocol: DataplaneProtocol,
        mutation: Mutation,
    ) -> Result<(), MutationFailure> {
        let _ = backend;
        let handle = &self.rtnl;
        match mutation {
            Mutation::ConfigureWireGuard(patch) => {
                let wg = self.wireguard(protocol).await?;
                apply_patches_with_handle(interface, std::slice::from_ref(&patch), wg)
                    .await
                    .map_err(ReconcileError::WireGuard)?;
            }
            Mutation::CreateWireGuardLink { owner_tag } => {
                handle
                    .link()
                    .add(LinkWireguard::new(interface.as_str()).build())
                    .execute()
                    .await
                    .map_err(|_| ReconcileError::BackendFailure)?;

                tag_created_link(handle, interface, &owner_tag).await?;
            }
            Mutation::CreateAmneziaWireGuardLink { owner_tag } => {
                let message = LinkMessageBuilder::<LinkAmnezia>::new_with_info_kind(
                    InfoKind::Other("amneziawg".into()),
                )
                .name(interface.as_str().to_owned())
                .build();
                handle
                    .link()
                    .add(message)
                    .execute()
                    .await
                    .map_err(|_| ReconcileError::BackendFailure)?;

                tag_created_link(handle, interface, &owner_tag).await?;
            }
            Mutation::ConfigureAmneziaProfile(profile) => {
                let wg = self.wireguard(DataplaneProtocol::AmneziaWireGuard).await?;
                apply_amnezia_profile_with_handle(interface, &profile, wg)
                    .await
                    .map_err(ReconcileError::WireGuard)?;
            }
            Mutation::DeleteLink => {
                let index = lookup_link_index(handle, interface).await?;
                handle
                    .link()
                    .del(index)
                    .execute()
                    .await
                    .map_err(|_| ReconcileError::BackendFailure)?;
            }
            Mutation::SetLinkUp(up) => {
                let builder = LinkUnspec::new_with_name(interface.as_str());
                let message = if up {
                    builder.up().build()
                } else {
                    builder.down().build()
                };
                handle
                    .link()
                    .set(message)
                    .execute()
                    .await
                    .map_err(|_| ReconcileError::BackendFailure)?;
            }
            Mutation::SetLinkMtu(mtu) => {
                let index = lookup_link_index(handle, interface).await?;
                let message = LinkUnspec::new_with_index(index)
                    .mtu(u32::from(mtu))
                    .build();
                handle
                    .link()
                    .set(message)
                    .execute()
                    .await
                    .map_err(|_| ReconcileError::BackendFailure)?;
            }
            Mutation::AddAddress(address) => {
                let index = lookup_link_index(handle, interface).await?;
                handle
                    .address()
                    .add(index, address.addr(), address.prefix_len())
                    .execute()
                    .await
                    .map_err(|_| ReconcileError::BackendFailure)?;
            }
            Mutation::RemoveAddress(address) => {
                let index = lookup_link_index(handle, interface).await?;
                handle
                    .address()
                    .del(address_message(address, index))
                    .execute()
                    .await
                    .map_err(|_| ReconcileError::BackendFailure)?;
            }
            Mutation::AddRoute(route) => {
                let index = lookup_link_index(handle, interface).await?;
                handle
                    .route()
                    .add(route_message(&route, index)?)
                    .execute()
                    .await
                    .map_err(|_| ReconcileError::BackendFailure)?;
            }
            Mutation::RemoveRoute(route) => {
                let index = lookup_link_index(handle, interface).await?;
                handle
                    .route()
                    .del(route_message(&route, index)?)
                    .execute()
                    .await
                    .map_err(|_| ReconcileError::BackendFailure)?;
            }
        }
        Ok(())
    }
}

/// Reports whether another link on this host carries the same owner tag.
struct CollectedRoutes {
    routes: Vec<ObservedRoute>,
    unsupported_route_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RouteShape {
    Supported,
    Unsupported,
    Unrelated,
}

/// Classifies one dumped route relative to a managed interface.
///
/// Supported main-table unicast routes are observed on every interface, so a
/// same-destination route on another interface is visible to the planner as a
/// conflict. Unsupported shapes only block deletion of the managed interface
/// when they actually select it; routes belonging to other interfaces are
/// unrelated. Local-table routes are kernel-generated and excluded. A route
/// can select the managed interface either through a top-level output
/// interface or through a multipath next hop.
fn classify_route(message: &RouteMessage, ifindex: Option<u32>) -> RouteShape {
    let table = route_table(message);
    if table == 255 {
        return RouteShape::Unrelated;
    }
    let uses_managed_interface =
        ifindex.is_some_and(|ifindex| route_uses_interface(message, ifindex));
    let unsupported_shape = table != 254
        || message.header.kind != RouteType::Unicast
        || message.attributes.iter().any(|attribute| {
            matches!(
                attribute,
                RouteAttribute::MultiPath(_)
                    | RouteAttribute::Metrics(_)
                    | RouteAttribute::Priority(_)
            )
        });
    if unsupported_shape || route_output_interface(message).is_none() {
        return if uses_managed_interface {
            RouteShape::Unsupported
        } else {
            RouteShape::Unrelated
        };
    }
    RouteShape::Supported
}

fn route_uses_interface(message: &RouteMessage, ifindex: u32) -> bool {
    message.attributes.iter().any(|attribute| match attribute {
        RouteAttribute::Oif(index) => *index == ifindex,
        RouteAttribute::MultiPath(next_hops) => next_hops
            .iter()
            .any(|next_hop| next_hop.interface_index == ifindex),
        _ => false,
    })
}

/// Counts one route against an explicit cap, refusing truncation.
fn check_route_cap(count: &mut usize, limit: usize) -> Result<(), ReconcileError> {
    *count = count.saturating_add(1);
    if *count > limit {
        return Err(ReconcileError::ResourceLimitExceeded);
    }
    Ok(())
}

fn sort_routes(routes: &mut [ObservedRoute]) {
    routes.sort_by_key(|route| {
        (
            route.destination.to_string(),
            route.output_interface,
            route.gateway,
        )
    });
}

async fn collect_routes(
    handle: &Handle,
    managed_ifindex: Option<u32>,
) -> Result<CollectedRoutes, ReconcileError> {
    let mut routes = Vec::new();
    let mut unsupported_route_count = 0;
    let mut managed_route_count = 0usize;
    let mut foreign_route_count = 0usize;
    // A full dump is required: a scoped RTM_GETROUTE query reports only the
    // main table's best routes and hides policy-table, multipath, and
    // metric-bearing routes that must still be observed as unsupported shapes.
    let mut route_stream = handle.route().get(RouteMessage::default()).execute();
    while let Some(message) = route_stream
        .try_next()
        .await
        .map_err(|_| ReconcileError::BackendFailure)?
    {
        match classify_route(&message, managed_ifindex) {
            RouteShape::Unrelated => continue,
            RouteShape::Unsupported => {
                unsupported_route_count += 1;
                continue;
            }
            RouteShape::Supported => {}
        }
        let Some(route) = route_from_message(&message) else {
            if managed_ifindex.is_some_and(|ifindex| route_uses_interface(&message, ifindex)) {
                unsupported_route_count += 1;
            }
            continue;
        };
        if managed_ifindex.is_some() && route.output_interface == managed_ifindex {
            check_route_cap(&mut managed_route_count, MAX_OBSERVED_ROUTES)?;
        } else {
            check_route_cap(&mut foreign_route_count, MAX_OBSERVED_FOREIGN_ROUTES)?;
        }
        routes.push(route);
    }
    Ok(CollectedRoutes {
        routes,
        unsupported_route_count,
    })
}

async fn duplicate_owner_tag_elsewhere(
    handle: &Handle,
    owner_tag: &OwnerTag,
    exclude_index: Option<u32>,
) -> Result<bool, ReconcileError> {
    let expected = owner_tag.as_str();
    let mut links = handle.link().get().execute();
    let mut examined = 0usize;
    while let Some(link) = links
        .try_next()
        .await
        .map_err(|_| ReconcileError::BackendFailure)?
    {
        examined += 1;
        if examined > MAX_OBSERVED_LINKS {
            return Err(ReconcileError::ResourceLimitExceeded);
        }
        if Some(link.header.index) == exclude_index {
            continue;
        }
        if link.attributes.iter().any(
            |attribute| matches!(attribute, LinkAttribute::IfAlias(alias) if *alias == expected),
        ) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn backend_runtime() -> Result<tokio::runtime::Runtime, ReconcileError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ReconcileError::BackendFailure)
}

fn is_no_such_device(error: &rtnetlink::Error) -> bool {
    matches!(error, rtnetlink::Error::NetlinkError(message)
        if message.to_io().raw_os_error() == Some(nix::libc::ENODEV))
}

async fn lookup_link_index(
    handle: &Handle,
    interface: &InterfaceName,
) -> Result<u32, ReconcileError> {
    let mut links = handle.link().get().match_name(interface.as_str()).execute();
    let link = links
        .try_next()
        .await
        .map_err(|_| ReconcileError::BackendFailure)?
        .ok_or(ReconcileError::BackendFailure)?;
    Ok(link.header.index)
}

fn address_from_message(
    message: &rtnetlink::packet_route::address::AddressMessage,
) -> Option<IpNet> {
    let address = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            AddressAttribute::Local(address) => Some(*address),
            _ => None,
        })
        .or_else(|| {
            message
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    AddressAttribute::Address(address) => Some(*address),
                    _ => None,
                })
        })?;
    IpNet::new(address, message.header.prefix_len).ok()
}

fn address_message(address: IpNet, index: u32) -> rtnetlink::packet_route::address::AddressMessage {
    let prefix_len = address.prefix_len();
    match address.addr() {
        IpAddr::V4(address) => AddressMessageBuilder::<Ipv4Addr>::new()
            .index(index)
            .address(address, prefix_len)
            .build(),
        IpAddr::V6(address) => AddressMessageBuilder::<Ipv6Addr>::new()
            .index(index)
            .address(address, prefix_len)
            .build(),
    }
}

fn route_from_message(message: &RouteMessage) -> Option<ObservedRoute> {
    let destination = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Destination(RouteAddress::Inet(address)) => Some(IpAddr::V4(*address)),
            RouteAttribute::Destination(RouteAddress::Inet6(address)) => Some(IpAddr::V6(*address)),
            _ => None,
        });
    let destination = match destination {
        Some(destination) => destination,
        None => match message.header.address_family {
            AddressFamily::Inet => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            AddressFamily::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            _ => return None,
        },
    };
    let destination = IpNet::new(destination, message.header.destination_prefix_length).ok()?;
    let gateway = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Gateway(RouteAddress::Inet(address)) => Some(IpAddr::V4(*address)),
            RouteAttribute::Gateway(RouteAddress::Inet6(address)) => Some(IpAddr::V6(*address)),
            _ => None,
        });
    let output_interface = route_output_interface(message);
    Some(ObservedRoute {
        destination: destination.to_string().parse().ok()?,
        gateway,
        output_interface,
    })
}

fn route_output_interface(message: &RouteMessage) -> Option<u32> {
    message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Oif(index) => Some(*index),
            _ => None,
        })
}

fn route_table(message: &RouteMessage) -> u32 {
    message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or(u32::from(message.header.table))
}

/// Tags a link that was just created, removing it if the tag cannot be set so
/// an untagged owned link cannot be left behind.
async fn tag_created_link(
    handle: &Handle,
    interface: &InterfaceName,
    owner_tag: &OwnerTag,
) -> Result<(), MutationFailure> {
    if let Err(error) = set_owner_tag(handle, interface, owner_tag).await {
        let partial_mutation = match lookup_link_index(handle, interface).await {
            Ok(index) => handle.link().del(index).execute().await.is_err(),
            Err(_) => true,
        };
        return Err(MutationFailure {
            error,
            partial_mutation,
        });
    }
    Ok(())
}

fn link_kind_from_attributes(attributes: &[LinkAttribute]) -> ObservedLinkKind {
    let mut link_kind = ObservedLinkKind::Other;
    for attribute in attributes {
        if let LinkAttribute::LinkInfo(infos) = attribute {
            for info in infos {
                link_kind = match info {
                    LinkInfo::Kind(InfoKind::Wireguard) => ObservedLinkKind::WireGuard,
                    LinkInfo::Kind(InfoKind::Other(kind)) if kind == "amneziawg" => {
                        ObservedLinkKind::AmneziaWireGuard
                    }
                    _ => link_kind,
                };
            }
        }
    }
    link_kind
}

fn protocol_for_link_kind(kind: ObservedLinkKind) -> Option<DataplaneProtocol> {
    match kind {
        ObservedLinkKind::WireGuard => Some(DataplaneProtocol::WireGuard),
        ObservedLinkKind::AmneziaWireGuard => Some(DataplaneProtocol::AmneziaWireGuard),
        ObservedLinkKind::Other => None,
    }
}

fn mutations_use_amnezia(mutations: &[Mutation]) -> bool {
    mutations.iter().any(|mutation| {
        matches!(
            mutation,
            Mutation::CreateAmneziaWireGuardLink { .. } | Mutation::ConfigureAmneziaProfile(_)
        )
    })
}

async fn set_owner_tag(
    handle: &Handle,
    interface: &InterfaceName,
    owner_tag: &OwnerTag,
) -> Result<(), ReconcileError> {
    let index = lookup_link_index(handle, interface).await?;
    let message = LinkUnspec::new_with_index(index)
        .append_extra_attribute(LinkAttribute::IfAlias(owner_tag.as_str()))
        .build();
    handle
        .link()
        .set(message)
        .execute()
        .await
        .map_err(|_| ReconcileError::BackendFailure)?;
    Ok(())
}

/// Maps a batched-wireguard failure offset onto its slot in the full plan.
fn batch_error(start: usize, offset: usize, error: ReconcileError) -> MutationBatchError {
    MutationBatchError {
        index: start + offset,
        error,
        partial_mutation: false,
    }
}

fn route_message(route: &ObservedRoute, ifindex: u32) -> Result<RouteMessage, ReconcileError> {
    let network = route.destination.network();
    let builder = RouteMessageBuilder::<IpAddr>::new()
        .destination_prefix(network.addr(), network.prefix_len())
        .map_err(|_| ReconcileError::InvalidDesiredState)?
        .output_interface(ifindex)
        .table_id(254)
        .kind(RouteType::Unicast);
    let builder = if let Some(gateway) = route.gateway {
        builder
            .gateway(gateway)
            .map_err(|_| ReconcileError::InvalidDesiredState)?
    } else {
        builder
    };
    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtnetlink::RouteNextHopBuilder;

    #[test]
    fn link_kinds_select_their_generic_netlink_protocol_family() {
        assert_eq!(
            protocol_for_link_kind(ObservedLinkKind::WireGuard),
            Some(DataplaneProtocol::WireGuard)
        );
        assert_eq!(
            protocol_for_link_kind(ObservedLinkKind::AmneziaWireGuard),
            Some(DataplaneProtocol::AmneziaWireGuard)
        );
        assert_eq!(protocol_for_link_kind(ObservedLinkKind::Other), None);
    }

    #[test]
    fn a_batched_failure_offset_maps_to_the_batch_mutation_index() {
        let failure = batch_error(2, 1, ReconcileError::BackendFailure);
        assert_eq!(failure.index, 3);
        assert!(!failure.partial_mutation);
    }

    fn route_with_interface(ifindex: u32) -> RouteMessage {
        RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 0)), 24)
            .unwrap()
            .output_interface(ifindex)
            .build()
    }

    #[test]
    fn route_shape_classification_excludes_local_and_flags_unsupported_shapes() {
        let managed = 7;
        let supported = route_with_interface(managed);
        assert_eq!(
            classify_route(&supported, Some(managed)),
            RouteShape::Supported
        );

        let other_interface = route_with_interface(8);
        assert_eq!(
            classify_route(&other_interface, Some(managed)),
            RouteShape::Supported,
            "a supported route on another interface is observed for conflict detection"
        );
        assert_eq!(
            classify_route(&other_interface, None),
            RouteShape::Supported,
            "an absent managed interface still observes host routes for conflicts"
        );
        let foreign_policy_table = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(IpAddr::V4(Ipv4Addr::new(10, 12, 0, 0)), 24)
            .unwrap()
            .output_interface(8)
            .table_id(100)
            .build();
        assert_eq!(
            classify_route(&foreign_policy_table, Some(managed)),
            RouteShape::Unrelated,
            "an unsupported shape on another interface does not block managed deletion"
        );
        assert_eq!(
            classify_route(&foreign_policy_table, None),
            RouteShape::Unrelated,
            "no unsupported route can select an absent managed interface"
        );

        let local_table = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)), 32)
            .unwrap()
            .output_interface(managed)
            .table_id(255)
            .build();
        assert_eq!(
            classify_route(&local_table, Some(managed)),
            RouteShape::Unrelated,
            "local-table routes are excluded, not counted as unsupported"
        );

        let policy_table = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 0)), 24)
            .unwrap()
            .output_interface(managed)
            .table_id(100)
            .build();
        assert_eq!(
            classify_route(&policy_table, Some(managed)),
            RouteShape::Unsupported
        );

        let multipath = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 0)), 24)
            .unwrap()
            .multipath(vec![
                RouteNextHopBuilder::new_ipv4().interface(managed).build(),
                RouteNextHopBuilder::new_ipv4().interface(9).build(),
            ])
            .build();
        assert_eq!(
            classify_route(&multipath, Some(managed)),
            RouteShape::Unsupported,
            "multipath next hops select the interface and are still unsupported"
        );
        let multipath_other = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(IpAddr::V4(Ipv4Addr::new(10, 11, 0, 0)), 24)
            .unwrap()
            .multipath(vec![RouteNextHopBuilder::new_ipv4().interface(9).build()])
            .build();
        assert_eq!(
            classify_route(&multipath_other, Some(managed)),
            RouteShape::Unrelated
        );

        let mut with_metrics = route_with_interface(managed);
        with_metrics
            .attributes
            .push(RouteAttribute::Metrics(Vec::new()));
        assert_eq!(
            classify_route(&with_metrics, Some(managed)),
            RouteShape::Unsupported
        );

        let with_priority = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(IpAddr::V4(Ipv4Addr::new(10, 12, 0, 0)), 24)
            .unwrap()
            .output_interface(managed)
            .priority(100)
            .build();
        assert_eq!(
            classify_route(&with_priority, Some(managed)),
            RouteShape::Unsupported
        );

        let mut non_unicast = route_with_interface(managed);
        non_unicast.header.kind = RouteType::Local;
        assert_eq!(
            classify_route(&non_unicast, Some(managed)),
            RouteShape::Unsupported
        );
    }

    #[test]
    fn route_caps_report_overflow_instead_of_truncating() {
        let mut count = 0;
        assert!(check_route_cap(&mut count, 2).is_ok());
        assert!(check_route_cap(&mut count, 2).is_ok());
        assert_eq!(
            check_route_cap(&mut count, 2),
            Err(ReconcileError::ResourceLimitExceeded)
        );
    }
}
