//! IP Helper address and route reconciliation for one wireguard-nt adapter.
//!
//! Ownership is the adapter GUID derived from the installation and the
//! interface, plus the runtime receipt. A matching name with a different GUID
//! is left in place and reported as a conflict. Default routes are not tunnel
//! routes.

use super::{
    Mutation, ObservedLinkKind, ObservedManagedInterface, ObservedRoute, ReconcileBackend,
    ReconcileError,
};
use crate::domain::{InterfaceName, NetworkPrefix, OwnerTag};
use crate::platform::windows::adapter_guid;
use crate::wireguard::windows as nt;
use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsNetworkBackend;

impl ReconcileBackend for WindowsNetworkBackend {
    fn observe(
        &self,
        interface: &InterfaceName,
        owner_tag: &OwnerTag,
    ) -> Result<ObservedManagedInterface, ReconcileError> {
        let guid = adapter_guid(owner_tag.installation_id(), owner_tag.interface_id());
        match nt::probe(interface, guid) {
            Ok(nt::Presence::Absent) => return observe_absent(interface),
            // A same-name adapter with a foreign GUID or receipt is left in
            // place; the name contention is a typed conflict, not absence.
            Ok(nt::Presence::Foreign) => return Err(ReconcileError::Conflict),
            Ok(nt::Presence::Owned) => {}
            // A missing or unpinned DLL is a backend failure, not proof that
            // the adapter is absent: disabling on a broken backend would
            // falsely converge to "no interface".
            Err(_) => return Err(ReconcileError::BackendFailure),
        }
        let luid = nt::luid(interface).map_err(map_wg)?;
        let index = wg_basic_win32_sys::interface_index(luid)
            .map_err(|_| ReconcileError::BackendFailure)?;
        let addresses: Vec<IpNet> = wg_basic_win32_sys::addresses_on(luid)
            .map_err(|_| ReconcileError::BackendFailure)?
            .into_iter()
            .filter_map(|address| IpNet::new(address.addr, address.prefix_len).ok())
            .collect();
        let mut routes = observe_routes(Some((luid, index)))?;
        // Windows creates an on-link subnet route for every configured
        // address; it is a kernel derivative of the address, not a planned
        // route. Linux and Darwin filter the same facts.
        routes.retain(|route| {
            !(route.output_interface == Some(index)
                && route.gateway.is_none()
                && addresses
                    .iter()
                    .any(|address| address.trunc() == route.destination.network()))
        });
        let wireguard =
            Some(nt::observe_device(interface).map_err(|_| ReconcileError::BackendFailure)?);
        let admin_up = nt::is_up(interface).ok();
        Ok(ObservedManagedInterface {
            interface: interface.clone(),
            ifindex: Some(index),
            link_kind: Some(ObservedLinkKind::WireGuard),
            admin_up,
            link_mtu: None,
            addresses,
            routes,
            unsupported_route_count: 0,
            interface_alias: Some(owner_tag.as_str()),
            duplicate_owner_tag: false,
            wireguard,
        })
    }

    fn apply(&self, interface: &InterfaceName, mutation: Mutation) -> Result<(), ReconcileError> {
        match mutation {
            Mutation::CreateWireGuardLink { owner_tag } => {
                let guid = adapter_guid(owner_tag.installation_id(), owner_tag.interface_id());
                nt::create_adapter(interface, guid).map_err(map_wg)
            }
            Mutation::DeleteLink => nt::delete_adapter(interface).map_err(map_wg),
            Mutation::SetLinkUp(up) => nt::set_up(interface, up).map_err(map_wg),
            Mutation::ConfigureWireGuard(patch) => crate::wireguard::WireGuardBackend::default()
                .apply_patch(
                    interface,
                    crate::domain::DataplaneProtocol::WireGuard,
                    patch,
                )
                .map(|_| ())
                .map_err(ReconcileError::WireGuard),
            Mutation::AddAddress(address) => {
                let luid = nt::luid(interface).map_err(map_wg)?;
                wg_basic_win32_sys::add_address(
                    luid,
                    &wg_basic_win32_sys::HostAddress {
                        addr: address.addr(),
                        prefix_len: address.prefix_len(),
                    },
                )
                .map_err(|_| ReconcileError::BackendFailure)
            }
            Mutation::RemoveAddress(address) => {
                let luid = nt::luid(interface).map_err(map_wg)?;
                wg_basic_win32_sys::delete_address(
                    luid,
                    &wg_basic_win32_sys::HostAddress {
                        addr: address.addr(),
                        prefix_len: address.prefix_len(),
                    },
                )
                .map_err(|_| ReconcileError::BackendFailure)
            }
            Mutation::AddRoute(route) => apply_route(interface, &route, true),
            Mutation::RemoveRoute(route) => apply_route(interface, &route, false),
            Mutation::SetLinkMtu(_) => Err(ReconcileError::BackendFailure),
            Mutation::CreateAmneziaWireGuardLink { .. } | Mutation::ConfigureAmneziaProfile(_) => {
                Err(ReconcileError::WireGuard(
                    crate::wireguard::WireGuardValidationError::UnsupportedBackend,
                ))
            }
        }
    }
}

fn apply_route(
    interface: &InterfaceName,
    route: &ObservedRoute,
    add: bool,
) -> Result<(), ReconcileError> {
    if route.destination.network().prefix_len() == 0 {
        return Err(ReconcileError::Conflict);
    }
    let luid = nt::luid(interface).map_err(map_wg)?;
    let host = wg_basic_win32_sys::HostRoute {
        destination: route.destination.network().addr(),
        prefix_len: route.destination.network().prefix_len(),
        gateway: route.gateway,
        luid,
        metric: 0,
    };
    let result = if add {
        wg_basic_win32_sys::add_route(&host)
    } else {
        wg_basic_win32_sys::delete_route(&host)
    };
    result.map_err(|_| ReconcileError::BackendFailure)
}

fn observe_absent(interface: &InterfaceName) -> Result<ObservedManagedInterface, ReconcileError> {
    // Creating the adapter will add the desired routes, so a host route with
    // the same destination must still be visible to the planner.
    let routes = observe_routes(None)?;
    Ok(absent(interface, routes))
}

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

/// Observes supported host routes for conflict detection.
///
/// `managed` names the owned adapter's LUID and interface index so its routes
/// are attributed to the managed interface without another lookup. Every
/// other route keeps its own interface index when it can be resolved; an
/// unresolvable output interface is still observed with `None` so a
/// same-destination route cannot disappear from conflict detection.
fn observe_routes(managed: Option<(u64, u32)>) -> Result<Vec<ObservedRoute>, ReconcileError> {
    let routes = wg_basic_win32_sys::routes().map_err(|_| ReconcileError::BackendFailure)?;
    let mut observed = Vec::new();
    for route in routes.into_iter().filter(|route| route.prefix_len != 0) {
        let output_interface = match managed {
            Some((luid, index)) if route.luid == luid => Some(index),
            _ => wg_basic_win32_sys::interface_index(route.luid).ok(),
        };
        let Some(destination) = IpNet::new(route.destination, route.prefix_len).ok() else {
            continue;
        };
        observed.push(ObservedRoute {
            destination: NetworkPrefix::new(destination),
            gateway: route.gateway,
            output_interface,
        });
    }
    Ok(observed)
}

fn map_wg(error: crate::wireguard::WireGuardValidationError) -> ReconcileError {
    ReconcileError::WireGuard(error)
}

#[allow(dead_code)]
fn _gateway_type(gateway: Option<IpAddr>) -> Option<IpAddr> {
    gateway
}
