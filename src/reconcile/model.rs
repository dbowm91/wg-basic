//! Desired/observed reconciliation data model shared by planning and application.
//!
//! Types here are the serialized and internal vocabulary of managed-interface
//! reconciliation. They contain no policy decisions and no backend behavior.

pub use crate::domain::{
    DesiredAddress, LinkLifecycle, ManagedRoute, OwnershipDeclaration, ResourcePresence,
};

use crate::{
    domain::{
        AmneziaInterfaceProfile, DataplaneProtocol, InterfaceName, NetworkPrefix, OwnerTag,
        PrivateKey, PublicKey,
    },
    wireguard::{
        prefixes_overlap, validate_allowed_ips, ObservedWireGuardDevice, WireGuardValidationError,
    },
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

const MAX_MANAGED_ADDRESSES: usize = 256;
const MAX_MANAGED_ROUTES: usize = 256;
const MAX_MANAGED_PEERS: usize = 256;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredWireGuardConfiguration {
    pub private_key: PrivateKey,
    pub listen_port: u16,
    pub peers: Vec<DesiredManagedPeer>,
    /// True authorizes removal of peers absent from this desired collection.
    pub manage_all_peers: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredManagedPeer {
    pub public_key: PublicKey,
    /// The preshared key to install. Absent means the peer has no key.
    ///
    /// Observation never returns the key bytes, so a later plan cannot treat a
    /// missing observation as proof that a previously installed key is gone.
    #[serde(default)]
    pub preshared_key: Option<crate::domain::PresharedKey>,
    pub allowed_ips: Vec<NetworkPrefix>,
    pub persistent_keepalive_seconds: Option<u16>,
    pub endpoint: Option<std::net::SocketAddr>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredManagedInterface {
    pub interface: InterfaceName,
    pub ownership: OwnershipDeclaration,
    pub lifecycle: LinkLifecycle,
    /// Required for a present link and omitted for an absent link.
    pub admin_up: Option<bool>,
    /// Link-layer MTU for a present managed interface. Omitted means do not manage MTU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_mtu: Option<u16>,
    /// The durable ownership proof written as the link's kernel alias.
    ///
    /// This is derived by the management side from the installation and
    /// interface identity; callers must not construct it from a user label.
    pub owner_tag: OwnerTag,
    #[serde(default)]
    pub dataplane_protocol: DataplaneProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amnezia_profile: Option<AmneziaInterfaceProfile>,
    pub wireguard: Option<DesiredWireGuardConfiguration>,
    /// Only these exact addresses/routes are managed. Unlisted resources survive.
    pub addresses: Vec<DesiredAddress>,
    pub routes: Vec<ManagedRoute>,
}

impl DesiredManagedInterface {
    pub fn validate(&self) -> Result<(), ReconcileError> {
        match self.dataplane_protocol {
            DataplaneProtocol::WireGuard => {
                if self.amnezia_profile.is_some() {
                    return Err(ReconcileError::InvalidDesiredState);
                }
            }
            DataplaneProtocol::AmneziaWireGuard => {
                let profile = self
                    .amnezia_profile
                    .as_ref()
                    .ok_or(ReconcileError::InvalidDesiredState)?;
                profile
                    .validate()
                    .map_err(|_| ReconcileError::InvalidDesiredState)?;
                #[cfg(not(target_os = "linux"))]
                return Err(ReconcileError::WireGuard(
                    WireGuardValidationError::UnsupportedBackend,
                ));
            }
        }
        match self.lifecycle {
            LinkLifecycle::Present if self.admin_up.is_none() => {
                return Err(ReconcileError::InvalidDesiredState)
            }
            LinkLifecycle::Absent
                if self.admin_up.is_some()
                    || self.wireguard.is_some()
                    || self
                        .addresses
                        .iter()
                        .any(|address| address.presence != ResourcePresence::Absent)
                    || self
                        .routes
                        .iter()
                        .any(|route| route.presence != ResourcePresence::Absent) =>
            {
                return Err(ReconcileError::InvalidDesiredState)
            }
            _ => {}
        }
        if self.ownership == OwnershipDeclaration::ObserveOnly
            && (self.lifecycle == LinkLifecycle::Absent
                || self.wireguard.is_some()
                || self
                    .addresses
                    .iter()
                    .any(|address| address.presence == ResourcePresence::Present)
                || self
                    .routes
                    .iter()
                    .any(|route| route.presence == ResourcePresence::Present))
        {
            return Err(ReconcileError::OwnershipRequired);
        }
        if self.addresses.len() > MAX_MANAGED_ADDRESSES || self.routes.len() > MAX_MANAGED_ROUTES {
            return Err(ReconcileError::ResourceLimitExceeded);
        }
        if self
            .link_mtu
            .is_some_and(|mtu| !(1280..=9000).contains(&mtu))
        {
            return Err(ReconcileError::InvalidDesiredState);
        }
        let mut addresses = std::collections::HashSet::new();
        for address in &self.addresses {
            if !addresses.insert(address.address) {
                return Err(ReconcileError::DuplicateResource);
            }
        }
        let mut routes = std::collections::HashSet::new();
        for route in &self.routes {
            if route
                .gateway
                .is_some_and(|gateway| !route.destination.family_matches(gateway))
            {
                return Err(ReconcileError::InvalidDesiredState);
            }
            if !routes.insert((route.destination.clone(), route.gateway)) {
                return Err(ReconcileError::DuplicateResource);
            }
        }
        if let Some(wireguard) = &self.wireguard {
            if wireguard.listen_port == 0 || wireguard.peers.len() > MAX_MANAGED_PEERS {
                return Err(ReconcileError::InvalidDesiredState);
            }
            let mut public_keys = std::collections::HashSet::new();
            for peer in &wireguard.peers {
                if peer.persistent_keepalive_seconds == Some(0)
                    || peer.endpoint.is_some_and(|endpoint| endpoint.port() == 0)
                    || !public_keys.insert(peer.public_key.expose())
                {
                    return Err(ReconcileError::InvalidDesiredState);
                }
                validate_allowed_ips(&peer.allowed_ips).map_err(ReconcileError::WireGuard)?;
            }
            for (index, peer) in wireguard.peers.iter().enumerate() {
                for other in &wireguard.peers[index + 1..] {
                    if peer.allowed_ips.iter().any(|prefix| {
                        other
                            .allowed_ips
                            .iter()
                            .any(|other| prefixes_overlap(prefix, other))
                    }) {
                        return Err(ReconcileError::WireGuard(
                            WireGuardValidationError::ConflictingAllowedIps,
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedLinkKind {
    WireGuard,
    AmneziaWireGuard,
    Other,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedRoute {
    pub destination: NetworkPrefix,
    pub gateway: Option<IpAddr>,
    pub output_interface: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedManagedInterface {
    pub interface: InterfaceName,
    pub ifindex: Option<u32>,
    pub link_kind: Option<ObservedLinkKind>,
    pub admin_up: Option<bool>,
    pub link_mtu: Option<u16>,
    pub addresses: Vec<IpNet>,
    /// Supported main-table unicast routes observed on the host, including
    /// routes on other interfaces so that a same-destination conflict is
    /// visible to the planner.
    pub routes: Vec<ObservedRoute>,
    /// Routes selecting this managed interface that are outside the supported
    /// ownership shape.
    pub unsupported_route_count: usize,
    /// The kernel interface alias (`IFLA_IFALIAS`), which carries the durable
    /// owner tag when this link is owned by wg-basic.
    pub interface_alias: Option<String>,
    /// Whether another link on this host carries the same owner tag. Duplicates
    /// are a conflict requiring operator intervention.
    pub duplicate_owner_tag: bool,
    pub wireguard: Option<ObservedWireGuardDevice>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationKind {
    CreateWireGuardLink,
    CreateAmneziaWireGuardLink,
    ConfigureWireGuard,
    ConfigureAmneziaProfile,
    AddAddress,
    RemoveAddress,
    AddRoute,
    RemoveRoute,
    SetLinkUp,
    SetLinkDown,
    SetLinkMtu,
    DeleteLink,
}

impl MutationKind {
    /// The stable, lowercase name of the mutation kind.
    ///
    /// The name is what a diagnostic event carries, so that a refused apply
    /// says *which* action it stopped at rather than only that it stopped.
    pub fn as_str(&self) -> &'static str {
        match self {
            MutationKind::CreateWireGuardLink => "create_wireguard_link",
            MutationKind::CreateAmneziaWireGuardLink => "create_amnezia_wireguard_link",
            MutationKind::ConfigureWireGuard => "configure_wireguard",
            MutationKind::ConfigureAmneziaProfile => "configure_amnezia_profile",
            MutationKind::AddAddress => "add_address",
            MutationKind::RemoveAddress => "remove_address",
            MutationKind::AddRoute => "add_route",
            MutationKind::RemoveRoute => "remove_route",
            MutationKind::SetLinkUp => "set_link_up",
            MutationKind::SetLinkDown => "set_link_down",
            MutationKind::SetLinkMtu => "set_link_mtu",
            MutationKind::DeleteLink => "delete_link",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedAction {
    pub kind: MutationKind,
    pub target: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcilePlanSummary {
    pub interface: InterfaceName,
    pub actions: Vec<PlannedAction>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyStatus {
    NoChange,
    Applied,
    AlreadyConverged,
    FailedBeforeMutation,
    PartialFailure,
    VerificationFailed,
}

impl ApplyStatus {
    /// Whether the apply reached the desired state.
    ///
    /// The absence of an error is not the same thing: an apply that stopped at
    /// a failed mutation, or that failed its verification, returns a receipt
    /// rather than an error, and a caller that treats the receipt as success
    /// would claim a convergence that was never observed.
    pub fn converged(self) -> bool {
        matches!(
            self,
            ApplyStatus::NoChange | ApplyStatus::Applied | ApplyStatus::AlreadyConverged
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeFailureCategory {
    PermissionDenied,
    Unsupported,
    Conflict,
    KernelRejected,
    BackendFailure,
}

impl SafeFailureCategory {
    /// The stable, lowercase name of the failure category.
    ///
    /// The category is what a diagnostic event carries, so that a refused
    /// apply says *why* it was refused and not only which action it stopped
    /// at.
    pub fn as_str(&self) -> &'static str {
        match self {
            SafeFailureCategory::PermissionDenied => "permission_denied",
            SafeFailureCategory::Unsupported => "unsupported",
            SafeFailureCategory::Conflict => "conflict",
            SafeFailureCategory::KernelRejected => "kernel_rejected",
            SafeFailureCategory::BackendFailure => "backend_failure",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyReceipt {
    pub interface: InterfaceName,
    pub status: ApplyStatus,
    pub planned_actions: Vec<PlannedAction>,
    pub completed_actions: usize,
    pub failed_action: Option<PlannedAction>,
    pub failure: Option<SafeFailureCategory>,
    pub observed_after: Option<ObservedManagedInterface>,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReconcileError {
    #[error("desired network state is invalid")]
    InvalidDesiredState,
    #[error("the requested network resource is not declared as managed")]
    OwnershipRequired,
    #[error("desired network state exceeds a resource bound")]
    ResourceLimitExceeded,
    #[error("desired network state contains a duplicate resource")]
    DuplicateResource,
    #[error("interface exists with a non-WireGuard link kind")]
    WrongLinkKind,
    #[error("interface or route conflicts with existing host state")]
    Conflict,
    #[error("interface exists without the expected durable owner tag")]
    OwnerTagMissing,
    #[error("interface carries a durable owner tag from another installation or interface")]
    OwnerTagForeign,
    #[error("another interface on this host already carries the expected durable owner tag")]
    OwnerTagDuplicated,
    #[error("deleting the interface would remove an unlisted address or route")]
    UnlistedResourceOnDelete,
    #[error("network kernel observation or mutation failed")]
    BackendFailure,
    #[error("wireguard configuration is invalid")]
    WireGuard(#[from] WireGuardValidationError),
}

#[cfg(test)]
mod tests {
    use super::ApplyStatus;

    #[test]
    fn only_a_reached_desired_state_counts_as_converged() {
        assert!(ApplyStatus::NoChange.converged());
        assert!(ApplyStatus::Applied.converged());
        assert!(ApplyStatus::AlreadyConverged.converged());
        assert!(!ApplyStatus::FailedBeforeMutation.converged());
        assert!(!ApplyStatus::PartialFailure.converged());
        assert!(!ApplyStatus::VerificationFailed.converged());
    }
}
