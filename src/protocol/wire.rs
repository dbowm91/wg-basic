use crate::{
    aggregate::{AggregateLayer, AggregateStatus, InstallationNetworkIntent},
    domain::{DataplaneProtocol, DesiredGeneration, InstallationId, InterfaceName},
    firewall::{DesiredNetworkPolicy, FirewallApplyReceipt, FirewallPlanSummary},
    reconcile::{ApplyReceipt, DesiredManagedInterface, ReconcilePlanSummary},
    wireguard::{ObservedWireGuardDevice, WireGuardApplyReceipt, WireGuardDevicePatch},
};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u16 = 1;

fn is_stock_wireguard(protocol: &DataplaneProtocol) -> bool {
    *protocol == DataplaneProtocol::WireGuard
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    pub protocol_version: u16,
    pub request_id: u64,
    pub operation: RequestOperation,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(
    tag = "operation",
    content = "parameters",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RequestOperation {
    Ping,
    InspectCapabilities,
    ObserveWireGuardDevice {
        interface: InterfaceName,
        #[serde(default, skip_serializing_if = "is_stock_wireguard")]
        dataplane_protocol: DataplaneProtocol,
    },
    ApplyWireGuardDevice {
        interface: InterfaceName,
        #[serde(default, skip_serializing_if = "is_stock_wireguard")]
        dataplane_protocol: DataplaneProtocol,
        patch: WireGuardDevicePatch,
    },
    PlanManagedInterface {
        desired: DesiredManagedInterface,
    },
    ApplyManagedInterface {
        desired: DesiredManagedInterface,
    },
    PlanNetworkPolicy {
        installation_id: InstallationId,
        wireguard_interface: InterfaceName,
        policy: Option<DesiredNetworkPolicy>,
    },
    ApplyNetworkPolicy {
        installation_id: InstallationId,
        wireguard_interface: InterfaceName,
        policy: Option<DesiredNetworkPolicy>,
    },
    /// Generation-aware aggregate plan.
    PlanInstallationNetworkIntent {
        intent: InstallationNetworkIntent,
    },
    /// Generation-aware aggregate apply.
    ApplyInstallationNetworkIntent {
        intent: InstallationNetworkIntent,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseEnvelope {
    pub protocol_version: u16,
    pub request_id: u64,
    pub result: Result<ResponseBody, ProtocolError>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "result", content = "value", rename_all = "snake_case")]
// Boxing would add an allocation and change the wire API to save only a few
// bytes per request.
#[allow(clippy::large_enum_variant)]
pub enum ResponseBody {
    Pong {
        service: String,
        version: String,
    },
    Capabilities(super::NetworkCapabilitySnapshot),
    WireGuardDevice(ObservedWireGuardDevice),
    WireGuardApplied(WireGuardApplyReceipt),
    ManagedInterfacePlan(ReconcilePlanSummary),
    ManagedInterfaceApplied(ApplyReceipt),
    NetworkPolicyPlan(FirewallPlanSummary),
    NetworkPolicyApplied(FirewallApplyReceipt),
    /// The aggregate plan is reported per layer. It never carries raw nft
    /// source or private keys.
    InstallationNetworkPlanned(InstallationNetworkPlanBody),
    InstallationNetworkApplied(InstallationNetworkApplyBody),
}

/// The per-layer plan carried over the wire. Deliberately a subset of the
/// internal plan: interface and firewall layer summaries plus the ordering
/// hint, and nothing that would expose rendered nftables source or key
/// material.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationNetworkPlanBody {
    pub installation_id: InstallationId,
    pub generation: DesiredGeneration,
    pub enabling: bool,
    pub interface_plan: ReconcilePlanSummary,
    pub firewall_plan: FirewallPlanSummary,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationNetworkApplyBody {
    pub installation_id: InstallationId,
    pub generation: DesiredGeneration,
    pub status: AggregateStatus,
    pub interface: ApplyReceipt,
    pub firewall: FirewallApplyReceipt,
    pub failed_layer: Option<AggregateLayer>,
    pub observed_after: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolError {
    UnsupportedVersion,
    Unauthorized,
    MalformedRequest,
    InternalFailure,
    InvalidInput,
    NotFound,
    Conflict,
    PermissionDenied,
    UnsupportedBackend,
    KernelRejected,
    BackendFailure,
}

impl ResponseEnvelope {
    pub(crate) fn failure(request_id: u64, error: ProtocolError) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            result: Err(error),
        }
    }
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let category = match self {
            Self::UnsupportedVersion => "unsupported protocol version",
            Self::Unauthorized => "caller not authorized",
            Self::MalformedRequest => "malformed request",
            Self::InternalFailure => "internal failure",
            Self::InvalidInput => "invalid input",
            Self::NotFound => "resource not found",
            Self::Conflict => "conflict",
            Self::PermissionDenied => "permission denied",
            Self::UnsupportedBackend => "unsupported backend",
            Self::KernelRejected => "kernel rejected the operation",
            Self::BackendFailure => "backend failure",
        };
        f.write_str(category)
    }
}

impl std::error::Error for ProtocolError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_round_trip_with_stable_operation_names() {
        let request = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: 42,
            operation: RequestOperation::InspectCapabilities,
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        assert!(std::str::from_utf8(&encoded)
            .unwrap()
            .contains("inspect_capabilities"));
        let decoded: RequestEnvelope = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.protocol_version, request.protocol_version);
        assert_eq!(decoded.request_id, request.request_id);
        assert!(matches!(
            decoded.operation,
            RequestOperation::InspectCapabilities
        ));

        let response = ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: 42,
            result: Ok(ResponseBody::Pong {
                service: "wg-basic-netd".into(),
                version: "0.1.0".into(),
            }),
        };
        let decoded: ResponseEnvelope =
            serde_json::from_slice(&serde_json::to_vec(&response).unwrap()).unwrap();
        assert_eq!(decoded, response);
    }

    #[test]
    fn unknown_operations_and_fields_are_rejected_without_echoing_payload() {
        let error = serde_json::from_str::<RequestEnvelope>(r#"{"protocol_version":1,"request_id":1,"operation":"exec","parameters":{"command":"secret"}}"#).unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert!(serde_json::from_str::<RequestEnvelope>(
            r#"{"protocol_version":1,"request_id":1,"operation":"ping","unexpected":true}"#
        )
        .is_err());
        assert!(serde_json::from_str::<RequestEnvelope>(
            r#"{"protocol_version":1,"request_id":1,"operation":"ping","parameters":{"unexpected":true}}"#
        )
        .is_err());
        for operation in [
            "exec",
            "shell",
            "write_file",
            "set_sysctl",
            "apply_nft",
            "send_netlink",
        ] {
            let request =
                format!(r#"{{"protocol_version":1,"request_id":2,"operation":"{operation}"}}"#);
            assert!(
                serde_json::from_str::<RequestEnvelope>(&request).is_err(),
                "{operation} must remain outside the protocol"
            );
        }
    }

    #[test]
    fn wireguard_patch_round_trip_keeps_secret_debug_redacted() {
        let private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned();
        let request = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: 8,
            operation: RequestOperation::ApplyWireGuardDevice {
                interface: "wg0".parse().unwrap(),
                dataplane_protocol: DataplaneProtocol::WireGuard,
                patch: WireGuardDevicePatch {
                    private_key: crate::wireguard::FieldUpdate::Set(
                        crate::domain::PrivateKey::new(private_key.clone()).unwrap(),
                    ),
                    listen_port: crate::wireguard::FieldUpdate::Keep,
                    peer: None,
                },
            },
        };
        assert!(!format!("{request:?}").contains(&private_key));
        let encoded = serde_json::to_vec(&request).unwrap();
        let decoded: RequestEnvelope = serde_json::from_slice(&encoded).unwrap();
        assert!(matches!(
            decoded.operation,
            RequestOperation::ApplyWireGuardDevice { .. }
        ));
        assert!(!format!("{decoded:?}").contains(&private_key));
    }

    #[test]
    fn dataplane_protocol_is_omitted_for_stock_wireguard_and_round_trips_for_amnezia() {
        let stock = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: 9,
            operation: RequestOperation::ObserveWireGuardDevice {
                interface: "wg0".parse().unwrap(),
                dataplane_protocol: DataplaneProtocol::WireGuard,
            },
        };
        let encoded = serde_json::to_value(&stock).unwrap();
        assert!(
            encoded["operation"]["parameters"]
                .get("dataplane_protocol")
                .is_none(),
            "stock WireGuard frames stay compatible with the version-1 wire shape"
        );

        let legacy = r#"{"protocol_version":1,"request_id":9,"operation":{"operation":"observe_wire_guard_device","parameters":{"interface":"wg0"}}}"#;
        let decoded: RequestEnvelope = serde_json::from_str(legacy).unwrap();
        assert!(matches!(
            decoded.operation,
            RequestOperation::ObserveWireGuardDevice {
                dataplane_protocol: DataplaneProtocol::WireGuard,
                ..
            }
        ));

        let amnezia = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: 10,
            operation: RequestOperation::ApplyWireGuardDevice {
                interface: "awg0".parse().unwrap(),
                dataplane_protocol: DataplaneProtocol::AmneziaWireGuard,
                patch: WireGuardDevicePatch {
                    private_key: crate::wireguard::FieldUpdate::Keep,
                    listen_port: crate::wireguard::FieldUpdate::Keep,
                    peer: None,
                },
            },
        };
        let value = serde_json::to_value(&amnezia).unwrap();
        assert_eq!(
            value["operation"]["parameters"]["dataplane_protocol"],
            "amneziawg"
        );
        let decoded: RequestEnvelope = serde_json::from_value(value).unwrap();
        assert!(matches!(
            decoded.operation,
            RequestOperation::ApplyWireGuardDevice {
                dataplane_protocol: DataplaneProtocol::AmneziaWireGuard,
                ..
            }
        ));
    }

    #[test]
    fn managed_interface_request_round_trips_with_redacted_private_key() {
        let private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned();
        let request = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: 91,
            operation: RequestOperation::ApplyManagedInterface {
                desired: DesiredManagedInterface {
                    interface: "wg0".parse().unwrap(),
                    ownership: crate::reconcile::OwnershipDeclaration::Managed,
                    lifecycle: crate::reconcile::LinkLifecycle::Present,
                    admin_up: Some(true),
                    link_mtu: None,
                    owner_tag: crate::domain::OwnerTag::new(
                        crate::domain::InstallationId::new(),
                        crate::domain::InterfaceId::new(),
                    ),
                    dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
                    amnezia_profile: None,
                    wireguard: Some(crate::reconcile::DesiredWireGuardConfiguration {
                        private_key: crate::domain::PrivateKey::new(private_key.clone()).unwrap(),
                        listen_port: 51820,
                        peers: Vec::new(),
                        manage_all_peers: false,
                    }),
                    addresses: Vec::new(),
                    routes: Vec::new(),
                },
            },
        };
        assert!(!format!("{request:?}").contains(&private_key));
        let decoded: RequestEnvelope =
            serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
        assert!(matches!(
            decoded.operation,
            RequestOperation::ApplyManagedInterface { .. }
        ));
        assert!(!format!("{decoded:?}").contains(&private_key));
    }

    #[test]
    fn network_policy_request_round_trips_as_typed_data() {
        let request = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: 92,
            operation: RequestOperation::ApplyNetworkPolicy {
                installation_id: InstallationId::new(),
                wireguard_interface: "wg0".parse().unwrap(),
                policy: Some(DesiredNetworkPolicy {
                    mode: crate::domain::NetworkPolicyMode::Gateway,
                    ipv4_forwarding: crate::firewall::Ipv4Forwarding::Required,
                    ipv6_forwarding: crate::firewall::Ipv6Forwarding::NotRequired,
                    egress_interface: "eth0".parse().unwrap(),
                    source_prefixes: vec!["10.8.0.0/24".parse().unwrap()],
                    destination_prefixes: Vec::new(),
                    nat: crate::firewall::NatMode::Masquerade,
                    tunnel_ingress: Vec::new(),
                }),
            },
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        let decoded: RequestEnvelope = serde_json::from_slice(&encoded).unwrap();
        assert!(matches!(
            decoded.operation,
            RequestOperation::ApplyNetworkPolicy { .. }
        ));
        let raw = std::str::from_utf8(&encoded).unwrap();
        assert!(!raw.contains("nft -f"));
        assert!(!raw.contains("sysctl_path"));
    }

    #[test]
    fn worst_case_observed_state_fits_the_protocol_frame() {
        use crate::domain::{NetworkPrefix, PublicKey};
        use crate::reconcile::{
            ApplyStatus, ObservedLinkKind, ObservedManagedInterface, ObservedRoute,
        };
        use crate::wireguard::ObservedWireGuardPeer;
        use std::io::Cursor;

        let interface: InterfaceName = "wg0".parse().unwrap();
        let public_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let addresses = (0..4096)
            .map(|index| {
                format!("10.{}.{}.1/32", index / 256, index % 256)
                    .parse()
                    .unwrap()
            })
            .collect();
        let routes = (0..65_536)
            .map(|index| ObservedRoute {
                destination: format!("10.{}.{}.0/24", (index / 256) % 256, index % 256)
                    .parse()
                    .unwrap(),
                gateway: None,
                output_interface: Some(7),
            })
            .collect();
        let allowed_ip: NetworkPrefix = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128"
            .parse()
            .unwrap();
        let peers = (0..4096)
            .map(|_| ObservedWireGuardPeer {
                public_key: public_key.clone(),
                allowed_ips: vec![allowed_ip.clone(); 16],
                persistent_keepalive_seconds: Some(25),
                endpoint: Some("198.51.100.8:51820".parse().unwrap()),
                latest_handshake: Some(std::time::Duration::from_secs(123)),
                rx_bytes: Some(u64::MAX),
                tx_bytes: Some(u64::MAX),
                preshared_key_configured: true,
            })
            .collect();
        let observed = ObservedManagedInterface {
            interface: interface.clone(),
            ifindex: Some(7),
            link_kind: Some(ObservedLinkKind::WireGuard),
            admin_up: Some(true),
            link_mtu: Some(1420),
            addresses,
            routes,
            unsupported_route_count: 0,
            interface_alias: Some("00000000-0000-4000-8000-0000000000a1".to_owned()),
            duplicate_owner_tag: false,
            wireguard: Some(ObservedWireGuardDevice {
                interface: interface.clone(),
                public_key: Some(public_key),
                listen_port: Some(51820),
                peers,
            }),
        };
        let body = InstallationNetworkApplyBody {
            installation_id: InstallationId::new(),
            generation: DesiredGeneration::new(1).unwrap(),
            status: AggregateStatus::Applied,
            interface: ApplyReceipt {
                interface: interface.clone(),
                status: ApplyStatus::Applied,
                planned_actions: Vec::new(),
                completed_actions: 0,
                failed_action: None,
                failure: None,
                observed_after: Some(observed),
            },
            firewall: FirewallApplyReceipt {
                wireguard_interface: interface,
                status: ApplyStatus::NoChange,
                actions: Vec::new(),
                forwarding_changed: false,
                table_changed: false,
                failure: None,
                warnings: Vec::new(),
            },
            failed_layer: None,
            observed_after: true,
        };
        let response = ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: 1,
            result: Ok(ResponseBody::InstallationNetworkApplied(body)),
        };
        let encoded = serde_json::to_vec(&response).unwrap();
        assert!(
            encoded.len() > 64 * 1024,
            "the fixture must exceed the old 64 KiB frame limit"
        );
        assert!(
            encoded.len() <= crate::protocol::framing::MAX_FRAME_SIZE,
            "worst-case response {} exceeds frame limit {}",
            encoded.len(),
            crate::protocol::framing::MAX_FRAME_SIZE
        );
        let mut framed = Vec::new();
        crate::protocol::framing::write_frame(&mut framed, &encoded).unwrap();
        let decoded = crate::protocol::framing::read_frame(&mut Cursor::new(framed)).unwrap();
        assert_eq!(decoded, encoded);
    }
}
