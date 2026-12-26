//! One WinNAT, IPv4 forwarding under the restore rule, and one scoped UDP filter.
//!
//! A NetNAT this installation does not own is a refusal. Nothing here deletes
//! that object. `table_changed` stays false: there is no nftables table.

use super::policy::{
    DesiredNetworkPolicy, FirewallActionKind, FirewallApplyReceipt, FirewallError,
    FirewallPlanSummary, Ipv4Forwarding, NatMode,
};
use crate::domain::{InstallationId, InterfaceName, NetworkPolicyMode};
use crate::platform::windows::{self, DefaultRoute, ForwardingRecord, NatDecision, ObservedNat};
use crate::reconcile::ApplyStatus;
use std::path::Path;

#[derive(Debug, Default)]
pub struct FirewallService {
    _private: (),
}

/// What this installation changed on the host.
///
/// `nat_name` and `filter_name` are optional because a gateway can run without
/// NAT, and a receipt written before NAT became optional stored a bare string.
/// Deserializing a string into `Option<String>` keeps those receipts readable.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct GatewayReceipt {
    #[serde(default)]
    nat_name: Option<String>,
    #[serde(default)]
    filter_name: Option<String>,
    previous_enabled: bool,
    changed_by_us: bool,
}

/// Mutations this apply performed, tracked so a later failure can undo them.
#[derive(Debug, Default)]
struct GatewayChanges {
    forwarding_before: Option<bool>,
    created_nat: Option<String>,
    replaced_nat: Option<(String, String)>,
    deleted_nats: Vec<(String, String)>,
    installed_filter: Option<String>,
    removed_filter: Option<(String, u16)>,
    same_filter_attempted: bool,
}

impl FirewallService {
    pub fn new() -> Self {
        Self { _private: () }
    }

    pub fn plan(
        &self,
        _installation_id: InstallationId,
        wireguard_interface: &InterfaceName,
        policy: Option<&DesiredNetworkPolicy>,
    ) -> Result<FirewallPlanSummary, FirewallError> {
        if let Some(policy) = policy {
            policy.validate(wireguard_interface)?;
            if policy.mode == NetworkPolicyMode::RoutedLan {
                return Err(FirewallError::Unsupported);
            }
        }
        let actions = if policy.is_some_and(|policy| {
            policy.mode == NetworkPolicyMode::Gateway
                && policy.ipv4_forwarding == Ipv4Forwarding::Required
        }) {
            vec![FirewallActionKind::EnableIpv4Forwarding]
        } else {
            Vec::new()
        };
        Ok(FirewallPlanSummary {
            wireguard_interface: wireguard_interface.clone(),
            actions,
            warnings: Vec::new(),
            required_filter_rules: Vec::new(),
            routed_lan: None,
            gateway: None,
            observed_ipv4_forwarding: None,
            observed_ipv6_forwarding: None,
        })
    }

    pub fn apply(
        &self,
        installation_id: InstallationId,
        wireguard_interface: &InterfaceName,
        policy: Option<&DesiredNetworkPolicy>,
    ) -> Result<FirewallApplyReceipt, FirewallError> {
        if let Some(policy) = policy {
            policy.validate(wireguard_interface)?;
            if policy.mode == NetworkPolicyMode::RoutedLan {
                return Err(FirewallError::Unsupported);
            }
        }
        match policy {
            Some(policy) if policy.mode == NetworkPolicyMode::Gateway => {
                self.apply_gateway(installation_id, wireguard_interface, policy)
            }
            _ => self.teardown(wireguard_interface),
        }
    }

    fn apply_gateway(
        &self,
        installation_id: InstallationId,
        interface: &InterfaceName,
        policy: &DesiredNetworkPolicy,
    ) -> Result<FirewallApplyReceipt, FirewallError> {
        let prior_receipt_bytes = std::fs::read(receipt_path()).ok();
        let prior_receipt = prior_receipt_bytes
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<GatewayReceipt>(bytes).ok());
        let owned_nat = windows::owned_nat_name(installation_id);
        let masquerade = policy.nat == NatMode::Masquerade;
        let prefix = if masquerade {
            Some(ipv4_prefix(policy).ok_or(FirewallError::InvalidPolicy)?)
        } else {
            None
        };
        if masquerade {
            let _egress = egress(interface)?;
        }
        let existing: Vec<ObservedNat> = wg_basic_win32_sys::list_nats()
            .map_err(|_| FirewallError::BackendFailure)?
            .into_iter()
            .map(|nat| ObservedNat {
                name: nat.name,
                internal_prefix: nat.internal_prefix,
            })
            .collect();
        let decision = prefix
            .as_deref()
            .map(|prefix| windows::decide_nat(&existing, &owned_nat, prefix));
        // Refuse before touching forwarding: a foreign NetNAT means this
        // apply changes nothing.
        if matches!(decision.as_ref(), Some(NatDecision::Refuse { .. })) {
            return Err(FirewallError::ForeignNetNat);
        }
        let (new_filter, new_port) = listen_filter(installation_id, interface)?;
        let live_forwarding = wg_basic_win32_sys::ipv4_forwarding_enabled()
            .map_err(|_| FirewallError::BackendFailure)?;
        let forwarding = windows::plan_forwarding(
            prior_receipt.as_ref().map(|receipt| ForwardingRecord {
                previous_enabled: receipt.previous_enabled,
                changed_by_us: receipt.changed_by_us,
            }),
            live_forwarding,
            policy.ipv4_forwarding == Ipv4Forwarding::Required,
        );
        let prior_filter = prior_receipt
            .as_ref()
            .and_then(|receipt| receipt.filter_name.clone());
        let prior_nat = prior_receipt
            .as_ref()
            .and_then(|receipt| receipt.nat_name.clone());
        let mut changes = GatewayChanges::default();
        let outcome = (|| -> Result<(), FirewallError> {
            if let Some(value) = forwarding.set_to {
                wg_basic_win32_sys::set_ipv4_forwarding(value)
                    .map_err(|_| FirewallError::BackendFailure)?;
                changes.forwarding_before = Some(live_forwarding);
            }
            if masquerade {
                match decision.as_ref() {
                    Some(NatDecision::Create { name, prefix }) => {
                        wg_basic_win32_sys::create_nat(name, prefix)
                            .map_err(|_| FirewallError::BackendFailure)?;
                        changes.created_nat = Some(name.clone());
                    }
                    Some(NatDecision::Adopt { .. }) => {}
                    Some(NatDecision::Replace {
                        name,
                        previous_prefix,
                        prefix,
                    }) => {
                        wg_basic_win32_sys::delete_nat(name)
                            .map_err(|_| FirewallError::BackendFailure)?;
                        changes.replaced_nat = Some((name.clone(), previous_prefix.clone()));
                        wg_basic_win32_sys::create_nat(name, prefix)
                            .map_err(|_| FirewallError::BackendFailure)?;
                    }
                    Some(NatDecision::Refuse { .. }) => {
                        return Err(FirewallError::ForeignNetNat);
                    }
                    None => {}
                }
            } else {
                let mut candidates = vec![owned_nat.clone()];
                if let Some(recorded) = &prior_nat {
                    if !candidates.contains(recorded) {
                        candidates.push(recorded.clone());
                    }
                }
                for candidate in candidates {
                    let Some(observed) = existing.iter().find(|nat| nat.name == candidate) else {
                        continue;
                    };
                    wg_basic_win32_sys::delete_nat(&candidate)
                        .map_err(|_| FirewallError::BackendFailure)?;
                    changes
                        .deleted_nats
                        .push((candidate, observed.internal_prefix.clone()));
                }
            }
            match prior_filter.as_deref() {
                Some(old) if old != new_filter.as_str() => {
                    wg_basic_win32_sys::install_filter(&new_filter, new_port)
                        .map_err(|_| FirewallError::BackendFailure)?;
                    changes.installed_filter = Some(new_filter.clone());
                    let old_port = parse_filter_port(old).unwrap_or(new_port);
                    changes.removed_filter = Some((old.to_owned(), old_port));
                    wg_basic_win32_sys::delete_filter(old)
                        .map_err(|_| FirewallError::BackendFailure)?;
                }
                Some(_) => {
                    changes.same_filter_attempted = true;
                    wg_basic_win32_sys::install_filter(&new_filter, new_port)
                        .map_err(|_| FirewallError::BackendFailure)?;
                }
                None => {
                    wg_basic_win32_sys::install_filter(&new_filter, new_port)
                        .map_err(|_| FirewallError::BackendFailure)?;
                    changes.installed_filter = Some(new_filter.clone());
                }
            }
            write_receipt(&GatewayReceipt {
                nat_name: masquerade.then(|| owned_nat.clone()),
                filter_name: Some(new_filter.clone()),
                previous_enabled: forwarding.record.previous_enabled,
                changed_by_us: forwarding.record.changed_by_us,
            })
        })();
        if let Err(error) = outcome {
            rollback(
                &changes,
                prior_receipt_bytes.as_deref(),
                &new_filter,
                new_port,
            );
            return Err(error);
        }
        Ok(FirewallApplyReceipt {
            wireguard_interface: interface.clone(),
            status: ApplyStatus::Applied,
            actions: if policy.ipv4_forwarding == Ipv4Forwarding::Required {
                vec![FirewallActionKind::EnableIpv4Forwarding]
            } else {
                Vec::new()
            },
            forwarding_changed: forwarding.set_to.is_some(),
            table_changed: false,
            failure: None,
            warnings: Vec::new(),
        })
    }

    fn teardown(&self, interface: &InterfaceName) -> Result<FirewallApplyReceipt, FirewallError> {
        let Some(receipt) = read_receipt() else {
            return Ok(unchanged(interface));
        };
        if let Some(filter) = &receipt.filter_name {
            wg_basic_win32_sys::delete_filter(filter).map_err(|_| FirewallError::BackendFailure)?;
        }
        if let Some(nat) = &receipt.nat_name {
            wg_basic_win32_sys::delete_nat(nat).map_err(|_| FirewallError::BackendFailure)?;
        }
        let mut forwarding_changed = false;
        if receipt.changed_by_us {
            let live = wg_basic_win32_sys::ipv4_forwarding_enabled()
                .map_err(|_| FirewallError::BackendFailure)?;
            let restore = windows::forwarding_restore(
                ForwardingRecord {
                    previous_enabled: receipt.previous_enabled,
                    changed_by_us: receipt.changed_by_us,
                },
                live,
            );
            if let Some(value) = restore {
                wg_basic_win32_sys::set_ipv4_forwarding(value)
                    .map_err(|_| FirewallError::BackendFailure)?;
                forwarding_changed = true;
            }
        }
        match std::fs::remove_file(receipt_path()) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(FirewallError::BackendFailure),
        }
        Ok(FirewallApplyReceipt {
            wireguard_interface: interface.clone(),
            status: ApplyStatus::Applied,
            actions: Vec::new(),
            forwarding_changed,
            table_changed: false,
            failure: None,
            warnings: Vec::new(),
        })
    }
}

/// Undoes the mutations this apply performed and restores the prior receipt.
///
/// Rollback is best effort: the original failure is what the caller reports.
fn rollback(
    changes: &GatewayChanges,
    prior_receipt_bytes: Option<&[u8]>,
    new_filter: &str,
    new_filter_port: u16,
) {
    if let Some(installed) = &changes.installed_filter {
        let _ = wg_basic_win32_sys::delete_filter(installed);
    }
    if let Some((old, old_port)) = &changes.removed_filter {
        let _ = wg_basic_win32_sys::install_filter(old, *old_port);
    }
    if changes.same_filter_attempted {
        let _ = wg_basic_win32_sys::install_filter(new_filter, new_filter_port);
    }
    if let Some((name, previous_prefix)) = &changes.replaced_nat {
        let _ = wg_basic_win32_sys::delete_nat(name);
        let _ = wg_basic_win32_sys::create_nat(name, previous_prefix);
    } else if let Some(name) = &changes.created_nat {
        let _ = wg_basic_win32_sys::delete_nat(name);
    }
    for (name, prefix) in changes.deleted_nats.iter().rev() {
        let _ = wg_basic_win32_sys::create_nat(name, prefix);
    }
    if let Some(previous) = changes.forwarding_before {
        let _ = wg_basic_win32_sys::set_ipv4_forwarding(previous);
    }
    let path = receipt_path();
    match prior_receipt_bytes {
        Some(bytes) => {
            let _ = std::fs::write(&path, bytes);
        }
        None => {
            let _ = std::fs::remove_file(&path);
        }
    }
}

fn unchanged(interface: &InterfaceName) -> FirewallApplyReceipt {
    FirewallApplyReceipt {
        wireguard_interface: interface.clone(),
        status: ApplyStatus::NoChange,
        actions: Vec::new(),
        forwarding_changed: false,
        table_changed: false,
        failure: None,
        warnings: Vec::new(),
    }
}

fn ipv4_prefix(policy: &DesiredNetworkPolicy) -> Option<String> {
    let prefixes: Vec<_> = policy
        .source_prefixes
        .iter()
        .filter(|prefix| prefix.network().addr().is_ipv4())
        .map(|prefix| prefix.network().to_string())
        .collect();
    match prefixes.as_slice() {
        [only] => Some(only.clone()),
        _ => None,
    }
}

fn egress(interface: &InterfaceName) -> Result<u64, FirewallError> {
    let tunnel = crate::wireguard::windows::luid(interface).ok();
    let routes = wg_basic_win32_sys::default_route_luids()
        .map_err(|_| FirewallError::BackendFailure)?
        .into_iter()
        .map(|luid| DefaultRoute {
            interface_luid: luid,
            is_tunnel: tunnel == Some(luid),
        })
        .collect::<Vec<_>>();
    windows::select_egress(&routes).map_err(|_| FirewallError::BackendFailure)
}

fn listen_port(interface: &InterfaceName) -> Result<u16, FirewallError> {
    let device = crate::wireguard::windows::observe_device(interface)
        .map_err(|_| FirewallError::BackendFailure)?;
    device.listen_port.ok_or(FirewallError::BackendFailure)
}

fn listen_filter(
    installation: InstallationId,
    interface: &InterfaceName,
) -> Result<(String, u16), FirewallError> {
    let port = listen_port(interface)?;
    Ok((format!("wg-basic-{installation}-udp-{port}"), port))
}

fn parse_filter_port(name: &str) -> Option<u16> {
    name.rsplit_once("-udp-")?.1.parse().ok()
}

fn receipt_path() -> std::path::PathBuf {
    Path::new(windows::RUNTIME_DIR).join("gateway.json")
}

fn read_receipt() -> Option<GatewayReceipt> {
    let bytes = std::fs::read(receipt_path()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_receipt(receipt: &GatewayReceipt) -> Result<(), FirewallError> {
    let directory = Path::new(windows::RUNTIME_DIR);
    std::fs::create_dir_all(directory).map_err(|_| FirewallError::BackendFailure)?;
    let _ = wg_basic_win32_sys::restrict_to_current_user(directory);
    let path = receipt_path();
    std::fs::write(
        &path,
        serde_json::to_vec(receipt).map_err(|_| FirewallError::BackendFailure)?,
    )
    .map_err(|_| FirewallError::BackendFailure)?;
    wg_basic_win32_sys::restrict_to_current_user(&path)
        .map_err(|_| FirewallError::BackendFailure)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_accepts_legacy_nat_name_and_missing_filter() {
        let legacy: GatewayReceipt = serde_json::from_str(
            r#"{"nat_name":"wg-basic-abc","filter_name":null,"previous_enabled":false,"changed_by_us":true}"#,
        )
        .expect("legacy receipt");
        assert_eq!(legacy.nat_name.as_deref(), Some("wg-basic-abc"));
        assert_eq!(legacy.filter_name, None);
        assert!(!legacy.previous_enabled);
        assert!(legacy.changed_by_us);

        let current: GatewayReceipt = serde_json::from_str(
            r#"{"nat_name":null,"previous_enabled":true,"changed_by_us":false}"#,
        )
        .expect("current receipt");
        assert_eq!(current.nat_name, None);
        assert_eq!(current.filter_name, None);
        assert!(current.previous_enabled);
    }

    #[test]
    fn filter_port_is_parsed_from_the_recorded_name() {
        assert_eq!(parse_filter_port("wg-basic-abc-udp-51820"), Some(51820));
        assert_eq!(parse_filter_port("wg-basic-abc"), None);
        assert_eq!(parse_filter_port("wg-basic-abc-udp-"), None);
    }
}
