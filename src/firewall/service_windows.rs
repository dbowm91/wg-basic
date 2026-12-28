//! One WinNAT, IPv4 forwarding under the restore rule, and one scoped UDP filter.
//!
//! A NetNAT this installation does not own is a refusal. Nothing here deletes
//! that object. `table_changed` stays false: there is no nftables table.

use super::policy::{
    DesiredNetworkPolicy, FirewallActionKind, FirewallApplyReceipt, FirewallError, FirewallFailure,
    FirewallPlanSummary, Ipv4Forwarding, Ipv6Forwarding, NatMode,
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
    /// The UDP port the recorded filter was installed for.
    ///
    /// Receipts written before this field existed lack it, so performance of
    /// a rollback can only fall back to the port embedded in the filter name.
    #[serde(default)]
    filter_port: Option<u16>,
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
    /// The old filter's name and the port to restore it on, when known.
    removed_filter: Option<(String, Option<u16>)>,
    same_filter_attempted: bool,
}

/// The outcome of tearing down the recorded gateway objects.
///
/// The receipt does not record a WireGuard interface, so this outcome is
/// interface-less: an apply teardown adds the interface it reports for, and
/// an uninstall that has none discards it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayTeardown {
    pub status: ApplyStatus,
    pub forwarding_changed: bool,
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
            validate_windows_policy(policy, wireguard_interface)?;
        }
        let live_ipv4 = wg_basic_win32_sys::ipv4_forwarding_enabled()
            .map_err(|_| FirewallError::BackendFailure)?;
        let observed_ipv6 = wg_basic_win32_sys::ipv6_forwarding_enabled()
            .map_err(|_| FirewallError::BackendFailure)?;
        let actions = if policy.is_some_and(|policy| {
            policy.mode == NetworkPolicyMode::Gateway
                && policy.ipv4_forwarding == Ipv4Forwarding::Required
                && !live_ipv4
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
            observed_ipv4_forwarding: Some(live_ipv4),
            observed_ipv6_forwarding: observed_ipv6,
        })
    }

    pub fn apply(
        &self,
        installation_id: InstallationId,
        wireguard_interface: &InterfaceName,
        policy: Option<&DesiredNetworkPolicy>,
    ) -> Result<FirewallApplyReceipt, FirewallError> {
        if let Some(policy) = policy {
            validate_windows_policy(policy, wireguard_interface)?;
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
        let prior = read_receipt()?;
        let prior_receipt_bytes = prior.as_ref().map(|(bytes, _)| bytes.clone());
        let prior_receipt = prior.map(|(_, receipt)| receipt);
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
        let old_filter_port = prior_filter
            .as_deref()
            .and_then(|old| prior_filter_port(prior_receipt.as_ref(), old));
        let nat_candidates: Vec<String> = if masquerade {
            Vec::new()
        } else {
            let mut candidates = vec![owned_nat.clone()];
            if let Some(recorded) = &prior_nat {
                if !candidates.contains(recorded) {
                    candidates.push(recorded.clone());
                }
            }
            candidates
        };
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
                for candidate in &nat_candidates {
                    let Some(observed) = existing.iter().find(|nat| &nat.name == candidate) else {
                        continue;
                    };
                    wg_basic_win32_sys::delete_nat(candidate)
                        .map_err(|_| FirewallError::BackendFailure)?;
                    changes
                        .deleted_nats
                        .push((candidate.clone(), observed.internal_prefix.clone()));
                }
            }
            match prior_filter.as_deref() {
                Some(old) if old != new_filter.as_str() => {
                    wg_basic_win32_sys::install_filter(&new_filter, new_port)
                        .map_err(|_| FirewallError::BackendFailure)?;
                    changes.installed_filter = Some(new_filter.clone());
                    changes.removed_filter = Some((old.to_owned(), old_filter_port));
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
                filter_port: Some(new_port),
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
        // Read every requested effect back before reporting success. A write
        // that is silently ignored or did not take effect is a failed
        // verification, not an applied policy.
        let expected_forwarding = if policy.ipv4_forwarding == Ipv4Forwarding::Required {
            true
        } else {
            forwarding.set_to.unwrap_or(live_forwarding)
        };
        let actions = if policy.ipv4_forwarding == Ipv4Forwarding::Required && !live_forwarding {
            vec![FirewallActionKind::EnableIpv4Forwarding]
        } else {
            Vec::new()
        };
        let (status, failure) = match verify_gateway(
            prefix.as_deref(),
            &owned_nat,
            &nat_candidates,
            &new_filter,
            new_port,
            expected_forwarding,
        ) {
            Ok(true) => (ApplyStatus::Applied, None),
            Ok(false) => (
                ApplyStatus::VerificationFailed,
                Some(FirewallFailure::BackendFailure),
            ),
            Err(error) => (ApplyStatus::PartialFailure, Some(failure_from(&error))),
        };
        Ok(FirewallApplyReceipt {
            wireguard_interface: interface.clone(),
            status,
            actions,
            forwarding_changed: forwarding.set_to.is_some(),
            table_changed: false,
            failure,
            warnings: Vec::new(),
        })
    }

    /// Tears down the gateway objects recorded in the durable receipt.
    ///
    /// The receipt does not store a WireGuard interface, so the outcome is
    /// interface-less. `apply` adds the interface it reports for; uninstall
    /// uses this directly after stopping the services so the owned filter,
    /// NetNAT, and forwarding changes are removed before registrations go.
    pub fn teardown_recorded(&self) -> Result<GatewayTeardown, FirewallError> {
        let Some((_, receipt)) = read_receipt()? else {
            return Ok(GatewayTeardown {
                status: ApplyStatus::NoChange,
                forwarding_changed: false,
            });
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
        Ok(GatewayTeardown {
            status: ApplyStatus::Applied,
            forwarding_changed,
        })
    }

    fn teardown(&self, interface: &InterfaceName) -> Result<FirewallApplyReceipt, FirewallError> {
        let outcome = self.teardown_recorded()?;
        let mut receipt = unchanged(interface);
        receipt.status = outcome.status;
        receipt.forwarding_changed = outcome.forwarding_changed;
        Ok(receipt)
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
    if let Some((old, Some(old_port))) = &changes.removed_filter {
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
    match prior_receipt_bytes {
        Some(bytes) => {
            let _ = write_receipt_bytes(bytes);
        }
        None => {
            let _ = std::fs::remove_file(receipt_path());
        }
    }
}

/// Re-observes forwarding, WinNAT, and the firewall filter after apply.
///
/// Returns `Ok(false)` when an observed value differs from the requested one.
/// An observation error is an `Err` so the caller can report the failure
/// category instead of claiming a verified result.
fn verify_gateway(
    prefix: Option<&str>,
    owned_nat: &str,
    deleted_nats: &[String],
    filter_name: &str,
    filter_port: u16,
    expected_forwarding: bool,
) -> Result<bool, FirewallError> {
    let live_forwarding =
        wg_basic_win32_sys::ipv4_forwarding_enabled().map_err(|_| FirewallError::BackendFailure)?;
    if live_forwarding != expected_forwarding {
        return Ok(false);
    }
    let nats: Vec<ObservedNat> = wg_basic_win32_sys::list_nats()
        .map_err(|_| FirewallError::BackendFailure)?
        .into_iter()
        .map(|nat| ObservedNat {
            name: nat.name,
            internal_prefix: nat.internal_prefix,
        })
        .collect();
    match prefix {
        Some(prefix) => {
            let matches = nats.len() == 1
                && nats
                    .first()
                    .is_some_and(|nat| nat.name == owned_nat && nat.internal_prefix == prefix);
            if !matches {
                return Ok(false);
            }
        }
        None => {
            if nats
                .iter()
                .any(|nat| deleted_nats.iter().any(|name| name == &nat.name))
            {
                return Ok(false);
            }
        }
    }
    wg_basic_win32_sys::filter_installed(filter_name, filter_port)
        .map_err(|_| FirewallError::BackendFailure)
}

/// Validates the shared policy against what the Windows backend can actually
/// observe and apply.
///
/// M005 leaves IPv6 forwarding unchanged by gateway apply and the Win32
/// observation reports it as not observed. Because the shared policy requires
/// `Ipv6Forwarding::Required` with any IPv6 source prefix, accepting it here
/// would report `Applied` without enabling or verifying it; refuse instead.
fn validate_windows_policy(
    policy: &DesiredNetworkPolicy,
    wireguard_interface: &InterfaceName,
) -> Result<(), FirewallError> {
    policy.validate(wireguard_interface)?;
    if policy.mode == NetworkPolicyMode::RoutedLan {
        return Err(FirewallError::Unsupported);
    }
    if policy.ipv6_forwarding == Ipv6Forwarding::Required {
        return Err(FirewallError::Unsupported);
    }
    Ok(())
}

fn failure_from(error: &FirewallError) -> FirewallFailure {
    match error {
        FirewallError::PermissionDenied => FirewallFailure::PermissionDenied,
        FirewallError::Unsupported => FirewallFailure::Unsupported,
        FirewallError::TableOwnershipConflict
        | FirewallError::LegacyTableOwnership
        | FirewallError::ForeignNetNat
        | FirewallError::AnchorConflict => FirewallFailure::Conflict,
        FirewallError::InvalidPolicy
        | FirewallError::BackendFailure
        | FirewallError::ResourceLimitExceeded => FirewallFailure::BackendFailure,
        FirewallError::ForwardingDisabled
        | FirewallError::FilterMissing
        | FirewallError::FilterDrift
        | FirewallError::MissingReturnRoute
        | FirewallError::RouteConflict
        | FirewallError::GatewayAttachmentMissing
        | FirewallError::NatDrift
        | FirewallError::UnsupportedTopology => FirewallFailure::Unsupported,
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

/// The port to restore a replaced filter on when a later step rolls back.
///
/// A receipt written before `filter_port` existed may still carry a name that
/// names its port. When neither source yields one, rollback must not guess
/// the replacement filter's port: that would recreate the old name on the
/// wrong port and misreport what was restored.
fn prior_filter_port(receipt: Option<&GatewayReceipt>, filter_name: &str) -> Option<u16> {
    receipt
        .and_then(|receipt| receipt.filter_port)
        .or_else(|| parse_filter_port(filter_name))
}

fn receipt_path() -> std::path::PathBuf {
    Path::new(windows::RUNTIME_DIR).join("gateway.json")
}

/// Reads and parses the durable gateway receipt.
///
/// Only `NotFound` means no receipt. A read or parse failure is a failure:
/// treating a corrupt receipt as absent would drop the record of owned filter,
/// NetNAT, and forwarding changes, letting a later apply or uninstall leave
/// them behind.
fn read_receipt() -> Result<Option<(Vec<u8>, GatewayReceipt)>, FirewallError> {
    let bytes = match std::fs::read(receipt_path()) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(FirewallError::BackendFailure),
    };
    let receipt = parse_receipt(&bytes)?;
    Ok(Some((bytes, receipt)))
}

fn parse_receipt(bytes: &[u8]) -> Result<GatewayReceipt, FirewallError> {
    serde_json::from_slice(bytes).map_err(|_| FirewallError::BackendFailure)
}

fn write_receipt(receipt: &GatewayReceipt) -> Result<(), FirewallError> {
    let bytes = serde_json::to_vec(receipt).map_err(|_| FirewallError::BackendFailure)?;
    write_receipt_bytes(&bytes)
}

/// Writes the receipt atomically.
///
/// The replacement must be all-or-nothing: a crash or failed sync that leaves
/// a truncated receipt would turn the durable record of owned objects into an
/// unreadable one, and `read_receipt` treats that as a failure. The temporary
/// file is created owner-only in the same directory, so the replacement stays
/// on one volume and no wider-readable copy ever holds the receipt's name.
fn write_receipt_bytes(bytes: &[u8]) -> Result<(), FirewallError> {
    let directory = Path::new(windows::RUNTIME_DIR);
    std::fs::create_dir_all(directory).map_err(|_| FirewallError::BackendFailure)?;
    let _ = wg_basic_win32_sys::restrict_to_current_user(directory);
    let path = receipt_path();
    let temporary = directory.join("gateway.json.tmp");
    match std::fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(FirewallError::BackendFailure),
    }
    let written = (|| -> Result<(), FirewallError> {
        let mut file = wg_basic_win32_sys::create_private_file(&temporary)
            .map_err(|_| FirewallError::BackendFailure)?;
        use std::io::Write as _;
        file.write_all(bytes)
            .map_err(|_| FirewallError::BackendFailure)?;
        file.sync_all().map_err(|_| FirewallError::BackendFailure)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return written;
    }
    wg_basic_win32_sys::replace_file(&temporary, &path)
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
        assert_eq!(legacy.filter_port, None);
        assert!(!legacy.previous_enabled);
        assert!(legacy.changed_by_us);

        let current: GatewayReceipt = serde_json::from_str(
            r#"{"nat_name":null,"previous_enabled":true,"changed_by_us":false}"#,
        )
        .expect("current receipt");
        assert_eq!(current.nat_name, None);
        assert_eq!(current.filter_name, None);
        assert_eq!(current.filter_port, None);
        assert!(current.previous_enabled);

        let recorded: GatewayReceipt = serde_json::from_str(
            r#"{"filter_name":"wg-basic-abc-udp-51820","filter_port":51820,"previous_enabled":true,"changed_by_us":false}"#,
        )
        .expect("receipt with a recorded port");
        assert_eq!(recorded.filter_port, Some(51820));
    }

    #[test]
    fn filter_port_is_parsed_from_the_recorded_name() {
        assert_eq!(parse_filter_port("wg-basic-abc-udp-51820"), Some(51820));
        assert_eq!(parse_filter_port("wg-basic-abc"), None);
        assert_eq!(parse_filter_port("wg-basic-abc-udp-"), None);
    }

    #[test]
    fn rollback_restores_only_a_recorded_or_parseable_filter_port() {
        let recorded = GatewayReceipt {
            nat_name: None,
            filter_name: Some("wg-basic-abc".into()),
            filter_port: Some(51821),
            previous_enabled: false,
            changed_by_us: false,
        };
        assert_eq!(
            prior_filter_port(Some(&recorded), "wg-basic-abc-udp-51820"),
            Some(51821),
            "the receipt's recorded port wins over the name"
        );
        let legacy = GatewayReceipt {
            filter_port: None,
            ..recorded
        };
        assert_eq!(
            prior_filter_port(Some(&legacy), "wg-basic-abc-udp-51820"),
            Some(51820),
            "a legacy receipt's filter name still names its port"
        );
        assert_eq!(
            prior_filter_port(Some(&legacy), "wg-basic-abc"),
            None,
            "an unparseable name with no recorded port is not guessed"
        );
        assert_eq!(prior_filter_port(None, "wg-basic-abc"), None);
    }

    #[test]
    fn a_corrupt_receipt_is_a_failure_not_an_absent_receipt() {
        assert!(matches!(
            parse_receipt(b"{"),
            Err(FirewallError::BackendFailure)
        ));
        assert!(parse_receipt(br#"{"previous_enabled":false,"changed_by_us":false}"#).is_ok());
    }
}
