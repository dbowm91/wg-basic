//! One WinNAT, IPv4 forwarding under the restore rule, and one scoped UDP filter.
//!
//! A NetNAT this installation does not own is a refusal. Nothing here deletes
//! that object. `table_changed` stays false: there is no nftables table.
//!
//! Plan and apply both observe the durable receipt and the host before
//! deciding what to change. A converged gateway reports no actions and
//! `NoChange`; a teardown removes only objects that are actually present and
//! still removes the receipt when it is the only thing left.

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
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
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
    filters_to_restore: Vec<(String, Option<u16>)>,
}

impl GatewayChanges {
    /// Remember a filter removed by this apply so rollback can restore it.
    ///
    /// Removal is by display name; keeping one entry per name avoids
    /// recreating the same filter twice while preserving a later-known port.
    fn remember_filter_removed(&mut self, name: &str, port: Option<u16>) {
        if let Some(existing) = self
            .filters_to_restore
            .iter_mut()
            .find(|(existing, _)| existing == name)
        {
            if existing.1.is_none() {
                existing.1 = port;
            }
        } else {
            self.filters_to_restore.push((name.to_owned(), port));
        }
    }
}

/// The facts one gateway plan or apply observes before deciding changes.
struct GatewayObserved {
    prior_receipt_bytes: Option<Vec<u8>>,
    prior_receipt: Option<GatewayReceipt>,
    owned_nat: String,
    prefix: Option<String>,
    existing_nats: Vec<ObservedNat>,
    nat_decision: Option<NatDecision>,
    desired_filter: Option<(String, u16)>,
    /// Whether any rule with the recorded display name exists, even disabled
    /// or drifted, so removal and rollback follow real presence.
    recorded_filter_present: bool,
    live_forwarding: bool,
    forwarding: windows::ForwardingPlan,
    changes: windows::GatewayChangeSet,
    desired_receipt: Option<GatewayReceipt>,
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
    pub actions: Vec<FirewallActionKind>,
}

impl FirewallService {
    pub fn new() -> Self {
        Self { _private: () }
    }

    pub fn plan(
        &self,
        installation_id: InstallationId,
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
        let actions = match policy {
            Some(policy) if policy.mode == NetworkPolicyMode::Gateway => {
                let observed =
                    self.observe_gateway(installation_id, wireguard_interface, policy, true)?;
                action_kinds(&observed.changes)
            }
            _ => {
                let plan = self.observe_teardown()?;
                teardown_action_kinds(&plan)
            }
        };
        Ok(FirewallPlanSummary {
            wireguard_interface: wireguard_interface.clone(),
            actions,
            warnings: Vec::new(),
            required_filter_rules: Vec::new(),
            routed_lan: None,
            gateway: None,
            gateway_requires_nat: false,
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

    /// Observes everything gateway planning and apply decide from.
    ///
    /// The planning path tolerates an unavailable tunnel listen port: it still
    /// reports NAT and forwarding work and conservatively requires the filter
    /// and receipt. Apply requires the listen port, because it has to install
    /// the exact scoped filter.
    fn observe_gateway(
        &self,
        installation_id: InstallationId,
        interface: &InterfaceName,
        policy: &DesiredNetworkPolicy,
        tolerate_unavailable_listen: bool,
    ) -> Result<GatewayObserved, FirewallError> {
        let prior = read_receipt()?;
        let (prior_receipt_bytes, prior_receipt) = match prior {
            Some((bytes, receipt)) => (Some(bytes), Some(receipt)),
            None => (None, None),
        };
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
        let existing_nats = observed_nats()?;
        // Refuse before touching forwarding: a foreign NetNAT means this apply
        // changes nothing.
        let nat_decision = if masquerade {
            let prefix = prefix.as_deref().ok_or(FirewallError::InvalidPolicy)?;
            let decision = windows::decide_nat(&existing_nats, &owned_nat, prefix);
            if matches!(decision, NatDecision::Refuse { .. }) {
                return Err(FirewallError::ForeignNetNat);
            }
            Some(decision)
        } else {
            None
        };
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
        let desired_filter = match listen_filter(installation_id, interface) {
            Ok(filter) => Some(filter),
            Err(error) if tolerate_unavailable_listen => None,
            Err(error) => return Err(error),
        };
        let recorded_filter = prior_receipt
            .as_ref()
            .and_then(|receipt| receipt.filter_name.clone());
        let recorded_filter_port = recorded_filter
            .as_deref()
            .and_then(|name| prior_filter_port(prior_receipt.as_ref(), name));
        let desired_filter_installed = match desired_filter.as_ref() {
            Some((name, port)) => wg_basic_win32_sys::filter_installed(name, *port)
                .map_err(|_| FirewallError::BackendFailure)?,
            None => false,
        };
        let recorded_filter_present = match recorded_filter.as_deref() {
            Some(name) => wg_basic_win32_sys::filter_present(name)
                .map_err(|_| FirewallError::BackendFailure)?,
            None => false,
        };
        let desired_receipt = desired_filter.as_ref().map(|(name, port)| GatewayReceipt {
            nat_name: masquerade.then(|| owned_nat.clone()),
            filter_name: Some(name.clone()),
            filter_port: Some(*port),
            previous_enabled: forwarding.record.previous_enabled,
            changed_by_us: forwarding.record.changed_by_us,
        });
        let receipt_matches = match (&prior_receipt, &desired_receipt) {
            (Some(prior), Some(desired)) => prior == desired,
            _ => false,
        };
        let input = windows::GatewayChangeInput {
            masquerade,
            prefix: prefix.clone(),
            owned_nat: owned_nat.clone(),
            recorded_nat: prior_receipt
                .as_ref()
                .and_then(|receipt| receipt.nat_name.clone()),
            existing_nats: existing_nats.clone(),
            desired_filter: desired_filter.as_ref().map(|(name, _)| name.clone()),
            desired_port: desired_filter.as_ref().map(|(_, port)| *port),
            desired_filter_installed,
            recorded_filter,
            recorded_filter_port,
            recorded_filter_present,
            forwarding: windows::forwarding_action(live_forwarding, forwarding.set_to),
            receipt_matches,
        };
        let changes =
            windows::plan_gateway_changes(&input).map_err(|_| FirewallError::ForeignNetNat)?;
        Ok(GatewayObserved {
            prior_receipt_bytes,
            prior_receipt,
            owned_nat,
            prefix,
            existing_nats,
            nat_decision,
            desired_filter,
            recorded_filter_present,
            live_forwarding,
            forwarding,
            changes,
            desired_receipt,
        })
    }

    fn apply_gateway(
        &self,
        installation_id: InstallationId,
        interface: &InterfaceName,
        policy: &DesiredNetworkPolicy,
    ) -> Result<FirewallApplyReceipt, FirewallError> {
        let observed = self.observe_gateway(installation_id, interface, policy, false)?;
        if observed.changes.is_empty() {
            return Ok(unchanged(interface));
        }
        let mut changes = GatewayChanges::default();
        let outcome = (|| -> Result<(), FirewallError> {
            if observed.changes.forwarding != windows::ForwardingAction::None {
                let value = observed
                    .forwarding
                    .set_to
                    .ok_or(FirewallError::BackendFailure)?;
                wg_basic_win32_sys::set_ipv4_forwarding(value)
                    .map_err(|_| FirewallError::BackendFailure)?;
                changes.forwarding_before = Some(observed.live_forwarding);
            }
            if observed.prefix.is_some() {
                match observed.nat_decision.as_ref() {
                    Some(NatDecision::Create { name, prefix }) => {
                        wg_basic_win32_sys::create_nat(name, prefix)
                            .map_err(|_| FirewallError::BackendFailure)?;
                        changes.created_nat = Some(name.clone());
                    }
                    Some(NatDecision::Adopt { .. }) | None => {}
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
                }
            } else {
                for name in &observed.changes.remove_nat {
                    let Some(nat) = observed.existing_nats.iter().find(|nat| &nat.name == name)
                    else {
                        continue;
                    };
                    wg_basic_win32_sys::delete_nat(name)
                        .map_err(|_| FirewallError::BackendFailure)?;
                    changes
                        .deleted_nats
                        .push((name.clone(), nat.internal_prefix.clone()));
                }
            }
            if observed.changes.install_filter {
                let (new_filter, new_port) = observed
                    .desired_filter
                    .as_ref()
                    .ok_or(FirewallError::BackendFailure)?;
                // install_filter removes every rule with this display name
                // before recreating it. Remember a pre-existing rule so a
                // failure after the delete can restore it.
                let preexisting = wg_basic_win32_sys::filter_present(new_filter)
                    .map_err(|_| FirewallError::BackendFailure)?;
                if preexisting {
                    let recorded = observed
                        .prior_receipt
                        .as_ref()
                        .and_then(|receipt| receipt.filter_name.as_deref())
                        == Some(new_filter.as_str());
                    let port = if recorded {
                        prior_filter_port(observed.prior_receipt.as_ref(), new_filter)
                    } else {
                        Some(*new_port)
                    };
                    changes.remember_filter_removed(new_filter, port);
                }
                wg_basic_win32_sys::install_filter(new_filter, *new_port)
                    .map_err(|_| FirewallError::BackendFailure)?;
                changes.installed_filter = Some(new_filter.clone());
                // Only restore a prior receipt filter that actually existed:
                // rollback must not create an old filter out of nothing.
                if observed.recorded_filter_present {
                    if let Some(old) = observed
                        .prior_receipt
                        .as_ref()
                        .and_then(|receipt| receipt.filter_name.clone())
                    {
                        let old_port = prior_filter_port(observed.prior_receipt.as_ref(), &old);
                        changes.remember_filter_removed(&old, old_port);
                    }
                }
            }
            for old in &observed.changes.remove_filters {
                wg_basic_win32_sys::delete_filter(old)
                    .map_err(|_| FirewallError::BackendFailure)?;
                let old_port = prior_filter_port(observed.prior_receipt.as_ref(), old);
                changes.remember_filter_removed(old, old_port);
            }
            if observed.changes.write_receipt {
                let receipt = observed
                    .desired_receipt
                    .as_ref()
                    .ok_or(FirewallError::BackendFailure)?;
                write_receipt(receipt)?;
            }
            Ok(())
        })();
        if let Err(error) = outcome {
            rollback(&changes, observed.prior_receipt_bytes.as_deref());
            return Err(error);
        }
        // Read every requested effect back before reporting success. A write
        // that is silently ignored or did not take effect is a failed
        // verification, not an applied policy.
        let (new_filter, new_port) = observed
            .desired_filter
            .as_ref()
            .ok_or(FirewallError::BackendFailure)?;
        let expected_forwarding = observed
            .forwarding
            .set_to
            .unwrap_or(observed.live_forwarding);
        let (status, failure) = match verify_gateway(
            observed.prefix.as_deref(),
            &observed.owned_nat,
            &observed.changes.remove_nat,
            new_filter,
            *new_port,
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
            actions: action_kinds(&observed.changes),
            forwarding_changed: observed.changes.forwarding != windows::ForwardingAction::None,
            table_changed: false,
            failure,
            warnings: Vec::new(),
        })
    }

    /// Plans teardown from the durable receipt and the objects present.
    fn observe_teardown(&self) -> Result<windows::GatewayTeardownPlan, FirewallError> {
        let Some((_, receipt)) = read_receipt()? else {
            return Ok(windows::GatewayTeardownPlan::default());
        };
        self.teardown_plan_for(&receipt)
    }

    fn teardown_plan_for(
        &self,
        receipt: &GatewayReceipt,
    ) -> Result<windows::GatewayTeardownPlan, FirewallError> {
        let recorded_filter_present = match receipt.filter_name.as_deref() {
            // Name-only presence catches disabled or drifted rules too;
            // delete_filter is idempotent when the rule is already absent.
            Some(name) => wg_basic_win32_sys::filter_present(name)
                .map_err(|_| FirewallError::BackendFailure)?,
            None => false,
        };
        let recorded_nat_present = match receipt.nat_name.as_deref() {
            Some(name) => {
                let nats = observed_nats()?;
                windows::nat_present(&nats, name)
            }
            None => false,
        };
        let restore_forwarding = if receipt.changed_by_us {
            let live = wg_basic_win32_sys::ipv4_forwarding_enabled()
                .map_err(|_| FirewallError::BackendFailure)?;
            windows::forwarding_restore(
                ForwardingRecord {
                    previous_enabled: receipt.previous_enabled,
                    changed_by_us: receipt.changed_by_us,
                },
                live,
            )
            .filter(|value| *value != live)
        } else {
            None
        };
        Ok(windows::plan_gateway_teardown(
            &windows::GatewayTeardownInput {
                has_receipt: true,
                recorded_filter: receipt.filter_name.clone(),
                recorded_filter_present,
                recorded_nat: receipt.nat_name.clone(),
                recorded_nat_present,
                restore_forwarding,
            },
        ))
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
                actions: Vec::new(),
            });
        };
        let plan = self.teardown_plan_for(&receipt)?;
        let mut actions = Vec::new();
        if plan.remove_filter {
            if let Some(filter) = receipt.filter_name.as_deref() {
                wg_basic_win32_sys::delete_filter(filter)
                    .map_err(|_| FirewallError::BackendFailure)?;
                actions.push(FirewallActionKind::RemoveManagedWinFilter);
            }
        }
        if plan.remove_nat {
            if let Some(nat) = receipt.nat_name.as_deref() {
                wg_basic_win32_sys::delete_nat(nat).map_err(|_| FirewallError::BackendFailure)?;
                actions.push(FirewallActionKind::RemoveOwnedWinNat);
            }
        }
        let mut forwarding_changed = false;
        if let Some(value) = plan.restore_forwarding {
            wg_basic_win32_sys::set_ipv4_forwarding(value)
                .map_err(|_| FirewallError::BackendFailure)?;
            forwarding_changed = true;
            actions.push(FirewallActionKind::RestoreIpv4Forwarding);
        }
        if plan.remove_receipt {
            match std::fs::remove_file(receipt_path()) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(FirewallError::BackendFailure),
            }
            actions.push(FirewallActionKind::RemoveGatewayReceipt);
        }
        let status = if actions.is_empty() {
            ApplyStatus::NoChange
        } else {
            ApplyStatus::Applied
        };
        Ok(GatewayTeardown {
            status,
            forwarding_changed,
            actions,
        })
    }

    fn teardown(&self, interface: &InterfaceName) -> Result<FirewallApplyReceipt, FirewallError> {
        let outcome = self.teardown_recorded()?;
        let mut receipt = unchanged(interface);
        receipt.status = outcome.status;
        receipt.forwarding_changed = outcome.forwarding_changed;
        receipt.actions = outcome.actions;
        Ok(receipt)
    }
}

/// The action names one gateway change set performs.
fn action_kinds(changes: &windows::GatewayChangeSet) -> Vec<FirewallActionKind> {
    let mut actions = Vec::new();
    match changes.forwarding {
        windows::ForwardingAction::Enable => {
            actions.push(FirewallActionKind::EnableIpv4Forwarding);
        }
        windows::ForwardingAction::Restore => {
            actions.push(FirewallActionKind::RestoreIpv4Forwarding);
        }
        windows::ForwardingAction::None => {}
    }
    if changes.replace_nat {
        actions.push(FirewallActionKind::ReplaceOwnedWinNat);
    }
    if !changes.remove_nat.is_empty() {
        actions.push(FirewallActionKind::RemoveOwnedWinNat);
    }
    if changes.install_filter {
        actions.push(FirewallActionKind::InstallManagedWinFilter);
    }
    if !changes.remove_filters.is_empty() {
        actions.push(FirewallActionKind::RemoveManagedWinFilter);
    }
    if changes.write_receipt {
        actions.push(FirewallActionKind::WriteGatewayReceipt);
    }
    actions
}

/// The action names one teardown plan performs.
fn teardown_action_kinds(plan: &windows::GatewayTeardownPlan) -> Vec<FirewallActionKind> {
    let mut actions = Vec::new();
    if plan.remove_filter {
        actions.push(FirewallActionKind::RemoveManagedWinFilter);
    }
    if plan.remove_nat {
        actions.push(FirewallActionKind::RemoveOwnedWinNat);
    }
    if plan.restore_forwarding.is_some() {
        actions.push(FirewallActionKind::RestoreIpv4Forwarding);
    }
    if plan.remove_receipt {
        actions.push(FirewallActionKind::RemoveGatewayReceipt);
    }
    actions
}

/// Undoes the mutations this apply performed and restores the prior receipt.
///
/// Rollback is best effort: the original failure is what the caller reports.
fn rollback(changes: &GatewayChanges, prior_receipt_bytes: Option<&[u8]>) {
    if let Some(installed) = &changes.installed_filter {
        let _ = wg_basic_win32_sys::delete_filter(installed);
    }
    for (old, port) in changes.filters_to_restore.iter().rev() {
        if let Some(old_port) = port {
            let _ = wg_basic_win32_sys::install_filter(old, *old_port);
        }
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
    let nats = observed_nats()?;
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

fn observed_nats() -> Result<Vec<ObservedNat>, FirewallError> {
    Ok(wg_basic_win32_sys::list_nats()
        .map_err(|_| FirewallError::BackendFailure)?
        .into_iter()
        .map(|nat| ObservedNat {
            name: nat.name,
            internal_prefix: nat.internal_prefix,
        })
        .collect())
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
/// file is created with the private protected DACL in the same directory, so
/// the replacement stays on one volume and only its private trustees ever hold
/// the receipt's name.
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
    fn rollback_remembers_each_removed_filter_with_the_best_known_port() {
        let mut changes = GatewayChanges::default();
        changes.remember_filter_removed("wg-basic-abc-udp-51820", None);
        changes.remember_filter_removed("wg-basic-def", Some(51821));
        changes.remember_filter_removed("wg-basic-abc-udp-51820", Some(51820));
        changes.remember_filter_removed("wg-basic-def", None);
        assert_eq!(
            changes.filters_to_restore,
            vec![
                ("wg-basic-abc-udp-51820".to_owned(), Some(51820)),
                ("wg-basic-def".to_owned(), Some(51821)),
            ]
        );
    }

    #[test]
    fn a_corrupt_receipt_is_a_failure_not_an_absent_receipt() {
        assert!(matches!(
            parse_receipt(b"{"),
            Err(FirewallError::BackendFailure)
        ));
        assert!(parse_receipt(br#"{"previous_enabled":false,"changed_by_us":false}"#).is_ok());
    }

    #[test]
    fn action_kinds_name_each_gateway_change_in_order() {
        let changes = windows::GatewayChangeSet {
            forwarding: windows::ForwardingAction::Restore,
            replace_nat: true,
            remove_nat: Vec::new(),
            install_filter: true,
            remove_filters: vec!["old".into()],
            write_receipt: true,
        };
        assert_eq!(
            action_kinds(&changes),
            vec![
                FirewallActionKind::RestoreIpv4Forwarding,
                FirewallActionKind::ReplaceOwnedWinNat,
                FirewallActionKind::InstallManagedWinFilter,
                FirewallActionKind::RemoveManagedWinFilter,
                FirewallActionKind::WriteGatewayReceipt,
            ]
        );
        assert!(action_kinds(&windows::GatewayChangeSet::default()).is_empty());
    }

    #[test]
    fn teardown_actions_include_receipt_removal_last() {
        let plan = windows::GatewayTeardownPlan {
            remove_filter: true,
            remove_nat: true,
            restore_forwarding: Some(false),
            remove_receipt: true,
        };
        assert_eq!(
            teardown_action_kinds(&plan),
            vec![
                FirewallActionKind::RemoveManagedWinFilter,
                FirewallActionKind::RemoveOwnedWinNat,
                FirewallActionKind::RestoreIpv4Forwarding,
                FirewallActionKind::RemoveGatewayReceipt,
            ]
        );
    }
}
