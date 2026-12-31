//! The Darwin firewall service: the host-only and routed-LAN contracts.
//!
//! Two contracts live here, and they are deliberately different.
//!
//! **Host only.** The managed tunnel carries the host's own traffic
//! and the machine's own services reach the tunnel's peers. There is no
//! forwarding, no NAT, no routed LAN, and no PF anchor. The service refuses
//! any policy that needs forwarding or NAT with [`FirewallError::Unsupported`]
//! instead of silently ignoring the request and reporting a success that did
//! nothing.
//!
//! **Routed LAN.** The managed tunnel forwards authorized client
//! traffic to an explicit allowlist of downstream LAN prefixes. Nothing here
//! writes PF state, forwarding sysctls, or host routes. Instead the service
//! *proves* that a routed LAN is actually available on this host, and refuses
//! to claim convergence when it is not:
//!
//! 1. the host's global forwarding must already be enabled for every family
//!    the policy requires. That setting is host-global, shared with whatever
//!    else on the machine routes packets, and the product never changes it;
//! 2. the operator-managed filter must be **attached** and must be **exactly**
//!    the rendered policy. The filter is operator-managed under Apple TN3165:
//!    the administrator installs the rules and attaches the installation
//!    anchor from their own PF configuration, and the product observes what is
//!    in effect and never repairs a drift by guessing;
//! 3. every approved destination must be reachable through the declared
//!    egress interface by a specific route, never by the default route, and no
//!    foreign route may compete with it; and
//! 4. the route that carries traffic back to the tunnel pool must exist and
//!    must be scoped to the managed tunnel device.
//!
//! Each of those failures has its own refusal, because "routed LAN is not
//! available here" and "the upstream route back to the pool is missing" call
//! for different operator actions.
//!
//! **Gateway.** The managed tunnel is an IPv4 Internet-egress gateway:
//! the client's traffic leaves with a translated source, and IPv6 is routed and
//! never NAT66. This is the one mode in which the product **writes** anything,
//! and what it writes is bounded to the installation's own anchor:
//!
//! 1. the product owns one installation-scoped anchor and one anchor file,
//!    and it writes neither `/etc/pf.conf` nor any foreign anchor;
//! 2. the **administrator** attaches the parent. The filter table's parent
//!    must invoke the managed anchor and the NAT table's parent must invoke
//!    it, independently, as whole tokens. Without both the backend reports
//!    degraded and applies nothing;
//! 3. PF is never enabled or disabled by the product, no table is ever
//!    flushed, and the root ruleset is never loaded;
//! 4. the host's global forwarding switches are read-only to the product,
//!    sticky, and left as the administrator set them (ADR-007);
//! 5. IPv4 masquerade is IPv4 only. IPv6 is routed and never translated.
//!
//! The product's ownership of the anchor file is **provable from the host's
//! state**: the file carries a marker comment that the product writes and
//! recognises. The routed-LAN mode's filter belongs to the administrator and
//! carries no marker, so the product never removes it and reports it as
//! residue instead.

use super::pf;
use super::pfctl;
use super::policy::{
    DesiredNetworkPolicy, FirewallActionKind, FirewallApplyReceipt, FirewallError, FirewallFailure,
    FirewallPlanSummary, FirewallWarning, GatewayVerdict, Ipv4Forwarding, Ipv6Forwarding, NatMode,
    RoutedLanVerdict,
};
use crate::domain::{InstallationId, InterfaceName, NetworkPolicyMode};
use crate::reconcile::ApplyStatus;
use crate::wireguard::darwin_backend::{
    classify_device_observation, observe_utun_interfaces, prove_ownership, DeviceObservation,
};
use std::sync::Arc;

/// Outcome of the gateway anchor write step.
///
/// Pre-write refusals stay an `Err`; a failure after the anchor file and rules
/// were written is reported in a `PartialFailure` receipt so the mutation is
/// not lost.
#[derive(Debug)]
enum GatewayAnchorInstall {
    NotNeeded,
    Installed,
    FailedAfterWrite(FirewallError),
}

/// The Darwin firewall service.
pub struct FirewallService {
    /// The managed tunnel runtime registry, when the helper backend is live.
    ///
    /// It is the only source of the kernel-assigned `utun` device that backs
    /// a logical managed interface. Without it the routed-LAN contract cannot
    /// be checked at all, because the filter is bound to that device.
    registry: Option<Arc<crate::wireguard::RuntimeRegistry>>,
}

impl std::fmt::Debug for FirewallService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallService")
            .field("registry", &self.registry.is_some())
            .finish()
    }
}

impl Default for FirewallService {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallService {
    /// Builds the service.
    pub fn new() -> Self {
        Self {
            registry: crate::wireguard::darwin_backend::DarwinWireGuardBackend::shared_registry()
                .ok(),
        }
    }

    /// Plans the firewall work for one installation identity.
    ///
    /// The plan observes the host without writing anything. It reports the
    /// actions apply would perform: installing the managed anchor for a
    /// gateway that is not converged, or removing it for a host-only,
    /// routed-LAN, or teardown policy that still owns PF state. A policy that
    /// needs forwarding is refused by validation where the mode does not allow
    /// it.
    pub fn plan(
        &self,
        installation_id: InstallationId,
        wireguard_interface: &InterfaceName,
        policy: Option<&DesiredNetworkPolicy>,
    ) -> Result<FirewallPlanSummary, FirewallError> {
        let Some(policy) = policy else {
            let (observed_ipv4_forwarding, observed_ipv6_forwarding) = host_forwarding_state();
            let (actions, warnings) = self.release_plan(installation_id)?;
            return Ok(FirewallPlanSummary {
                wireguard_interface: wireguard_interface.clone(),
                actions,
                warnings,
                required_filter_rules: Vec::new(),
                routed_lan: None,
                gateway: None,
                gateway_requires_nat: false,
                observed_ipv4_forwarding,
                observed_ipv6_forwarding,
            });
        };
        policy.validate(wireguard_interface)?;
        // A PF-operator or wildcard egress is invalid configuration for every
        // mode that renders rules, not drift and not a missing tunnel. Refuse
        // it before any host observation so apply never releases an anchor for
        // a policy it cannot render.
        if matches!(
            policy.mode,
            NetworkPolicyMode::Gateway | NetworkPolicyMode::RoutedLan
        ) && !pf::is_pf_interface_token(policy.egress_interface.as_str())
        {
            return Err(FirewallError::InvalidPolicy);
        }
        let (observed_ipv4_forwarding, observed_ipv6_forwarding) = host_forwarding_state();
        match policy.mode {
            NetworkPolicyMode::HostOnly => {
                let (actions, warnings) = self.release_plan(installation_id)?;
                Ok(FirewallPlanSummary {
                    wireguard_interface: wireguard_interface.clone(),
                    actions,
                    warnings,
                    required_filter_rules: Vec::new(),
                    routed_lan: None,
                    gateway: None,
                    gateway_requires_nat: false,
                    observed_ipv4_forwarding,
                    observed_ipv6_forwarding,
                })
            }
            // The internet exit gateway is the one mode the product writes
            // for: it installs the installation's own anchor's rules, and it
            // refuses when the administrator has not attached the parent.
            NetworkPolicyMode::Gateway => {
                let device = self.tunnel_device(wireguard_interface);
                let state =
                    self.observe_gateway_state(installation_id, policy, device.as_deref())?;
                let actions = if state.install_needed {
                    vec![FirewallActionKind::InstallManagedPfAnchor]
                } else {
                    Vec::new()
                };
                Ok(FirewallPlanSummary {
                    wireguard_interface: wireguard_interface.clone(),
                    actions,
                    warnings: Vec::new(),
                    required_filter_rules: Vec::new(),
                    routed_lan: None,
                    gateway: Some(state.verdict),
                    gateway_requires_nat: policy.nat == NatMode::Masquerade,
                    observed_ipv4_forwarding,
                    observed_ipv6_forwarding,
                })
            }
            NetworkPolicyMode::RoutedLan => {
                let (actions, mut warnings) = self.release_plan(installation_id)?;
                warnings.push(FirewallWarning::RoutedLanFilterIsOperatorManaged);
                let device = self.tunnel_device(wireguard_interface);
                let required_filter_rules = device
                    .as_deref()
                    .map(|device| render_routed_rules(policy, device))
                    .transpose()?
                    .unwrap_or_default();
                let verdict = self.observe_routed_lan(installation_id, policy, device.as_deref());
                Ok(FirewallPlanSummary {
                    wireguard_interface: wireguard_interface.clone(),
                    actions,
                    warnings,
                    required_filter_rules,
                    routed_lan: Some(verdict),
                    gateway: None,
                    gateway_requires_nat: false,
                    observed_ipv4_forwarding,
                    observed_ipv6_forwarding,
                })
            }
        }
    }

    /// Applies the firewall plan.
    ///
    /// The observed convergence decides what changes. A converged gateway
    /// installs nothing and reports `NoChange`; a teardown whose anchor is
    /// already marker-only and empty reports `NoChange` too. Every write is
    /// bounded to the installation's own anchor file and anchor.
    pub fn apply(
        &self,
        installation_id: InstallationId,
        wireguard_interface: &InterfaceName,
        policy: Option<&DesiredNetworkPolicy>,
    ) -> Result<FirewallApplyReceipt, FirewallError> {
        let plan = self.plan(installation_id, wireguard_interface, policy)?;
        let mut warnings = plan.warnings.clone();
        let mut actions = plan.actions.clone();
        let mut status = ApplyStatus::NoChange;
        if let Some(policy) = policy {
            match policy.mode {
                NetworkPolicyMode::RoutedLan => {
                    // The product releases whatever it installed itself before
                    // it looks at the operator's filter: the routed-LAN filter
                    // belongs to the administrator, and the product's own
                    // gateway rules would otherwise still be live.
                    self.release_if_owned(
                        installation_id,
                        &mut warnings,
                        &mut actions,
                        &mut status,
                    )?;
                    // The plan reports a routed-LAN verdict; the apply refuses
                    // any verdict that is not Ready.
                    let device = self.tunnel_device(wireguard_interface);
                    let verdict =
                        self.observe_routed_lan(installation_id, policy, device.as_deref());
                    if let Some(error) = verdict.error() {
                        // `release_if_owned` may already have cleared the
                        // product's anchor. A later prerequisite failure must be
                        // reported as a partial receipt, not thrown away by
                        // returning `Err` after the mutation.
                        if status == ApplyStatus::Applied {
                            return Ok(FirewallApplyReceipt {
                                wireguard_interface: wireguard_interface.clone(),
                                status: ApplyStatus::PartialFailure,
                                actions,
                                forwarding_changed: false,
                                table_changed: false,
                                failure: Some(failure_from(&error)),
                                warnings,
                            });
                        }
                        return Err(error);
                    }
                    // A teardown does not remove the operator-managed filter; it
                    // reports the residue so the operator can act on it.
                    if self.operator_filter_residue(installation_id).is_some()
                        && !warnings.contains(&FirewallWarning::RoutedLanFilterResidueObserved)
                    {
                        warnings.push(FirewallWarning::RoutedLanFilterResidueObserved);
                    }
                }
                NetworkPolicyMode::Gateway => {
                    let device = self.tunnel_device(wireguard_interface);
                    // The plan already refused a PF-operator interface name as
                    // InvalidPolicy before observation and before any `pfctl`
                    // spawn.
                    let Some(verdict) = plan.gateway else {
                        return Err(FirewallError::BackendFailure);
                    };
                    if let Some(error) = verdict.error() {
                        return Err(error);
                    }
                    let Some(device) = device else {
                        return Err(FirewallError::BackendFailure);
                    };
                    if plan
                        .actions
                        .contains(&FirewallActionKind::InstallManagedPfAnchor)
                    {
                        match self.install_gateway_anchor(installation_id, policy, &device)? {
                            GatewayAnchorInstall::Installed => status = ApplyStatus::Applied,
                            GatewayAnchorInstall::NotNeeded => {
                                actions.retain(|action| {
                                    *action != FirewallActionKind::InstallManagedPfAnchor
                                });
                            }
                            GatewayAnchorInstall::FailedAfterWrite(error) => {
                                if !actions.contains(&FirewallActionKind::InstallManagedPfAnchor) {
                                    actions.push(FirewallActionKind::InstallManagedPfAnchor);
                                }
                                return Ok(FirewallApplyReceipt {
                                    wireguard_interface: wireguard_interface.clone(),
                                    status: ApplyStatus::PartialFailure,
                                    actions,
                                    forwarding_changed: false,
                                    table_changed: false,
                                    failure: Some(failure_from(&error)),
                                    warnings,
                                });
                            }
                        }
                    }
                }
                NetworkPolicyMode::HostOnly => {
                    // The product owns nothing in this mode except what it
                    // installed itself, and it proves that ownership from the
                    // anchor file's own marker.
                    self.release_if_owned(
                        installation_id,
                        &mut warnings,
                        &mut actions,
                        &mut status,
                    )?;
                }
            }
        } else {
            // A teardown: the managed network is being removed, so the
            // product's own anchor goes with it.
            self.release_if_owned(installation_id, &mut warnings, &mut actions, &mut status)?;
        }
        Ok(FirewallApplyReceipt {
            wireguard_interface: wireguard_interface.clone(),
            status,
            actions,
            forwarding_changed: false,
            table_changed: false,
            failure: None,
            warnings,
        })
    }

    /// The kernel device that currently backs the logical managed interface.
    ///
    /// A receipt alone is only a claim: the recorded device must still be in
    /// the host's utun inventory and the receipt's joint ownership proof
    /// (helper process, executable digest, UAPI socket) must still hold.
    /// Returning `None` for an unproven receipt keeps a dead tunnel from
    /// being reported as a live gateway.
    fn tunnel_device(&self, wireguard_interface: &InterfaceName) -> Option<String> {
        let runtime = self.registry.as_ref()?.get(wireguard_interface)?;
        if !matches!(
            classify_device_observation(observe_utun_interfaces(), &runtime.utun_name),
            DeviceObservation::Present
        ) {
            return None;
        }
        if !prove_ownership(&runtime, true).is_proven() {
            return None;
        }
        Some(runtime.utun_name)
    }

    /// Proves that a routed LAN is actually available on this host.
    ///
    /// Every check is an observation. Nothing here writes PF state, a
    /// forwarding sysctl, or a host route.
    fn observe_routed_lan(
        &self,
        installation_id: InstallationId,
        policy: &DesiredNetworkPolicy,
        device: Option<&str>,
    ) -> RoutedLanVerdict {
        if let Err(error) = require_forwarding(policy) {
            return match error {
                FirewallError::ForwardingDisabled => RoutedLanVerdict::ForwardingDisabled,
                _ => RoutedLanVerdict::ForwardingDisabled,
            };
        }
        let Some(device) = device else {
            // Without a proven managed tunnel there is no device to bind the
            // filter to, so the filter contract cannot be checked at all.
            return RoutedLanVerdict::TunnelUnavailable;
        };
        if let Err(verdict) = self.observe_operator_filter(installation_id, policy, device) {
            return verdict;
        }
        if let Err(verdict) = self.observe_routes(policy, device) {
            return verdict;
        }
        RoutedLanVerdict::Ready
    }

    /// Proves that the operator-managed filter is attached and is exactly the
    /// rendered policy.
    fn observe_operator_filter(
        &self,
        installation_id: InstallationId,
        policy: &DesiredNetworkPolicy,
        device: &str,
    ) -> Result<(), RoutedLanVerdict> {
        let Some(tunnel) = tunnel_interface(device) else {
            return Err(RoutedLanVerdict::TunnelUnavailable);
        };
        let anchor = pf::anchor_name(installation_id);
        let observation = match pfctl::observe(&anchor) {
            Ok(observation) => observation,
            Err(error) => return Err(verdict_for_observation(error)),
        };
        if !pf::attachment_verified(
            &observation.parent_filter,
            &observation.parent_nat,
            &anchor,
            pf::RequiredAttachments::FILTER_ONLY,
        ) {
            return Err(RoutedLanVerdict::FilterMissing);
        }
        let Some(content) = observation.anchor_filter.as_deref() else {
            return Err(RoutedLanVerdict::FilterMissing);
        };
        let expected = match pf::render_routed_policy(
            &policy.source_prefixes,
            &policy.destination_prefixes,
            &policy.egress_interface,
            &tunnel,
        ) {
            Ok(rules) => rules,
            // The plan already refuses a non-token egress; the only remaining
            // render refusal here is a tunnel device PF cannot name.
            Err(_) => return Err(RoutedLanVerdict::TunnelUnavailable),
        };
        if !pf::anchor_content_matches(content, &expected) {
            return Err(RoutedLanVerdict::FilterDrift);
        }
        Ok(())
    }

    /// Proves that the gateway prerequisites are in place, decides whether the
    /// anchor still needs installing, and reports which prerequisite is
    /// missing.
    ///
    /// Every check is an observation. Nothing here writes PF state, a
    /// forwarding sysctl, or a host route.
    fn observe_gateway_state(
        &self,
        installation_id: InstallationId,
        policy: &DesiredNetworkPolicy,
        device: Option<&str>,
    ) -> Result<GatewayObservation, FirewallError> {
        let anchor = pf::anchor_name(installation_id);
        // A PF-operator interface name is invalid configuration, not a missing
        // tunnel: refuse it before any host observation so plan, doctor, and
        // apply all report InvalidPolicy for the same policy.
        let expected = match device {
            Some(device) => Some(render_gateway_rules(policy, device)?),
            None => {
                if !pf::is_pf_interface_token(policy.egress_interface.as_str()) {
                    return Err(FirewallError::InvalidPolicy);
                }
                None
            }
        };
        let forwarding_ok = require_forwarding(policy).is_ok();
        let observation = pfctl::observe(&anchor).ok();
        // A gateway without masquerade is forward-only: the parent only has to
        // attach the filter anchor, and requiring a NAT attachment would report
        // a healthy forward-only gateway as missing a prerequisite.
        let required = if policy.nat == NatMode::Masquerade {
            pf::RequiredAttachments::FILTER_AND_NAT
        } else {
            pf::RequiredAttachments::FILTER_ONLY
        };
        let (file, content) = observe_anchor_file(installation_id, &anchor);
        let file_matches_expected = match (expected.as_ref(), content.as_deref()) {
            (Some(expected), Some(content)) => {
                let expected_content = pf::anchor_file_content(installation_id, expected);
                content == expected_content.as_str()
            }
            _ => false,
        };
        Ok(gateway_state(
            forwarding_ok,
            &anchor,
            observation.as_ref(),
            expected.as_ref(),
            required,
            file,
            file_matches_expected,
        ))
    }

    /// Installs the installation's own anchor's rules and proves they took.
    ///
    /// The product writes one file, loads it into one anchor, and then
    /// re-observes both rule classes. It claims convergence only when the
    /// loaded rules are exactly the rules it wrote: a rule set that PF
    /// refused, or that something else overwrote, is reported rather than
    /// repaired by guessing.
    fn install_gateway_anchor(
        &self,
        installation_id: InstallationId,
        policy: &DesiredNetworkPolicy,
        device: &str,
    ) -> Result<GatewayAnchorInstall, FirewallError> {
        // Token refusal happens before any anchor-file write and before any
        // `pfctl` spawn. A name PF would read as an operator or a list leaves
        // the installation's anchor unchanged.
        let expected = render_gateway_rules(policy, device)?;
        // Convergence is re-checked immediately before writing: a gateway that
        // became converged since plan is a no-op, and a conflicting anchor is
        // refused before the file is replaced.
        let state = self.observe_gateway_state(installation_id, policy, Some(device))?;
        if let Some(error) = state.verdict.error() {
            return Err(error);
        }
        if !state.install_needed {
            return Ok(GatewayAnchorInstall::NotNeeded);
        }
        let anchor = pf::anchor_name(installation_id);
        let content = pf::anchor_file_content(installation_id, &expected);
        pfctl::install_anchor(&anchor, &content).map_err(map_apply_error)?;
        let observation = match pfctl::observe(&anchor) {
            Ok(observation) => observation,
            Err(error) => {
                return Ok(GatewayAnchorInstall::FailedAfterWrite(
                    map_observation_error(error),
                ))
            }
        };
        let filter = observation.anchor_filter.as_deref().unwrap_or_default();
        if !pf::anchor_content_matches(filter, &expected) {
            return Ok(GatewayAnchorInstall::FailedAfterWrite(
                FirewallError::FilterDrift,
            ));
        }
        let nat = observation.anchor_nat.as_deref().unwrap_or_default();
        if !pf::nat_content_matches(nat, &expected) {
            return Ok(GatewayAnchorInstall::FailedAfterWrite(
                FirewallError::NatDrift,
            ));
        }
        Ok(GatewayAnchorInstall::Installed)
    }

    /// Empties the installation's own anchor when the product owns it.
    ///
    /// The product proves that ownership from the anchor file's own marker. A
    /// file without the marker belongs to somebody else — the administrator's
    /// routed-LAN filter, most often — so the product leaves it alone and
    /// reports the residue instead.
    ///
    /// The file is **not** removed. The administrator's `load anchor` line
    /// names it, and a missing file makes the next `pfctl -f /etc/pf.conf`
    /// fail outright, which would break the host's whole packet-filter
    /// configuration. The file is rewritten to its marker line alone, which is
    /// a valid, empty rules file, and PF never destroys an anchor object
    /// anyway — the kernel accumulates them.
    ///
    /// Genuine absence is reported as `Nothing`. A file or packet filter
    /// that cannot be read is an apply failure, never evidence that nothing is
    /// loaded: only a successfully read, non-product file or anchor can be
    /// reported as foreign or empty.
    fn release_managed_anchor(
        &self,
        installation_id: InstallationId,
    ) -> Result<AnchorRelease, FirewallError> {
        match self.observe_anchor_release(installation_id)? {
            pf::AnchorReleaseDecision::Clear => {
                let anchor = pf::anchor_name(installation_id);
                let marker_only = format!("{}\n", pf::anchor_file_marker(installation_id));
                pfctl::clear_anchor(&anchor, &marker_only).map_err(map_apply_error)?;
                Ok(AnchorRelease::Released)
            }
            pf::AnchorReleaseDecision::Nothing => Ok(AnchorRelease::Nothing),
            pf::AnchorReleaseDecision::Foreign => Ok(AnchorRelease::Foreign),
            pf::AnchorReleaseDecision::Unreadable => Err(FirewallError::BackendFailure),
        }
    }

    /// The actions and warnings a release would produce, observed without
    /// writing anything.
    fn release_plan(
        &self,
        installation_id: InstallationId,
    ) -> Result<(Vec<FirewallActionKind>, Vec<FirewallWarning>), FirewallError> {
        let mut actions = Vec::new();
        let mut warnings = Vec::new();
        match self.observe_anchor_release(installation_id)? {
            pf::AnchorReleaseDecision::Clear => {
                actions.push(FirewallActionKind::RemoveManagedPfAnchor);
            }
            pf::AnchorReleaseDecision::Foreign => {
                warnings.push(FirewallWarning::ManagedAnchorResidueObserved);
            }
            pf::AnchorReleaseDecision::Nothing => {}
            pf::AnchorReleaseDecision::Unreadable => {
                return Err(FirewallError::BackendFailure);
            }
        }
        Ok((actions, warnings))
    }

    /// Decides whether release changes anything from the observed anchor file
    /// and loaded rules. Read failures fail closed.
    fn observe_anchor_release(
        &self,
        installation_id: InstallationId,
    ) -> Result<pf::AnchorReleaseDecision, FirewallError> {
        let anchor = pf::anchor_name(installation_id);
        let (file, content) = match pfctl::read_anchor_file(&anchor) {
            Ok(Some(content)) => {
                let state = if pf::owns_anchor_file(&content, installation_id) {
                    pf::AnchorFileState::Owned
                } else {
                    pf::AnchorFileState::Foreign
                };
                (state, Some(content))
            }
            Ok(None) => (pf::AnchorFileState::Absent, None),
            Err(error) => return Err(map_apply_error(error)),
        };
        let marker = pf::anchor_file_marker(installation_id);
        let file_marker_only = content
            .as_deref()
            .is_some_and(|content| content.trim() == marker);
        let loaded_has_rules = match pfctl::observe(&anchor) {
            Ok(observation) => {
                observation
                    .anchor_filter
                    .as_deref()
                    .is_some_and(|content| !content.trim().is_empty())
                    || observation
                        .anchor_nat
                        .as_deref()
                        .is_some_and(|content| !content.trim().is_empty())
            }
            Err(pfctl::ObservationError::AnchorAbsent) => false,
            Err(error) => return Err(map_observation_error(error)),
        };
        Ok(pf::anchor_release_decision(
            file,
            file_marker_only,
            loaded_has_rules,
        ))
    }

    /// Releases the managed anchor when the product owns it, and records what
    /// it did.
    ///
    /// The three outcomes are three different facts and each one says
    /// something different: the product's own anchor was emptied, somebody
    /// else's anchor holds rules and is left alone, or there was nothing of the
    /// product's to release.
    fn release_if_owned(
        &self,
        installation_id: InstallationId,
        warnings: &mut Vec<FirewallWarning>,
        actions: &mut Vec<FirewallActionKind>,
        status: &mut ApplyStatus,
    ) -> Result<(), FirewallError> {
        match self.release_managed_anchor(installation_id)? {
            AnchorRelease::Released => {
                warnings
                    .retain(|warning| *warning != FirewallWarning::ManagedAnchorResidueObserved);
                if !actions.contains(&FirewallActionKind::RemoveManagedPfAnchor) {
                    actions.push(FirewallActionKind::RemoveManagedPfAnchor);
                }
                *status = ApplyStatus::Applied;
            }
            AnchorRelease::Foreign => {
                actions.retain(|action| *action != FirewallActionKind::RemoveManagedPfAnchor);
                if !warnings.contains(&FirewallWarning::ManagedAnchorResidueObserved) {
                    warnings.push(FirewallWarning::ManagedAnchorResidueObserved);
                }
            }
            AnchorRelease::Nothing => {
                actions.retain(|action| *action != FirewallActionKind::RemoveManagedPfAnchor);
                warnings
                    .retain(|warning| *warning != FirewallWarning::ManagedAnchorResidueObserved);
            }
        }
        Ok(())
    }

    /// Whether the operator-managed filter still exists and still names the
    /// managed tunnel's pool.
    fn operator_filter_residue(&self, installation_id: InstallationId) -> Option<String> {
        let anchor = pf::anchor_name(installation_id);
        let observation = pfctl::observe(&anchor).ok()?;
        observation
            .anchor_filter
            .filter(|content| !content.trim().is_empty())
    }

    /// Proves that the approved destinations are reachable the way the policy
    /// says they are, and that traffic can get back to the tunnel pool.
    fn observe_routes(
        &self,
        policy: &DesiredNetworkPolicy,
        device: &str,
    ) -> Result<(), RoutedLanVerdict> {
        let interfaces = match wg_basic_darwin_sys::interfaces() {
            Ok(interfaces) => interfaces,
            Err(_) => return Err(RoutedLanVerdict::UnsupportedTopology),
        };
        let routes = match wg_basic_darwin_sys::routes() {
            Ok(routes) => routes,
            Err(_) => return Err(RoutedLanVerdict::UnsupportedTopology),
        };

        // The egress interface has to be a real, up interface with an
        // address: it is the address an upstream router would send the
        // return traffic to.
        let egress = interfaces
            .iter()
            .find(|interface| interface.name == policy.egress_interface.as_str());
        match egress {
            Some(egress) if egress.is_up() && !egress.addresses.is_empty() => {}
            _ => return Err(RoutedLanVerdict::UnsupportedTopology),
        }

        for destination in &policy.destination_prefixes {
            require_destination_route(&routes, destination, &policy.egress_interface)?;
        }

        // The return leg: the route that carries traffic addressed to the
        // tunnel pool must exist and must be scoped to the managed device.
        for source in &policy.source_prefixes {
            let pool = source.network();
            let mut devices = routes
                .iter()
                .filter(|route| {
                    route.destination.network() == pool.network()
                        && route.destination.prefix_len() == pool.prefix_len()
                })
                .map(|route| route.interface_name.as_str());
            let Some(interface) = devices.next() else {
                return Err(RoutedLanVerdict::MissingReturnRoute);
            };
            if interface != device {
                return Err(RoutedLanVerdict::MissingReturnRoute);
            }
            if devices.next().is_some() {
                // Two routes claim the same pool: the return path is
                // ambiguous, so the product refuses to call it proven.
                return Err(RoutedLanVerdict::RouteConflict);
            }
        }
        Ok(())
    }
}

/// The filter rules an operator has to install for one routed-LAN policy.
fn render_routed_rules(
    policy: &DesiredNetworkPolicy,
    device: &str,
) -> Result<Vec<String>, FirewallError> {
    let tunnel = tunnel_interface(device).ok_or(FirewallError::InvalidPolicy)?;
    Ok(pf::render_routed_policy(
        &policy.source_prefixes,
        &policy.destination_prefixes,
        &policy.egress_interface,
        &tunnel,
    )
    .map_err(|_| FirewallError::InvalidPolicy)?
    .filter)
}

/// The observed state of the installation's anchor file.
///
/// A read failure is `Unreadable`, never `Absent`: ownership that cannot be
/// proven must fail closed instead of allowing a foreign file to be replaced.
fn observe_anchor_file(
    installation_id: InstallationId,
    anchor: &str,
) -> (pf::AnchorFileState, Option<String>) {
    match pfctl::read_anchor_file(anchor) {
        Ok(Some(content)) => {
            let state = if pf::owns_anchor_file(&content, installation_id) {
                pf::AnchorFileState::Owned
            } else {
                pf::AnchorFileState::Foreign
            };
            (state, Some(content))
        }
        Ok(None) => (pf::AnchorFileState::Absent, None),
        Err(_) => (pf::AnchorFileState::Unreadable, None),
    }
}

/// What one gateway observation found and whether apply still has work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GatewayObservation {
    verdict: GatewayVerdict,
    install_needed: bool,
}

/// The gateway verdict and install decision, from facts already gathered.
///
/// The facts are passed in rather than read here, because "which prerequisite
/// is missing" is a decision, and a decision that can only be made on a live
/// host is a decision nobody can test.
///
/// The order matters. Forwarding is the first thing a gateway needs, the
/// administrator's attachment is the second, and the anchor's own ownership
/// and content are the third: an administrator who has not attached the parent
/// has not had a chance to install anything, so reporting ownership conflict
/// before the attachment would name the wrong problem.
fn gateway_state(
    forwarding_ok: bool,
    anchor: &str,
    observation: Option<&pfctl::PfObservation>,
    expected: Option<&pf::PfRuleSet>,
    required: pf::RequiredAttachments,
    file: pf::AnchorFileState,
    file_matches_expected: bool,
) -> GatewayObservation {
    if !forwarding_ok {
        return GatewayObservation {
            verdict: GatewayVerdict::ForwardingDisabled,
            install_needed: false,
        };
    }
    let Some(expected) = expected else {
        // Without a proven managed tunnel there is no device to bind the rules
        // to, so the anchor's contract cannot be checked at all.
        return GatewayObservation {
            verdict: GatewayVerdict::TunnelUnavailable,
            install_needed: false,
        };
    };
    let Some(observation) = observation else {
        return GatewayObservation {
            verdict: GatewayVerdict::ApplyRefused,
            install_needed: false,
        };
    };
    // The administrator's parent has to invoke the managed anchor in every
    // table the policy's rules use. A masquerading gateway needs both the
    // filter and NAT tables; a forward-only gateway needs only the filter.
    if !pf::attachment_verified(
        &observation.parent_filter,
        &observation.parent_nat,
        anchor,
        required,
    ) {
        return GatewayObservation {
            verdict: GatewayVerdict::AttachmentMissing,
            install_needed: false,
        };
    }
    // An existing markerless file, an unreadable file, or loaded rules the
    // product did not render are fail-closed conflicts. Only an absent or
    // product-owned file may be written, and an owned file that already
    // matches its desired bytes and both loaded rule classes is converged.
    match pf::gateway_anchor_decision(
        file,
        file_matches_expected,
        observation.anchor_filter.as_deref(),
        observation.anchor_nat.as_deref(),
        expected,
    ) {
        pf::GatewayAnchorDecision::Install => GatewayObservation {
            verdict: GatewayVerdict::Ready,
            install_needed: true,
        },
        pf::GatewayAnchorDecision::AlreadyConverged => GatewayObservation {
            verdict: GatewayVerdict::Ready,
            install_needed: false,
        },
        pf::GatewayAnchorDecision::Conflict => GatewayObservation {
            verdict: GatewayVerdict::AnchorConflict,
            install_needed: false,
        },
        pf::GatewayAnchorDecision::Unreadable => GatewayObservation {
            verdict: GatewayVerdict::ApplyRefused,
            install_needed: false,
        },
    }
}

/// The gateway verdict alone, for callers that only report.
fn gateway_verdict(
    forwarding_ok: bool,
    anchor: &str,
    observation: Option<&pfctl::PfObservation>,
    expected: Option<&pf::PfRuleSet>,
    required: pf::RequiredAttachments,
    file: pf::AnchorFileState,
    file_matches_expected: bool,
) -> GatewayVerdict {
    gateway_state(
        forwarding_ok,
        anchor,
        observation,
        expected,
        required,
        file,
        file_matches_expected,
    )
    .verdict
}

/// The rules the product installs for one gateway policy.
///
/// The gateway translates IPv4 and routes IPv6: the masquerade is decided by
/// the policy's NAT mode, and the renderer never emits a translation rule for
/// an IPv6 prefix. A name that is not one PF token is refused as an invalid
/// policy before any rule text is produced.
fn render_gateway_rules(
    policy: &DesiredNetworkPolicy,
    device: &str,
) -> Result<pf::PfRuleSet, FirewallError> {
    let tunnel = tunnel_interface(device).ok_or(FirewallError::InvalidPolicy)?;
    pf::render_policy(
        &policy.source_prefixes,
        &policy.egress_interface,
        &tunnel,
        policy.nat == NatMode::Masquerade,
    )
    .map_err(|_| FirewallError::InvalidPolicy)
}

/// What releasing the managed anchor did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AnchorRelease {
    /// The product owned the anchor and emptied it.
    Released,
    /// Nothing of the product's was installed.
    Nothing,
    /// The anchor belongs to somebody else; the product left it alone.
    Foreign,
}

/// The interface name for a kernel tunnel device.
///
/// A receipt may only name one `utunN` device that also fits `InterfaceName`.
/// There is no fallback device: substituting `utun0` would bind rules to the
/// wrong tunnel instead of reporting the receipt unavailable.
fn tunnel_interface(device: &str) -> Option<InterfaceName> {
    if !crate::wireguard::darwin::is_utun_name(device) {
        return None;
    }
    InterfaceName::new(device).ok()
}

/// Refuses a policy whose families need forwarding the host does not have.
///
/// The host's forwarding switches are global and shared with everything else
/// on the machine. The product reads them, reports them, and never writes
/// them, so a routed LAN is only ever advertised when an administrator has
/// already enabled forwarding.
fn require_forwarding(policy: &DesiredNetworkPolicy) -> Result<(), FirewallError> {
    require_forwarding_with(policy, host_forwarding_state())
}

/// The pure forwarding prerequisite rule.
///
/// The observed state is a parameter so the rule can be exercised without
/// depending on whatever the host running the test happens to be set to.
fn require_forwarding_with(
    policy: &DesiredNetworkPolicy,
    state: (Option<bool>, Option<bool>),
) -> Result<(), FirewallError> {
    let (ipv4, ipv6) = state;
    if policy.ipv4_forwarding == Ipv4Forwarding::Required && ipv4 != Some(true) {
        return Err(FirewallError::ForwardingDisabled);
    }
    if policy.ipv6_forwarding == Ipv6Forwarding::Required && ipv6 != Some(true) {
        return Err(FirewallError::ForwardingDisabled);
    }
    Ok(())
}

/// Proves that one approved destination is reached by a specific route
/// through the declared egress interface.
fn require_destination_route(
    routes: &[wg_basic_darwin_sys::RouteInfo],
    destination: &crate::domain::NetworkPrefix,
    egress: &InterfaceName,
) -> Result<(), RoutedLanVerdict> {
    let address = destination.network().addr();
    let mut covering: Vec<&wg_basic_darwin_sys::RouteInfo> = routes
        .iter()
        .filter(|route| route.destination.contains(&address))
        .collect();
    if covering.is_empty() {
        return Err(RoutedLanVerdict::UnsupportedTopology);
    }
    covering.sort_by_key(|route| route.destination.prefix_len());
    let longest_prefix = covering[covering.len() - 1].destination.prefix_len();
    let longest = covering
        .iter()
        .filter(|route| route.destination.prefix_len() == longest_prefix)
        .collect::<Vec<_>>();
    let best = longest[0];
    if best.destination.prefix_len() == 0 {
        // Only the default route reaches this destination. A routed LAN must
        // never depend on the default route: taking it over would seize the
        // host's global routing.
        return Err(RoutedLanVerdict::UnsupportedTopology);
    }
    if longest
        .iter()
        .any(|route| route.interface_name != best.interface_name)
    {
        // Two routes of the same specificity disagree about where the traffic
        // goes. The product refuses to pick one.
        return Err(RoutedLanVerdict::RouteConflict);
    }
    if best.interface_name != egress.as_str() {
        // The destination is reachable, but not through the declared egress
        // interface. That is a foreign route covering an approved prefix.
        return Err(RoutedLanVerdict::RouteConflict);
    }
    Ok(())
}

/// Maps a PF observation failure onto a routed-LAN verdict.
fn verdict_for_observation(error: pfctl::ObservationError) -> RoutedLanVerdict {
    match error {
        pfctl::ObservationError::AnchorAbsent => RoutedLanVerdict::FilterMissing,
        // A host that refuses the read cannot prove the filter, so it is
        // reported as an absent filter rather than as a pass.
        pfctl::ObservationError::Unavailable
        | pfctl::ObservationError::OutputTooLarge
        | pfctl::ObservationError::TimedOut => RoutedLanVerdict::FilterMissing,
    }
}

/// Maps a PF observation failure onto the firewall's error vocabulary.
fn map_observation_error(error: pfctl::ObservationError) -> FirewallError {
    match error {
        pfctl::ObservationError::Unavailable => FirewallError::PermissionDenied,
        pfctl::ObservationError::OutputTooLarge => FirewallError::ResourceLimitExceeded,
        pfctl::ObservationError::TimedOut => FirewallError::BackendFailure,
        pfctl::ObservationError::AnchorAbsent => FirewallError::FilterMissing,
    }
}

/// Maps a PF apply failure onto the firewall's error vocabulary.
///
/// Every failure keeps its own category. A refusal by the host's packet
/// filter, a file the product could not write, and an anchor name the
/// product may not use are different facts and call for different operator
/// actions.
fn map_apply_error(error: pfctl::ApplyError) -> FirewallError {
    match error {
        pfctl::ApplyError::Unavailable => FirewallError::PermissionDenied,
        pfctl::ApplyError::OutputTooLarge => FirewallError::ResourceLimitExceeded,
        pfctl::ApplyError::TimedOut => FirewallError::BackendFailure,
        pfctl::ApplyError::Refused(_) => FirewallError::BackendFailure,
        pfctl::ApplyError::WriteFailed => FirewallError::BackendFailure,
        pfctl::ApplyError::DigestMismatch => FirewallError::BackendFailure,
        pfctl::ApplyError::InvalidAnchor => FirewallError::AnchorConflict,
        pfctl::ApplyError::AnchorConflict => FirewallError::AnchorConflict,
    }
}

/// Maps a post-mutation firewall failure onto the receipt's safe vocabulary.
///
/// Every Darwin-specific refusal keeps its exact category so the receipt names
/// the check that actually failed.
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
        FirewallError::ForwardingDisabled => FirewallFailure::ForwardingDisabled,
        FirewallError::FilterMissing => FirewallFailure::FilterMissing,
        FirewallError::FilterDrift => FirewallFailure::FilterDrift,
        FirewallError::MissingReturnRoute => FirewallFailure::MissingReturnRoute,
        FirewallError::RouteConflict => FirewallFailure::RouteConflict,
        FirewallError::UnsupportedTopology => FirewallFailure::UnsupportedTopology,
        FirewallError::GatewayAttachmentMissing => FirewallFailure::GatewayAttachmentMissing,
        FirewallError::NatDrift => FirewallFailure::NatDrift,
    }
}

impl GatewayVerdict {
    /// The refusal this verdict produces when the apply refuses it.
    pub(crate) fn error(self) -> Option<FirewallError> {
        match self {
            GatewayVerdict::Ready => None,
            GatewayVerdict::ForwardingDisabled => Some(FirewallError::ForwardingDisabled),
            GatewayVerdict::AttachmentMissing => Some(FirewallError::GatewayAttachmentMissing),
            GatewayVerdict::FilterDrift => Some(FirewallError::FilterDrift),
            GatewayVerdict::NatDrift => Some(FirewallError::NatDrift),
            GatewayVerdict::AnchorConflict => Some(FirewallError::AnchorConflict),
            GatewayVerdict::TunnelUnavailable => Some(FirewallError::BackendFailure),
            GatewayVerdict::ApplyRefused => Some(FirewallError::BackendFailure),
        }
    }
}

impl RoutedLanVerdict {
    /// The refusal this verdict produces when the apply refuses it.
    pub(crate) fn error(self) -> Option<FirewallError> {
        match self {
            RoutedLanVerdict::Ready => None,
            RoutedLanVerdict::ForwardingDisabled => Some(FirewallError::ForwardingDisabled),
            RoutedLanVerdict::FilterMissing => Some(FirewallError::FilterMissing),
            RoutedLanVerdict::FilterDrift => Some(FirewallError::FilterDrift),
            RoutedLanVerdict::MissingReturnRoute => Some(FirewallError::MissingReturnRoute),
            RoutedLanVerdict::RouteConflict => Some(FirewallError::RouteConflict),
            RoutedLanVerdict::UnsupportedTopology => Some(FirewallError::UnsupportedTopology),
            RoutedLanVerdict::TunnelUnavailable => Some(FirewallError::BackendFailure),
        }
    }
}

/// The host's global forwarding state, read but never changed.
///
/// `None` means the state could not be read, which is reported as unknown
/// rather than as "forwarding is off".
pub fn host_forwarding_state() -> (Option<bool>, Option<bool>) {
    (
        wg_basic_darwin_sys::ipv4_forwarding_enabled(),
        wg_basic_darwin_sys::ipv6_forwarding_enabled(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::NetworkPrefix;

    fn interface() -> InterfaceName {
        InterfaceName::new("wg-test").unwrap()
    }

    fn installation() -> InstallationId {
        "00000000-0000-4000-8000-0000000000a1".parse().unwrap()
    }

    fn host_only_policy() -> DesiredNetworkPolicy {
        DesiredNetworkPolicy {
            mode: NetworkPolicyMode::HostOnly,
            ipv4_forwarding: Ipv4Forwarding::NotRequired,
            ipv6_forwarding: Ipv6Forwarding::NotRequired,
            egress_interface: InterfaceName::new("en0").unwrap(),
            source_prefixes: vec!["10.0.0.0/24".parse::<NetworkPrefix>().unwrap()],
            destination_prefixes: Vec::new(),
            nat: super::super::policy::NatMode::Disabled,
            tunnel_ingress: Vec::new(),
        }
    }

    fn routed_lan_policy() -> DesiredNetworkPolicy {
        DesiredNetworkPolicy {
            mode: NetworkPolicyMode::RoutedLan,
            ipv4_forwarding: Ipv4Forwarding::Required,
            ipv6_forwarding: Ipv6Forwarding::NotRequired,
            egress_interface: InterfaceName::new("en0").unwrap(),
            source_prefixes: vec!["10.0.0.0/24".parse::<NetworkPrefix>().unwrap()],
            destination_prefixes: vec!["192.168.9.0/24".parse::<NetworkPrefix>().unwrap()],
            nat: super::super::policy::NatMode::Disabled,
            tunnel_ingress: Vec::new(),
        }
    }

    #[test]
    fn post_mutation_failure_categories_preserve_darwin_refusals() {
        for (error, expected) in [
            (
                FirewallError::ForwardingDisabled,
                FirewallFailure::ForwardingDisabled,
            ),
            (FirewallError::FilterMissing, FirewallFailure::FilterMissing),
            (FirewallError::FilterDrift, FirewallFailure::FilterDrift),
            (
                FirewallError::MissingReturnRoute,
                FirewallFailure::MissingReturnRoute,
            ),
            (FirewallError::RouteConflict, FirewallFailure::RouteConflict),
            (
                FirewallError::UnsupportedTopology,
                FirewallFailure::UnsupportedTopology,
            ),
            (
                FirewallError::GatewayAttachmentMissing,
                FirewallFailure::GatewayAttachmentMissing,
            ),
            (FirewallError::NatDrift, FirewallFailure::NatDrift),
            (FirewallError::AnchorConflict, FirewallFailure::Conflict),
            (
                FirewallError::PermissionDenied,
                FirewallFailure::PermissionDenied,
            ),
            (FirewallError::Unsupported, FirewallFailure::Unsupported),
            (
                FirewallError::BackendFailure,
                FirewallFailure::BackendFailure,
            ),
            (
                FirewallError::InvalidPolicy,
                FirewallFailure::BackendFailure,
            ),
        ] {
            assert_eq!(failure_from(&error), expected);
        }
    }

    #[test]
    fn a_host_only_policy_needs_no_firewall_action() {
        let service = FirewallService::new();
        let policy = host_only_policy();
        let plan = service
            .plan(installation(), &interface(), Some(&policy))
            .unwrap();
        assert!(plan.actions.is_empty());
        assert!(plan.required_filter_rules.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_firewall_tunnel_device_must_re_prove_its_receipt() {
        use crate::domain::{InterfaceId, OwnerTag};
        use crate::wireguard::{ManagedRuntime, RuntimeRegistry};

        let root = std::env::temp_dir().join(format!(
            "wg-basic-firewall-receipt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("registry root");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .expect("private registry root");
        }
        let registry = Arc::new(RuntimeRegistry::open(&root).expect("open the registry"));
        let owner = OwnerTag::new(InstallationId::new(), InterfaceId::new());
        let managed = interface();
        registry
            .insert(ManagedRuntime {
                installation_id: owner.installation_id(),
                interface_id: owner.interface_id(),
                interface: managed.as_str().to_owned(),
                utun_name: "utun4242".to_owned(),
                helper_pid: 0,
                helper_path: "/nonexistent/wireguard-go".to_owned(),
                helper_sha256: "0".repeat(64),
                uapi_socket: "/nonexistent/utun4242.sock".to_owned(),
                created_unix_ms: 0,
            })
            .expect("record the stale receipt");
        let service = FirewallService {
            registry: Some(registry),
        };
        assert!(
            service.tunnel_device(&managed).is_none(),
            "a receipt whose device and ownership proof are gone must not yield a device"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn gateway_policy() -> DesiredNetworkPolicy {
        DesiredNetworkPolicy {
            mode: NetworkPolicyMode::Gateway,
            ipv4_forwarding: Ipv4Forwarding::Required,
            ipv6_forwarding: Ipv6Forwarding::NotRequired,
            egress_interface: InterfaceName::new("en0").unwrap(),
            source_prefixes: vec!["10.77.0.0/24".parse::<NetworkPrefix>().unwrap()],
            destination_prefixes: Vec::new(),
            nat: super::super::policy::NatMode::Masquerade,
            tunnel_ingress: Vec::new(),
        }
    }

    #[test]
    fn a_gateway_policy_is_reported_rather_than_refused() {
        let service = FirewallService::new();
        let policy = gateway_policy();
        // The gateway mode is no longer refused outright: the plan reports
        // which prerequisite is missing, and the apply is what refuses. The
        // verdict itself depends on the host, so the decision is exercised by
        // `the_gateway_verdict_names_the_missing_prerequisite` below.
        let plan = service
            .plan(installation(), &interface(), Some(&policy))
            .unwrap();
        assert!(plan.gateway.is_some());
        assert!(plan.routed_lan.is_none());
    }

    #[test]
    fn install_gateway_anchor_refuses_a_pf_operator_before_pfctl() {
        // Darwin-gated by this module's `cfg(target_os = "macos")`. The
        // refusal is proven without spawning `pfctl`: a token failure returns
        // InvalidPolicy before the anchor file is written.
        let service = FirewallService::new();
        let mut policy = gateway_policy();
        policy.egress_interface = InterfaceName::new("!en0").unwrap();
        let error = service
            .install_gateway_anchor(installation(), &policy, "utun7")
            .expect_err("a PF-operator egress must be refused");
        assert_eq!(error, FirewallError::InvalidPolicy);
        assert_eq!(
            render_gateway_rules(&policy, "utun7"),
            Err(FirewallError::InvalidPolicy)
        );
        let plan_error = service
            .plan(installation(), &interface(), Some(&policy))
            .expect_err("the plan must also refuse a PF-operator egress");
        assert_eq!(plan_error, FirewallError::InvalidPolicy);
        let apply_error = service
            .apply(installation(), &interface(), Some(&policy))
            .expect_err("the apply must refuse before releasing or spawning pfctl");
        assert_eq!(apply_error, FirewallError::InvalidPolicy);
    }

    #[test]
    fn routed_lan_refuses_pf_operator_and_wildcard_egress_before_release() {
        for bad in ["!en0", "{en0,lo0}", "any", "ANY"] {
            let service = FirewallService::new();
            let mut policy = routed_lan_policy();
            policy.egress_interface = InterfaceName::new(bad).unwrap();
            assert_eq!(
                service
                    .plan(installation(), &interface(), Some(&policy))
                    .unwrap_err(),
                FirewallError::InvalidPolicy,
                "plan must refuse {bad}"
            );
            assert_eq!(
                service
                    .apply(installation(), &interface(), Some(&policy))
                    .unwrap_err(),
                FirewallError::InvalidPolicy,
                "apply must refuse {bad} before releasing the anchor"
            );
            assert_eq!(
                render_routed_rules(&policy, "utun7"),
                Err(FirewallError::InvalidPolicy),
                "renderer must refuse {bad}"
            );
        }
    }

    #[test]
    fn invalid_tunnel_devices_are_refused_without_a_utun0_fallback() {
        let policy = routed_lan_policy();
        let gateway = gateway_policy();
        assert!(tunnel_interface("utun7").is_some());
        assert!(tunnel_interface("not-a-tunnel").is_none());
        assert_eq!(
            render_gateway_rules(&gateway, "not-a-tunnel"),
            Err(FirewallError::InvalidPolicy)
        );
        assert_eq!(
            render_routed_rules(&policy, "not-a-tunnel"),
            Err(FirewallError::InvalidPolicy)
        );

        let service = FirewallService::new();
        assert_eq!(
            service
                .observe_operator_filter(installation(), &policy, "not-a-tunnel")
                .unwrap_err(),
            RoutedLanVerdict::TunnelUnavailable
        );
        assert_eq!(
            service
                .observe_gateway_state(installation(), &gateway, Some("not-a-tunnel"))
                .unwrap_err(),
            FirewallError::InvalidPolicy
        );
    }

    #[test]
    fn a_gateway_plan_reports_whether_nat_attachment_is_required() {
        let service = FirewallService::new();
        let masquerading = service
            .plan(installation(), &interface(), Some(&gateway_policy()))
            .expect("a gateway policy plans");
        assert!(masquerading.gateway_requires_nat);

        let mut forward_only = gateway_policy();
        forward_only.nat = super::super::policy::NatMode::Disabled;
        let forward_only = service
            .plan(installation(), &interface(), Some(&forward_only))
            .expect("a forward-only gateway policy plans");
        assert!(!forward_only.gateway_requires_nat);
    }

    #[test]
    fn the_gateway_verdict_names_the_missing_prerequisite() {
        let anchor = "wg-basic-v1-1c0ffee";
        let expected =
            render_gateway_rules(&gateway_policy(), "utun7").expect("token-safe fixture");
        let attached = pfctl::PfObservation {
            parent_filter: format!("anchor \"com.apple/*\" all\nanchor \"{anchor}\" all\n"),
            parent_nat: format!("nat-anchor \"com.apple/*\" all\nnat-anchor \"{anchor}\" all\n"),
            anchor_filter: None,
            anchor_nat: None,
        };

        // Forwarding comes first: it is the first thing a gateway needs, and
        // an administrator who has not enabled it cannot have attached the
        // parent either.
        assert_eq!(
            gateway_verdict(
                false,
                anchor,
                Some(&attached),
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Absent,
                false,
            ),
            GatewayVerdict::ForwardingDisabled
        );
        // Without a managed tunnel there is no device to bind the rules to.
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                Some(&attached),
                None,
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Absent,
                false,
            ),
            GatewayVerdict::TunnelUnavailable
        );
        // A packet filter that cannot be read cannot be proven.
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                None,
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Absent,
                false,
            ),
            GatewayVerdict::ApplyRefused
        );
        // An unreadable anchor file fails closed rather than allowing a
        // foreign file to be treated as absent.
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                Some(&attached),
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Unreadable,
                false,
            ),
            GatewayVerdict::ApplyRefused
        );

        // A parent that invokes the anchor in only one rule class is not
        // enough: the NAT table is a different table.
        let filter_only = pfctl::PfObservation {
            parent_filter: attached.parent_filter.clone(),
            parent_nat: "nat-anchor \"com.apple/*\" all\n".to_owned(),
            anchor_filter: None,
            anchor_nat: None,
        };
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                Some(&filter_only),
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Absent,
                false,
            ),
            GatewayVerdict::AttachmentMissing
        );

        // An anchor with nothing in it is an anchor the product has yet to
        // install into, not drift.
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                Some(&attached),
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Absent,
                false,
            ),
            GatewayVerdict::Ready
        );
        let empty_state = gateway_state(
            true,
            anchor,
            Some(&attached),
            Some(&expected),
            pf::RequiredAttachments::FILTER_AND_NAT,
            pf::AnchorFileState::Absent,
            false,
        );
        assert_eq!(empty_state.verdict, GatewayVerdict::Ready);
        assert!(empty_state.install_needed);

        // Loaded rules without a marker file are foreign, not product drift:
        // overwriting them would replace somebody else's anchor.
        let filter_drifted = pfctl::PfObservation {
            parent_filter: attached.parent_filter.clone(),
            parent_nat: attached.parent_nat.clone(),
            anchor_filter: Some(
                "pass in on utun7 inet from 10.88.0.0/24 to any flags S/SA keep state\n".to_owned(),
            ),
            anchor_nat: None,
        };
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                Some(&filter_drifted),
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Absent,
                false,
            ),
            GatewayVerdict::AnchorConflict
        );
        let nat_drifted = pfctl::PfObservation {
            parent_filter: attached.parent_filter.clone(),
            parent_nat: attached.parent_nat.clone(),
            anchor_filter: None,
            anchor_nat: Some(
                "nat on en0 inet from 10.88.0.0/24 to any -> (en0) round-robin\n".to_owned(),
            ),
        };
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                Some(&nat_drifted),
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Absent,
                false,
            ),
            GatewayVerdict::AnchorConflict
        );
        // A markerless existing file is foreign even when its loaded rules
        // already match the rendered policy.
        let exact_filter = expected.filter.join("\n");
        let exact_nat = expected.nat.join("\n");
        let exact = pfctl::PfObservation {
            parent_filter: attached.parent_filter.clone(),
            parent_nat: attached.parent_nat.clone(),
            anchor_filter: Some(exact_filter),
            anchor_nat: Some(exact_nat),
        };
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                Some(&exact),
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Foreign,
                true,
            ),
            GatewayVerdict::AnchorConflict
        );
        assert_eq!(
            GatewayVerdict::AnchorConflict.error(),
            Some(FirewallError::AnchorConflict)
        );
    }

    #[test]
    fn a_forward_only_gateway_does_not_require_parent_nat_attachment() {
        let anchor = "wg-basic-v1-1c0ffee";
        let mut policy = gateway_policy();
        policy.nat = super::super::policy::NatMode::Disabled;
        let expected = render_gateway_rules(&policy, "utun7").expect("token-safe fixture");
        let filter_only = pfctl::PfObservation {
            parent_filter: format!("anchor \"com.apple/*\" all\nanchor \"{anchor}\" all\n"),
            parent_nat: "nat-anchor \"com.apple/*\" all\n".to_owned(),
            anchor_filter: None,
            anchor_nat: None,
        };
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                Some(&filter_only),
                Some(&expected),
                pf::RequiredAttachments::FILTER_ONLY,
                pf::AnchorFileState::Absent,
                false,
            ),
            GatewayVerdict::Ready
        );
        let stale_nat = pfctl::PfObservation {
            parent_filter: filter_only.parent_filter.clone(),
            parent_nat: filter_only.parent_nat.clone(),
            anchor_filter: None,
            anchor_nat: Some(
                "nat on en0 inet from 10.88.0.0/24 to any -> (en0) round-robin\n".to_owned(),
            ),
        };
        assert_eq!(
            gateway_verdict(
                true,
                anchor,
                Some(&stale_nat),
                Some(&expected),
                pf::RequiredAttachments::FILTER_ONLY,
                pf::AnchorFileState::Absent,
                false,
            ),
            GatewayVerdict::AnchorConflict
        );
        // The same stale NAT rules behind the product's ownership marker are
        // replaceable product state.
        let owned = gateway_state(
            true,
            anchor,
            Some(&stale_nat),
            Some(&expected),
            pf::RequiredAttachments::FILTER_ONLY,
            pf::AnchorFileState::Owned,
            false,
        );
        assert_eq!(owned.verdict, GatewayVerdict::Ready);
        assert!(owned.install_needed);
    }

    #[test]
    fn an_owned_stale_anchor_is_ready_for_replacement() {
        let anchor = pf::anchor_name(installation());
        let expected =
            render_gateway_rules(&gateway_policy(), "utun7").expect("token-safe fixture");
        let attached = pfctl::PfObservation {
            parent_filter: format!("anchor \"com.apple/*\" all\nanchor \"{anchor}\" all\n"),
            parent_nat: format!("nat-anchor \"com.apple/*\" all\nnat-anchor \"{anchor}\" all\n"),
            anchor_filter: Some(
                "pass in on utun7 inet from 10.99.0.0/24 to any flags S/SA keep state\n".to_owned(),
            ),
            anchor_nat: Some(
                "nat on en0 inet from 10.99.0.0/24 to any -> (en0) round-robin\n".to_owned(),
            ),
        };
        // A markerless file holding foreign rules is an ownership conflict.
        assert_eq!(
            gateway_verdict(
                true,
                &anchor,
                Some(&attached),
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Foreign,
                false,
            ),
            GatewayVerdict::AnchorConflict
        );
        // The same content behind the product's ownership marker is stale
        // product state that apply is allowed to replace.
        let owned_content = pf::anchor_file_content(installation(), &expected);
        assert!(pf::owns_anchor_file(&owned_content, installation()));
        let stale = gateway_state(
            true,
            &anchor,
            Some(&attached),
            Some(&expected),
            pf::RequiredAttachments::FILTER_AND_NAT,
            pf::AnchorFileState::Owned,
            false,
        );
        assert_eq!(stale.verdict, GatewayVerdict::Ready);
        assert!(stale.install_needed);
        // Exact file bytes and both loaded rule classes are converged: a
        // repeated apply performs no write at all.
        let exact = pfctl::PfObservation {
            parent_filter: attached.parent_filter.clone(),
            parent_nat: attached.parent_nat.clone(),
            anchor_filter: Some(expected.filter.join("\n")),
            anchor_nat: Some(expected.nat.join("\n")),
        };
        let converged = gateway_state(
            true,
            &anchor,
            Some(&exact),
            Some(&expected),
            pf::RequiredAttachments::FILTER_AND_NAT,
            pf::AnchorFileState::Owned,
            true,
        );
        assert_eq!(converged.verdict, GatewayVerdict::Ready);
        assert!(!converged.install_needed);
        // Exact loaded rules do not excuse a file whose bytes differ.
        let stale_file = gateway_state(
            true,
            &anchor,
            Some(&exact),
            Some(&expected),
            pf::RequiredAttachments::FILTER_AND_NAT,
            pf::AnchorFileState::Owned,
            false,
        );
        assert_eq!(stale_file.verdict, GatewayVerdict::Ready);
        assert!(stale_file.install_needed);
        // Ownership does not waive the administrator's parent attachment.
        let unattached = pfctl::PfObservation {
            parent_filter: "anchor \"com.apple/*\" all\n".to_owned(),
            parent_nat: "nat-anchor \"com.apple/*\" all\n".to_owned(),
            anchor_filter: attached.anchor_filter.clone(),
            anchor_nat: attached.anchor_nat.clone(),
        };
        assert_eq!(
            gateway_verdict(
                true,
                &anchor,
                Some(&unattached),
                Some(&expected),
                pf::RequiredAttachments::FILTER_AND_NAT,
                pf::AnchorFileState::Owned,
                true,
            ),
            GatewayVerdict::AttachmentMissing
        );
    }

    #[test]
    fn a_routed_lan_policy_is_refused_when_forwarding_is_off() {
        let policy = routed_lan_policy();
        assert_eq!(
            require_forwarding_with(&policy, (Some(false), Some(true))),
            Err(FirewallError::ForwardingDisabled)
        );
        assert_eq!(
            require_forwarding_with(&policy, (Some(true), Some(false))),
            Ok(())
        );
        // An unreadable host state is not "forwarding is off", but it is also
        // not a proven prerequisite, so it is refused the same way.
        assert_eq!(
            require_forwarding_with(&policy, (None, Some(true))),
            Err(FirewallError::ForwardingDisabled)
        );
    }

    #[test]
    fn a_routed_lan_policy_needs_ipv6_forwarding_for_ipv6_destinations() {
        let mut policy = routed_lan_policy();
        policy.ipv6_forwarding = Ipv6Forwarding::Required;
        policy.destination_prefixes = vec![
            "192.168.9.0/24".parse::<NetworkPrefix>().unwrap(),
            "2001:db8:9::/64".parse::<NetworkPrefix>().unwrap(),
        ];
        assert_eq!(
            require_forwarding_with(&policy, (Some(true), Some(false))),
            Err(FirewallError::ForwardingDisabled)
        );
        assert_eq!(
            require_forwarding_with(&policy, (Some(true), Some(true))),
            Ok(())
        );
    }

    #[test]
    fn applying_a_host_only_policy_reports_no_change() {
        let service = FirewallService::new();
        let receipt = service.apply(installation(), &interface(), None).unwrap();
        assert_eq!(receipt.status, ApplyStatus::NoChange);
        assert!(!receipt.table_changed);
        assert!(!receipt.forwarding_changed);
    }
}
