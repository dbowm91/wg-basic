//! The startup sequence, the apply/retry loop, and the health snapshot.
//!
//! This is the only management module that touches the state store or the
//! authorized netd socket. Everything it needs from the rest of the role arrives
//! as a value: an intent built from durable state, a retry decision from
//! [`super::error`], and a coalescing decision from [`super::coordinator`].

use super::{
    coordinator::ReconcileCoordinator,
    error::{classify_io, ManagementError, ProjectionFailure},
    health::{convergence_state, netd_reachability, BackendProbe, ManagementHealth},
};
use crate::{
    aggregate::{AggregateStatus, InstallationNetworkIntent},
    domain::{DesiredGeneration, DesiredState, InstallationId, OwnerTag, PrincipalId},
    product::{DegradedCategory, ProductMutationReceipt},
    protocol::{InstallationNetworkApplyBody, RequestOperation, ResponseBody},
    state::{
        project, AttemptDisposition, ClientVisibility, CommittedProductState, ProductAudit,
        ProductState, ResolvedNetworkIntent, StateError, StateStore,
    },
};
use std::{
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileOutcome {
    /// The generation that was applied. It may be stale relative to the store.
    pub applied_generation: DesiredGeneration,
    /// Whether the store still holds this generation.
    pub still_current: bool,
    pub converged: bool,
    pub disposition: AttemptDisposition,
}

/// How many times a transient failure is retried, and how long to wait.
const MAX_TRANSIENT_RETRIES: u32 = 3;
const TRANSIENT_BACKOFF: Duration = Duration::from_millis(250);

/// The unprivileged management runtime.
pub struct ManagementRuntime {
    store: StateStore,
    socket: PathBuf,
    coordinator: std::sync::Mutex<ReconcileCoordinator>,
}

impl std::fmt::Debug for ManagementRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagementRuntime")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl ManagementRuntime {
    /// Opens the hardened store and prepares the runtime.
    ///
    /// This validates the state path and runs migrations; it does not touch the
    /// kernel.
    pub fn open(state_path: &Path, socket: impl AsRef<Path>) -> Result<Self, ManagementError> {
        let store = open_store(state_path)?;
        Ok(Self {
            store,
            socket: socket.as_ref().to_path_buf(),
            coordinator: std::sync::Mutex::new(ReconcileCoordinator::default()),
        })
    }

    /// The store this runtime owns.
    ///
    /// Deliberately `pub(super)`: reachable from exactly one place, the worker
    /// thread in [`super::worker`]. That is the ADR-003 boundary enforced by the
    /// compiler rather than by a review comment — no other module in the crate
    /// can reach SQLite through this accessor, and the HTTP boundary cannot
    /// reach it at all.
    pub(super) fn store(&self) -> &StateStore {
        &self.store
    }

    /// Projects the current durable state into the intent netd expects.
    pub fn current_intent(&self) -> Result<Option<InstallationNetworkIntent>, ManagementError> {
        let metadata = self.store.installation_metadata()?;
        let persisted = self.store.load()?;
        // A disabled managed client's peer must be absent from the intent the
        // kernel is asked to hold, so the product snapshot is read here rather
        // than projected from desired state alone.
        let product = self.store.load_product()?;
        project_diagnostic_intent(
            metadata.installation_id,
            persisted.generation,
            &persisted.state,
            &product.state,
        )
    }

    /// Loads, projects, and applies the current desired generation once.
    ///
    /// Used by startup and by reconcile-on-write. Returns `None` when the
    /// installation manages no interface, which is a normal empty installation
    /// rather than a failure.
    pub fn reconcile_current(&self) -> Result<Option<ReconcileOutcome>, ManagementError> {
        let intents = self.all_intents()?;
        if intents.is_empty() {
            return Ok(None);
        }
        let mut last = None;
        for intent in intents {
            let generation = intent.generation;
            crate::operational::emit(
                "reconcile.started",
                crate::operational::Severity::Info,
                "serve",
                "reconcile",
                "started",
                Some(("interface", intent.desired_interface.interface.as_str())),
                Some(generation.to_storage() as u64),
                Some("aggregate_apply"),
            );
            match self.apply_intent(&intent) {
                Ok(outcome) => {
                    crate::operational::emit(
                        if outcome.converged {
                            "reconcile.completed"
                        } else {
                            "reconcile.degraded"
                        },
                        if outcome.converged {
                            crate::operational::Severity::Info
                        } else {
                            crate::operational::Severity::Warn
                        },
                        "serve",
                        "reconcile",
                        if outcome.converged {
                            "converged"
                        } else {
                            "not_converged"
                        },
                        Some(("interface", intent.desired_interface.interface.as_str())),
                        Some(outcome.applied_generation.to_storage() as u64),
                        Some("aggregate_apply"),
                    );
                    last = Some(outcome);
                }
                Err(error) => {
                    crate::operational::emit(
                        "reconcile.degraded",
                        crate::operational::Severity::Warn,
                        "serve",
                        "reconcile",
                        "attempt_failed",
                        Some(("interface", intent.desired_interface.interface.as_str())),
                        Some(generation.to_storage() as u64),
                        Some("aggregate_apply"),
                    );
                    return Err(error);
                }
            }
        }
        Ok(last)
    }

    fn all_intents(&self) -> Result<Vec<InstallationNetworkIntent>, ManagementError> {
        let metadata = self.store.installation_metadata()?;
        let persisted = self.store.load()?;
        let product = self.store.load_product()?;
        project_all_intents(
            metadata.installation_id,
            persisted.generation,
            &persisted.state,
            &product.state,
        )
    }

    /// Applies one already-committed product mutation and reports the two
    /// outcomes separately.
    ///
    /// This exists because `apply_intent` cannot answer the question a product
    /// mutation has to answer. A commit either succeeded or it did not, and a
    /// reconcile either enforced it or it did not -- but a *committed* mutation
    /// whose reconcile failed is not a failure of the mutation, and returning it
    /// as one would tell an operator their client was not created when it very
    /// much was.
    ///
    /// So the two facts are kept apart. The generation is durable and is
    /// returned whatever happened; `enforcement` says only whether the kernel
    /// has caught up. A `Degraded` receipt is not a pending request: the
    /// reconciler will converge it on a later pass, and the operator's change is
    /// already recorded.
    pub fn reconcile_after_commit(
        &self,
        generation: DesiredGeneration,
    ) -> Result<ProductMutationReceipt, ManagementError> {
        match self.reconcile_current() {
            Ok(outcome) => Ok(receipt_for(generation, outcome)),
            // A backend that is unreachable, refusing, or rejecting produces a
            // degraded receipt rather than an error. That is the whole reason
            // this method exists: reporting "the backend is down" to a caller
            // that has *already committed* would tell the operator their change
            // did not happen when it did. Only a failure to even attempt the
            // reconcile -- a state or projection problem -- is still an error,
            // and it is an error about the reconcile, not about the commit.
            Err(error) if is_backend_outcome(&error) => Ok(ProductMutationReceipt::degraded(
                generation,
                degraded_category(&error),
            )),
            Err(error) => Err(error),
        }
    }

    /// Commits a product mutation and reconciles it, returning one receipt.
    ///
    /// `mutate` runs inside the store's transaction, so an error it returns is a
    /// pre-commit refusal and nothing is reconciled. Once it returns `Ok`, the
    /// commit is durable and `reconcile_after_commit` can only ever add an
    /// enforcement fact to it.
    pub fn commit_product_and_reconcile(
        &self,
        expected_generation: DesiredGeneration,
        principal_id: Option<PrincipalId>,
        mutate: impl FnOnce(
            &DesiredState,
            &mut ProductState,
        ) -> Result<(DesiredState, ProductAudit), StateError>,
    ) -> Result<(ProductMutationReceipt, CommittedProductState), ManagementError> {
        let committed = self
            .store
            .mutate_product(expected_generation, principal_id, mutate)?;
        let receipt = self.reconcile_after_commit(committed.generation)?;
        Ok((receipt, committed))
    }

    /// Applies one generation with bounded retry on transient failures.
    pub fn apply_intent(
        &self,
        intent: &InstallationNetworkIntent,
    ) -> Result<ReconcileOutcome, ManagementError> {
        let generation = intent.generation;

        self.store.record_attempt_start(generation)?;

        let mut attempt = 0u32;
        loop {
            match self.submit(intent) {
                Ok(body) => {
                    let disposition = disposition_for(&body);
                    self.store.record_attempt_result(generation, &disposition)?;
                    // A late receipt for an older generation must never mark a
                    // newer desired state converged.
                    let still_current = self.store.record_converged_if_current(generation)?;
                    let converged = disposition == AttemptDisposition::Converged;
                    if !converged
                        && still_current
                        && disposition == AttemptDisposition::PartialFailure
                    {
                        // A partial apply is expected to converge on a fresh retry.
                        attempt += 1;
                        if attempt < MAX_TRANSIENT_RETRIES {
                            thread::sleep(TRANSIENT_BACKOFF);
                            continue;
                        }
                    }
                    return Ok(ReconcileOutcome {
                        applied_generation: generation,
                        still_current,
                        converged,
                        disposition,
                    });
                }
                Err(ManagementError::BackendUnavailable) => {
                    self.store.record_attempt_result(
                        generation,
                        &AttemptDisposition::BackendUnavailable,
                    )?;
                    attempt += 1;
                    if attempt >= MAX_TRANSIENT_RETRIES {
                        return Err(ManagementError::BackendUnavailable);
                    }
                    thread::sleep(TRANSIENT_BACKOFF);
                }
                Err(ManagementError::PartialFailure) => {
                    // netd reported that one layer changed and another failed.
                    // Re-observing on a fresh attempt is expected to converge.
                    self.store
                        .record_attempt_result(generation, &AttemptDisposition::PartialFailure)?;
                    attempt += 1;
                    if attempt >= MAX_TRANSIENT_RETRIES {
                        return Err(ManagementError::PartialFailure);
                    }
                    thread::sleep(TRANSIENT_BACKOFF);
                }
                Err(ManagementError::Conflict) => {
                    // Ownership and state conflicts need an operator or a state
                    // change; retrying cannot help and desired state is preserved.
                    self.store
                        .record_attempt_result(generation, &AttemptDisposition::StateConflict)?;
                    return Err(ManagementError::Conflict);
                }
                Err(ManagementError::Unauthorized) => {
                    self.store
                        .record_attempt_result(generation, &AttemptDisposition::Unauthorized)?;
                    return Err(ManagementError::Unauthorized);
                }
                Err(ManagementError::Rejected | ManagementError::UnexpectedResponse) => {
                    // Unsupported backend, invalid input, a kernel rejection, or
                    // a malformed reply. None of these improve by resubmitting.
                    self.store
                        .record_attempt_result(generation, &AttemptDisposition::Rejected)?;
                    return Err(ManagementError::Rejected);
                }
                Err(other) => return Err(other),
            }
        }
    }

    fn submit(
        &self,
        intent: &InstallationNetworkIntent,
    ) -> Result<InstallationNetworkApplyBody, ManagementError> {
        let response = crate::protocol::request(
            &self.socket,
            RequestOperation::ApplyInstallationNetworkIntent {
                intent: intent.clone(),
            },
            request_id(generation_of(intent)),
        )
        .map_err(classify_io)?;

        match response {
            ResponseBody::InstallationNetworkApplied(body) => Ok(body),
            _ => Err(ManagementError::UnexpectedResponse),
        }
    }

    /// Commits a desired-state mutation and immediately reconciles it.
    ///
    /// Returns the commit result and the reconciliation outcome separately: a
    /// committed database transaction does not mean the kernel converged.
    pub fn commit_and_reconcile(
        &self,
        expected: DesiredGeneration,
        update: impl FnOnce(&DesiredState) -> Result<DesiredState, StateError>,
    ) -> Result<(DesiredGeneration, Option<ReconcileOutcome>), ManagementError> {
        let committed = self.store.mutate(expected, update)?;
        let mut coordinator = self
            .coordinator
            .lock()
            .map_err(|_| ManagementError::Conflict)?;
        coordinator.enqueue(committed.generation);
        drop(coordinator);

        let outcome = self.reconcile_current()?;
        Ok((committed.generation, outcome))
    }

    /// Projects current health without contacting netd.
    pub fn health(&self) -> ManagementHealth {
        let metadata = self.store.installation_metadata().ok();
        let convergence = self.store.convergence().unwrap_or_default();
        let (state, category) = convergence_state(&convergence, metadata.as_ref());
        ManagementHealth {
            database_healthy: metadata.is_some(),
            netd_reachable: netd_reachability(&convergence, metadata.as_ref()),
            installation_id: metadata.map(|m| m.installation_id),
            current_desired_generation: metadata.map(|m| m.desired_generation),
            last_converged_generation: convergence.last_converged_generation,
            convergence: state,
            last_failure_category: category,
        }
    }

    /// Asks the authorized netd whether it is answering *right now*.
    ///
    /// [`ManagementRuntime::health`] deliberately contacts nothing: it reports
    /// what is recorded, which is cheap and safe to serve to an unauthenticated
    /// `/healthz`. That is the right answer for a liveness probe and the wrong
    /// answer for an operator, because a fresh installation with nothing applied
    /// records no evidence at all and is indistinguishable from an installation
    /// whose backend is down. Both report `netd_reachable: false`.
    ///
    /// This is the live half: one `Ping` over the authorized socket, carrying no
    /// request that could mutate anything. It costs a socket round trip, which is
    /// exactly why only the authenticated route calls it — an unauthenticated
    /// caller must not be able to make this process dial the backend.
    ///
    /// Never fails as an error: the *answer* is "not answering", which is the
    /// information an operator asked for. A panic would be the one thing a health
    /// check must never do.
    pub fn probe_backend(&self) -> BackendProbe {
        // A request id that cannot collide with a reconcile's: those are
        // generation numbers, and a probe is not one of them.
        const PROBE_REQUEST_ID: u64 = u64::MAX;
        let answer =
            crate::protocol::request(&self.socket, RequestOperation::Ping, PROBE_REQUEST_ID);
        match answer {
            Ok(ResponseBody::Pong { service, .. }) => BackendProbe {
                answered: true,
                service: Some(service),
            },
            // Something answered, but not with a pong. The backend is *up* and
            // behaving unexpectedly, which is a different fault from being down
            // and an operator needs to be able to tell them apart.
            Ok(_) => BackendProbe {
                answered: false,
                service: None,
            },
            Err(_) => BackendProbe {
                answered: false,
                service: None,
            },
        }
    }

    /// Makes one fresh, read-only WireGuard device observation for the worker.
    /// HTTP never sees the protocol response or talks to netd directly.
    ///
    /// Without a Darwin netd backend, this returns `BackendUnavailable` via
    /// `classify_io`.
    pub fn observe_wireguard_device(
        &self,
        interface: crate::domain::InterfaceName,
    ) -> Result<crate::wireguard::ObservedWireGuardDevice, ManagementError> {
        let response = crate::protocol::request(
            &self.socket,
            RequestOperation::ObserveWireGuardDevice { interface },
            u64::MAX - 1,
        )
        .map_err(classify_io)?;
        match response {
            ResponseBody::WireGuardDevice(device) => Ok(device),
            _ => Err(ManagementError::UnexpectedResponse),
        }
    }

    /// Reads the current network prerequisites through the existing plan opcode.
    ///
    /// This never applies. A store that cannot be read is an error. A netd
    /// that cannot be reached, or that refuses the plan, is still a reply:
    /// the caller renders that as an observation rather than a failure.
    pub fn network_prerequisites(&self) -> Result<NetworkPrerequisites, ManagementError> {
        let metadata = self.store.installation_metadata()?;
        let loaded = self.store.load()?;
        let projected = project(
            &loaded.state,
            metadata.installation_id,
            &ClientVisibility::all_enabled(),
        )
        .ok();
        let interface = projected
            .as_ref()
            .and_then(|intent| intent.interface_names.first().cloned())
            .or_else(|| crate::domain::InterfaceName::new("wg0").ok())
            .expect("wg0 is a valid interface name");
        let policy = projected.and_then(|intent| intent.network_policy);
        let response = crate::protocol::request(
            &self.socket,
            RequestOperation::PlanNetworkPolicy {
                installation_id: metadata.installation_id,
                wireguard_interface: interface,
                policy,
            },
            u64::MAX - 2,
        );
        Ok(assemble_network_prerequisites(
            metadata.installation_id,
            response,
        ))
    }
}

/// How many filter rules a prerequisite reply will carry.
///
/// A routed LAN names at most sixteen destinations. The cap is several times
/// that, so a normal policy is complete and a runaway render cannot fill the
/// response.
const MAX_PREREQUISITE_FILTER_RULES: usize = 128;

/// What the host reported for one forwarding family.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardingObservation {
    Enabled,
    Disabled,
    NotObserved,
}

/// Why a plan could not be read. Absent when the plan itself was returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrerequisiteRefusal {
    Conflict,
    Unsupported,
}

/// The three administrator lines a macOS parent ruleset has to contain.
///
/// Linux replies omit this. The lines are the product's rendered text. The
/// product does not write them.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct OperatorAttachmentView {
    pub nat_anchor: String,
    pub filter_anchor: String,
    pub load_anchor: String,
    /// The order the two sections and the load line require.
    pub sections: [&'static str; 3],
    pub anchor_file: String,
}

/// The authenticated prerequisite snapshot.
///
/// `host_platform` is the platform this binary was built for. Forwarding
/// values come from the plan, and `not_observed` means the read did not
/// happen. A missing netd does not become a fabricated ready verdict.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct NetworkPrerequisites {
    pub host_platform: &'static str,
    pub ipv4_forwarding: ForwardingObservation,
    pub ipv6_forwarding: ForwardingObservation,
    pub attachment: Option<OperatorAttachmentView>,
    pub gateway: Option<crate::firewall::GatewayVerdict>,
    pub routed_lan: Option<crate::firewall::RoutedLanVerdict>,
    pub required_filter_rules: Vec<String>,
    pub refusal: Option<PrerequisiteRefusal>,
}

fn host_platform() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unknown"
    }
}

fn forwarding_observation(value: Option<bool>) -> ForwardingObservation {
    match value {
        Some(true) => ForwardingObservation::Enabled,
        Some(false) => ForwardingObservation::Disabled,
        None => ForwardingObservation::NotObserved,
    }
}

fn operator_attachment_view(installation_id: InstallationId) -> Option<OperatorAttachmentView> {
    #[cfg(target_os = "macos")]
    {
        let anchor = crate::firewall::anchor_name(installation_id);
        let anchor_file = crate::firewall::anchor_file_path(&anchor);
        let lines =
            crate::firewall::operator_attachment(&anchor, &anchor_file.display().to_string());
        Some(OperatorAttachmentView {
            nat_anchor: lines.nat_anchor,
            filter_anchor: lines.filter_anchor,
            load_anchor: lines.load_anchor,
            sections: ["translation", "filtering", "load"],
            anchor_file: anchor_file.display().to_string(),
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = installation_id;
        None
    }
}

/// Turns one plan round-trip into the operator snapshot.
///
/// A conflict or an unsupported backend is named. Every other failure,
/// including a missing netd, leaves forwarding unobserved and names no
/// verdict.
pub fn assemble_network_prerequisites(
    installation_id: InstallationId,
    response: Result<ResponseBody, std::io::Error>,
) -> NetworkPrerequisites {
    let attachment = operator_attachment_view(installation_id);
    let blank = NetworkPrerequisites {
        host_platform: host_platform(),
        ipv4_forwarding: ForwardingObservation::NotObserved,
        ipv6_forwarding: ForwardingObservation::NotObserved,
        attachment,
        gateway: None,
        routed_lan: None,
        required_filter_rules: Vec::new(),
        refusal: None,
    };
    let summary = match response {
        Ok(ResponseBody::NetworkPolicyPlan(summary)) => summary,
        Ok(_) => {
            return NetworkPrerequisites {
                refusal: Some(PrerequisiteRefusal::Unsupported),
                ..blank
            };
        }
        Err(error) => {
            let classified = classify_io(error);
            let refusal = match classified {
                ManagementError::Conflict => Some(PrerequisiteRefusal::Conflict),
                ManagementError::Rejected | ManagementError::Unauthorized => {
                    Some(PrerequisiteRefusal::Unsupported)
                }
                _ => None,
            };
            return NetworkPrerequisites { refusal, ..blank };
        }
    };
    let mut required_filter_rules = summary.required_filter_rules;
    required_filter_rules.truncate(MAX_PREREQUISITE_FILTER_RULES);
    NetworkPrerequisites {
        ipv4_forwarding: forwarding_observation(summary.observed_ipv4_forwarding),
        ipv6_forwarding: forwarding_observation(summary.observed_ipv6_forwarding),
        gateway: summary.gateway,
        routed_lan: summary.routed_lan,
        required_filter_rules,
        ..blank
    }
}

fn request_id(generation: DesiredGeneration) -> u64 {
    generation.to_storage() as u64
}

fn generation_of(intent: &InstallationNetworkIntent) -> DesiredGeneration {
    intent.generation
}

/// Turns a reconcile outcome into the enforcement half of a receipt.
///
/// `None` means the installation projects no intent at all -- an empty
/// installation, where "converged" and "nothing to enforce" are the same fact.
/// A failed reconcile is reported as `Degraded` with the category that actually
/// caused it, so an operator learns whether the backend was unreachable,
/// refused, or rejected without the internal error text ever becoming a
/// user-facing string.
fn receipt_for(
    generation: DesiredGeneration,
    outcome: Option<ReconcileOutcome>,
) -> ProductMutationReceipt {
    let Some(outcome) = outcome else {
        return ProductMutationReceipt::converged(generation);
    };
    if outcome.converged {
        return ProductMutationReceipt::converged(generation);
    }
    let category = match outcome.disposition {
        AttemptDisposition::BackendUnavailable => DegradedCategory::BackendUnreachable,
        AttemptDisposition::Unauthorized => DegradedCategory::BackendRefused,
        AttemptDisposition::Converged
        | AttemptDisposition::PartialFailure
        | AttemptDisposition::VerificationFailed
        | AttemptDisposition::FailedBeforeMutation
        | AttemptDisposition::Superseded
        | AttemptDisposition::StateConflict
        | AttemptDisposition::Rejected => DegradedCategory::BackendRefused,
    };
    ProductMutationReceipt::degraded(generation, category)
}

/// Whether a reconcile failure is the kernel's answer rather than a fault in
/// applying the intent at all.
///
/// A backend that refused, rejected, or went away means the kernel does not
/// currently hold the committed generation. A state or projection failure means
/// the intent could not even be formed, which is a different problem entirely.
fn is_backend_outcome(error: &ManagementError) -> bool {
    matches!(
        error,
        ManagementError::BackendUnavailable
            | ManagementError::PartialFailure
            | ManagementError::Unauthorized
            | ManagementError::Rejected
            | ManagementError::Conflict
            | ManagementError::UnexpectedResponse
    )
}

/// The bounded category an operator sees for a failed enforcement.
fn degraded_category(error: &ManagementError) -> DegradedCategory {
    match error {
        ManagementError::BackendUnavailable => DegradedCategory::BackendUnreachable,
        _ => DegradedCategory::BackendRefused,
    }
}

fn disposition_for(body: &InstallationNetworkApplyBody) -> AttemptDisposition {
    match body.status {
        AggregateStatus::Applied => AttemptDisposition::Converged,
        AggregateStatus::NoChange => AttemptDisposition::Converged,
        AggregateStatus::PartialFailure => AttemptDisposition::PartialFailure,
        AggregateStatus::VerificationFailed => AttemptDisposition::VerificationFailed,
        AggregateStatus::FailedBeforeMutation => AttemptDisposition::FailedBeforeMutation,
    }
}

fn build_intents(
    installation_id: InstallationId,
    generation: DesiredGeneration,
    state: &DesiredState,
    visibility: &ClientVisibility,
) -> Result<Vec<InstallationNetworkIntent>, ManagementError> {
    let resolved: ResolvedNetworkIntent = project(state, installation_id, visibility)
        .map_err(|error| ManagementError::Projection(error.into()))?;

    if resolved.interfaces.is_empty() {
        return Ok(Vec::new());
    }
    if state.interfaces.len() != resolved.interfaces.len() {
        return Err(ManagementError::Projection(
            ProjectionFailure::OwnerTagMismatch,
        ));
    }

    let policy_anchor = state
        .network_policy
        .as_ref()
        .map(|policy| policy.wireguard_interface.clone());

    let mut intents = Vec::with_capacity(resolved.interfaces.len());
    for (desired, interface) in resolved.interfaces.into_iter().zip(state.interfaces.iter()) {
        let owner_tag = OwnerTag::new(installation_id, interface.id);
        if desired.owner_tag != owner_tag {
            return Err(ManagementError::Projection(
                ProjectionFailure::OwnerTagMismatch,
            ));
        }
        let present = desired.lifecycle == crate::domain::LinkLifecycle::Present;
        let network_policy = policy_anchor
            .as_ref()
            .filter(|anchor| **anchor == desired.interface && present)
            .and(resolved.network_policy.clone());
        // Present intents manage firewall only on the gateway anchor. Teardown
        // must still run firewall removal when the policy was cleared in the same
        // generation (policy_anchor is then absent from desired state).
        let manage_firewall = if present {
            network_policy.is_some()
        } else {
            policy_anchor
                .as_ref()
                .is_some_and(|anchor| *anchor == desired.interface)
                || policy_anchor.is_none()
                    && desired.dataplane_protocol == crate::domain::DataplaneProtocol::WireGuard
                    && state.network_policy.is_none()
        };
        intents.push(InstallationNetworkIntent::new(
            installation_id,
            generation,
            interface.id,
            desired,
            network_policy,
            manage_firewall,
        ));
    }
    Ok(intents)
}

/// Projects a coherent read-only state snapshot into the exact typed intent
/// sent to netd. Doctor uses this to request a plan without opening the
/// migrating management store or applying anything.
pub fn project_diagnostic_intent(
    installation_id: InstallationId,
    generation: DesiredGeneration,
    state: &DesiredState,
    product: &ProductState,
) -> Result<Option<InstallationNetworkIntent>, ManagementError> {
    Ok(
        project_all_intents(installation_id, generation, state, product)?
            .into_iter()
            .next(),
    )
}

fn project_all_intents(
    installation_id: InstallationId,
    generation: DesiredGeneration,
    state: &DesiredState,
    product: &ProductState,
) -> Result<Vec<InstallationNetworkIntent>, ManagementError> {
    let visibility = ClientVisibility::from_product(state, product);
    let mut effective = state.clone();
    for interface in &mut effective.interfaces {
        if product
            .network_operational_enabled
            .get(&interface.id)
            .is_some_and(|enabled| !enabled)
        {
            interface.lifecycle = crate::domain::LinkLifecycle::Absent;
            interface.admin_up = None;
            for address in &mut interface.addresses {
                address.presence = crate::domain::ResourcePresence::Absent;
            }
            for route in &mut interface.routes {
                route.presence = crate::domain::ResourcePresence::Absent;
            }
        }
    }
    build_intents(installation_id, generation, &effective, &visibility)
}

/// Opens the store, initializing it when it does not exist yet.
fn open_store(path: &Path) -> Result<StateStore, StateError> {
    match StateStore::open(path) {
        Ok(store) => Ok(store),
        Err(StateError::MissingParent { .. }) => {
            // A first start initializes the store; migrations run inside the
            // canonical initializer either way.
            StateStore::initialize(path)
        }
        Err(StateError::DatabaseAlreadyExists { .. }) => StateStore::open(path),
        Err(other) => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::InterfaceId;

    #[test]
    fn intent_projection_requires_a_usable_installation_state() {
        let empty = DesiredState::default();
        let intent = build_intents(
            InstallationId::new(),
            DesiredGeneration::new(1).unwrap(),
            &empty,
            &ClientVisibility::all_enabled(),
        )
        .unwrap()
        .into_iter()
        .next();
        assert_eq!(intent, None);
    }

    #[test]
    fn a_projected_intent_carries_a_matching_owner_tag_and_generation() {
        let state = crate::domain::validate_desired_state;
        let _ = state;
        let installation = InstallationId::new();
        let interface_id = InterfaceId::new();
        let snapshot = sample_state(interface_id);
        let generation = DesiredGeneration::new(7).unwrap();
        let intent = build_intents(
            installation,
            generation,
            &snapshot,
            &ClientVisibility::all_enabled(),
        )
        .expect("valid snapshot projects")
        .into_iter()
        .next()
        .expect("one interface yields one intent");

        assert_eq!(intent.installation_id, installation);
        assert_eq!(intent.generation, generation);
        assert_eq!(intent.interface_id, interface_id);
        assert_eq!(intent.owner_tag(), intent.desired_interface.owner_tag);
        assert!(intent.validate().is_ok());
        assert!(intent.is_present());
    }

    #[test]
    fn disabling_the_gateway_still_tears_down_firewall_when_policy_is_cleared() {
        let installation = InstallationId::new();
        let interface_id = InterfaceId::new();
        let mut snapshot = sample_state(interface_id);
        snapshot.network_policy = Some(crate::domain::DesiredNetworkPolicy {
            wireguard_interface: "wg0".parse().unwrap(),
            mode: crate::domain::NetworkPolicyMode::Gateway,
            ipv4_forwarding_required: true,
            ipv6_forwarding_required: false,
            egress_interface: "eth0".parse().unwrap(),
            source_prefixes: vec![crate::domain::NetworkPrefix::new(
                "10.8.0.0/24".parse().unwrap(),
            )],
            destination_prefixes: Vec::new(),
            masquerade: true,
            tunnel_ingress: Vec::new(),
        });
        let iface = &mut snapshot.interfaces[0];
        iface.lifecycle = crate::domain::LinkLifecycle::Absent;
        iface.admin_up = None;
        snapshot.network_policy = None;

        let intent = build_intents(
            installation,
            DesiredGeneration::new(2).unwrap(),
            &snapshot,
            &ClientVisibility::all_enabled(),
        )
        .expect("valid snapshot projects")
        .into_iter()
        .next()
        .expect("one interface yields one intent");

        assert!(
            intent.manage_firewall,
            "firewall removal must run before link teardown when policy was dropped with the disable"
        );
        assert!(!intent.is_present());
        assert!(intent.network_policy.is_none());
    }

    fn sample_state(interface_id: InterfaceId) -> DesiredState {
        let peer_id = crate::domain::PeerId::new();
        let address: ipnet::IpNet = "10.8.0.2/32".parse().unwrap();
        DesiredState {
            interfaces: vec![crate::domain::DesiredInterface {
                id: interface_id,
                name: "wg0".parse().unwrap(),
                dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
                amnezia_profile: None,
                ownership: crate::domain::OwnershipDeclaration::Managed,
                lifecycle: crate::domain::LinkLifecycle::Present,
                admin_up: Some(true),
                private_key: crate::domain::PrivateKey::new(
                    "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".into(),
                )
                .unwrap(),
                listen_port: Some(51820),
                manage_all_peers: true,
                tunnel_prefixes: vec![crate::domain::NetworkPrefix::new(
                    "10.8.0.0/24".parse().unwrap(),
                )],
                addresses: vec![crate::domain::DesiredAddress {
                    address: "10.8.0.1/24".parse().unwrap(),
                    presence: crate::domain::ResourcePresence::Present,
                }],
                routes: Vec::new(),
                peers: vec![crate::domain::DesiredPeer {
                    id: peer_id,
                    public_key: crate::domain::PublicKey::new(
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                    )
                    .unwrap(),
                    private_key: None,
                    preshared_key: None,
                    allowed_ips: vec![crate::domain::NetworkPrefix::new(address)],
                    persistent_keepalive_seconds: None,
                    endpoint: None,
                }],
                clients: vec![crate::domain::DesiredClient {
                    id: crate::domain::ClientId::new(),
                    peer_id,
                    assigned_address: address,
                    assigned_ipv6_address: None,
                    route_policy: Default::default(),
                    dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
                }],
            }],
            client_routes: Default::default(),
            network_policy: None,
        }
    }

    fn summary(
        gateway: Option<crate::firewall::GatewayVerdict>,
        routed_lan: Option<crate::firewall::RoutedLanVerdict>,
        ipv4: Option<bool>,
        rules: Vec<String>,
    ) -> crate::firewall::FirewallPlanSummary {
        crate::firewall::FirewallPlanSummary {
            wireguard_interface: crate::domain::InterfaceName::new("wg0").unwrap(),
            actions: Vec::new(),
            warnings: Vec::new(),
            required_filter_rules: rules,
            routed_lan,
            gateway,
            observed_ipv4_forwarding: ipv4,
            observed_ipv6_forwarding: None,
        }
    }

    #[test]
    fn prerequisites_name_verdicts_and_do_not_invent_a_ready_state() {
        let id = InstallationId::new();
        let ready = assemble_network_prerequisites(
            id,
            Ok(crate::protocol::ResponseBody::NetworkPolicyPlan(summary(
                Some(crate::firewall::GatewayVerdict::Ready),
                None,
                Some(true),
                Vec::new(),
            ))),
        );
        match ready.host_platform {
            "linux" | "windows" => assert!(ready.attachment.is_none()),
            "macos" => {
                let attachment = ready.attachment.expect("macos names the parent lines");
                assert_eq!(attachment.sections, ["translation", "filtering", "load"]);
            }
            other => panic!("unexpected platform {other}"),
        }
        assert_eq!(ready.ipv4_forwarding, ForwardingObservation::Enabled);
        assert_eq!(ready.ipv6_forwarding, ForwardingObservation::NotObserved);
        assert_eq!(ready.gateway, Some(crate::firewall::GatewayVerdict::Ready));
        assert!(ready.refusal.is_none());

        let disabled = assemble_network_prerequisites(
            id,
            Ok(crate::protocol::ResponseBody::NetworkPolicyPlan(summary(
                Some(crate::firewall::GatewayVerdict::ForwardingDisabled),
                None,
                Some(false),
                Vec::new(),
            ))),
        );
        assert_eq!(
            disabled.gateway,
            Some(crate::firewall::GatewayVerdict::ForwardingDisabled)
        );
        assert_eq!(disabled.ipv4_forwarding, ForwardingObservation::Disabled);

        let missing = assemble_network_prerequisites(
            id,
            Ok(crate::protocol::ResponseBody::NetworkPolicyPlan(summary(
                Some(crate::firewall::GatewayVerdict::AttachmentMissing),
                Some(crate::firewall::RoutedLanVerdict::Ready),
                None,
                (0..200).map(|index| format!("rule {index}")).collect(),
            ))),
        );
        assert_eq!(
            missing.gateway,
            Some(crate::firewall::GatewayVerdict::AttachmentMissing)
        );
        assert_eq!(
            missing.routed_lan,
            Some(crate::firewall::RoutedLanVerdict::Ready)
        );
        assert_eq!(missing.required_filter_rules.len(), 128);
        assert_eq!(missing.ipv4_forwarding, ForwardingObservation::NotObserved);

        let conflict = assemble_network_prerequisites(
            id,
            Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                crate::protocol::ProtocolError::Conflict,
            )),
        );
        assert_eq!(conflict.refusal, Some(PrerequisiteRefusal::Conflict));
        assert!(conflict.gateway.is_none());
        assert_eq!(conflict.ipv4_forwarding, ForwardingObservation::NotObserved);

        let unsupported = assemble_network_prerequisites(
            id,
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                crate::protocol::ProtocolError::UnsupportedBackend,
            )),
        );
        assert_eq!(unsupported.refusal, Some(PrerequisiteRefusal::Unsupported));

        let down = assemble_network_prerequisites(
            id,
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
        );
        assert!(down.refusal.is_none());
        assert!(down.gateway.is_none());
        assert_eq!(down.ipv4_forwarding, ForwardingObservation::NotObserved);
    }
}
