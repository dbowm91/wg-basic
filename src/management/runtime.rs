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
    aggregate::{AggregateLayer, AggregateStatus, InstallationNetworkIntent},
    domain::{DesiredGeneration, DesiredState, InstallationId, OwnerTag, PrincipalId},
    firewall::FirewallFailure,
    product::{DegradedCategory, ProductMutationReceipt},
    protocol::{InstallationNetworkApplyBody, RequestOperation, ResponseBody},
    reconcile::SafeFailureCategory,
    state::{
        project, AttemptDisposition, ClientVisibility, CommittedProductState, ProductAudit,
        ProductState, ResolvedNetworkIntent, StateError, StateStore,
    },
};
use std::{
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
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

/// Result of one interface attempt before generation-wide evidence is written.
struct IntentAttempt {
    disposition: Option<AttemptDisposition>,
    error: Option<ManagementError>,
}

/// Records an otherwise unclassified failure as an attempt result.
///
/// Every failed attempt must carry a disposition, so the caller writes fresh
/// evidence instead of leaving an earlier generation's convergence in place.
/// A local error with no backend evidence category is a fail-fast state
/// problem: it is not retryable by the transport rule, so it must not be
/// recorded as retryable evidence that schedules no retry.
fn attempt_from_error(error: ManagementError) -> IntentAttempt {
    let disposition = error
        .evidence_category()
        .unwrap_or(AttemptDisposition::StateConflict);
    IntentAttempt {
        disposition: Some(disposition),
        error: Some(error),
    }
}

/// How many times a transient failure is retried, and how long to wait.
const MAX_TRANSIENT_RETRIES: u32 = 3;
const TRANSIENT_BACKOFF: Duration = Duration::from_millis(250);

/// Sleeps before a transient retry without ever sleeping past the caller's
/// reconciliation deadline.
fn sleep_transient_backoff(deadline: Option<Instant>) {
    let wait = deadline
        .map(|deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .min(TRANSIENT_BACKOFF)
        })
        .unwrap_or(TRANSIENT_BACKOFF);
    if !wait.is_zero() {
        thread::sleep(wait);
    }
}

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

    /// Projects the current durable state into every interface intent netd expects.
    pub fn current_intents(&self) -> Result<Vec<InstallationNetworkIntent>, ManagementError> {
        let metadata = self.store.installation_metadata()?;
        let persisted = self.store.load()?;
        // A disabled managed client's peer must be absent from the intent the
        // kernel is asked to hold, so the product snapshot is read here rather
        // than projected from desired state alone.
        let product = self.store.load_product()?;
        project_diagnostic_intents(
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
    /// rather than a failure. Convergence is generation-wide: every managed
    /// interface must converge before the generation is recorded converged.
    pub fn reconcile_current(&self) -> Result<Option<ReconcileOutcome>, ManagementError> {
        self.reconcile_current_before(None)
    }

    /// Bounded reconciliation used by the worker after a product commit and by
    /// its background retry wake. `None` keeps the unbounded startup behavior.
    fn reconcile_current_before(
        &self,
        deadline: Option<Instant>,
    ) -> Result<Option<ReconcileOutcome>, ManagementError> {
        let intents = match self.all_intents() {
            Ok(intents) => intents,
            Err(error) => {
                // A local failure to even form the intent is fail-fast state
                // conflict evidence; stale convergence must not survive it.
                let disposition = error
                    .evidence_category()
                    .unwrap_or(AttemptDisposition::StateConflict);
                if let Ok(generation) = self.store.current_generation() {
                    let _ = self.store.record_attempt_start(generation);
                    let _ = self.store.record_attempt_result(generation, &disposition);
                }
                return Err(error);
            }
        };
        let Some(first) = intents.first() else {
            return Ok(None);
        };
        let generation = first.generation;
        self.store.record_attempt_start(generation)?;
        let mut aggregate_disposition: Option<AttemptDisposition> = None;
        let mut first_error: Option<(ManagementError, AttemptDisposition)> = None;
        for intent in &intents {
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
            let attempt = self.attempt_intent_before(intent, deadline);
            if let Some(disposition) = attempt.disposition {
                aggregate_disposition =
                    prefer_aggregate_disposition(aggregate_disposition, disposition);
            }
            if let Some(error) = attempt.error {
                // Every managed interface is attempted even after an earlier
                // failure, so one interface's conflict cannot starve the rest.
                // The first error is kept unless it was retryable and a later
                // interface produced a fail-fast aggregate disposition; in
                // that case the fail-fast disposition and matching error win.
                let disposition = attempt
                    .disposition
                    .unwrap_or(AttemptDisposition::StateConflict);
                if attempt.disposition.is_none() {
                    aggregate_disposition =
                        prefer_aggregate_disposition(aggregate_disposition, disposition);
                }
                if first_error.is_none() {
                    first_error = Some((error, disposition));
                }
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
                continue;
            }
            let converged = attempt.disposition == Some(AttemptDisposition::Converged);
            crate::operational::emit(
                if converged {
                    "reconcile.completed"
                } else {
                    "reconcile.degraded"
                },
                if converged {
                    crate::operational::Severity::Info
                } else {
                    crate::operational::Severity::Warn
                },
                "serve",
                "reconcile",
                if converged {
                    "converged"
                } else {
                    "not_converged"
                },
                Some(("interface", intent.desired_interface.interface.as_str())),
                Some(generation.to_storage() as u64),
                Some("aggregate_apply"),
            );
        }
        if let Some((error, first_disposition)) = first_error {
            let mut disposition = first_disposition;
            let mut error = error;
            if disposition_is_retryable(first_disposition) {
                if let Some(aggregate) =
                    aggregate_disposition.filter(|aggregate| !disposition_is_retryable(*aggregate))
                {
                    if let Some(fail_fast) = fail_fast_error(aggregate) {
                        disposition = aggregate;
                        error = fail_fast;
                    }
                }
            }
            self.store.record_attempt_result(generation, &disposition)?;
            return Err(error);
        }
        let (converged, disposition, still_current) = match aggregate_disposition {
            None => (
                true,
                AttemptDisposition::Converged,
                self.store.record_converged_if_current(generation)?,
            ),
            Some(disposition) => {
                self.store.record_attempt_result(generation, &disposition)?;
                (
                    false,
                    disposition,
                    self.store.current_generation()? == generation,
                )
            }
        };
        Ok(Some(ReconcileOutcome {
            applied_generation: generation,
            still_current,
            converged,
            disposition,
        }))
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
        self.reconcile_after_commit_before(generation, None)
    }

    /// Reconciles a committed generation within an explicit wall-clock budget.
    ///
    /// The worker uses this so a slow or stalled backend cannot consume the
    /// caller's entire reply deadline after the commit is already durable. An
    /// exhausted budget is an ordinary degraded enforcement outcome, never a
    /// failed mutation.
    pub fn reconcile_after_commit_within(
        &self,
        generation: DesiredGeneration,
        budget: Duration,
    ) -> Result<ProductMutationReceipt, ManagementError> {
        self.reconcile_after_commit_before(generation, Instant::now().checked_add(budget))
    }

    /// Bounded reconciliation for the worker's background retry wake.
    pub(super) fn reconcile_current_within(
        &self,
        budget: Duration,
    ) -> Result<Option<ReconcileOutcome>, ManagementError> {
        self.reconcile_current_before(Instant::now().checked_add(budget))
    }

    fn reconcile_after_commit_before(
        &self,
        generation: DesiredGeneration,
        deadline: Option<Instant>,
    ) -> Result<ProductMutationReceipt, ManagementError> {
        match self.reconcile_current_before(deadline) {
            Ok(outcome) => Ok(receipt_for(generation, outcome)),
            // A backend that is unreachable, refusing, or rejecting produces a
            // degraded receipt rather than an error. That is the whole reason
            // this method exists: reporting "the backend is down" to a caller
            // that has *already committed* would tell the operator their change
            // did not happen when it did. Only a failure to even attempt the
            // reconcile -- a state or projection problem -- is still an error,
            // and it is an error about the reconcile, not about the commit.
            Err(error) if is_backend_outcome(&error) => Ok(degraded_receipt(generation, &error)),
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

    /// Applies one interface intent with bounded retry on transient failures.
    ///
    /// Evidence is generation-wide and is written by the caller; this keeps
    /// one interface's success from marking a multi-interface generation
    /// converged before the remaining interfaces have been attempted.
    fn attempt_intent(&self, intent: &InstallationNetworkIntent) -> IntentAttempt {
        self.attempt_intent_before(intent, None)
    }

    fn attempt_intent_before(
        &self,
        intent: &InstallationNetworkIntent,
        deadline: Option<Instant>,
    ) -> IntentAttempt {
        let generation = intent.generation;
        let mut attempt = 0u32;
        loop {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return IntentAttempt {
                    disposition: Some(AttemptDisposition::BackendUnavailable),
                    error: Some(ManagementError::BackendTimeout),
                };
            }
            match self.submit_before(intent, deadline) {
                Ok(body) => {
                    let disposition = disposition_for(&body);
                    if disposition_is_retryable(disposition) {
                        // A transient partial or backend-failure outcome is
                        // expected to converge on a fresh retry while the
                        // desired generation is still current.
                        let still_current = match self.store.current_generation() {
                            Ok(current) => current == generation,
                            Err(error) => return attempt_from_error(error.into()),
                        };
                        attempt += 1;
                        if still_current && attempt < MAX_TRANSIENT_RETRIES {
                            sleep_transient_backoff(deadline);
                            continue;
                        }
                    }
                    return IntentAttempt {
                        disposition: Some(disposition),
                        error: None,
                    };
                }
                Err(ManagementError::BackendUnavailable) => {
                    attempt += 1;
                    if attempt >= MAX_TRANSIENT_RETRIES {
                        return IntentAttempt {
                            disposition: Some(AttemptDisposition::BackendUnavailable),
                            error: Some(ManagementError::BackendUnavailable),
                        };
                    }
                    sleep_transient_backoff(deadline);
                }
                Err(ManagementError::BackendTimeout) => {
                    // A timeout is retried under the same bound as an
                    // unavailable backend while keeping the timeout as the
                    // reason when the retries are exhausted.
                    attempt += 1;
                    if attempt >= MAX_TRANSIENT_RETRIES {
                        return IntentAttempt {
                            disposition: Some(AttemptDisposition::BackendUnavailable),
                            error: Some(ManagementError::BackendTimeout),
                        };
                    }
                    sleep_transient_backoff(deadline);
                }
                Err(ManagementError::PartialFailure) => {
                    // netd reported that one layer changed and another failed.
                    // Re-observing on a fresh attempt is expected to converge.
                    attempt += 1;
                    if attempt >= MAX_TRANSIENT_RETRIES {
                        return IntentAttempt {
                            disposition: Some(AttemptDisposition::PartialFailure),
                            error: Some(ManagementError::PartialFailure),
                        };
                    }
                    sleep_transient_backoff(deadline);
                }
                Err(ManagementError::Conflict) => {
                    // Ownership and state conflicts need an operator or a state
                    // change; retrying cannot help and desired state is preserved.
                    return IntentAttempt {
                        disposition: Some(AttemptDisposition::StateConflict),
                        error: Some(ManagementError::Conflict),
                    };
                }
                Err(ManagementError::Unauthorized) => {
                    return IntentAttempt {
                        disposition: Some(AttemptDisposition::Unauthorized),
                        error: Some(ManagementError::Unauthorized),
                    };
                }
                Err(ManagementError::Rejected | ManagementError::UnexpectedResponse) => {
                    // Unsupported backend, invalid input, a kernel rejection, or
                    // a malformed reply. None of these improve by resubmitting.
                    return IntentAttempt {
                        disposition: Some(AttemptDisposition::Rejected),
                        error: Some(ManagementError::Rejected),
                    };
                }
                Err(other) => return attempt_from_error(other),
            }
        }
    }

    /// Applies one interface intent and records its single-interface evidence.
    ///
    /// Multi-interface reconciliation uses [`Self::reconcile_current`], which
    /// aggregates every interface before writing generation-wide evidence.
    pub fn apply_intent(
        &self,
        intent: &InstallationNetworkIntent,
    ) -> Result<ReconcileOutcome, ManagementError> {
        let generation = intent.generation;
        self.store.record_attempt_start(generation)?;
        let attempt = self.attempt_intent(intent);
        if let Some(error) = attempt.error {
            let disposition = attempt
                .disposition
                .unwrap_or(AttemptDisposition::StateConflict);
            self.store.record_attempt_result(generation, &disposition)?;
            return Err(error);
        }
        let disposition = attempt.disposition.unwrap_or(AttemptDisposition::Converged);
        let converged = disposition == AttemptDisposition::Converged;
        let still_current = if converged {
            // A late receipt for an older generation must never mark a newer
            // desired state converged.
            self.store.record_converged_if_current(generation)?
        } else {
            self.store.record_attempt_result(generation, &disposition)?;
            self.store.current_generation()? == generation
        };
        Ok(ReconcileOutcome {
            applied_generation: generation,
            still_current,
            converged,
            disposition,
        })
    }

    fn submit_before(
        &self,
        intent: &InstallationNetworkIntent,
        deadline: Option<Instant>,
    ) -> Result<InstallationNetworkApplyBody, ManagementError> {
        let operation = RequestOperation::ApplyInstallationNetworkIntent {
            intent: intent.clone(),
        };
        let request_id = request_id(generation_of(intent));
        let response = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(ManagementError::BackendTimeout);
                }
                crate::protocol::request_within(&self.socket, operation, request_id, remaining)
                    .map_err(classify_io)?
            }
            None => crate::protocol::request(&self.socket, operation, request_id)
                .map_err(classify_io)?,
        };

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
    /// A request id that cannot collide with a reconcile's: those are
    /// generation numbers, and a probe is not one of them.
    const BACKEND_PROBE_REQUEST_ID: u64 = u64::MAX;

    pub fn probe_backend(&self) -> BackendProbe {
        let answer = crate::protocol::request(
            &self.socket,
            RequestOperation::Ping,
            Self::BACKEND_PROBE_REQUEST_ID,
        );
        Self::probe_answer(answer)
    }

    /// Asks the backend under an explicit transport timeout.
    ///
    /// The single management worker calls this with its reply budget so a
    /// stalled backend cannot hold every queued command behind it.
    pub fn probe_backend_within(&self, timeout: std::time::Duration) -> BackendProbe {
        let answer = crate::protocol::request_within(
            &self.socket,
            RequestOperation::Ping,
            Self::BACKEND_PROBE_REQUEST_ID,
            timeout,
        );
        Self::probe_answer(answer)
    }

    fn probe_answer(answer: std::io::Result<ResponseBody>) -> BackendProbe {
        match answer {
            Ok(ResponseBody::Pong { service, .. }) => BackendProbe {
                answered: true,
                service: Some(service),
            },
            // Something answered, but not with a pong. The backend is *up* and
            // behaving unexpectedly, which is a different fault from being down
            // and an operator needs to be able to tell them apart.
            Ok(_) => BackendProbe {
                answered: true,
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
        dataplane_protocol: crate::domain::DataplaneProtocol,
    ) -> Result<crate::wireguard::ObservedWireGuardDevice, ManagementError> {
        self.observe_wireguard_device_with(interface, dataplane_protocol, None)
    }

    /// Observes one device under an explicit transport timeout.
    pub fn observe_wireguard_device_within(
        &self,
        interface: crate::domain::InterfaceName,
        dataplane_protocol: crate::domain::DataplaneProtocol,
        timeout: std::time::Duration,
    ) -> Result<crate::wireguard::ObservedWireGuardDevice, ManagementError> {
        self.observe_wireguard_device_with(interface, dataplane_protocol, Some(timeout))
    }

    fn observe_wireguard_device_with(
        &self,
        interface: crate::domain::InterfaceName,
        dataplane_protocol: crate::domain::DataplaneProtocol,
        timeout: Option<std::time::Duration>,
    ) -> Result<crate::wireguard::ObservedWireGuardDevice, ManagementError> {
        let operation = RequestOperation::ObserveWireGuardDevice {
            interface,
            dataplane_protocol,
        };
        let request_id = u64::MAX - 1;
        let response = match timeout {
            Some(timeout) => {
                crate::protocol::request_within(&self.socket, operation, request_id, timeout)
            }
            None => crate::protocol::request(&self.socket, operation, request_id),
        }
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
        self.network_prerequisites_with(None)
    }

    /// Reads the current network prerequisites under an explicit transport
    /// timeout so a stalled backend cannot hold the worker past its budget.
    pub fn network_prerequisites_within(
        &self,
        timeout: std::time::Duration,
    ) -> Result<NetworkPrerequisites, ManagementError> {
        self.network_prerequisites_with(Some(timeout))
    }

    fn network_prerequisites_with(
        &self,
        timeout: Option<std::time::Duration>,
    ) -> Result<NetworkPrerequisites, ManagementError> {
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
        let operation = RequestOperation::PlanNetworkPolicy {
            installation_id: metadata.installation_id,
            wireguard_interface: interface,
            policy,
        };
        let request_id = u64::MAX - 2;
        let response = match timeout {
            Some(timeout) => {
                crate::protocol::request_within(&self.socket, operation, request_id, timeout)
            }
            None => crate::protocol::request(&self.socket, operation, request_id),
        };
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
    ProductMutationReceipt::degraded(
        generation,
        category,
        disposition_is_retryable(outcome.disposition),
    )
}

/// Keeps the first non-converged aggregate disposition unless a later
/// interface supplies a fail-fast one.
///
/// One interface's transient failure must not make the whole generation look
/// retryable when another interface needs an operator or state change.
fn prefer_aggregate_disposition(
    current: Option<AttemptDisposition>,
    next: AttemptDisposition,
) -> Option<AttemptDisposition> {
    if next == AttemptDisposition::Converged {
        return current;
    }
    match current {
        None => Some(next),
        Some(existing) if disposition_is_retryable(existing) && !disposition_is_retryable(next) => {
            Some(next)
        }
        Some(existing) => Some(existing),
    }
}

/// The caller-facing error category for a fail-fast aggregate disposition.
fn fail_fast_error(disposition: AttemptDisposition) -> Option<ManagementError> {
    match disposition {
        AttemptDisposition::StateConflict => Some(ManagementError::Conflict),
        AttemptDisposition::Unauthorized => Some(ManagementError::Unauthorized),
        AttemptDisposition::VerificationFailed
        | AttemptDisposition::Rejected
        | AttemptDisposition::Superseded => Some(ManagementError::Rejected),
        _ => None,
    }
}

/// Whether a non-converged disposition can improve on a fresh attempt.
///
/// Conflicts, authorization refusals, verification failures, rejections, and
/// superseded attempts need an operator or a newer state change; retrying them
/// only burns reconciles.
pub(crate) fn disposition_is_retryable(disposition: AttemptDisposition) -> bool {
    matches!(
        disposition,
        AttemptDisposition::BackendUnavailable
            | AttemptDisposition::PartialFailure
            | AttemptDisposition::FailedBeforeMutation
    )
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
            | ManagementError::BackendTimeout
            | ManagementError::PartialFailure
            | ManagementError::Unauthorized
            | ManagementError::Rejected
            | ManagementError::Conflict
            | ManagementError::UnexpectedResponse
    )
}

/// The bounded category an operator sees for a failed enforcement.
pub(crate) fn degraded_category(error: &ManagementError) -> DegradedCategory {
    match error {
        ManagementError::BackendUnavailable => DegradedCategory::BackendUnreachable,
        ManagementError::BackendTimeout => DegradedCategory::BackendTimeout,
        ManagementError::State(_)
        | ManagementError::Projection(_)
        | ManagementError::NothingToReconcile
        | ManagementError::WorkerStartFailed => DegradedCategory::ReconcileUnavailable,
        ManagementError::PartialFailure
        | ManagementError::Conflict
        | ManagementError::Unauthorized
        | ManagementError::Rejected
        | ManagementError::UnexpectedResponse => DegradedCategory::BackendRefused,
    }
}

/// Whether an enforcement error can improve on a fresh attempt.
///
/// Only backend transport and partial-apply faults are expected to clear
/// without an operator or state change. Conflicts, authorization refusals,
/// malformed replies, and state or projection faults are fail-fast.
pub(crate) fn error_is_retryable(error: &ManagementError) -> bool {
    matches!(
        error,
        ManagementError::BackendUnavailable
            | ManagementError::BackendTimeout
            | ManagementError::PartialFailure
    )
}

/// Builds the degraded receipt for an enforcement error without losing the
/// distinction between a retryable backend fault and a fail-fast refusal.
pub(crate) fn degraded_receipt(
    generation: DesiredGeneration,
    error: &ManagementError,
) -> ProductMutationReceipt {
    ProductMutationReceipt::degraded(
        generation,
        degraded_category(error),
        error_is_retryable(error),
    )
}

fn permanent_failure_disposition(failure: SafeFailureCategory) -> Option<AttemptDisposition> {
    match failure {
        SafeFailureCategory::PermissionDenied => Some(AttemptDisposition::Unauthorized),
        SafeFailureCategory::Conflict => Some(AttemptDisposition::StateConflict),
        SafeFailureCategory::Unsupported | SafeFailureCategory::KernelRejected => {
            Some(AttemptDisposition::Rejected)
        }
        SafeFailureCategory::BackendFailure => None,
    }
}

fn permanent_firewall_disposition(failure: FirewallFailure) -> Option<AttemptDisposition> {
    match failure {
        FirewallFailure::PermissionDenied => Some(AttemptDisposition::Unauthorized),
        FirewallFailure::Conflict | FirewallFailure::AnchorConflict => {
            Some(AttemptDisposition::StateConflict)
        }
        FirewallFailure::Unsupported
        | FirewallFailure::ForwardingDisabled
        | FirewallFailure::FilterMissing
        | FirewallFailure::FilterDrift
        | FirewallFailure::MissingReturnRoute
        | FirewallFailure::RouteConflict
        | FirewallFailure::UnsupportedTopology
        | FirewallFailure::GatewayAttachmentMissing
        | FirewallFailure::NatDrift => Some(AttemptDisposition::Rejected),
        FirewallFailure::BackendFailure => None,
    }
}

/// The failing layer's permanent category, when it has one, and whether its
/// category names a transient backend fault.
fn layer_failure_disposition(
    body: &InstallationNetworkApplyBody,
) -> (Option<AttemptDisposition>, bool) {
    match &body.failed_layer {
        Some(AggregateLayer::Interface) => (
            body.interface
                .failure
                .and_then(permanent_failure_disposition),
            body.interface.failure == Some(SafeFailureCategory::BackendFailure),
        ),
        Some(AggregateLayer::Firewall) => (
            body.firewall
                .failure
                .and_then(permanent_firewall_disposition),
            body.firewall.failure == Some(FirewallFailure::BackendFailure),
        ),
        None => (
            body.interface
                .failure
                .and_then(permanent_failure_disposition)
                .or_else(|| {
                    body.firewall
                        .failure
                        .and_then(permanent_firewall_disposition)
                }),
            body.interface.failure == Some(SafeFailureCategory::BackendFailure)
                || body.firewall.failure == Some(FirewallFailure::BackendFailure),
        ),
    }
}

/// Maps an aggregate receipt to the disposition stored as attempt evidence.
///
/// Only a transient backend failure remains retryable. Permission refusals,
/// unsupported backends, conflicts, host preconditions, and verification
/// failures fail fast so a permanent condition cannot drive an endless
/// background retry loop.
fn disposition_for(body: &InstallationNetworkApplyBody) -> AttemptDisposition {
    match body.status {
        AggregateStatus::Applied | AggregateStatus::NoChange => AttemptDisposition::Converged,
        AggregateStatus::VerificationFailed => AttemptDisposition::VerificationFailed,
        AggregateStatus::PartialFailure | AggregateStatus::FailedBeforeMutation => {
            let (permanent, backend_failure) = layer_failure_disposition(body);
            if let Some(disposition) = permanent {
                return disposition;
            }
            if backend_failure {
                if body.status == AggregateStatus::PartialFailure {
                    AttemptDisposition::PartialFailure
                } else {
                    AttemptDisposition::FailedBeforeMutation
                }
            } else {
                // A non-converged aggregate with no identifiable transient
                // backend cause fails fast instead of spinning in background.
                AttemptDisposition::Rejected
            }
        }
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
                || state.network_policy.is_none()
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
/// sent to netd for the first managed interface.
///
/// Kept for single-interface callers; multi-interface diagnostics use
/// [`project_diagnostic_intents`].
pub fn project_diagnostic_intent(
    installation_id: InstallationId,
    generation: DesiredGeneration,
    state: &DesiredState,
    product: &ProductState,
) -> Result<Option<InstallationNetworkIntent>, ManagementError> {
    Ok(
        project_diagnostic_intents(installation_id, generation, state, product)?
            .into_iter()
            .next(),
    )
}

/// Projects every managed interface into the exact typed intents sent to netd.
/// Doctor and purge use this to plan without opening the migrating management
/// store or applying anything.
pub fn project_diagnostic_intents(
    installation_id: InstallationId,
    generation: DesiredGeneration,
    state: &DesiredState,
    product: &ProductState,
) -> Result<Vec<InstallationNetworkIntent>, ManagementError> {
    project_all_intents(installation_id, generation, state, product)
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
        Err(StateError::MissingParent { .. } | StateError::DatabaseNotFound { .. }) => {
            // A first start initializes the store; migrations run inside the
            // canonical initializer either way. If a concurrent starter won
            // the creation race after our probe, reopen the store it created.
            match StateStore::initialize(path) {
                Ok(store) => Ok(store),
                Err(StateError::DatabaseAlreadyExists { .. }) => StateStore::open(path),
                Err(other) => Err(other),
            }
        }
        Err(other) => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::InterfaceId;

    #[test]
    fn unclassified_local_failures_become_fail_fast_state_conflict_evidence() {
        for error in [
            ManagementError::Projection(ProjectionFailure::Invalid),
            ManagementError::State(StateError::Corrupt("x")),
        ] {
            let unclassified = attempt_from_error(error);
            assert_eq!(
                unclassified.disposition,
                Some(AttemptDisposition::StateConflict)
            );
            assert!(!disposition_is_retryable(unclassified.disposition.unwrap()));
        }
        let projection =
            attempt_from_error(ManagementError::Projection(ProjectionFailure::Invalid));
        assert!(matches!(
            projection.error,
            Some(ManagementError::Projection(ProjectionFailure::Invalid))
        ));

        let conflict = attempt_from_error(ManagementError::Conflict);
        assert_eq!(
            conflict.disposition,
            Some(AttemptDisposition::StateConflict)
        );
        assert!(matches!(conflict.error, Some(ManagementError::Conflict)));
    }

    #[cfg(unix)]
    #[test]
    fn a_non_pong_reply_still_proves_the_backend_answered() {
        let temp = TempDir::new();
        let state = sample_state(InterfaceId::new());
        let (runtime, _generation) = prepared_runtime(&temp, state);
        let socket = temp.socket();
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let payload = crate::protocol::read_frame(&mut stream).unwrap();
            let request: crate::protocol::RequestEnvelope =
                serde_json::from_slice(&payload).unwrap();
            assert!(matches!(request.operation, RequestOperation::Ping));
            let response = crate::protocol::ResponseEnvelope {
                protocol_version: crate::protocol::PROTOCOL_VERSION,
                request_id: request.request_id,
                result: Ok(ResponseBody::NetworkPolicyApplied(
                    crate::firewall::FirewallApplyReceipt {
                        wireguard_interface: "wg0".parse().unwrap(),
                        status: crate::reconcile::ApplyStatus::NoChange,
                        actions: Vec::new(),
                        forwarding_changed: false,
                        table_changed: false,
                        failure: None,
                        warnings: Vec::new(),
                    },
                )),
            };
            let encoded = serde_json::to_vec(&response).unwrap();
            crate::protocol::write_frame(&mut stream, &encoded).unwrap();
        });

        let probe = runtime.probe_backend();
        server.join().unwrap();
        assert!(
            probe.answered,
            "a valid non-Pong reply proves the backend answered"
        );
        assert_eq!(probe.service, None);
    }

    #[test]
    fn retryability_is_carried_separately_from_the_degraded_category() {
        let generation = DesiredGeneration::new(9).unwrap();
        let outcome = |disposition| ReconcileOutcome {
            applied_generation: generation,
            still_current: true,
            converged: false,
            disposition,
        };
        let partial = receipt_for(
            generation,
            Some(outcome(AttemptDisposition::PartialFailure)),
        );
        assert_eq!(
            partial.enforcement.degraded_category(),
            Some(DegradedCategory::BackendRefused)
        );
        assert!(partial.is_retryable());
        let conflict = receipt_for(generation, Some(outcome(AttemptDisposition::StateConflict)));
        assert_eq!(
            conflict.enforcement.degraded_category(),
            Some(DegradedCategory::BackendRefused)
        );
        assert!(!conflict.is_retryable(), "same category, fail-fast cause");
        assert!(error_is_retryable(&ManagementError::BackendTimeout));
        assert!(!disposition_is_retryable(
            AttemptDisposition::VerificationFailed
        ));
        assert!(disposition_is_retryable(
            AttemptDisposition::FailedBeforeMutation
        ));
        assert!(disposition_is_retryable(AttemptDisposition::PartialFailure));
        assert!(!disposition_is_retryable(AttemptDisposition::Unauthorized));
        assert!(!error_is_retryable(&ManagementError::Conflict));
        assert!(!error_is_retryable(&ManagementError::State(
            StateError::Corrupt("x")
        )));
    }

    fn aggregate_body(
        status: AggregateStatus,
        failed_layer: Option<AggregateLayer>,
        interface_failure: Option<SafeFailureCategory>,
        firewall_failure: Option<FirewallFailure>,
        interface_status: crate::reconcile::ApplyStatus,
        firewall_status: crate::reconcile::ApplyStatus,
    ) -> InstallationNetworkApplyBody {
        InstallationNetworkApplyBody {
            installation_id: InstallationId::new(),
            generation: DesiredGeneration::new(1).unwrap(),
            status,
            interface: crate::reconcile::ApplyReceipt {
                interface: "wg0".parse().unwrap(),
                status: interface_status,
                planned_actions: Vec::new(),
                completed_actions: 0,
                failed_action: None,
                failure: interface_failure,
                observed_after: None,
            },
            firewall: crate::firewall::FirewallApplyReceipt {
                wireguard_interface: "wg0".parse().unwrap(),
                status: firewall_status,
                actions: Vec::new(),
                forwarding_changed: false,
                table_changed: false,
                failure: firewall_failure,
                warnings: Vec::new(),
            },
            failed_layer,
            observed_after: true,
        }
    }

    #[test]
    fn disposition_for_maps_permanent_layer_failures_to_fail_fast() {
        use crate::reconcile::ApplyStatus;

        for (failure, expected) in [
            (
                FirewallFailure::PermissionDenied,
                AttemptDisposition::Unauthorized,
            ),
            (FirewallFailure::Conflict, AttemptDisposition::StateConflict),
            (
                FirewallFailure::AnchorConflict,
                AttemptDisposition::StateConflict,
            ),
            (FirewallFailure::Unsupported, AttemptDisposition::Rejected),
            (
                FirewallFailure::ForwardingDisabled,
                AttemptDisposition::Rejected,
            ),
            (FirewallFailure::NatDrift, AttemptDisposition::Rejected),
        ] {
            let body = aggregate_body(
                AggregateStatus::FailedBeforeMutation,
                Some(AggregateLayer::Firewall),
                None,
                Some(failure),
                ApplyStatus::NoChange,
                ApplyStatus::FailedBeforeMutation,
            );
            let disposition = disposition_for(&body);
            assert_eq!(disposition, expected, "{failure:?}");
            assert!(!disposition_is_retryable(disposition), "{failure:?}");
        }

        let transient = aggregate_body(
            AggregateStatus::PartialFailure,
            Some(AggregateLayer::Firewall),
            None,
            Some(FirewallFailure::BackendFailure),
            ApplyStatus::Applied,
            ApplyStatus::PartialFailure,
        );
        assert_eq!(
            disposition_for(&transient),
            AttemptDisposition::PartialFailure
        );
        assert!(disposition_is_retryable(disposition_for(&transient)));

        for (failure, expected) in [
            (
                SafeFailureCategory::PermissionDenied,
                AttemptDisposition::Unauthorized,
            ),
            (
                SafeFailureCategory::Conflict,
                AttemptDisposition::StateConflict,
            ),
            (
                SafeFailureCategory::Unsupported,
                AttemptDisposition::Rejected,
            ),
            (
                SafeFailureCategory::KernelRejected,
                AttemptDisposition::Rejected,
            ),
        ] {
            let body = aggregate_body(
                AggregateStatus::FailedBeforeMutation,
                Some(AggregateLayer::Interface),
                Some(failure),
                None,
                ApplyStatus::FailedBeforeMutation,
                ApplyStatus::NoChange,
            );
            let disposition = disposition_for(&body);
            assert_eq!(disposition, expected, "{failure:?}");
            assert!(!disposition_is_retryable(disposition), "{failure:?}");
        }

        let interface_transient = aggregate_body(
            AggregateStatus::FailedBeforeMutation,
            Some(AggregateLayer::Interface),
            Some(SafeFailureCategory::BackendFailure),
            None,
            ApplyStatus::FailedBeforeMutation,
            ApplyStatus::NoChange,
        );
        assert_eq!(
            disposition_for(&interface_transient),
            AttemptDisposition::FailedBeforeMutation
        );
        assert!(disposition_is_retryable(disposition_for(
            &interface_transient
        )));

        let verification = aggregate_body(
            AggregateStatus::VerificationFailed,
            Some(AggregateLayer::Firewall),
            None,
            Some(FirewallFailure::BackendFailure),
            ApplyStatus::Applied,
            ApplyStatus::VerificationFailed,
        );
        assert_eq!(
            disposition_for(&verification),
            AttemptDisposition::VerificationFailed
        );

        let unknown = aggregate_body(
            AggregateStatus::PartialFailure,
            Some(AggregateLayer::Firewall),
            None,
            None,
            ApplyStatus::Applied,
            ApplyStatus::PartialFailure,
        );
        assert_eq!(disposition_for(&unknown), AttemptDisposition::Rejected);
        assert!(!disposition_is_retryable(disposition_for(&unknown)));

        let applied = aggregate_body(
            AggregateStatus::Applied,
            None,
            None,
            None,
            ApplyStatus::Applied,
            ApplyStatus::NoChange,
        );
        assert_eq!(disposition_for(&applied), AttemptDisposition::Converged);
    }

    #[test]
    fn aggregate_disposition_prefers_a_fail_fast_interface_outcome() {
        assert_eq!(
            prefer_aggregate_disposition(None, AttemptDisposition::PartialFailure),
            Some(AttemptDisposition::PartialFailure)
        );
        assert_eq!(
            prefer_aggregate_disposition(
                Some(AttemptDisposition::PartialFailure),
                AttemptDisposition::Unauthorized
            ),
            Some(AttemptDisposition::Unauthorized)
        );
        assert_eq!(
            prefer_aggregate_disposition(
                Some(AttemptDisposition::Unauthorized),
                AttemptDisposition::PartialFailure
            ),
            Some(AttemptDisposition::Unauthorized)
        );
        assert_eq!(
            prefer_aggregate_disposition(
                Some(AttemptDisposition::VerificationFailed),
                AttemptDisposition::PartialFailure
            ),
            Some(AttemptDisposition::VerificationFailed)
        );
        assert_eq!(
            prefer_aggregate_disposition(
                Some(AttemptDisposition::PartialFailure),
                AttemptDisposition::Converged
            ),
            Some(AttemptDisposition::PartialFailure)
        );
        assert_eq!(
            prefer_aggregate_disposition(None, AttemptDisposition::Converged),
            None
        );
    }

    #[test]
    fn a_backend_timeout_keeps_its_degraded_category_and_retry_evidence() {
        assert!(is_backend_outcome(&ManagementError::BackendTimeout));
        assert_eq!(
            degraded_category(&ManagementError::BackendTimeout),
            DegradedCategory::BackendTimeout
        );
        let attempt = attempt_from_error(ManagementError::BackendTimeout);
        assert_eq!(
            attempt.disposition,
            Some(AttemptDisposition::BackendUnavailable)
        );
        assert!(matches!(
            attempt.error,
            Some(ManagementError::BackendTimeout)
        ));
    }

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

    #[test]
    fn disabling_an_amneziawg_interface_still_tears_down_firewall_when_policy_is_cleared() {
        let installation = InstallationId::new();
        let interface_id = InterfaceId::new();
        let mut snapshot = sample_state(interface_id);
        let iface = &mut snapshot.interfaces[0];
        iface.name = "awg0".parse().unwrap();
        iface.dataplane_protocol = crate::domain::DataplaneProtocol::AmneziaWireGuard;
        iface.amnezia_profile = Some(crate::domain::AmneziaInterfaceProfile::recommended());
        iface.lifecycle = crate::domain::LinkLifecycle::Absent;
        iface.admin_up = None;
        iface.clients[0].dataplane_protocol = crate::domain::DataplaneProtocol::AmneziaWireGuard;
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
            "cleared-policy teardown must not be restricted to WireGuard interfaces"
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
            gateway_requires_nat: false,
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

    #[cfg(unix)]
    struct TempDir {
        path: PathBuf,
    }

    #[cfg(unix)]
    impl TempDir {
        fn new() -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "wg-basic-runtime-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir(&path).unwrap();
            crate::state::privacy::restrict_directory(&path).unwrap();
            Self { path }
        }

        fn db(&self) -> PathBuf {
            self.path.join("state.db")
        }

        fn socket(&self) -> PathBuf {
            self.path.join("netd.sock")
        }
    }

    #[cfg(unix)]
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(unix)]
    fn two_interface_state(first_id: InterfaceId, second_id: InterfaceId) -> DesiredState {
        let mut state = sample_state(first_id);
        let mut second = sample_state(second_id);
        let interface = &mut second.interfaces[0];
        interface.name = "wg1".parse().unwrap();
        interface.listen_port = Some(51821);
        interface.tunnel_prefixes = vec![crate::domain::NetworkPrefix::new(
            "10.9.0.0/24".parse().unwrap(),
        )];
        interface.addresses[0].address = "10.9.0.1/24".parse().unwrap();
        interface.peers.clear();
        interface.clients.clear();
        state.interfaces.push(second.interfaces.remove(0));
        state
    }

    #[cfg(unix)]
    fn start_fake_netd(
        socket: &Path,
        statuses: Vec<AggregateStatus>,
    ) -> thread::JoinHandle<Vec<String>> {
        start_scripted_netd(socket, statuses.into_iter().map(Ok).collect())
    }

    #[cfg(unix)]
    fn start_scripted_netd(
        socket: &Path,
        replies: Vec<Result<AggregateStatus, crate::protocol::ProtocolError>>,
    ) -> thread::JoinHandle<Vec<String>> {
        use std::os::unix::net::UnixListener;
        let listener = UnixListener::bind(socket).expect("bind fake netd socket");
        thread::spawn(move || {
            let mut seen = Vec::new();
            for reply in replies {
                let (mut stream, _) = listener.accept().expect("accept request");
                let payload = crate::protocol::read_frame(&mut stream).expect("read request");
                let request: crate::protocol::RequestEnvelope =
                    serde_json::from_slice(&payload).expect("decode request");
                let request_id = request.request_id;
                let intent = match request.operation {
                    RequestOperation::ApplyInstallationNetworkIntent { intent } => intent,
                    other => panic!("unexpected protocol operation: {other:?}"),
                };
                let interface = intent.desired_interface.interface.clone();
                seen.push(interface.as_str().to_owned());
                let result = match reply {
                    Ok(status) => Ok(ResponseBody::InstallationNetworkApplied(
                        InstallationNetworkApplyBody {
                            installation_id: intent.installation_id,
                            generation: intent.generation,
                            status,
                            interface: crate::reconcile::ApplyReceipt {
                                interface: interface.clone(),
                                status: crate::reconcile::ApplyStatus::NoChange,
                                planned_actions: Vec::new(),
                                completed_actions: 0,
                                failed_action: None,
                                failure: None,
                                observed_after: None,
                            },
                            firewall: crate::firewall::FirewallApplyReceipt {
                                wireguard_interface: interface,
                                status: crate::reconcile::ApplyStatus::NoChange,
                                actions: Vec::new(),
                                forwarding_changed: false,
                                table_changed: false,
                                failure: None,
                                warnings: Vec::new(),
                            },
                            failed_layer: None,
                            observed_after: true,
                        },
                    )),
                    Err(error) => Err(error),
                };
                let response = crate::protocol::ResponseEnvelope {
                    protocol_version: crate::protocol::PROTOCOL_VERSION,
                    request_id,
                    result,
                };
                let encoded = serde_json::to_vec(&response).expect("encode response");
                crate::protocol::write_frame(&mut stream, &encoded).expect("write response");
            }
            seen
        })
    }

    #[cfg(unix)]
    fn prepared_runtime(
        temp: &TempDir,
        state: DesiredState,
    ) -> (ManagementRuntime, DesiredGeneration) {
        let store = StateStore::initialize(temp.db()).unwrap();
        store
            .mutate(crate::state::INITIAL_DESIRED_GENERATION, |_| Ok(state))
            .unwrap();
        drop(store);
        let runtime = ManagementRuntime::open(&temp.db(), temp.socket()).unwrap();
        let generation = runtime.store().current_generation().unwrap();
        (runtime, generation)
    }

    #[cfg(unix)]
    #[test]
    fn a_projection_failure_records_fail_fast_state_conflict_evidence() {
        let temp = TempDir::new();
        let state = sample_state(InterfaceId::new());
        let interface_id = state.interfaces[0].id;
        let (runtime, generation) = prepared_runtime(&temp, state);
        {
            let connection = runtime.store().lock().unwrap();
            connection
                .execute(
                    "UPDATE managed_interfaces SET listen_port = NULL WHERE id = ?1",
                    rusqlite::params![interface_id.to_string()],
                )
                .unwrap();
        }

        let error = runtime.reconcile_current().unwrap_err();
        assert!(matches!(error, ManagementError::Projection(_)), "{error:?}");
        let convergence = runtime.store().convergence().unwrap();
        assert_eq!(convergence.last_attempted_generation, Some(generation));
        assert_eq!(convergence.last_outcome.as_deref(), Some("state_conflict"));
        assert_eq!(convergence.last_converged_generation, None);
    }

    #[cfg(unix)]
    #[test]
    fn a_non_converged_apply_is_not_recorded_as_converged() {
        let temp = TempDir::new();
        let state = sample_state(InterfaceId::new());
        let (runtime, generation) = prepared_runtime(&temp, state);
        let server = start_fake_netd(&temp.socket(), vec![AggregateStatus::VerificationFailed]);
        let intent = runtime
            .current_intents()
            .unwrap()
            .into_iter()
            .next()
            .expect("one interface projects one intent");

        let outcome = runtime.apply_intent(&intent).unwrap();
        assert_eq!(server.join().unwrap(), vec!["wg0".to_owned()]);
        assert!(!outcome.converged);
        assert_eq!(outcome.disposition, AttemptDisposition::VerificationFailed);
        assert!(outcome.still_current);
        let convergence = runtime.store().convergence().unwrap();
        assert_eq!(convergence.last_converged_generation, None);
        assert_eq!(convergence.last_attempted_generation, Some(generation));
        assert_eq!(
            convergence.last_outcome.as_deref(),
            Some("verification_failed")
        );
    }

    #[cfg(unix)]
    #[test]
    fn multi_interface_reconciliation_keeps_the_failed_overall_disposition() {
        let temp = TempDir::new();
        let state = two_interface_state(InterfaceId::new(), InterfaceId::new());
        let (runtime, generation) = prepared_runtime(&temp, state);
        let server = start_fake_netd(
            &temp.socket(),
            vec![
                AggregateStatus::VerificationFailed,
                AggregateStatus::Applied,
            ],
        );

        let outcome = runtime
            .reconcile_current()
            .unwrap()
            .expect("two interfaces reconcile");
        assert_eq!(
            server.join().unwrap(),
            vec!["wg0".to_owned(), "wg1".to_owned()],
            "every managed interface must be attempted"
        );
        assert!(!outcome.converged);
        assert_eq!(outcome.disposition, AttemptDisposition::VerificationFailed);
        assert!(outcome.still_current);
        let convergence = runtime.store().convergence().unwrap();
        assert_eq!(convergence.last_converged_generation, None);
        assert_eq!(convergence.last_attempted_generation, Some(generation));
        assert_eq!(
            convergence.last_outcome.as_deref(),
            Some("verification_failed")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_terminal_error_disposition_is_recorded_instead_of_the_earlier_aggregate_status() {
        let temp = TempDir::new();
        let state = two_interface_state(InterfaceId::new(), InterfaceId::new());
        let (runtime, generation) = prepared_runtime(&temp, state);
        let server = start_scripted_netd(
            &temp.socket(),
            vec![
                Ok(AggregateStatus::VerificationFailed),
                Err(crate::protocol::ProtocolError::Conflict),
            ],
        );

        let result = runtime.reconcile_current();
        assert!(matches!(result, Err(ManagementError::Conflict)));
        assert_eq!(
            server.join().unwrap(),
            vec!["wg0".to_owned(), "wg1".to_owned()]
        );
        let convergence = runtime.store().convergence().unwrap();
        assert_eq!(convergence.last_converged_generation, None);
        assert_eq!(convergence.last_attempted_generation, Some(generation));
        assert_eq!(
            convergence.last_outcome.as_deref(),
            Some("state_conflict"),
            "the terminal conflict wins over the earlier verification failure"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_later_fail_fast_aggregate_disposition_overrides_an_earlier_retryable_error() {
        let temp = TempDir::new();
        let state = two_interface_state(InterfaceId::new(), InterfaceId::new());
        let (runtime, generation) = prepared_runtime(&temp, state);
        let server = start_scripted_netd(
            &temp.socket(),
            vec![
                Err(crate::protocol::ProtocolError::BackendFailure),
                Err(crate::protocol::ProtocolError::BackendFailure),
                Err(crate::protocol::ProtocolError::BackendFailure),
                Ok(AggregateStatus::VerificationFailed),
            ],
        );

        let result = runtime.reconcile_current();
        assert!(matches!(result, Err(ManagementError::Rejected)));
        assert_eq!(
            server.join().unwrap(),
            vec![
                "wg0".to_owned(),
                "wg0".to_owned(),
                "wg0".to_owned(),
                "wg1".to_owned()
            ]
        );
        let convergence = runtime.store().convergence().unwrap();
        assert_eq!(convergence.last_converged_generation, None);
        assert_eq!(convergence.last_attempted_generation, Some(generation));
        assert_eq!(
            convergence.last_outcome.as_deref(),
            Some("verification_failed"),
            "the fail-fast aggregate disposition wins over the retryable error"
        );
        assert_eq!(
            runtime.health().convergence,
            crate::management::health::ConvergenceState::Failed
        );
    }

    #[cfg(unix)]
    #[test]
    fn every_interface_converging_records_the_generation() {
        let temp = TempDir::new();
        let state = two_interface_state(InterfaceId::new(), InterfaceId::new());
        let (runtime, generation) = prepared_runtime(&temp, state);
        let server = start_fake_netd(
            &temp.socket(),
            vec![AggregateStatus::Applied, AggregateStatus::Applied],
        );

        let outcome = runtime
            .reconcile_current()
            .unwrap()
            .expect("two interfaces reconcile");
        assert_eq!(
            server.join().unwrap(),
            vec!["wg0".to_owned(), "wg1".to_owned()]
        );
        assert!(outcome.converged);
        assert_eq!(outcome.disposition, AttemptDisposition::Converged);
        let convergence = runtime.store().convergence().unwrap();
        assert_eq!(convergence.last_converged_generation, Some(generation));
        assert_eq!(convergence.last_outcome.as_deref(), Some("converged"));
    }

    #[cfg(unix)]
    #[test]
    fn an_exhausted_reconcile_budget_degrades_the_committed_mutation() {
        let temp = TempDir::new();
        let state = sample_state(InterfaceId::new());
        let (runtime, generation) = prepared_runtime(&temp, state);
        let receipt = runtime
            .reconcile_after_commit_within(generation, Duration::ZERO)
            .expect("a committed generation stays durable when the budget is spent");
        assert_eq!(receipt.generation, generation);
        assert_eq!(
            receipt.enforcement.degraded_category(),
            Some(crate::product::DegradedCategory::BackendTimeout)
        );
        assert!(!receipt.is_enforced());
        assert!(matches!(
            runtime.reconcile_current_within(Duration::ZERO),
            Err(ManagementError::BackendTimeout)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn diagnostic_projection_covers_every_managed_interface() {
        let installation = InstallationId::new();
        let state = two_interface_state(InterfaceId::new(), InterfaceId::new());
        let generation = DesiredGeneration::new(3).unwrap();
        let product = ProductState::default();
        let all = project_diagnostic_intents(installation, generation, &state, &product)
            .expect("valid snapshot projects");
        assert_eq!(
            all.iter()
                .map(|intent| intent.desired_interface.interface.as_str())
                .collect::<Vec<_>>(),
            vec!["wg0", "wg1"]
        );
        let first = project_diagnostic_intent(installation, generation, &state, &product)
            .expect("valid snapshot projects")
            .expect("one interface");
        assert_eq!(first.desired_interface.interface.as_str(), "wg0");
    }
}
