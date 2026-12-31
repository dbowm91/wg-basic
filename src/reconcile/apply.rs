//! Portable serialized application of a planned reconciliation.
//!
//! The Linux and Darwin services execute the *same* portable plan through the
//! *same* observe/apply/verify sequence. Only the backend differs, so this
//! module owns the sequence and both platform services own their backend.
//!
//! The sequence is deliberately fail-closed at every step:
//!
//! 1. observe the link;
//! 2. plan the mutations;
//! 3. apply them in order, stopping at the first failure;
//! 4. re-observe and re-plan to decide whether the desired state was reached.
//!
//! A failure after at least one mutation is reported as a partial failure with
//! the observation that was actually seen, never as a success.

use super::model::{
    ApplyReceipt, ApplyStatus, DesiredManagedInterface, ObservedManagedInterface, ReconcileError,
    ReconcilePlanSummary, SafeFailureCategory,
};
use super::planner::{plan_execution, Mutation};
use super::psk_cache::PresharedKeyApplyCache;
use crate::domain::{AmneziaInterfaceProfile, InterfaceName, OwnerTag, PresharedKey, PublicKey};
use crate::wireguard::WireGuardValidationError;

/// The platform backend the portable service drives.
///
/// The backend observes the host and applies one planned mutation at a time.
/// It never decides *what* to change: that is the portable planner's job.
#[allow(dead_code)]
pub(crate) trait ReconcileBackend {
    /// Observes one managed interface.
    ///
    /// `owner_tag` is the ownership proof the backend must establish. A
    /// backend that cannot prove ownership must report it (by leaving the
    /// observation unproven) rather than adopting the link.
    fn observe(
        &self,
        interface: &InterfaceName,
        owner_tag: &OwnerTag,
    ) -> Result<ObservedManagedInterface, ReconcileError>;

    /// Applies one planned mutation.
    fn apply(&self, interface: &InterfaceName, mutation: Mutation) -> Result<(), ReconcileError>;

    /// Applies a planned sequence. Backends may coalesce or batch mutations.
    fn apply_mutations(
        &self,
        interface: &InterfaceName,
        mutations: Vec<Mutation>,
    ) -> Result<(), MutationBatchError> {
        for (index, mutation) in mutations.into_iter().enumerate() {
            if let Err(error) = self.apply(interface, mutation) {
                return Err(MutationBatchError {
                    index,
                    error,
                    partial_mutation: false,
                });
            }
        }
        Ok(())
    }
}

/// The index of the first failed mutation and its error.
#[derive(Debug)]
pub(crate) struct MutationBatchError {
    pub(crate) index: usize,
    pub(crate) error: ReconcileError,
    /// Whether the failed mutation itself left a partial change behind even
    /// though its planned action did not complete.
    pub(crate) partial_mutation: bool,
}

/// Whether a plan has reached the desired state.
///
/// An empty plan has. A plan whose only leftovers are writes that observation
/// cannot confirm has too: observation never returns preshared-key bytes and
/// does not return the AmneziaWG profile fields. A leftover preshared-key clear
/// is not accepted, because presence of a key is observable and a clear that
/// is still planned did not stick; nor is any observable kernel resource.
///
/// `attempted` is the prefix of the planned mutations that was actually
/// issued (all of them on a success path, through the failed index on a
/// failure path). `failed` is the mutation that just failed, when this check
/// runs on a failure path. A leftover unconfirmable write only proves
/// convergence if a mutation carrying the same semantic write was actually
/// attempted and no failed mutation carries that same write. A fresh peer is
/// applied by an `Add` and a combined update can carry a preshared key with
/// other fields, while replanning reduces the leftover to a preshared-key-only
/// update; matching on the affected peer/key (or profile) recognizes those
/// writes without treating an unattempted or failed write as converged.
pub(crate) fn plan_reached(
    plan: &super::planner::ExecutionPlan,
    attempted: &[Mutation],
    failed: Option<&Mutation>,
) -> bool {
    plan.mutations.iter().all(|mutation| {
        is_unconfirmable_write(mutation)
            && unconfirmable_write(mutation).is_some_and(|leftover| {
                let was_attempted = attempted
                    .iter()
                    .any(|candidate| unconfirmable_write(candidate) == Some(leftover));
                let failed_matches = failed
                    .is_some_and(|candidate| unconfirmable_write(candidate) == Some(leftover));
                was_attempted && !failed_matches
            })
    })
}

fn is_unconfirmable_write(mutation: &Mutation) -> bool {
    use crate::wireguard::{FieldUpdate, PeerMutation};
    match mutation {
        Mutation::ConfigureAmneziaProfile(_) => true,
        Mutation::ConfigureWireGuard(patch) => {
            matches!(patch.private_key, FieldUpdate::Keep)
                && matches!(patch.listen_port, FieldUpdate::Keep)
                && matches!(
                    &patch.peer,
                    Some(PeerMutation::Update(peer))
                        if matches!(peer.preshared_key, FieldUpdate::Set(_))
                            && matches!(peer.allowed_ips, FieldUpdate::Keep)
                            && matches!(peer.persistent_keepalive_seconds, FieldUpdate::Keep)
                            && matches!(peer.endpoint, FieldUpdate::Keep)
                )
        }
        _ => false,
    }
}

/// The semantic unobservable write carried by one mutation.
///
/// Verification compares this identity rather than the exact patch shape:
/// the initial plan may add a peer with a key or update several fields while
/// carrying a key, and the replanned leftover is the minimal preshared-key
/// update or profile application for that same target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnconfirmableWrite<'a> {
    PresharedKey {
        public_key: &'a PublicKey,
        key: &'a PresharedKey,
    },
    AmneziaProfile(&'a AmneziaInterfaceProfile),
}

fn unconfirmable_write(mutation: &Mutation) -> Option<UnconfirmableWrite<'_>> {
    use crate::wireguard::{FieldUpdate, PeerMutation};
    match mutation {
        Mutation::ConfigureAmneziaProfile(profile) => {
            Some(UnconfirmableWrite::AmneziaProfile(profile))
        }
        Mutation::ConfigureWireGuard(patch) => match patch.peer.as_ref()? {
            PeerMutation::Add(peer) => {
                peer.preshared_key
                    .as_ref()
                    .map(|key| UnconfirmableWrite::PresharedKey {
                        public_key: &peer.public_key,
                        key,
                    })
            }
            PeerMutation::Update(peer) => match &peer.preshared_key {
                FieldUpdate::Set(key) => Some(UnconfirmableWrite::PresharedKey {
                    public_key: &peer.public_key,
                    key,
                }),
                FieldUpdate::Keep | FieldUpdate::Clear => None,
            },
            PeerMutation::Remove { .. } => None,
        },
        _ => None,
    }
}

/// Observes, plans, applies, and verifies one desired managed interface.
#[allow(dead_code)]
pub(crate) fn apply_with_backend(
    desired: &DesiredManagedInterface,
    backend: &impl ReconcileBackend,
) -> Result<ApplyReceipt, ReconcileError> {
    apply_with_backend_and_cache(desired, backend, None)
}

#[allow(dead_code)]
pub(crate) fn apply_with_backend_and_cache(
    desired: &DesiredManagedInterface,
    backend: &impl ReconcileBackend,
    psk_cache: Option<&PresharedKeyApplyCache>,
) -> Result<ApplyReceipt, ReconcileError> {
    let before = backend.observe(&desired.interface, &desired.owner_tag)?;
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
    if let Err(MutationBatchError {
        index,
        error,
        partial_mutation,
    }) = backend.apply_mutations(&desired.interface, plan.mutations)
    {
        let completed_actions = index;
        let failed = planned_mutations.get(index);
        let attempted = planned_mutations
            .get(..=index)
            .unwrap_or(planned_mutations.as_slice());
        let observed_after = backend.observe(&desired.interface, &desired.owner_tag).ok();
        let raced_to_desired = observed_after.as_ref().is_some_and(|observed| {
            plan_execution(desired, observed, psk_cache)
                .is_ok_and(|remaining| plan_reached(&remaining, attempted, failed))
        });
        return Ok(ApplyReceipt {
            interface: desired.interface.clone(),
            status: failure_status(completed_actions, partial_mutation, raced_to_desired),
            failed_action: Some(planned_actions[index].clone()),
            failure: (!raced_to_desired).then_some(failure_category(&error)),
            planned_actions,
            completed_actions,
            observed_after,
        });
    }
    let completed_actions = mutation_count;
    let observed_after = match backend.observe(&desired.interface, &desired.owner_tag) {
        Ok(observed) => observed,
        Err(error) => {
            return Ok(ApplyReceipt {
                interface: desired.interface.clone(),
                status: ApplyStatus::VerificationFailed,
                planned_actions,
                completed_actions,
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
        completed_actions,
        failed_action: None,
        failure: (!converged).then_some(SafeFailureCategory::KernelRejected),
        observed_after: Some(observed_after),
    })
}

/// Classifies a failed mutation batch into the receipt status.
///
/// A mutation that partially applied and could not be rolled back is a partial
/// failure even when no planned action completed as a whole.
pub(crate) fn failure_status(
    completed_actions: usize,
    partial_mutation: bool,
    raced_to_desired: bool,
) -> ApplyStatus {
    if raced_to_desired {
        ApplyStatus::AlreadyConverged
    } else if completed_actions == 0 && !partial_mutation {
        ApplyStatus::FailedBeforeMutation
    } else {
        ApplyStatus::PartialFailure
    }
}

/// Maps a backend failure onto the portable, secret-safe failure vocabulary.
pub(crate) fn failure_category(error: &ReconcileError) -> SafeFailureCategory {
    match error {
        ReconcileError::BackendFailure | ReconcileError::ResourceLimitExceeded => {
            SafeFailureCategory::BackendFailure
        }
        ReconcileError::OwnershipRequired
        | ReconcileError::Conflict
        | ReconcileError::WrongLinkKind
        | ReconcileError::OwnerTagMissing
        | ReconcileError::OwnerTagForeign
        | ReconcileError::OwnerTagDuplicated
        | ReconcileError::UnlistedResourceOnDelete
        | ReconcileError::InvalidDesiredState
        | ReconcileError::DuplicateResource => SafeFailureCategory::Conflict,
        ReconcileError::WireGuard(error) => match error {
            WireGuardValidationError::PermissionDenied => SafeFailureCategory::PermissionDenied,
            WireGuardValidationError::UnsupportedBackend => SafeFailureCategory::Unsupported,
            WireGuardValidationError::KernelRejected => SafeFailureCategory::KernelRejected,
            WireGuardValidationError::InterfaceUnavailable
            | WireGuardValidationError::BackendFailure => SafeFailureCategory::BackendFailure,
            WireGuardValidationError::EmptyPatch
            | WireGuardValidationError::InvalidListenPort
            | WireGuardValidationError::InvalidKeepalive
            | WireGuardValidationError::EmptyPeerPatch
            | WireGuardValidationError::TooManyAllowedIps
            | WireGuardValidationError::DuplicateAllowedIp
            | WireGuardValidationError::ConflictingAllowedIps
            | WireGuardValidationError::InvalidEndpoint
            | WireGuardValidationError::PeerAlreadyExists
            | WireGuardValidationError::PeerNotFound
            | WireGuardValidationError::InvalidKey
            | WireGuardValidationError::InvalidBackendInput => SafeFailureCategory::Conflict,
        },
    }
}

/// The portable plan summary for one desired managed interface.
pub(crate) fn plan_with_backend(
    desired: &DesiredManagedInterface,
    backend: &impl ReconcileBackend,
    psk_cache: Option<&PresharedKeyApplyCache>,
) -> Result<ReconcilePlanSummary, ReconcileError> {
    let observed = backend.observe(&desired.interface, &desired.owner_tag)?;
    Ok(super::planner::plan_execution(desired, &observed, psk_cache)?.summary)
}

#[cfg(test)]
mod tests {
    use super::super::model::{
        DesiredManagedPeer, DesiredWireGuardConfiguration, LinkLifecycle, ObservedLinkKind,
        OwnershipDeclaration,
    };
    use super::*;
    use crate::domain::{
        DataplaneProtocol, InstallationId, InterfaceId, InterfaceName, PresharedKey, PublicKey,
    };
    use crate::wireguard::{
        derive_public_key, ObservedWireGuardDevice, ObservedWireGuardPeer, PeerMutation,
        WireGuardValidationError,
    };

    #[test]
    fn failure_status_distinguishes_no_mutation_from_leftover_state() {
        assert_eq!(
            failure_status(0, false, false),
            ApplyStatus::FailedBeforeMutation
        );
        assert_eq!(failure_status(0, true, false), ApplyStatus::PartialFailure);
        assert_eq!(failure_status(2, false, false), ApplyStatus::PartialFailure);
        assert_eq!(failure_status(0, true, true), ApplyStatus::AlreadyConverged);
    }

    struct PresharedKeyBackend {
        state: std::sync::Mutex<ObservedManagedInterface>,
    }

    impl ReconcileBackend for PresharedKeyBackend {
        fn observe(
            &self,
            interface: &InterfaceName,
            owner_tag: &OwnerTag,
        ) -> Result<ObservedManagedInterface, ReconcileError> {
            let state = self
                .state
                .lock()
                .map_err(|_| ReconcileError::BackendFailure)?;
            if state.interface != *interface
                || state.interface_alias.as_deref() != Some(&owner_tag.as_str())
            {
                return Err(ReconcileError::OwnershipRequired);
            }
            Ok(state.clone())
        }

        fn apply(
            &self,
            _interface: &InterfaceName,
            mutation: Mutation,
        ) -> Result<(), ReconcileError> {
            let Mutation::ConfigureWireGuard(patch) = mutation else {
                return Err(ReconcileError::BackendFailure);
            };
            let mut state = self
                .state
                .lock()
                .map_err(|_| ReconcileError::BackendFailure)?;
            let device = state
                .wireguard
                .as_mut()
                .ok_or(ReconcileError::WrongLinkKind)?;
            if let Some(PeerMutation::Add(peer)) = patch.peer {
                device.peers.push(ObservedWireGuardPeer {
                    public_key: peer.public_key,
                    allowed_ips: peer.allowed_ips,
                    persistent_keepalive_seconds: peer.persistent_keepalive_seconds,
                    endpoint: peer.endpoint,
                    latest_handshake: None,
                    rx_bytes: None,
                    tx_bytes: None,
                    preshared_key_configured: peer.preshared_key.is_some(),
                });
            }
            Ok(())
        }
    }

    #[test]
    fn a_fresh_peer_with_a_preshared_key_verifies_as_applied() {
        let keypair = crate::wireguard::generate_keypair().unwrap();
        let public_key =
            PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap();
        let preshared_key =
            PresharedKey::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into()).unwrap();
        let owner_tag = OwnerTag::new(InstallationId::new(), InterfaceId::new());
        let interface: InterfaceName = "wg-test".parse().unwrap();
        let desired = DesiredManagedInterface {
            interface: interface.clone(),
            owner_tag,
            ownership: OwnershipDeclaration::Managed,
            lifecycle: LinkLifecycle::Present,
            admin_up: Some(true),
            link_mtu: None,
            dataplane_protocol: DataplaneProtocol::WireGuard,
            amnezia_profile: None,
            wireguard: Some(DesiredWireGuardConfiguration {
                private_key: keypair.private_key.clone(),
                listen_port: 51820,
                peers: vec![DesiredManagedPeer {
                    public_key: public_key.clone(),
                    preshared_key: Some(preshared_key.clone()),
                    allowed_ips: vec!["10.9.0.2/32".parse().unwrap()],
                    persistent_keepalive_seconds: Some(25),
                    endpoint: Some("198.51.100.8:51820".parse().unwrap()),
                }],
                manage_all_peers: true,
            }),
            addresses: Vec::new(),
            routes: Vec::new(),
        };
        let observed = ObservedManagedInterface {
            interface: interface.clone(),
            ifindex: Some(7),
            link_kind: Some(ObservedLinkKind::WireGuard),
            admin_up: Some(true),
            link_mtu: None,
            addresses: Vec::new(),
            routes: Vec::new(),
            unsupported_route_count: 0,
            interface_alias: Some(desired.owner_tag.as_str()),
            duplicate_owner_tag: false,
            wireguard: Some(ObservedWireGuardDevice {
                interface: interface.clone(),
                public_key: Some(
                    derive_public_key(&desired.wireguard.as_ref().unwrap().private_key).unwrap(),
                ),
                listen_port: Some(51820),
                peers: Vec::new(),
            }),
        };
        let backend = PresharedKeyBackend {
            state: std::sync::Mutex::new(observed),
        };
        let cache = PresharedKeyApplyCache::default();

        let receipt = apply_with_backend_and_cache(&desired, &backend, Some(&cache)).unwrap();
        assert_eq!(receipt.status, ApplyStatus::Applied);
        assert_eq!(receipt.completed_actions, 1);
        assert!(receipt.failure.is_none());
        assert!(cache.satisfied(&interface, &public_key, &preshared_key));

        let unchanged = apply_with_backend_and_cache(&desired, &backend, Some(&cache)).unwrap();
        assert_eq!(unchanged.status, ApplyStatus::NoChange);
    }

    #[test]
    fn failure_category_maps_ownership_and_validation_failures_to_conflict() {
        for error in [
            ReconcileError::OwnershipRequired,
            ReconcileError::Conflict,
            ReconcileError::WrongLinkKind,
            ReconcileError::OwnerTagMissing,
            ReconcileError::OwnerTagForeign,
            ReconcileError::OwnerTagDuplicated,
            ReconcileError::UnlistedResourceOnDelete,
            ReconcileError::InvalidDesiredState,
            ReconcileError::DuplicateResource,
        ] {
            assert_eq!(
                failure_category(&error),
                SafeFailureCategory::Conflict,
                "{error:?}"
            );
        }
        for error in [
            WireGuardValidationError::ConflictingAllowedIps,
            WireGuardValidationError::PeerNotFound,
            WireGuardValidationError::InvalidEndpoint,
        ] {
            assert_eq!(
                failure_category(&ReconcileError::WireGuard(error)),
                SafeFailureCategory::Conflict
            );
        }
    }

    #[test]
    fn failure_category_preserves_permission_unsupported_and_kernel_outcomes() {
        assert_eq!(
            failure_category(&ReconcileError::WireGuard(
                WireGuardValidationError::PermissionDenied
            )),
            SafeFailureCategory::PermissionDenied
        );
        assert_eq!(
            failure_category(&ReconcileError::WireGuard(
                WireGuardValidationError::UnsupportedBackend
            )),
            SafeFailureCategory::Unsupported
        );
        assert_eq!(
            failure_category(&ReconcileError::WireGuard(
                WireGuardValidationError::KernelRejected
            )),
            SafeFailureCategory::KernelRejected
        );
        assert_eq!(
            failure_category(&ReconcileError::BackendFailure),
            SafeFailureCategory::BackendFailure
        );
        assert_eq!(
            failure_category(&ReconcileError::ResourceLimitExceeded),
            SafeFailureCategory::BackendFailure
        );
    }
}
