//! Operation dispatch and domain-error projection.
//!
//! Routing is closed: the request operation selects exactly one typed backend
//! call. Domain errors are projected onto the fixed protocol error set without
//! leaking backend detail.

use super::wire::{
    ProtocolError, RequestEnvelope, RequestOperation, ResponseBody, ResponseEnvelope,
    PROTOCOL_VERSION,
};
use crate::aggregate::{ApplyRejection, GenerationRejection, IntentError, PlanRejection};
use crate::firewall::{FirewallError, FirewallFailure};
use crate::protocol::capability::NetworkCapabilitySnapshot;
use crate::reconcile::{ApplyStatus, ReconcileError, SafeFailureCategory};
use crate::wireguard::WireGuardValidationError;
use std::path::Path;

pub(crate) struct DispatchTargets<'a> {
    pub runtime_directory: &'a Path,
    pub wireguard: &'a crate::wireguard::WireGuardBackend,
    pub aggregate: &'a crate::aggregate::AggregateCoordinator,
}

pub(crate) fn dispatch(
    targets: &DispatchTargets<'_>,
    request: RequestEnvelope,
) -> ResponseEnvelope {
    if request.protocol_version != PROTOCOL_VERSION {
        return ResponseEnvelope::failure(request.request_id, ProtocolError::UnsupportedVersion);
    }
    let result = match request.operation {
        RequestOperation::Ping => Ok(ResponseBody::Pong {
            service: "wg-basic-netd".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        }),
        RequestOperation::InspectCapabilities => Ok(ResponseBody::Capabilities(
            NetworkCapabilitySnapshot::observe(targets.runtime_directory),
        )),
        RequestOperation::ObserveWireGuardDevice {
            interface,
            dataplane_protocol,
        } => targets
            .wireguard
            .observe_device(&interface, dataplane_protocol)
            .map(ResponseBody::WireGuardDevice)
            .map_err(map_wireguard_error),
        RequestOperation::ApplyWireGuardDevice {
            interface,
            dataplane_protocol,
            patch,
        } => targets
            .wireguard
            .apply_patch(&interface, dataplane_protocol, patch)
            .map(ResponseBody::WireGuardApplied)
            .map_err(map_wireguard_error),
        RequestOperation::PlanManagedInterface { desired } => targets
            .aggregate
            .plan_managed_interface(&desired)
            .map(ResponseBody::ManagedInterfacePlan)
            .map_err(map_reconcile_error),
        RequestOperation::ApplyManagedInterface { desired } => targets
            .aggregate
            .apply_managed_interface(&desired)
            .map(ResponseBody::ManagedInterfaceApplied)
            .map_err(map_reconcile_error),
        RequestOperation::PlanNetworkPolicy {
            installation_id,
            wireguard_interface,
            policy,
        } => targets
            .aggregate
            .plan_network_policy(installation_id, &wireguard_interface, policy.as_ref())
            .map(ResponseBody::NetworkPolicyPlan)
            .map_err(map_firewall_error),
        RequestOperation::ApplyNetworkPolicy {
            installation_id,
            wireguard_interface,
            policy,
        } => targets
            .aggregate
            .apply_network_policy(installation_id, &wireguard_interface, policy.as_ref())
            .map(ResponseBody::NetworkPolicyApplied)
            .map_err(map_firewall_error),
        RequestOperation::PlanInstallationNetworkIntent { intent } => targets
            .aggregate
            .plan(&intent)
            .map(|plan| {
                ResponseBody::InstallationNetworkPlanned(
                    crate::protocol::wire::InstallationNetworkPlanBody {
                        installation_id: plan.installation_id,
                        generation: plan.generation,
                        enabling: plan.enabling,
                        interface_plan: plan.interface_plan,
                        firewall_plan: plan.firewall_plan,
                    },
                )
            })
            .map_err(|rejection| match rejection {
                PlanRejection::Interface(inner) => map_reconcile_error(inner),
                PlanRejection::Firewall(inner) => map_firewall_error(inner),
                PlanRejection::InvalidIntent(inner) => map_intent_error(inner),
                PlanRejection::GenerationRejected(inner) => map_generation_rejection(inner),
            }),
        RequestOperation::ApplyInstallationNetworkIntent { intent } => targets
            .aggregate
            .apply(&intent)
            .map(|receipt| {
                ResponseBody::InstallationNetworkApplied(
                    crate::protocol::wire::InstallationNetworkApplyBody {
                        installation_id: receipt.installation_id,
                        generation: receipt.generation,
                        status: receipt.status,
                        interface: receipt.interface,
                        firewall: receipt.firewall,
                        failed_layer: receipt.failed_layer,
                        observed_after: receipt.observed_after,
                    },
                )
            })
            .map_err(map_aggregate_error),
    };
    ResponseEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id: request.request_id,
        result,
    }
}

fn map_firewall_error(error: FirewallError) -> ProtocolError {
    match error {
        FirewallError::InvalidPolicy => ProtocolError::InvalidInput,
        FirewallError::ResourceLimitExceeded => ProtocolError::BackendFailure,
        FirewallError::TableOwnershipConflict
        | FirewallError::LegacyTableOwnership
        | FirewallError::ForeignNetNat => ProtocolError::Conflict,
        FirewallError::PermissionDenied => ProtocolError::PermissionDenied,
        FirewallError::Unsupported => ProtocolError::UnsupportedBackend,
        FirewallError::BackendFailure => ProtocolError::BackendFailure,
        // An anchor whose ownership cannot be proven is an ownership
        // conflict, exactly as a table whose ownership cannot be proven is:
        // somebody else's rules are in the way.
        FirewallError::AnchorConflict => ProtocolError::Conflict,
        // The host is not in a state that can carry the requested forwarding.
        // That is a host-state precondition, not a malformed request, and the
        // operator has to change the host rather than the request.
        FirewallError::ForwardingDisabled
        | FirewallError::FilterMissing
        | FirewallError::FilterDrift
        | FirewallError::MissingReturnRoute
        | FirewallError::RouteConflict
        | FirewallError::UnsupportedTopology
        // The administrator's PF configuration does not invoke the
        // installation anchor in every required rule class, and the anchor's
        // NAT rules are not the rendered policy. Both are host-state
        // preconditions that the operator has to change.
        | FirewallError::GatewayAttachmentMissing
        | FirewallError::NatDrift => ProtocolError::UnsupportedBackend,
    }
}

fn map_failure_category(failure: SafeFailureCategory) -> ProtocolError {
    match failure {
        SafeFailureCategory::PermissionDenied => ProtocolError::PermissionDenied,
        SafeFailureCategory::Unsupported => ProtocolError::UnsupportedBackend,
        SafeFailureCategory::Conflict => ProtocolError::Conflict,
        SafeFailureCategory::KernelRejected => ProtocolError::KernelRejected,
        SafeFailureCategory::BackendFailure => ProtocolError::BackendFailure,
    }
}

fn map_firewall_failure(failure: FirewallFailure) -> ProtocolError {
    match failure {
        FirewallFailure::PermissionDenied => ProtocolError::PermissionDenied,
        FirewallFailure::Unsupported => ProtocolError::UnsupportedBackend,
        FirewallFailure::Conflict | FirewallFailure::AnchorConflict => ProtocolError::Conflict,
        FirewallFailure::BackendFailure => ProtocolError::BackendFailure,
        FirewallFailure::ForwardingDisabled
        | FirewallFailure::FilterMissing
        | FirewallFailure::FilterDrift
        | FirewallFailure::MissingReturnRoute
        | FirewallFailure::RouteConflict
        | FirewallFailure::UnsupportedTopology
        | FirewallFailure::GatewayAttachmentMissing
        | FirewallFailure::NatDrift => ProtocolError::UnsupportedBackend,
    }
}

/// Verification failures are fail-fast, preserving a permanent cause when the
/// layer recorded one and otherwise naming a kernel verification rejection.
fn map_interface_verification_failure(failure: Option<SafeFailureCategory>) -> ProtocolError {
    match failure {
        Some(SafeFailureCategory::PermissionDenied) => ProtocolError::PermissionDenied,
        Some(SafeFailureCategory::Unsupported) => ProtocolError::UnsupportedBackend,
        Some(SafeFailureCategory::Conflict) => ProtocolError::Conflict,
        Some(SafeFailureCategory::KernelRejected | SafeFailureCategory::BackendFailure) | None => {
            ProtocolError::KernelRejected
        }
    }
}

fn map_firewall_verification_failure(failure: Option<FirewallFailure>) -> ProtocolError {
    match failure {
        Some(FirewallFailure::PermissionDenied) => ProtocolError::PermissionDenied,
        Some(FirewallFailure::Unsupported) => ProtocolError::UnsupportedBackend,
        Some(FirewallFailure::Conflict | FirewallFailure::AnchorConflict) => {
            ProtocolError::Conflict
        }
        _ => ProtocolError::KernelRejected,
    }
}

fn map_intent_error(error: IntentError) -> ProtocolError {
    match error {
        IntentError::GenerationOutOfRange => ProtocolError::InvalidInput,
        IntentError::InvalidInterface(inner) => map_reconcile_error(inner),
        _ => ProtocolError::InvalidInput,
    }
}

fn map_generation_rejection(error: GenerationRejection) -> ProtocolError {
    // A stale generation and a foreign installation identity are both stable
    // conflict categories, so no new protocol error variant is needed.
    match error {
        GenerationRejection::InstallationMismatch | GenerationRejection::Stale { .. } => {
            ProtocolError::Conflict
        }
    }
}

fn map_aggregate_error(error: ApplyRejection) -> ProtocolError {
    match error {
        ApplyRejection::InvalidIntent(intent) => match intent {
            IntentError::GenerationOutOfRange => ProtocolError::InvalidInput,
            IntentError::InvalidInterface(inner) => map_reconcile_error(inner),
            _ => ProtocolError::InvalidInput,
        },
        ApplyRejection::GenerationRejected(rejection) => match rejection {
            GenerationRejection::InstallationMismatch => ProtocolError::Conflict,
            GenerationRejection::Stale { .. } => ProtocolError::Conflict,
        },
        ApplyRejection::Interface(inner) => map_reconcile_error(inner),
        ApplyRejection::InterfaceLayerIncomplete { receipt } => {
            // A verification failure is fail-fast. Otherwise the layer's
            // failure category is projected directly, so a permanent refusal
            // is not hidden behind a retryable partial-failure answer just
            // because an earlier action already ran.
            if receipt.status == ApplyStatus::VerificationFailed {
                map_interface_verification_failure(receipt.failure)
            } else {
                receipt
                    .failure
                    .map(map_failure_category)
                    .unwrap_or(ProtocolError::InternalFailure)
            }
        }
        ApplyRejection::Firewall(inner) => map_firewall_error(inner),
        ApplyRejection::FirewallDuringApply { error, .. } => map_firewall_error(error),
        ApplyRejection::FirewallLayerIncomplete { firewall } => {
            if firewall.status == ApplyStatus::VerificationFailed {
                map_firewall_verification_failure(firewall.failure)
            } else {
                firewall
                    .failure
                    .map(map_firewall_failure)
                    .unwrap_or(ProtocolError::InternalFailure)
            }
        }
    }
}

fn map_reconcile_error(error: ReconcileError) -> ProtocolError {
    match error {
        ReconcileError::InvalidDesiredState | ReconcileError::DuplicateResource => {
            ProtocolError::InvalidInput
        }
        ReconcileError::ResourceLimitExceeded => ProtocolError::BackendFailure,
        // An absent, foreign, or duplicated durable owner tag is a conflict:
        // wg-basic cannot prove it owns the link, so it refuses authoritatively.
        ReconcileError::OwnershipRequired
        | ReconcileError::WrongLinkKind
        | ReconcileError::Conflict
        | ReconcileError::OwnerTagMissing
        | ReconcileError::OwnerTagForeign
        | ReconcileError::OwnerTagDuplicated
        | ReconcileError::UnlistedResourceOnDelete => ProtocolError::Conflict,
        ReconcileError::BackendFailure => ProtocolError::BackendFailure,
        ReconcileError::WireGuard(error) => map_wireguard_error(error),
    }
}

fn map_wireguard_error(error: WireGuardValidationError) -> ProtocolError {
    match error {
        WireGuardValidationError::PeerNotFound | WireGuardValidationError::InterfaceUnavailable => {
            ProtocolError::NotFound
        }
        WireGuardValidationError::PeerAlreadyExists
        | WireGuardValidationError::ConflictingAllowedIps => ProtocolError::Conflict,
        WireGuardValidationError::PermissionDenied => ProtocolError::PermissionDenied,
        WireGuardValidationError::UnsupportedBackend => ProtocolError::UnsupportedBackend,
        WireGuardValidationError::KernelRejected => ProtocolError::KernelRejected,
        WireGuardValidationError::InvalidKey | WireGuardValidationError::InvalidBackendInput => {
            ProtocolError::InvalidInput
        }
        WireGuardValidationError::BackendFailure => ProtocolError::BackendFailure,
        _ => ProtocolError::InvalidInput,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::FirewallApplyReceipt;
    use crate::reconcile::ApplyReceipt;

    fn interface_receipt(
        status: ApplyStatus,
        completed_actions: usize,
        failure: Option<SafeFailureCategory>,
    ) -> ApplyReceipt {
        ApplyReceipt {
            interface: "wg0".parse().unwrap(),
            status,
            planned_actions: Vec::new(),
            completed_actions,
            failed_action: None,
            failure,
            observed_after: None,
        }
    }

    fn firewall_receipt(
        status: ApplyStatus,
        failure: Option<FirewallFailure>,
    ) -> FirewallApplyReceipt {
        FirewallApplyReceipt {
            wireguard_interface: "wg0".parse().unwrap(),
            status,
            actions: Vec::new(),
            forwarding_changed: false,
            table_changed: false,
            failure,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn incomplete_interface_layer_keeps_category_and_retries_partial_progress() {
        let permission_denied = ApplyRejection::InterfaceLayerIncomplete {
            receipt: Box::new(interface_receipt(
                ApplyStatus::FailedBeforeMutation,
                0,
                Some(SafeFailureCategory::PermissionDenied),
            )),
        };
        assert_eq!(
            map_aggregate_error(permission_denied),
            ProtocolError::PermissionDenied
        );

        let conflict = ApplyRejection::InterfaceLayerIncomplete {
            receipt: Box::new(interface_receipt(
                ApplyStatus::FailedBeforeMutation,
                0,
                Some(SafeFailureCategory::Conflict),
            )),
        };
        assert_eq!(map_aggregate_error(conflict), ProtocolError::Conflict);

        let uncategorized = ApplyRejection::InterfaceLayerIncomplete {
            receipt: Box::new(interface_receipt(ApplyStatus::VerificationFailed, 0, None)),
        };
        assert_eq!(
            map_aggregate_error(uncategorized),
            ProtocolError::KernelRejected
        );

        let partial_permission = ApplyRejection::InterfaceLayerIncomplete {
            receipt: Box::new(interface_receipt(
                ApplyStatus::PartialFailure,
                1,
                Some(SafeFailureCategory::PermissionDenied),
            )),
        };
        assert_eq!(
            map_aggregate_error(partial_permission),
            ProtocolError::PermissionDenied,
            "completed actions must not hide a permanent refusal"
        );

        let partial_backend = ApplyRejection::InterfaceLayerIncomplete {
            receipt: Box::new(interface_receipt(
                ApplyStatus::PartialFailure,
                1,
                Some(SafeFailureCategory::BackendFailure),
            )),
        };
        assert_eq!(
            map_aggregate_error(partial_backend),
            ProtocolError::BackendFailure
        );

        let verification_backend = ApplyRejection::InterfaceLayerIncomplete {
            receipt: Box::new(interface_receipt(
                ApplyStatus::VerificationFailed,
                1,
                Some(SafeFailureCategory::BackendFailure),
            )),
        };
        assert_eq!(
            map_aggregate_error(verification_backend),
            ProtocolError::KernelRejected
        );

        let verification_permission = ApplyRejection::InterfaceLayerIncomplete {
            receipt: Box::new(interface_receipt(
                ApplyStatus::VerificationFailed,
                1,
                Some(SafeFailureCategory::PermissionDenied),
            )),
        };
        assert_eq!(
            map_aggregate_error(verification_permission),
            ProtocolError::PermissionDenied
        );
    }

    #[test]
    fn incomplete_firewall_layer_maps_pre_mutation_failures_and_retries_changed_state() {
        let anchor_conflict = ApplyRejection::FirewallLayerIncomplete {
            firewall: Box::new(firewall_receipt(
                ApplyStatus::FailedBeforeMutation,
                Some(FirewallFailure::AnchorConflict),
            )),
        };
        assert_eq!(
            map_aggregate_error(anchor_conflict),
            ProtocolError::Conflict
        );

        let forwarding = ApplyRejection::FirewallLayerIncomplete {
            firewall: Box::new(firewall_receipt(
                ApplyStatus::FailedBeforeMutation,
                Some(FirewallFailure::ForwardingDisabled),
            )),
        };
        assert_eq!(
            map_aggregate_error(forwarding),
            ProtocolError::UnsupportedBackend
        );

        let uncategorized = ApplyRejection::FirewallLayerIncomplete {
            firewall: Box::new(firewall_receipt(ApplyStatus::FailedBeforeMutation, None)),
        };
        assert_eq!(
            map_aggregate_error(uncategorized),
            ProtocolError::InternalFailure
        );

        let after_change_permission = ApplyRejection::FirewallLayerIncomplete {
            firewall: Box::new(firewall_receipt(
                ApplyStatus::VerificationFailed,
                Some(FirewallFailure::PermissionDenied),
            )),
        };
        assert_eq!(
            map_aggregate_error(after_change_permission),
            ProtocolError::PermissionDenied
        );

        let after_change_backend = ApplyRejection::FirewallLayerIncomplete {
            firewall: Box::new(firewall_receipt(
                ApplyStatus::VerificationFailed,
                Some(FirewallFailure::BackendFailure),
            )),
        };
        assert_eq!(
            map_aggregate_error(after_change_backend),
            ProtocolError::KernelRejected
        );

        let partial_backend = ApplyRejection::FirewallLayerIncomplete {
            firewall: Box::new(firewall_receipt(
                ApplyStatus::PartialFailure,
                Some(FirewallFailure::BackendFailure),
            )),
        };
        assert_eq!(
            map_aggregate_error(partial_backend),
            ProtocolError::BackendFailure
        );

        let partial_conflict = ApplyRejection::FirewallLayerIncomplete {
            firewall: Box::new(firewall_receipt(
                ApplyStatus::PartialFailure,
                Some(FirewallFailure::AnchorConflict),
            )),
        };
        assert_eq!(
            map_aggregate_error(partial_conflict),
            ProtocolError::Conflict
        );
    }

    #[test]
    fn resource_limit_errors_map_to_backend_failure_like_their_receipts() {
        assert_eq!(
            map_firewall_error(FirewallError::ResourceLimitExceeded),
            ProtocolError::BackendFailure
        );
        assert_eq!(
            map_reconcile_error(ReconcileError::ResourceLimitExceeded),
            ProtocolError::BackendFailure
        );
        assert_eq!(
            map_aggregate_error(ApplyRejection::Firewall(
                FirewallError::ResourceLimitExceeded
            )),
            ProtocolError::BackendFailure
        );
        assert_eq!(
            map_aggregate_error(ApplyRejection::Interface(
                ReconcileError::ResourceLimitExceeded
            )),
            ProtocolError::BackendFailure
        );
    }

    #[test]
    fn firewall_during_apply_preserves_the_failure_category() {
        let interface = interface_receipt(ApplyStatus::Applied, 1, None);
        for (error, expected) in [
            (
                FirewallError::Unsupported,
                ProtocolError::UnsupportedBackend,
            ),
            (
                FirewallError::TableOwnershipConflict,
                ProtocolError::Conflict,
            ),
            (
                FirewallError::PermissionDenied,
                ProtocolError::PermissionDenied,
            ),
            (FirewallError::BackendFailure, ProtocolError::BackendFailure),
        ] {
            let rejection = ApplyRejection::FirewallDuringApply {
                interface: Box::new(interface.clone()),
                error,
            };
            assert_eq!(map_aggregate_error(rejection), expected);
        }
    }
}
