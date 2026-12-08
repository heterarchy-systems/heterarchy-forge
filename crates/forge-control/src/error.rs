pub use forge_wire::{
    ControlError, ControlErrorCategory, ControlErrorCode, ControlErrorDetails, ControlErrorView,
    ControlOperationOutcome, ControlRecoveryAction,
};

#[cfg(test)]
mod tests {
    use super::*;
    use forge_domain::{ActivityId, ApprovalRequestId, ExecutionId, WriterLeaseId};
    use uuid::Uuid;

    #[test]
    fn ordinary_service_error_stays_unknown_without_admission_proof() {
        let view = ControlErrorView::from_service(ControlErrorCode::FileConflict, false);
        assert_eq!(view.category(), ControlErrorCategory::SourcePrecondition);
        assert_eq!(view.outcome(), ControlOperationOutcome::Unknown);
        assert!(!view.retryable());
        assert_eq!(view.recovery_action(), ControlRecoveryAction::ReadSource);
    }

    #[test]
    fn home_transfer_fenced_code_has_stable_revision_conflict_guidance() {
        let view = ControlErrorView::from_service(ControlErrorCode::HomeTransferFenced, false);
        assert_eq!(
            ControlErrorCode::HomeTransferFenced.as_str(),
            "CONTROL_HOME_TRANSFER_FENCED"
        );
        assert_eq!(view.category(), ControlErrorCategory::RevisionConflict);
        assert_eq!(view.recovery_action(), ControlRecoveryAction::RefreshWork);
        assert_eq!(view.outcome(), ControlOperationOutcome::Unknown);
        assert!(!view.retryable());
        assert!(view.summary().contains("new work is paused"));
    }

    #[test]
    fn structured_details_survive_view_and_after_admission() {
        let lease_id = WriterLeaseId::from_uuid(Uuid::from_u128(7));
        let details = ControlErrorDetails::WriterLeaseConflict { lease_id };
        let error = ControlError::new(ControlErrorCode::WriterLeaseConflict).with_details(details);
        assert_eq!(error.details(), details);
        assert_eq!(error.view().details(), details);
        assert_eq!(error.view().after_admission().details(), details);
    }

    #[test]
    fn catalog_change_uses_command_list_guidance_without_execution_target() {
        let view = ControlErrorView::unknown(ControlErrorCode::CommandCatalogChanged);
        assert_eq!(view.category(), ControlErrorCategory::CapabilitySurface);
        assert_eq!(
            view.recovery_action(),
            ControlRecoveryAction::RefreshCapabilities
        );
        assert!(view.recovery_hint().contains("command_list"));
        assert!(view.recovery_hint().contains("new execution ID"));
        assert_eq!(view.details(), ControlErrorDetails::None);
        assert_eq!(view.outcome(), ControlOperationOutcome::Unknown);
    }

    #[test]
    fn only_explicit_pre_admission_capacity_rejection_is_retryable() {
        let retryable = ControlErrorView::retryable_admission();
        assert_eq!(retryable.outcome(), ControlOperationOutcome::NotAdmitted);
        assert!(retryable.retryable());

        let unknown = ControlErrorView::unknown(ControlErrorCode::CapacityExceeded);
        assert_eq!(unknown.outcome(), ControlOperationOutcome::Unknown);
        assert!(!unknown.retryable());
    }

    #[test]
    fn committed_failure_preserves_readback_only_guidance() {
        let error = ControlError::committed();
        let view = error.view();
        assert!(view.committed());
        assert_eq!(
            view.outcome(),
            ControlOperationOutcome::CommittedButUnconfirmed
        );
        assert!(!view.retryable());
        assert_eq!(view.recovery_action(), ControlRecoveryAction::ReadBack);
    }

    #[test]
    fn durable_target_details_choose_object_specific_guidance() {
        let approval = ControlErrorView::unknown(ControlErrorCode::ExecutionProvenanceConflict)
            .with_details(ControlErrorDetails::ApprovalTarget {
                approval_id: ApprovalRequestId::from_uuid(Uuid::from_u128(10)),
                execution_id: ExecutionId::from_uuid(Uuid::from_u128(11)),
            });
        assert_eq!(
            approval.recovery_action(),
            ControlRecoveryAction::InspectApproval
        );

        let execution = ControlErrorView::unknown(ControlErrorCode::ExecutionConflict)
            .with_details(ControlErrorDetails::ExecutionTarget {
                execution_id: ExecutionId::from_uuid(Uuid::from_u128(12)),
            });
        assert_eq!(
            execution.recovery_action(),
            ControlRecoveryAction::InspectExecution
        );
        assert_eq!(
            ControlErrorView::unknown(ControlErrorCode::ExecutionConflict).recovery_action(),
            ControlRecoveryAction::InspectAdmission
        );
        assert_eq!(
            ControlErrorView::unknown(ControlErrorCode::ExecutionNotFound).recovery_action(),
            ControlRecoveryAction::InspectAdmission
        );
        assert_eq!(
            ControlErrorCode::ExecutionConflict.recovery_action(),
            ControlRecoveryAction::InspectAdmission
        );
        assert_eq!(
            ControlErrorCode::ExecutionProvenanceConflict.recovery_action(),
            ControlRecoveryAction::InspectAdmission
        );
        assert_eq!(
            ControlErrorView::unknown(ControlErrorCode::ExecutionConflict).outcome(),
            ControlOperationOutcome::Unknown
        );
        let successor = ControlErrorView::unknown(ControlErrorCode::ActivityConflict).with_details(
            ControlErrorDetails::ActivitySuccessorTarget {
                predecessor_activity_id: ActivityId::from_uuid(Uuid::from_u128(13)),
                successor_activity_id: ActivityId::from_uuid(Uuid::from_u128(14)),
            },
        );
        assert_eq!(
            successor.recovery_action(),
            ControlRecoveryAction::InspectActivity
        );
    }

    #[test]
    fn request_admission_and_reply_loss_have_different_guidance() {
        use crate::ControlClientError;
        let rejected = ControlClientError::WorkerClosed.view();
        let lost = ControlClientError::ResponseDropped.view();
        assert_eq!(rejected.code(), lost.code());
        assert_eq!(rejected.outcome(), ControlOperationOutcome::NotAdmitted);
        assert_eq!(rejected.recovery_action(), ControlRecoveryAction::Reconnect);
        assert_eq!(lost.outcome(), ControlOperationOutcome::Unknown);
        assert_eq!(lost.recovery_action(), ControlRecoveryAction::ReadBack);
        assert!(!lost.retryable());
        assert!(ControlClientError::QueueFull.view().retryable());
    }

    #[test]
    fn coordinator_projection_preserves_nested_commit_and_unknown_journal() {
        use crate::{
            ControlClientError, ForgeApprovalCoordinatorError, ForgeExecutionCoordinatorError,
        };
        let committed =
            ForgeApprovalCoordinatorError::Execution(ForgeExecutionCoordinatorError::Control(
                ControlClientError::Service(ControlError::committed()),
            ))
            .view();
        assert!(committed.committed());
        assert_eq!(
            committed.outcome(),
            ControlOperationOutcome::CommittedButUnconfirmed
        );
        assert_eq!(committed.recovery_action(), ControlRecoveryAction::ReadBack);
        assert!(!committed.retryable());

        // An inner send can fail after an earlier step durably consumed an
        // authorization or approval. Only the outer queue proves non-admission.
        for view in [
            ForgeExecutionCoordinatorError::Control(ControlClientError::QueueFull).view(),
            ForgeExecutionCoordinatorError::Control(ControlClientError::WorkerClosed).view(),
            ForgeApprovalCoordinatorError::Control(ControlClientError::QueueFull).view(),
            ForgeApprovalCoordinatorError::Execution(ForgeExecutionCoordinatorError::QueueFull)
                .view(),
        ] {
            assert_eq!(view.outcome(), ControlOperationOutcome::Unknown);
            assert_eq!(view.recovery_action(), ControlRecoveryAction::ReadBack);
            assert!(!view.retryable());
        }

        for error in [
            ForgeExecutionCoordinatorError::JournalFailed,
            ForgeExecutionCoordinatorError::JournalTimeout,
            ForgeExecutionCoordinatorError::Closed,
        ] {
            let view = error.view();
            assert_eq!(view.outcome(), ControlOperationOutcome::Unknown);
            assert!(!view.retryable());
        }
        assert!(ForgeExecutionCoordinatorError::QueueFull.view().retryable());
        assert!(
            !ForgeApprovalCoordinatorError::PendingCapacity
                .view()
                .retryable()
        );
        assert!(
            !ForgeApprovalCoordinatorError::AutoScopeCapacity
                .view()
                .retryable()
        );
        assert!(
            !ForgeExecutionCoordinatorError::WaiterIdExhausted
                .view()
                .retryable()
        );
    }
}
