pub use forge_wire::{
    ControlError, ControlErrorCategory, ControlErrorCode, ControlErrorDetails, ControlErrorView,
    ControlOperationOutcome, ControlRecoveryAction,
};

#[cfg(test)]
mod tests {
    use super::*;
    use forge_domain::{ActivityId, WriterLeaseId};
    use uuid::Uuid;

    #[test]
    fn ordinary_service_error_stays_unknown_without_admission_proof() {
        let view = ControlErrorView::from_service(ControlErrorCode::FileConflict, false);
        assert_eq!(view.category(), ControlErrorCategory::SourcePrecondition);
        assert_eq!(view.outcome(), ControlOperationOutcome::Unknown);
        assert_eq!(view.recovery_action(), ControlRecoveryAction::ReadSource);
    }

    #[test]
    fn structured_details_survive_the_view() {
        let lease_id = WriterLeaseId::from_uuid(Uuid::from_u128(7));
        let details = ControlErrorDetails::WriterLeaseConflict { lease_id };
        let error = ControlError::new(ControlErrorCode::WriterLeaseConflict).with_details(details);
        assert_eq!(error.details(), details);
        assert_eq!(error.view().details(), details);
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
        assert_eq!(view.recovery_action(), ControlRecoveryAction::ReadBack);
    }

    #[test]
    fn durable_target_details_choose_object_specific_guidance() {
        let successor = ControlErrorView::from_service(ControlErrorCode::ActivityConflict, false)
            .with_details(ControlErrorDetails::ActivitySuccessorTarget {
                predecessor_activity_id: ActivityId::from_uuid(Uuid::from_u128(13)),
                successor_activity_id: ActivityId::from_uuid(Uuid::from_u128(14)),
            });
        assert_eq!(
            successor.recovery_action(),
            ControlRecoveryAction::InspectActivity
        );
    }
}
