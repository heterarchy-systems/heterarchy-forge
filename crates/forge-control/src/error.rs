pub use forge_wire::{
    ControlError, ControlErrorCategory, ControlErrorCode, ControlErrorDetails, ControlErrorView,
    ControlOperationOutcome, ControlRecoveryAction,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_service_error_stays_unknown_without_admission_proof() {
        let view = ControlErrorView::from_service(ControlErrorCode::LocationNotFound, false);
        assert_eq!(view.category(), ControlErrorCategory::WorkspaceState);
        assert_eq!(view.outcome(), ControlOperationOutcome::Unknown);
        assert_eq!(
            view.recovery_action(),
            ControlRecoveryAction::RefreshWorkspace
        );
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
}
