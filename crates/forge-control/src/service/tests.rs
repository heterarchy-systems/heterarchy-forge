use super::*;

#[test]
fn home_fences_map_to_the_approval_or_execution_owner() {
    use forge_persistence::{ApprovalStoreError, ExecutionStoreError, HomeTransferStoreError};

    let preparation_id = uuid::Uuid::from_u128(0xA11);
    let execution_fence = WorkspaceStoreError::Execution(ExecutionStoreError::HomeTransfer(
        Box::new(HomeTransferStoreError::Fenced { preparation_id }),
    ));
    assert_eq!(
        map_activity_store_error(execution_fence).code(),
        ControlErrorCode::HomeTransferFenced
    );

    let approval_execution_fence = WorkspaceStoreError::Approval(ApprovalStoreError::Execution(
        ExecutionStoreError::HomeTransfer(Box::new(HomeTransferStoreError::Fenced {
            preparation_id,
        })),
    ));
    assert_eq!(
        map_activity_store_error(approval_execution_fence).code(),
        ControlErrorCode::HomeTransferFenced
    );

    let approval_fence = WorkspaceStoreError::Approval(ApprovalStoreError::HomeTransfer(Box::new(
        HomeTransferStoreError::Fenced { preparation_id },
    )));
    assert_eq!(
        map_activity_store_error(approval_fence).code(),
        ControlErrorCode::HomeTransferFenced
    );

    let corrupt_execution = WorkspaceStoreError::Execution(ExecutionStoreError::HomeTransfer(
        Box::new(HomeTransferStoreError::Corrupt("test")),
    ));
    assert_eq!(
        map_activity_store_error(corrupt_execution).code(),
        ControlErrorCode::PersistenceFailure
    );

    let corrupt_approval = WorkspaceStoreError::Approval(ApprovalStoreError::HomeTransfer(
        Box::new(HomeTransferStoreError::Corrupt("test")),
    ));
    assert_eq!(
        map_activity_store_error(corrupt_approval).code(),
        ControlErrorCode::PersistenceFailure
    );
}

#[test]
fn execution_journal_uncertainty_requires_readback() {
    for mapper in [map_store_error, map_activity_store_error] {
        for error in [
            WorkspaceStoreError::ExecutionJournalCommittedUnconfirmed {
                source: Box::new(WorkspaceStoreError::Execution(
                    forge_persistence::ExecutionStoreError::RecordMissing,
                )),
            },
            WorkspaceStoreError::Execution(
                forge_persistence::ExecutionStoreError::CommittedUnconfirmed {
                    source: Box::new(forge_persistence::ExecutionStoreError::RecordMissing),
                },
            ),
        ] {
            let mapped = mapper(error);
            assert_eq!(mapped.code(), ControlErrorCode::CommittedButUnconfirmed);
            assert!(mapped.is_committed());
        }
        let rejected = mapper(WorkspaceStoreError::Execution(
            forge_persistence::ExecutionStoreError::RecordMissing,
        ));
        assert!(!rejected.is_committed());
    }
}

#[test]
fn remote_safe_error_view_has_no_path_or_source_text() {
    let error = ControlError::with_source(
        ControlErrorCode::WorkspaceRootConflict,
        std::io::Error::other("private-adapter-marker /private/state.sqlite SELECT token-secret"),
    );
    let view = error.view();
    assert_eq!(view.code(), ControlErrorCode::WorkspaceRootConflict);
    assert!(!view.summary().contains('/'));
    assert!(!error.to_string().contains('/'));
    assert!(!format!("{error:?}").contains('/'));
    for rendered in [
        error.to_string(),
        format!("{error:?} {view:?}"),
        view.recovery_hint().to_owned(),
    ] {
        for private in [
            "private-adapter-marker",
            "/private/state.sqlite",
            "SELECT",
            "token-secret",
        ] {
            assert!(!rendered.contains(private));
        }
    }
}
