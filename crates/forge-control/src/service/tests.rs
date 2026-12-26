use super::*;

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
