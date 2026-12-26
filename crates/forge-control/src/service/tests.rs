use super::*;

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

#[test]
fn registry_commit_phase_stays_redacted_and_is_never_a_known_rejection() {
    let error = map_location_error(LocationServiceError::Repository(
        LocationRepositoryError::CommittedUnconfirmed {
            id: LocationId::from_uuid(uuid::Uuid::from_u128(1)),
            expected_revision: LocationRevision::INITIAL,
            desired_state: Some(forge_domain::LocationState::Disabled),
            source: Box::new(std::io::Error::other("private-registry-cause")),
        },
    ));
    assert!(error.is_committed());
    assert_eq!(error.code(), ControlErrorCode::CommittedButUnconfirmed);
    assert!(!error.view().summary().contains("private-registry-cause"));
}
