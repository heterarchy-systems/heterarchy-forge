use super::*;

#[test]
fn registry_commit_phase_stays_redacted_and_is_never_a_known_rejection() {
    let error = map_location_error(LocationServiceError::Repository(
        LocationRepositoryError::CommittedUnconfirmed {
            id: LocationId::from_uuid(uuid::Uuid::from_u128(1)),
            expected_revision: LocationRevision::INITIAL,
            desired_state: LocationState::Disabled,
            source: Box::new(std::io::Error::other(
                "private-registry-cause /private/state.sqlite SELECT",
            )),
        },
    ));
    assert_eq!(error.code(), ControlErrorCode::CommittedButUnconfirmed);
    assert_eq!(
        error.recovery_action(),
        crate::ControlRecoveryAction::ReadBack
    );
    let rendered = format!("{error} {error:?}");
    for private in ["private-registry-cause", "/private/", "SELECT"] {
        assert!(!rendered.contains(private), "{rendered}");
    }
}
