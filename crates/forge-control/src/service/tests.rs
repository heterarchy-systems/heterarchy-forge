use super::*;

#[test]
fn registry_commit_phase_stays_redacted_and_is_never_a_known_rejection() {
    let error = map_location_error(LocationServiceError::Repository(
        LocationRepositoryError::CommitUnconfirmed(Box::new(std::io::Error::other(
            "private-registry-cause /private/state.sqlite SELECT",
        ))),
    ));
    assert_eq!(error.code(), ControlErrorCode::OutcomeUnknown);
    assert_eq!(
        error.recovery_action(),
        crate::ControlRecoveryAction::ReadBack
    );
    let rendered = format!("{error} {error:?}");
    for private in ["private-registry-cause", "/private/", "SELECT"] {
        assert!(!rendered.contains(private), "{rendered}");
    }
}
