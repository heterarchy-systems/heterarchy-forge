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
