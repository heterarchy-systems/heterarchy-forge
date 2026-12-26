//! Location listing and Workspace resolution.

use forge_control::ForgeControlClient;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Command, ParseResult, parse_body};
use crate::error::ForgeError;

pub(super) fn parse_workspace_resolve(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        location_id: Uuid,
        expected_revision: i64,
        relative_root: String,
    }
    let body: Body = parse_body(payload, "workspace.resolve payload is invalid")?;
    Ok(Command::WorkspaceResolve {
        request_id,
        location_id: body.location_id,
        expected_revision: body.expected_revision,
        relative_root: body.relative_root,
    })
}

pub(super) fn parse_location_list(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {}

    let _: Body = parse_body(payload, "location.list payload is invalid")?;
    Ok(Command::LocationList { request_id })
}

pub(super) fn execute_location_list(client: &ForgeControlClient) -> Result<Value, ForgeError> {
    let locations = client
        .location_list()
        .map_err(|error| ForgeError::from_control_client_error(&error))?;
    Ok(json!({
        "entries": locations.iter().map(super::location_json).collect::<Vec<_>>(),
    }))
}

pub(super) fn execute_workspace_resolve(
    client: &ForgeControlClient,
    location_id: Uuid,
    expected_revision: i64,
    relative_root: &str,
) -> Result<Value, ForgeError> {
    let location_id = forge_domain::LocationId::from_uuid(location_id);
    let expected_revision = forge_domain::LocationRevision::new(expected_revision)
        .map_err(|_| ForgeError::invalid_input("revision is invalid"))?;
    let locator = forge_control::WorkspaceLocator::new(
        location_id,
        expected_revision,
        std::path::Path::new(relative_root),
    )
    .map_err(|_| ForgeError::invalid_input("workspace.resolve locator is invalid"))?;
    let scope = client
        .resolve_workspace(location_id, expected_revision, locator)
        .map_err(|error| ForgeError::from_control_client_error(&error))?;
    Ok(json!({
        "workspace_id": scope.workspace_id().into_uuid(),
        "workspace_revision": scope.workspace_revision().get(),
    }))
}
