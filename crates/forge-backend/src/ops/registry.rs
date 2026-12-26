//! Location registration and Workspace probe, registration and inventory.

use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use forge_control::{ForgeControlClient, RegisterLocationRequest};
use forge_domain::{LocationId, WorkspaceId};

use crate::error::{ForgeError, ReadbackHint};

use super::{Command, ParseResult, decode_location_revision, decode_timestamp};

pub(super) fn workspace_registration_readback_hint(
    request: &forge_control::WorkspaceRegistrationRequest,
) -> ReadbackHint {
    ReadbackHint::WorkspaceRegistration {
        locator: request.locator().encode(),
        proposed_workspace_id: request.proposed_workspace_id().into_uuid(),
        expected_root_fingerprint: super::encode_hex(
            request.expected_root_fingerprint().as_bytes(),
        ),
    }
}

pub(super) fn parse_workspace_inventory(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        location_id: Uuid,
        expected_revision: i64,
    }
    let body: Body = super::parse_body(payload, "workspace.inventory payload is invalid")?;
    Ok(Command::WorkspaceInventory {
        request_id,
        location_id: LocationId::from_uuid(body.location_id),
        expected_revision: decode_location_revision(body.expected_revision)?,
    })
}

pub(super) fn execute_workspace_inventory(
    client: &ForgeControlClient,
    location_id: LocationId,
    expected_revision: forge_domain::LocationRevision,
) -> Result<Value, ForgeError> {
    let inventory = client
        .workspace_inventory(location_id, expected_revision)
        .map_err(|error| ForgeError::from_control_client_error(&error))?;
    Ok(inventory_json(&inventory))
}

pub(super) fn parse_workspace_find(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        workspace_id: Uuid,
    }
    let body: Body = super::parse_body(payload, "workspace.find payload is invalid")?;
    Ok(Command::WorkspaceFind {
        request_id,
        workspace_id: WorkspaceId::from_uuid(body.workspace_id),
    })
}

pub(super) fn execute_workspace_find(
    client: &ForgeControlClient,
    workspace_id: WorkspaceId,
) -> Result<Value, ForgeError> {
    let inventory = client
        .find_workspace(workspace_id)
        .map_err(|error| ForgeError::from_control_client_error(&error))?;
    Ok(inventory_json(&inventory))
}

fn inventory_json(inventory: &forge_control::WorkspaceInventory) -> Value {
    let entries = inventory.entries().iter().map(|entry| match entry {
        forge_control::WorkspaceInventoryEntry::Registered { scope, workspace, display_name } => json!({
            "status": "registered", "locator": scope.locator().encode(),
            "workspace": registration_workspace_json(workspace), "display_name": display_name,
        }),
        forge_control::WorkspaceInventoryEntry::Unavailable { locator, code, known_workspace_id } => json!({
            "status": "unavailable", "locator": locator.encode(),
            "reason": code.as_str(), "known_workspace_id": known_workspace_id.map(WorkspaceId::into_uuid),
        }),
    }).collect::<Vec<_>>();
    json!({ "location_id": inventory.location_id().into_uuid(),
        "location_revision": inventory.location_revision().get(), "entries": entries })
}

pub(super) fn parse_workspace_register(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        locator: String,
        proposed_workspace_id: Uuid,
        expected_root_fingerprint: String,
        observed_at_ms: i64,
    }
    let body: Body = super::parse_body(payload, "workspace.register payload is invalid")?;
    let locator = decode_registration_locator(&body.locator)?;
    if body.expected_root_fingerprint.len() != 32 {
        return Err(ForgeError::invalid_input(
            "root fingerprint must be 32 hex characters",
        ));
    }
    let bytes = super::decode_hex(&body.expected_root_fingerprint)?;
    let bytes = <[u8; 16]>::try_from(bytes.as_slice())
        .map_err(|_| ForgeError::invalid_input("root fingerprint is invalid"))?;
    let request = forge_control::WorkspaceRegistrationRequest::new(
        locator,
        forge_domain::WorkspaceId::from_uuid(body.proposed_workspace_id),
        forge_domain::WorkspaceRootFingerprint::from_bytes(bytes),
        decode_timestamp(body.observed_at_ms)?,
    )
    .map_err(|_| ForgeError::invalid_input("proposed Workspace identity is invalid"))?;
    Ok(Command::WorkspaceRegister {
        request_id,
        request,
    })
}

pub(super) fn parse_workspace_registration_probe(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        locator: String,
    }
    let body: Body = super::parse_body(payload, "workspace.registration_probe payload is invalid")?;
    Ok(Command::WorkspaceRegistrationProbe {
        request_id,
        locator: decode_registration_locator(&body.locator)?,
    })
}

fn decode_registration_locator(value: &str) -> Result<forge_control::WorkspaceLocator, ForgeError> {
    forge_control::WorkspaceLocator::decode(value)
        .map_err(|_| ForgeError::invalid_input("encoded Workspace locator is invalid"))
}

pub(super) fn execute_workspace_registration_probe(
    client: &ForgeControlClient,
    locator: forge_control::WorkspaceLocator,
) -> Result<Value, ForgeError> {
    let probe = client
        .probe_workspace_registration(locator)
        .map_err(|error| ForgeError::from_control_client_error(&error))?;
    Ok(json!({
        "locator": probe.locator.encode(),
        "root_fingerprint": super::encode_hex(probe.root_fingerprint.as_bytes()),
        "workspace": probe.workspace.as_ref().map(registration_workspace_json),
        "observation": "current_state_not_historical_receipt",
    }))
}

pub(super) fn execute_workspace_register(
    client: &ForgeControlClient,
    request: forge_control::WorkspaceRegistrationRequest,
) -> Result<Value, ForgeError> {
    let locator = request.locator().encode();
    let outcome = client
        .register_workspace(request)
        .map_err(|error| ForgeError::from_control_client_error(&error))?;
    match outcome {
        forge_control::WorkspaceRegistrationOutcome::Confirmed(workspace) => Ok(json!({
            "status": "confirmed", "confirmed": true,
            "workspace": registration_workspace_json(&workspace),
            "locator": locator,
        })),
        forge_control::WorkspaceRegistrationOutcome::CommittedButUnconfirmed {
            workspace,
            reason,
        } => Ok(json!({
            "status": "committed_but_unconfirmed", "confirmed": false,
            "workspace": registration_workspace_json(&workspace),
            "locator": locator,
            "reason": registration_reason(reason),
            "recovery_action": "read_back",
        })),
    }
}

fn registration_workspace_json(workspace: &forge_domain::RegisteredWorkspace) -> Value {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::os::unix::ffi::OsStrExt;
    json!({
        "workspace_id": workspace.id().into_uuid(),
        "workspace_revision": workspace.revision().get(),
        "location_id": workspace.location_id().into_uuid(),
        "root_path_base64": URL_SAFE_NO_PAD.encode(workspace.root().as_path().as_os_str().as_bytes()),
        "root_fingerprint": super::encode_hex(workspace.root_fingerprint().as_bytes()),
        "created_at_ms": workspace.created_at().get(),
        "updated_at_ms": workspace.updated_at().get(),
    })
}

const fn registration_reason(reason: forge_control::WorkspaceRevalidationReason) -> &'static str {
    use forge_control::WorkspaceRevalidationReason as Reason;
    match reason {
        Reason::LocationRevisionChanged => "location_revision_changed",
        Reason::LocationUnavailable => "location_unavailable",
        Reason::LocationDisabled => "location_disabled",
        Reason::CandidateStale => "candidate_stale",
        Reason::CandidateRootChanged => "candidate_root_changed",
        Reason::CandidateFingerprintChanged => "candidate_fingerprint_changed",
        Reason::LayoutInvalid => "layout_invalid",
        Reason::WorkspaceIdentityChanged => "workspace_identity_changed",
    }
}

pub(super) fn parse_location_register(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        location_id: Uuid,
        name: String,
        path: String,
        observed_at_ms: i64,
    }
    let body: Body = super::parse_body(payload, "location.register payload is invalid")?;
    if body.name.trim().is_empty() {
        return Err(ForgeError::invalid_input("location name must not be empty"));
    }
    if !std::path::Path::new(body.path.as_str()).is_absolute() {
        return Err(ForgeError::invalid_input("location path must be absolute"));
    }
    Ok(Command::LocationRegister {
        request_id,
        request: RegisterLocationRequest {
            id: LocationId::from_uuid(body.location_id),
            name: body.name,
            selected_path: std::path::PathBuf::from(body.path),
            observed_at: decode_timestamp(body.observed_at_ms)?,
        },
    })
}

pub(super) fn execute_location_register(
    client: &ForgeControlClient,
    request: RegisterLocationRequest,
) -> Result<Value, ForgeError> {
    let location = client
        .register_location(request)
        .map_err(|error| ForgeError::from_control_client_error(&error))?;
    Ok(super::location_json(&location))
}
