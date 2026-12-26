//! Location and Workspace discovery, listing and resolution.

use forge_control::ForgeControlClient;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{Command, ParseResult, decode_location_revision, forge_error_of_client, parse_body};
use crate::error::ForgeError;

pub(super) fn parse_workspace_resolve(
    request_id: Uuid,
    payload: &serde_json::Value,
) -> ParseResult {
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

pub(super) fn parse_location_list(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {}

    let _: Body = parse_body(payload, "location.list payload is invalid")?;
    Ok(Command::LocationList { request_id })
}

pub(super) fn parse_workspace_list(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        location_id: Uuid,
        expected_revision: i64,
    }

    let body: Body = parse_body(payload, "workspace.list payload is invalid")?;
    Ok(Command::WorkspaceList {
        request_id,
        location_id: forge_domain::LocationId::from_uuid(body.location_id),
        expected_revision: decode_location_revision(body.expected_revision)?,
    })
}

pub(super) fn parse_workspace_discover(
    request_id: Uuid,
    payload: &serde_json::Value,
) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        location_id: Uuid,
        expected_revision: i64,
    }

    let body: Body = parse_body(payload, "workspace.discover payload is invalid")?;
    Ok(Command::WorkspaceDiscover {
        request_id,
        location_id: forge_domain::LocationId::from_uuid(body.location_id),
        expected_revision: decode_location_revision(body.expected_revision)?,
    })
}

pub(super) fn execute_location_list(
    client: &ForgeControlClient,
) -> Result<serde_json::Value, ForgeError> {
    let locations = client
        .location_list()
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(json!({
        "entries": locations
            .iter()
            .map(|location| {
                json!({
                    "location_id": location.id().into_uuid(),
                    "display_name": location.name().as_str(),
                    "revision": location.revision().get(),
                    "state": match location.state() {
                        forge_domain::LocationState::Enabled => "enabled",
                        forge_domain::LocationState::Disabled => "disabled",
                    },
                })
            })
            .collect::<Vec<_>>(),
    }))
}

pub(super) fn execute_workspace_list(
    client: &ForgeControlClient,
    location_id: forge_domain::LocationId,
    expected_revision: forge_domain::LocationRevision,
) -> Result<serde_json::Value, ForgeError> {
    let entries = client
        .workspace_list(location_id, expected_revision)
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(json!({
        "entries": entries
            .iter()
            .map(|entry| {
                json!({
                    "locator": entry.locator().encode(),
                    "display_name": entry.display_name(),
                    "workspace_id": entry.workspace_id().into_uuid(),
                    "workspace_revision": entry.workspace_revision().get(),
                })
            })
            .collect::<Vec<_>>(),
    }))
}

pub(super) fn execute_workspace_discover(
    client: &ForgeControlClient,
    location_id: forge_domain::LocationId,
    expected_revision: forge_domain::LocationRevision,
) -> Result<serde_json::Value, ForgeError> {
    let entries = client
        .workspace_discover(location_id, expected_revision)
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(json!({
        "entries": entries
            .iter()
            .map(|entry| {
                let signals = workspace_discovery_signals(entry.signals());
                json!({
                    "locator": entry.locator().encode(),
                    "kind": workspace_candidate_kind_wire(entry.kind()),
                    "display_name": entry.display_name(),
                    "signals": { "present": signals },
                    "disposition": workspace_discovery_disposition_wire(entry.disposition()),
                    "reason": workspace_discovery_reason_wire(entry.reason()),
                })
            })
            .collect::<Vec<_>>(),
    }))
}

fn workspace_candidate_kind_wire(kind: forge_workspace::WorkspaceCandidateKind) -> &'static str {
    match kind {
        forge_workspace::WorkspaceCandidateKind::LocationRoot => "location_root",
        forge_workspace::WorkspaceCandidateKind::DirectChild => "direct_child",
    }
}

fn workspace_discovery_signals(signals: forge_workspace::WorkspaceSignals) -> Vec<&'static str> {
    let mut present = Vec::with_capacity(4);
    if signals.cargo_workspace() {
        present.push("cargo_workspace");
    }
    if signals.git_repository() {
        present.push("git_repository");
    }
    if signals.agent_instructions() {
        present.push("agent_instructions");
    }
    if signals.forge_state() {
        present.push("forge_state");
    }
    present
}

fn workspace_discovery_disposition_wire(
    disposition: forge_workspace::WorkspaceDiscoveryDisposition,
) -> &'static str {
    match disposition {
        forge_workspace::WorkspaceDiscoveryDisposition::Candidate => "candidate",
        forge_workspace::WorkspaceDiscoveryDisposition::Ignored => "ignored",
        forge_workspace::WorkspaceDiscoveryDisposition::NotWorkspace => "not_workspace",
    }
}

fn workspace_discovery_reason_wire(
    reason: forge_workspace::WorkspaceDiscoveryReason,
) -> &'static str {
    match reason {
        forge_workspace::WorkspaceDiscoveryReason::RegisteredLocationRoot => {
            "registered_location_root"
        }
        forge_workspace::WorkspaceDiscoveryReason::ForgeState => "forge_state",
        forge_workspace::WorkspaceDiscoveryReason::CargoWorkspace => "cargo_workspace",
        forge_workspace::WorkspaceDiscoveryReason::GitRepository => "git_repository",
        forge_workspace::WorkspaceDiscoveryReason::AgentInstructions => "agent_instructions",
        forge_workspace::WorkspaceDiscoveryReason::VcsMetadata => "vcs_metadata",
        forge_workspace::WorkspaceDiscoveryReason::ForgeInternalState => "forge_internal_state",
        forge_workspace::WorkspaceDiscoveryReason::BuildOutput => "build_output",
        forge_workspace::WorkspaceDiscoveryReason::DependencyCache => "dependency_cache",
        forge_workspace::WorkspaceDiscoveryReason::FrameworkCache => "framework_cache",
        forge_workspace::WorkspaceDiscoveryReason::CoverageOutput => "coverage_output",
        forge_workspace::WorkspaceDiscoveryReason::Cache => "cache",
        forge_workspace::WorkspaceDiscoveryReason::Temporary => "temporary",
        forge_workspace::WorkspaceDiscoveryReason::PythonCache => "python_cache",
        forge_workspace::WorkspaceDiscoveryReason::VirtualEnvironment => "virtual_environment",
        forge_workspace::WorkspaceDiscoveryReason::HiddenMetadata => "hidden_metadata",
        forge_workspace::WorkspaceDiscoveryReason::NoWorkspaceSignals => "no_workspace_signals",
    }
}

pub(super) fn execute_workspace_resolve(
    client: &ForgeControlClient,
    location_id: Uuid,
    expected_revision: i64,
    relative_root: &str,
) -> Result<serde_json::Value, ForgeError> {
    let locator = forge_control::WorkspaceLocator::new(
        forge_domain::LocationId::from_uuid(location_id),
        decode_location_revision(expected_revision)?,
        std::path::Path::new(relative_root),
    )
    .map_err(|_| ForgeError::invalid_input("workspace.resolve locator is invalid"))?;
    let scope = client
        .resolve_workspace(
            forge_domain::LocationId::from_uuid(location_id),
            decode_location_revision(expected_revision)?,
            locator,
        )
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(json!({
        "workspace_id": scope.workspace_id().into_uuid(),
        "workspace_revision": scope.workspace_revision().get(),
    }))
}
