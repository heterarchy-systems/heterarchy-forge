//! Durable Diff evidence readback and its JSON projection.

use forge_control::{ForgeControlClient, ResolvedWorkspaceScope};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{
    Command, ParseResult, ScopeDto, decode_scope, encode_relative_path, forge_error_of_client,
    parse_body, scope_json,
};
use crate::error::ForgeError;

pub(super) fn parse_diff_read(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        diff_id: Uuid,
    }
    let body: Body = parse_body(payload, "diff.read payload is invalid")?;
    Ok(Command::DiffRead {
        request_id,
        scope: decode_scope(&body.scope)?,
        diff_id: forge_domain::DiffId::from_uuid(body.diff_id),
    })
}

pub(super) fn execute_diff_read(
    client: &ForgeControlClient,
    scope: &ResolvedWorkspaceScope,
    diff_id: forge_domain::DiffId,
) -> Result<serde_json::Value, ForgeError> {
    let result = client
        .diff_read(forge_control::DiffReadRequest {
            scope: scope.clone(),
            diff_id,
        })
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(json!({
        "diff_id": result.evidence().id().into_uuid(),
        "health": diff_health_json(result.health()),
        "has_content": result.content().is_some(),
        "scope": scope_json(result.scope())?,
        "diff": diff_evidence_json(result.evidence()),
        "content": result.content(),
    }))
}

/// Full durable Diff evidence projection. The artifact content is read once by
/// the same control operation and emitted under `content`, bounded by the
/// control-layer Diff artifact limits and the HTTP response bound.
pub(super) fn diff_evidence_json(
    value: &forge_domain::RegisteredDiffEvidence,
) -> serde_json::Value {
    let (origin, mutation_id) = match value.origin() {
        forge_domain::DiffOrigin::FileMutation(id) => ("file_mutation", Some(id.into_uuid())),
        forge_domain::DiffOrigin::TreeChangeSet => ("tree_change_set", None),
    };
    let (compressed_hash, uncompressed_hash, compressed_size, uncompressed_size) =
        diff_payload_metadata_json(value.payload());
    let (relative_path, pending_path, final_path) = diff_payload_paths_json(value.payload());
    json!({
        "diff_id": value.id().into_uuid(),
        "workspace_id": value.workspace_id().into_uuid(),
        "activity_id": value.activity_id().into_uuid(),
        "change_set_id": value.change_set_id().into_uuid(),
        "origin": origin,
        "origin_mutation_id": mutation_id,
        "entries": value
            .entries()
            .iter()
            .map(diff_entry_json)
            .collect::<Vec<_>>(),
        "state": diff_state_json(value.state()),
        "render_kind": diff_render_kind_json(value.payload().render_kind()),
        "compressed_hash": compressed_hash,
        "uncompressed_hash": uncompressed_hash,
        "compressed_size_bytes": compressed_size,
        "uncompressed_size_bytes": uncompressed_size,
        "relative_path_base64": relative_path,
        "pending_relative_path_base64": pending_path,
        "final_relative_path_base64": final_path,
        "renderer_version": value.renderer_version().get(),
        "redaction_policy_version": value.redaction_policy_version().get(),
        "created_at_ms": value.created_at().get(),
        "updated_at_ms": value.updated_at().get(),
        "revision": value.revision().get(),
    })
}

fn diff_payload_paths_json(
    payload: &forge_domain::DiffPayloadProjection,
) -> (Option<String>, Option<String>, Option<String>) {
    use base64::Engine as _;
    let encode = |path: &forge_domain::DiffArtifactRelativePath| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(path.as_path().as_os_str().as_encoded_bytes())
    };
    match payload {
        forge_domain::DiffPayloadProjection::IntentText {
            pending_relative_path,
            final_relative_path,
            ..
        } => (
            None,
            Some(encode(pending_relative_path)),
            Some(encode(final_relative_path)),
        ),
        forge_domain::DiffPayloadProjection::Ready { relative_path, .. }
        | forge_domain::DiffPayloadProjection::PurgePending { relative_path, .. } => {
            (Some(encode(relative_path)), None, None)
        }
        forge_domain::DiffPayloadProjection::IntentSummary { .. }
        | forge_domain::DiffPayloadProjection::SummaryOnly { .. }
        | forge_domain::DiffPayloadProjection::Abandoned { .. }
        | forge_domain::DiffPayloadProjection::Tombstoned { .. } => (None, None, None),
    }
}

pub(super) fn diff_entry_json(entry: &forge_domain::DiffEntrySummary) -> serde_json::Value {
    json!({
        "subject": match entry.subject() { forge_domain::DiffEntrySubject::File => "file", forge_domain::DiffEntrySubject::Directory => "directory" },
        "primary_path_base64":encode_relative_path(entry.primary_path()),
        "secondary_path_base64":entry.secondary_path().map(encode_relative_path),
        "change_kind":diff_change_kind_json(entry.kind()),
        "additions":entry.additions().get(),"deletions":entry.deletions().get(),
    })
}

pub(super) const fn diff_change_kind_json(kind: forge_domain::DiffChangeKind) -> &'static str {
    match kind {
        forge_domain::DiffChangeKind::Created => "created",
        forge_domain::DiffChangeKind::Modified => "modified",
        forge_domain::DiffChangeKind::Deleted => "deleted",
        forge_domain::DiffChangeKind::Moved => "moved",
    }
}

/// Hash/size metadata is only present on payload projections that carry the
/// committed artifact reference; summary/tombstone states project nulls.
fn diff_payload_metadata_json(
    value: &forge_domain::DiffPayloadProjection,
) -> (
    serde_json::Value,
    serde_json::Value,
    serde_json::Value,
    serde_json::Value,
) {
    match value {
        forge_domain::DiffPayloadProjection::IntentText {
            compressed_hash,
            uncompressed_hash,
            compressed_size,
            uncompressed_size,
            ..
        }
        | forge_domain::DiffPayloadProjection::Ready {
            compressed_hash,
            uncompressed_hash,
            compressed_size,
            uncompressed_size,
            ..
        }
        | forge_domain::DiffPayloadProjection::PurgePending {
            compressed_hash,
            uncompressed_hash,
            compressed_size,
            uncompressed_size,
            ..
        } => (
            json!(compressed_hash.to_string()),
            json!(uncompressed_hash.to_string()),
            json!(compressed_size.get()),
            json!(uncompressed_size.get()),
        ),
        forge_domain::DiffPayloadProjection::IntentSummary { .. }
        | forge_domain::DiffPayloadProjection::SummaryOnly { .. }
        | forge_domain::DiffPayloadProjection::Abandoned { .. }
        | forge_domain::DiffPayloadProjection::Tombstoned { .. } => (
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
        ),
    }
}

pub(super) const fn diff_state_json(value: forge_domain::DiffEvidenceState) -> &'static str {
    match value {
        forge_domain::DiffEvidenceState::Intent => "intent",
        forge_domain::DiffEvidenceState::Ready => "ready",
        forge_domain::DiffEvidenceState::SummaryOnly => "summary_only",
        forge_domain::DiffEvidenceState::Abandoned => "abandoned",
        forge_domain::DiffEvidenceState::PurgePending => "purge_pending",
        forge_domain::DiffEvidenceState::Tombstoned => "tombstoned",
    }
}

pub(super) const fn diff_render_kind_json(value: forge_domain::DiffRenderKind) -> &'static str {
    match value {
        forge_domain::DiffRenderKind::Text => "text",
        forge_domain::DiffRenderKind::Binary => "binary",
        forge_domain::DiffRenderKind::Oversized => "oversized",
        forge_domain::DiffRenderKind::Structured => "structured",
    }
}

pub(super) const fn diff_health_json(value: forge_domain::DiffArtifactHealth) -> &'static str {
    match value {
        forge_domain::DiffArtifactHealth::Available => "available",
        forge_domain::DiffArtifactHealth::NotApplicable => "not_applicable",
        forge_domain::DiffArtifactHealth::Archived => "archived",
        forge_domain::DiffArtifactHealth::Missing => "missing",
        forge_domain::DiffArtifactHealth::Corrupt => "corrupt",
    }
}
