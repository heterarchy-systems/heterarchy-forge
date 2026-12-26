//! Versioned readback for exact Forge DAG node-completion receipts.

use base64::Engine as _;
use forge_control::{
    DagNodeAcceptanceSnapshot, DagNodeCompletionReceiptGetRequest,
    DagNodeCompletionReceiptSnapshot, ForgeControlClient,
};
use forge_domain::{DagNodeId, ExecutionId, GoalId};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::ForgeError;

pub(super) fn decode_provider_snapshot_id(
    value: Option<String>,
) -> Result<Option<Uuid>, ForgeError> {
    value
        .map(|raw| canonical_uuid(&raw, "provider_snapshot_id"))
        .transpose()
}

pub(super) fn parse(
    request_id: Uuid,
    payload: &Value,
) -> Result<DagNodeCompletionReceiptGetRequest, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        schema_version: i64,
        scope: super::ScopeDto,
        activity_id: Uuid,
        goal_id: Uuid,
        expected_goal_created_at_ms: i64,
        expected_goal_revision: i64,
        dag_revision: i64,
        node_id: Uuid,
        expected_node_revision: i64,
        completion_request_id: String,
        execution_id: Value,
        provider_snapshot_id: Value,
    }

    if request_id.is_nil() {
        return Err(ForgeError::invalid_input(
            "DAG node receipt transport request identity is invalid",
        ));
    }
    let body: Body = super::parse_body(payload, "dag.node_receipt.get payload is invalid")?;
    if body.schema_version != 1
        || body.activity_id.is_nil()
        || body.goal_id.is_nil()
        || body.node_id.is_nil()
    {
        return Err(ForgeError::invalid_input(
            "DAG node receipt identity or schema version is invalid",
        ));
    }
    let completion_request_id =
        canonical_uuid(&body.completion_request_id, "completion_request_id")?;
    let execution_id =
        nullable_uuid(body.execution_id, "execution_id")?.map(ExecutionId::from_uuid);
    let provider_snapshot_id = nullable_uuid(body.provider_snapshot_id, "provider_snapshot_id")?;
    Ok(DagNodeCompletionReceiptGetRequest {
        scope: super::decode_scope(&body.scope)?,
        activity_id: forge_domain::ActivityId::from_uuid(body.activity_id),
        goal_id: GoalId::from_uuid(body.goal_id),
        expected_goal_created_at: super::decode_timestamp(body.expected_goal_created_at_ms)?,
        expected_goal_revision: super::decode_goal_revision(body.expected_goal_revision)?,
        dag_revision: super::decode_dag_revision(body.dag_revision)?,
        node_id: DagNodeId::from_uuid(body.node_id),
        expected_node_revision: super::decode_node_revision(body.expected_node_revision)?,
        completion_request_id,
        execution_id,
        provider_snapshot_id,
    })
}

fn canonical_uuid(value: &str, field: &'static str) -> Result<Uuid, ForgeError> {
    let parsed = Uuid::parse_str(value)
        .map_err(|_| ForgeError::invalid_input("DAG node receipt UUID is invalid"))?;
    if parsed.is_nil() || parsed.to_string() != value {
        return Err(ForgeError::invalid_input(
            "DAG node receipt UUID is invalid",
        ));
    }
    let _ = field;
    Ok(parsed)
}

fn nullable_uuid(value: Value, field: &'static str) -> Result<Option<Uuid>, ForgeError> {
    match value {
        Value::Null => Ok(None),
        Value::String(value) => canonical_uuid(&value, field).map(Some),
        _ => Err(ForgeError::invalid_input(
            "DAG node receipt nullable UUID is invalid",
        )),
    }
}

pub(super) fn execute(
    client: &ForgeControlClient,
    request: &DagNodeCompletionReceiptGetRequest,
) -> Result<Value, ForgeError> {
    let snapshot = client
        .dag_node_completion_receipt_get(request.clone())
        .map_err(|error| super::forge_error_of_client(&error))?;
    snapshot_json(request, &snapshot)
}

#[allow(clippy::too_many_lines)]
fn snapshot_json(
    request: &DagNodeCompletionReceiptGetRequest,
    snapshot: &DagNodeCompletionReceiptSnapshot,
) -> Result<Value, ForgeError> {
    let identity = json!({
        "scope": super::scope_json(&request.scope)?,
        "activity_id": request.activity_id.into_uuid(),
        "goal_id": request.goal_id.into_uuid(),
        "expected_goal_created_at_ms": request.expected_goal_created_at.get(),
        "expected_goal_revision": request.expected_goal_revision.get(),
        "dag_revision": request.dag_revision.get(),
        "node_id": request.node_id.into_uuid(),
        "expected_node_revision": request.expected_node_revision.get(),
        "completion_request_id": request.completion_request_id,
        "execution_id": request.execution_id.map(ExecutionId::into_uuid),
        "provider_snapshot_id": request.provider_snapshot_id,
    });
    let Some(receipt) = snapshot.receipt() else {
        return Ok(json!({
            "schema_version": 1,
            "identity": identity,
            "receipt": {"kind": "absent"},
            "node_state": {"kind": "unknown", "reason": "no_forge_receipt"},
            "attempt": {"kind": "unknown", "reason": "no_forge_receipt"},
            "execution": {"kind": "unknown", "reason": "no_forge_receipt"},
            "handoff": {"kind": "unknown", "reason": "no_forge_receipt"},
            "node_acceptance": {"kind": "unknown", "reason": "no_node_scoped_gate_receipt"},
            "goal_settlement": {
                "kind": "absent",
                "scope": "goal_dag_revision",
                "attempt_proof": false
            }
        }));
    };

    let state = match receipt.state() {
        forge_persistence::DagNodeCompletionReceiptState::Pending => "pending",
        forge_persistence::DagNodeCompletionReceiptState::Sealed => "sealed",
    };
    let node_state = snapshot.node().map_or_else(
        || json!({"kind": "unknown", "reason": "historical_node_state_unavailable"}),
        |node| json!({"kind": "found", "node": super::dag_nodes::node_lifecycle_json(node, None)}),
    );
    let attempt = match receipt.execution_id() {
        Some(execution_id) => json!({
            "kind": "forge_execution",
            "execution_id": execution_id.into_uuid(),
            "provider_snapshot": provider_snapshot_json(receipt.provider_snapshot_id()),
        }),
        None => json!({
            "kind": "unknown",
            "reason": "forge_execution_id_absent",
            "provider_snapshot": provider_snapshot_json(receipt.provider_snapshot_id()),
        }),
    };
    let execution = snapshot.execution().map_or_else(
        || {
            if receipt.execution_id().is_some() {
                let reason = if snapshot.goal_lifetime_current() {
                    "durable_execution_unavailable"
                } else {
                    "goal_lifetime_not_current"
                };
                json!({"kind": "unknown", "reason": reason})
            } else {
                json!({"kind": "absent"})
            }
        },
        |read| {
            let record = read.record();
            json!({
                "kind": "found",
                "record": super::execution_observation::record_json(record),
                "stdout_capture": stdout_capture_json(read),
            })
        },
    );
    let handoff = match snapshot.handoff() {
        Some(delta) => handoff_json(delta),
        None if receipt.state() == forge_persistence::DagNodeCompletionReceiptState::Pending => {
            json!({"kind": "pending"})
        }
        None if !snapshot.goal_lifetime_current() => {
            json!({"kind": "unknown", "reason": "goal_lifetime_not_current"})
        }
        None => json!({"kind": "unknown", "reason": "sealed_handoff_unavailable"}),
    };
    let goal_settlement = snapshot.goal_settlement().map_or_else(
        || {
            if snapshot.goal_lifetime_current() {
                json!({"kind": "absent", "scope": "goal_dag_revision", "attempt_proof": false})
            } else {
                json!({"kind": "unknown", "scope": "goal_dag_revision", "attempt_proof": false,
                    "reason": "goal_lifetime_not_current"})
            }
        },
        |settlement| {
            let sinks = settlement
                .terminal_sink_node_ids()
                .iter()
                .map(|node_id| node_id.into_uuid())
                .collect::<Vec<_>>();
            json!({
                "kind": "found",
                "scope": "goal_dag_revision",
                "attempt_proof": false,
                "settlement_id": settlement.settlement_id(),
                "state": settlement.state().as_str(),
                "settled_at_ms": settlement.settled_at().get(),
                "terminal_sink_node_ids": sinks,
                "requested_node_is_terminal_sink": settlement
                    .terminal_sink_node_ids()
                    .contains(&request.node_id),
                "settled_tree_blake3": settlement.settled_tree_blake3(),
                "settled_file_count": settlement.settled_file_count(),
            })
        },
    );
    Ok(json!({
        "schema_version": 1,
        "identity": identity,
        "receipt": {
            "kind": "found",
            "state": state,
            "goal_created_at_ms": receipt.goal_created_at().get(),
            "goal_lifetime_current": snapshot.goal_lifetime_current(),
            "request_digest": hex(receipt.request_digest()),
            "observed_at_ms": receipt.observed_at().get(),
            "completed_node_revision": receipt.completed_node_revision().map(forge_domain::DagNodeRevision::get),
        },
        "node_state": node_state,
        "attempt": attempt,
        "execution": execution,
        "handoff": handoff,
        "node_acceptance": node_acceptance_json(snapshot.node_acceptance()),
        "goal_settlement": goal_settlement,
    }))
}

fn node_acceptance_json(acceptance: &DagNodeAcceptanceSnapshot) -> Value {
    match acceptance {
        DagNodeAcceptanceSnapshot::Unknown { reason } => json!({
            "kind": "unknown",
            "reason": reason,
        }),
        DagNodeAcceptanceSnapshot::Pending {
            reason,
            candidate_commit_oid,
            candidate_tree_blake3,
            candidate_file_count,
            gate_command_id,
            catalog_fingerprint,
        } => json!({
            "kind": "pending",
            "reason": reason,
            "candidate_commit_oid": candidate_commit_oid,
            "candidate_tree_blake3": candidate_tree_blake3,
            "candidate_file_count": candidate_file_count,
            "gate_command_id": gate_command_id.as_str(),
            "catalog_fingerprint": catalog_fingerprint.hash().to_string(),
        }),
        DagNodeAcceptanceSnapshot::Rejected {
            reason,
            candidate_commit_oid,
            candidate_tree_blake3,
            candidate_file_count,
            gate_command_id,
            catalog_fingerprint,
            execution_id,
            violation_path,
        } => json!({
            "kind": "rejected",
            "reason": reason,
            "candidate_commit_oid": candidate_commit_oid,
            "candidate_tree_blake3": candidate_tree_blake3,
            "candidate_file_count": candidate_file_count,
            "gate_command_id": gate_command_id.as_str(),
            "catalog_fingerprint": catalog_fingerprint.hash().to_string(),
            "execution_id": execution_id.map(ExecutionId::into_uuid),
            "violation_path": violation_path,
        }),
        DagNodeAcceptanceSnapshot::Verified {
            declaration_version,
            gate_command_id,
            catalog_fingerprint,
            execution_id,
            verification_input_id,
            verification_input_fingerprint,
            input_commit_oid,
            input_tree_blake3,
            candidate_commit_oid,
            candidate_tree_blake3,
            candidate_file_count,
            declared_write_paths,
            accepted_at,
        } => json!({
            "kind": "verified",
            "declaration_version": declaration_version,
            "gate_command_id": gate_command_id.as_str(),
            "catalog_fingerprint": catalog_fingerprint.hash().to_string(),
            "execution_id": execution_id.into_uuid(),
            "verification_input_id": verification_input_id.into_uuid(),
            "verification_input_fingerprint": verification_input_fingerprint,
            "input_commit_oid": input_commit_oid,
            "input_tree_blake3": input_tree_blake3,
            "candidate_commit_oid": candidate_commit_oid,
            "candidate_tree_blake3": candidate_tree_blake3,
            "candidate_file_count": candidate_file_count,
            "declared_write_paths": declared_write_paths
                .iter()
                .map(|path| path.as_path().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            "accepted_at_ms": accepted_at.get(),
        }),
    }
}

fn provider_snapshot_json(snapshot_id: Option<Uuid>) -> Value {
    snapshot_id.map_or_else(
        || json!({"kind": "absent"}),
        |snapshot_id| {
            json!({
                "kind": "caller_correlation",
                "snapshot_id": snapshot_id,
                "trust": "unverified"
            })
        },
    )
}

fn handoff_json(delta: &forge_workspace::NodeWorkspaceManifestDelta) -> Value {
    let paths = |changes: &[forge_workspace::NodeWorkspaceManifestFileChange]| {
        changes
            .iter()
            .map(|change| {
                json!({
                    "path_base64": base64::engine::general_purpose::STANDARD
                        .encode(change.path().as_bytes()),
                    "before": file_state_json(change.before()),
                    "after": file_state_json(change.after()),
                })
            })
            .collect::<Vec<_>>()
    };
    json!({
        "kind": "found",
        "preimage_source": "node_workspace_input_manifest",
        "preimage_is_live_write_authority": false,
        "input_manifest": {
            "commit_oid": delta.input_commit_oid(),
            "tree_blake3": delta.input_tree_blake3(),
            "file_count": delta.input_file_count(),
        },
        "output_manifest": {
            "commit_oid": delta.output_commit_oid(),
            "tree_blake3": delta.output_tree_blake3(),
            "file_count": delta.output_file_count(),
            "completed_at_ms": delta.completed_at().get(),
        },
        "upserted_paths": {
            "encoding": "base64_utf8_path",
            "entries": paths(delta.upserted_paths()),
            "count": delta.upserted_path_count(),
            "truncated": delta.upserted_paths_truncated(),
        },
        "deleted_paths": {
            "encoding": "base64_utf8_path",
            "entries": paths(delta.deleted_paths()),
            "count": delta.deleted_path_count(),
            "truncated": delta.deleted_paths_truncated(),
        },
        "live_application_binding": {"kind": "unknown"},
    })
}

fn file_state_json(state: Option<&forge_workspace::NodeWorkspaceManifestFileState>) -> Value {
    state.map_or_else(
        || json!({"kind": "absent"}),
        |state| {
            json!({
                "kind": "file",
                "content_blake3": state.content_blake3(),
                "mode": state.mode(),
            })
        },
    )
}

fn stdout_capture_json(read: &forge_persistence::ExecutionEvidenceRead) -> Value {
    let Some(terminal) = read.record().header().terminal() else {
        return json!({"kind": "unknown", "reason": "execution_not_terminal"});
    };
    if read.output().truncated() {
        return json!({"kind": "unknown", "reason": "output_page_truncated"});
    }
    let mut hasher = Sha256::new();
    hasher.update(b"forge.execution.stdout.capture.v1\0");
    let mut captured_bytes = 0_u64;
    for event in read.output().events() {
        match event {
            forge_domain::ExecutionOutputEvent::Chunk(chunk)
                if chunk.stream() == forge_domain::ExecutionOutputStream::Stdout =>
            {
                hasher.update(chunk.bytes());
                captured_bytes = captured_bytes
                    .saturating_add(u64::try_from(chunk.bytes().len()).unwrap_or(u64::MAX));
            }
            forge_domain::ExecutionOutputEvent::Gap(gap)
                if gap.stream().is_none()
                    || gap.stream() == Some(forge_domain::ExecutionOutputStream::Stdout) =>
            {
                return json!({"kind": "unknown", "reason": "stdout_gap"});
            }
            _ => {}
        }
    }
    json!({
        "kind": if terminal.stdout().truncated() { "captured_prefix" } else { "complete" },
        "digest_algorithm": "sha256",
        "digest": hex(&hasher.finalize()),
        "captured_bytes": captured_bytes,
        "total_bytes": terminal.stdout().total_bytes(),
        "truncated": terminal.stdout().truncated(),
    })
}

fn hex(value: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(value.len() * 2);
    for byte in value {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}
