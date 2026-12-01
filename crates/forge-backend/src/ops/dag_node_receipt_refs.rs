//! Versioned readback of current-DAG-node completion receipt references.

use forge_control::{
    DagNodeCompletionReceiptRefsListCurrentRequest,
    DagNodeCompletionReceiptRefsListCurrentSnapshot, ForgeControlClient,
};
use forge_domain::{ActivityId, ExecutionId, GoalId};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::ForgeError;

pub(super) fn parse(
    request_id: Uuid,
    payload: &Value,
) -> Result<DagNodeCompletionReceiptRefsListCurrentRequest, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        schema_version: i64,
        scope: super::ScopeDto,
        activity_id: Uuid,
        goal_id: Uuid,
        expected_goal_created_at_ms: i64,
        expected_goal_revision: i64,
        expected_dag_revision: i64,
    }

    if request_id.is_nil() {
        return Err(ForgeError::invalid_input(
            "DAG receipt reference transport request identity is invalid",
        ));
    }
    let body: Body = super::parse_body(
        payload,
        "dag.node_receipt_refs.list_current payload is invalid",
    )?;
    if body.schema_version != 1 || body.activity_id.is_nil() || body.goal_id.is_nil() {
        return Err(ForgeError::invalid_input(
            "DAG receipt reference identity or schema version is invalid",
        ));
    }

    Ok(DagNodeCompletionReceiptRefsListCurrentRequest {
        scope: super::decode_scope(&body.scope)?,
        activity_id: ActivityId::from_uuid(body.activity_id),
        goal_id: GoalId::from_uuid(body.goal_id),
        expected_goal_created_at: super::decode_timestamp(body.expected_goal_created_at_ms)?,
        expected_goal_revision: super::decode_goal_revision(body.expected_goal_revision)?,
        expected_dag_revision: super::decode_dag_revision(body.expected_dag_revision)?,
    })
}

pub(super) fn execute(
    client: &ForgeControlClient,
    request: &DagNodeCompletionReceiptRefsListCurrentRequest,
) -> Result<Value, ForgeError> {
    let snapshot = client
        .dag_node_completion_receipt_refs_list_current(request.clone())
        .map_err(|error| super::forge_error_of_client(&error))?;
    snapshot_json(&snapshot)
}

fn snapshot_json(
    snapshot: &DagNodeCompletionReceiptRefsListCurrentSnapshot,
) -> Result<Value, ForgeError> {
    let mut nodes = Vec::with_capacity(snapshot.node_refs().len());
    for node_ref in snapshot.node_refs() {
        let receipt_ref = match node_ref.receipt() {
            None => json!({"kind": "absent"}),
            Some(receipt) => {
                let state = match receipt.state() {
                    forge_persistence::DagNodeCompletionReceiptState::Pending => "pending",
                    forge_persistence::DagNodeCompletionReceiptState::Sealed => "sealed",
                };
                json!({
                    "kind": "known",
                    "completion_request_id": receipt.request_id(),
                    "state": state,
                    "expected_node_revision": receipt.expected_node_revision().get(),
                    "completed_node_revision": receipt.completed_node_revision().map(forge_domain::DagNodeRevision::get),
                    "execution_id": receipt.execution_id().map(ExecutionId::into_uuid),
                    "provider_snapshot_id": receipt.provider_snapshot_id(),
                })
            }
        };
        nodes.push(json!({
            "node_id": node_ref.node_id().into_uuid(),
            "node_revision": node_ref.node_revision().get(),
            "receipt_ref": receipt_ref,
        }));
    }

    Ok(json!({
        "schema_version": 1,
        "identity": {
            "scope": super::scope_json(snapshot.scope())?,
            "activity_id": snapshot.activity_id().into_uuid(),
            "goal_id": snapshot.goal_id().into_uuid(),
            "expected_goal_created_at_ms": snapshot.expected_goal_created_at().get(),
            "expected_goal_revision": snapshot.expected_goal_revision().get(),
            "expected_dag_revision": snapshot.expected_dag_revision().get(),
        },
        "nodes": nodes,
    }))
}
