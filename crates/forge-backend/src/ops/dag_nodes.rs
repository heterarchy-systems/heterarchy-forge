//! DAG node lifecycle commands, their receipts and settlement.

use forge_control::{
    DagNodeCompleteRequest, DagNodeSealCandidateRequest, DagNodeStartRequest, DagSettleRequest,
    ForgeControlClient, ResolvedWorkspaceScope,
};
use forge_domain::{ActivityId, DagNodeId, DagRevisionNumber, ExecutionId, GoalId};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{
    Command, ParseResult, ScopeDto, SessionActorDto, decode_dag_revision, decode_goal_revision,
    decode_node_revision, decode_principal, decode_scope, decode_timestamp, forge_error_of_client,
    parse_body,
};
use crate::error::ForgeError;

pub(super) fn parse_dag_read(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        goal_id: Uuid,
    }
    let body: Body = parse_body(payload, "dag.read_current payload is invalid")?;
    Ok(Command::DagReadCurrent {
        request_id,
        scope: decode_scope(&body.scope)?,
        goal_id: GoalId::from_uuid(body.goal_id),
    })
}

pub(super) fn parse_node_assignment_read(
    request_id: Uuid,
    payload: &serde_json::Value,
) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        goal_id: Uuid,
        dag_revision: i64,
        node_id: Uuid,
    }
    let body: Body = parse_body(payload, "node.assignment_read payload is invalid")?;
    let revision = DagRevisionNumber::new(body.dag_revision)
        .map_err(|_| ForgeError::invalid_input("node.assignment_read DAG revision is invalid"))?;
    Ok(Command::NodeAssignmentRead {
        request_id,
        scope: decode_scope(&body.scope)?,
        node_scope: forge_persistence::DagNodeEvidenceScope::new(
            GoalId::from_uuid(body.goal_id),
            revision,
            DagNodeId::from_uuid(body.node_id),
        ),
    })
}

pub(super) fn parse_node_start(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
        actor: SessionActorDto,
        goal_id: Uuid,
        expected_goal_revision: i64,
        expected_dag_revision: i64,
        node_id: Uuid,
        expected_node_revision: i64,
        observed_at_ms: i64,
    }
    let body: Body = parse_body(payload, "node.start payload is invalid")?;
    if body.actor.workspace_id != body.scope.workspace_id {
        return Err(ForgeError::invalid_input(
            "actor Workspace does not match command scope",
        ));
    }
    Ok(Command::NodeStart {
        request_id,
        request: DagNodeStartRequest {
            scope: decode_scope(&body.scope)?,
            activity_id: ActivityId::from_uuid(body.activity_id),
            session_id: forge_domain::AgentSessionId::from_uuid(body.actor.session_id),
            principal: decode_principal(&body.actor.principal)?,
            goal_id: GoalId::from_uuid(body.goal_id),
            expected_goal_revision: decode_goal_revision(body.expected_goal_revision)?,
            expected_dag_revision: decode_dag_revision(body.expected_dag_revision)?,
            node_id: DagNodeId::from_uuid(body.node_id),
            expected_revision: decode_node_revision(body.expected_node_revision)?,
            observed_at: decode_timestamp(body.observed_at_ms)?,
        },
    })
}

pub(super) fn parse_node_seal_candidate(
    request_id: Uuid,
    payload: &serde_json::Value,
) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
        actor: SessionActorDto,
        goal_id: Uuid,
        expected_goal_revision: i64,
        expected_dag_revision: i64,
        node_id: Uuid,
        expected_node_revision: i64,
        provider_snapshot_id: Option<String>,
        observed_at_ms: i64,
    }
    let body: Body = parse_body(payload, "node.seal_candidate payload is invalid")?;
    if request_id.is_nil() || body.actor.workspace_id != body.scope.workspace_id {
        return Err(ForgeError::invalid_input(
            "actor Workspace does not match command scope",
        ));
    }
    let provider_snapshot_id =
        super::dag_node_receipt::decode_provider_snapshot_id(body.provider_snapshot_id)?;
    Ok(Command::NodeSealCandidate {
        request_id,
        request: DagNodeSealCandidateRequest {
            request_id,
            scope: decode_scope(&body.scope)?,
            activity_id: ActivityId::from_uuid(body.activity_id),
            session_id: forge_domain::AgentSessionId::from_uuid(body.actor.session_id),
            principal: decode_principal(&body.actor.principal)?,
            goal_id: GoalId::from_uuid(body.goal_id),
            expected_goal_revision: decode_goal_revision(body.expected_goal_revision)?,
            expected_dag_revision: decode_dag_revision(body.expected_dag_revision)?,
            node_id: DagNodeId::from_uuid(body.node_id),
            expected_revision: decode_node_revision(body.expected_node_revision)?,
            provider_snapshot_id,
            observed_at: decode_timestamp(body.observed_at_ms)?,
        },
    })
}

pub(super) fn parse_node_complete(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
        actor: SessionActorDto,
        goal_id: Uuid,
        expected_goal_revision: i64,
        expected_dag_revision: i64,
        node_id: Uuid,
        expected_node_revision: i64,
        execution_id: Option<Uuid>,
        provider_snapshot_id: Option<String>,
        observed_at_ms: i64,
    }
    let body: Body = parse_body(payload, "node.complete payload is invalid")?;
    if request_id.is_nil()
        || body.actor.workspace_id != body.scope.workspace_id
        || body
            .execution_id
            .is_some_and(|execution_id| execution_id.is_nil())
    {
        return Err(ForgeError::invalid_input(
            "actor Workspace does not match command scope",
        ));
    }
    let provider_snapshot_id =
        super::dag_node_receipt::decode_provider_snapshot_id(body.provider_snapshot_id)?;
    Ok(Command::NodeComplete {
        request_id,
        request: DagNodeCompleteRequest {
            request_id,
            scope: decode_scope(&body.scope)?,
            activity_id: ActivityId::from_uuid(body.activity_id),
            session_id: forge_domain::AgentSessionId::from_uuid(body.actor.session_id),
            principal: decode_principal(&body.actor.principal)?,
            goal_id: GoalId::from_uuid(body.goal_id),
            expected_goal_revision: decode_goal_revision(body.expected_goal_revision)?,
            expected_dag_revision: decode_dag_revision(body.expected_dag_revision)?,
            node_id: DagNodeId::from_uuid(body.node_id),
            expected_revision: decode_node_revision(body.expected_node_revision)?,
            execution_id: body.execution_id.map(ExecutionId::from_uuid),
            provider_snapshot_id,
            observed_at: decode_timestamp(body.observed_at_ms)?,
        },
    })
}

pub(super) fn parse_node_workspace(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        goal_id: Uuid,
        dag_revision: i64,
        node_id: Uuid,
    }
    let body: Body = parse_body(payload, "node.workspace payload is invalid")?;
    Ok(Command::NodeWorkspace {
        request_id,
        scope: decode_scope(&body.scope)?,
        goal_id: GoalId::from_uuid(body.goal_id),
        dag_revision: decode_dag_revision(body.dag_revision)?,
        node_id: DagNodeId::from_uuid(body.node_id),
    })
}

pub(super) fn parse_dag_settle(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
        actor: SessionActorDto,
        goal_id: Uuid,
        expected_goal_revision: i64,
        expected_dag_revision: i64,
        settlement_id: Uuid,
        observed_at_ms: i64,
    }
    let body: Body = parse_body(payload, "dag.settle payload is invalid")?;
    if body.actor.workspace_id != body.scope.workspace_id {
        return Err(ForgeError::invalid_input(
            "actor Workspace does not match command scope",
        ));
    }
    Ok(Command::DagSettle {
        request_id,
        request: DagSettleRequest {
            scope: decode_scope(&body.scope)?,
            activity_id: ActivityId::from_uuid(body.activity_id),
            session_id: forge_domain::AgentSessionId::from_uuid(body.actor.session_id),
            principal: decode_principal(&body.actor.principal)?,
            goal_id: GoalId::from_uuid(body.goal_id),
            expected_goal_revision: decode_goal_revision(body.expected_goal_revision)?,
            expected_dag_revision: decode_dag_revision(body.expected_dag_revision)?,
            settlement_id: body.settlement_id,
            observed_at: decode_timestamp(body.observed_at_ms)?,
        },
    })
}

pub(super) fn execute_dag_read(
    client: &ForgeControlClient,
    scope: ResolvedWorkspaceScope,
    goal_id: GoalId,
) -> Result<serde_json::Value, ForgeError> {
    let revision = client
        .dag_get_current(scope, goal_id)
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(match revision {
        Some(revision) => super::plan::dag_json(&revision)?,
        None => json!({ "found": false }),
    })
}

pub(super) fn execute_node_assignment_read(
    client: &ForgeControlClient,
    scope: ResolvedWorkspaceScope,
    node_scope: forge_persistence::DagNodeEvidenceScope,
) -> Result<serde_json::Value, ForgeError> {
    let snapshot = client
        .dag_node_assignment_snapshot(scope, node_scope)
        .map_err(|error| forge_error_of_client(&error))?;
    let Some(snapshot) = snapshot else {
        return Ok(json!({ "found": false }));
    };
    Ok(json!({
        "found": true,
        "workspace_id": snapshot.workspace_id().into_uuid(),
        "activity_id": snapshot.activity_id().into_uuid(),
        "goal_id": snapshot.scope().goal_id().into_uuid(),
        "goal_created_at_ms": snapshot.goal_created_at().get(),
        "goal_revision": snapshot.goal_revision().get(),
        "dag_base_goal_revision": snapshot.dag_base_goal_revision().get(),
        "dag_revision": snapshot.scope().dag_revision().get(),
        "head_revision": snapshot.head().revision().get(),
        "current_dag_revision": snapshot.head().dag_revision().get(),
        "node_id": snapshot.scope().node_id().into_uuid(),
        "node_revision": snapshot.node_revision().get(),
        "assignment": snapshot.assignment().map(node_assignment_json),
    }))
}

fn node_assignment_json(assignment: forge_domain::AgentAssignmentSummary) -> serde_json::Value {
    use forge_domain::AgentAssignmentState;
    let state = match assignment.state() {
        AgentAssignmentState::Offered => "offered",
        AgentAssignmentState::Running => "running",
        AgentAssignmentState::Submitted => "submitted",
        AgentAssignmentState::Accepted => "accepted",
        AgentAssignmentState::Rejected => "rejected",
        AgentAssignmentState::Cancelled => "cancelled",
        AgentAssignmentState::Interrupted => "interrupted",
    };
    json!({
        "assignment_id": assignment.id().into_uuid(),
        "assignment_revision": assignment.revision().get(),
        "target_agent_id": assignment.target_agent_id().into_uuid(),
        "target_session_id": assignment.target_session_id().into_uuid(),
        "goal_revision": assignment.goal_revision().get(),
        "dag_head_revision": assignment.dag_head_revision().get(),
        "node_revision": assignment.node_revision().get(),
        "state": state,
        "cancellation_requested": assignment.cancellation_requested(),
    })
}

pub(super) fn execute_node_start(
    client: &ForgeControlClient,
    request: DagNodeStartRequest,
) -> Result<serde_json::Value, ForgeError> {
    let scope = request.scope.clone();
    let (goal_id, dag_revision, node_id) = (
        request.goal_id,
        request.expected_dag_revision,
        request.node_id,
    );
    let node = client
        .dag_node_start(request)
        .map_err(|error| forge_error_of_client(&error))?;
    let receipt = client
        .dag_node_workspace(scope, goal_id, dag_revision, node_id)
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(node_lifecycle_json(&node, receipt.as_ref()))
}

pub(super) fn execute_node_seal_candidate(
    client: &ForgeControlClient,
    request: DagNodeSealCandidateRequest,
) -> Result<serde_json::Value, ForgeError> {
    let record = client
        .dag_node_seal_candidate(request)
        .map_err(|error| forge_error_of_client(&error))?;
    let acceptance_state = match record.acceptance_state() {
        forge_persistence::DagNodeCandidateAcceptanceState::PendingVerification => "pending",
        forge_persistence::DagNodeCandidateAcceptanceState::Verified => "verified",
        forge_persistence::DagNodeCandidateAcceptanceState::Rejected => "rejected",
    };
    Ok(json!({
        "candidate_request_id": record.candidate_request_id(),
        "goal_id": record.goal_id().into_uuid(),
        "dag_revision": record.dag_revision().get(),
        "node_id": record.node_id().into_uuid(),
        "expected_node_revision": record.expected_node_revision().get(),
        "provider_snapshot_id": record.provider_snapshot_id(),
        "input_commit_oid": record.input_commit_oid(),
        "input_tree_blake3": record.input_tree_blake3(),
        "input_file_count": record.input_file_count(),
        "candidate_commit_oid": record.candidate_commit_oid(),
        "candidate_tree_blake3": record.candidate_tree_blake3(),
        "candidate_file_count": record.candidate_file_count(),
        "sealed_at_ms": record.sealed_at().get(),
        "write_scope_confined": record.write_scope_confined(),
        "violation_path": record.violation_path(),
        "acceptance_state": acceptance_state,
        "acceptance_reason": record.acceptance_reason(),
    }))
}

pub(super) fn execute_node_complete(
    client: &ForgeControlClient,
    request: DagNodeCompleteRequest,
) -> Result<serde_json::Value, ForgeError> {
    let scope = request.scope.clone();
    let (goal_id, dag_revision, node_id) = (
        request.goal_id,
        request.expected_dag_revision,
        request.node_id,
    );
    let node = client
        .dag_node_complete(request)
        .map_err(|error| forge_error_of_client(&error))?;
    let receipt = client
        .dag_node_workspace(scope, goal_id, dag_revision, node_id)
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(node_lifecycle_json(&node, receipt.as_ref()))
}

pub(super) fn execute_node_workspace(
    client: &ForgeControlClient,
    scope: ResolvedWorkspaceScope,
    goal_id: GoalId,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
) -> Result<serde_json::Value, ForgeError> {
    let receipt = client
        .dag_node_workspace(scope, goal_id, dag_revision, node_id)
        .map_err(|error| forge_error_of_client(&error))?;
    let Some(receipt) = receipt else {
        return Ok(json!({
            "goal_id": goal_id.into_uuid(),
            "dag_revision": dag_revision.get(),
            "node_id": node_id.into_uuid(),
            "provisioned": false,
        }));
    };
    Ok(node_workspace_receipt_json(&receipt))
}

pub(super) fn execute_dag_settle(
    client: &ForgeControlClient,
    request: DagSettleRequest,
) -> Result<serde_json::Value, ForgeError> {
    let receipt = client
        .dag_settle(request)
        .map_err(|error| forge_error_of_client(&error))?;
    let sinks = receipt
        .terminal_sink_node_ids()
        .iter()
        .map(|id| id.into_uuid())
        .collect::<Vec<_>>();
    Ok(json!({
        "settlement_id": receipt.settlement_id(),
        "goal_id": receipt.goal_id().into_uuid(),
        "dag_revision": receipt.dag_revision().get(),
        "state": receipt.state().as_str(),
        "settled_at_ms": receipt.settled_at().get(),
        "terminal_sink_node_ids": sinks,
        "baseline_commit_oid": receipt.baseline_commit_oid(),
        "candidate_commit_oid": receipt.candidate_commit_oid(),
        "baseline_tree_blake3": receipt.baseline_tree_blake3(),
        "settled_tree_blake3": receipt.settled_tree_blake3(),
        "settled_file_count": receipt.settled_file_count(),
        "upserted_paths": receipt.upserted_paths(),
        "deleted_paths": receipt.deleted_paths(),
    }))
}

fn node_workspace_receipt_json(receipt: &forge_control::NodeWorkspaceReceipt) -> serde_json::Value {
    let upstreams = receipt
        .upstream_node_ids()
        .iter()
        .map(|id| id.into_uuid())
        .collect::<Vec<_>>();
    let mut value = json!({
        "goal_id": receipt.goal_id().into_uuid(),
        "dag_revision": receipt.dag_revision().get(),
        "node_id": receipt.node_id().into_uuid(),
        "provisioned": true,
        "worktree_path": receipt.worktree_path().to_string_lossy(),
        "upstream_node_ids": upstreams,
        "provisioned_at_ms": receipt.provisioned_at().get(),
        "initial_tree_blake3": receipt.initial_tree_blake3(),
        "initial_file_count": receipt.initial_file_count(),
        "input_commit_oid": receipt.input_commit_oid(),
    });
    if let (Some(object), Some(completed)) = (value.as_object_mut(), receipt.completed()) {
        object.insert(
            "completed_at_ms".to_owned(),
            json!(completed.completed_at().get()),
        );
        object.insert(
            "final_tree_blake3".to_owned(),
            json!(completed.final_tree_blake3()),
        );
        object.insert(
            "final_file_count".to_owned(),
            json!(completed.final_file_count()),
        );
        object.insert(
            "output_commit_oid".to_owned(),
            json!(completed.output_commit_oid()),
        );
    }
    value
}

/// Full node lifecycle readback from the same in-transaction
/// `RegisteredDagNode` the native projection consumes: identity and DAG
/// references, canonical lifecycle vocabulary with its durable reason, the
/// node revision, and the transition timestamp. The legacy `state` field is
/// retained additively for existing readers.
pub(super) fn node_lifecycle_json(
    node: &forge_domain::RegisteredDagNode,
    receipt: Option<&forge_control::NodeWorkspaceReceipt>,
) -> serde_json::Value {
    let mut value = json!({
        "node_id": node.id().into_uuid(),
        "state": format!("{:?}", node.lifecycle()),
        "goal_id": node.goal_id().into_uuid(),
        "dag_revision": node.dag_revision().get(),
        "node_revision": node.revision().get(),
        "lifecycle": super::plan::dag_lifecycle_json(node.lifecycle()),
        "lifecycle_reason": super::plan::dag_lifecycle_reason_json(node.lifecycle()),
        "updated_at_ms": node.updated_at().get(),
    });
    if let (Some(object), Some(receipt)) = (value.as_object_mut(), receipt) {
        let upstreams = receipt
            .upstream_node_ids()
            .iter()
            .map(|id| id.into_uuid())
            .collect::<Vec<_>>();
        object.insert(
            "worktree_path".to_owned(),
            json!(receipt.worktree_path().to_string_lossy()),
        );
        object.insert("upstream_node_ids".to_owned(), json!(upstreams));
        object.insert(
            "initial_tree_blake3".to_owned(),
            json!(receipt.initial_tree_blake3()),
        );
        object.insert(
            "input_commit_oid".to_owned(),
            json!(receipt.input_commit_oid()),
        );
        if let Some(completed) = receipt.completed() {
            object.insert(
                "final_tree_blake3".to_owned(),
                json!(completed.final_tree_blake3()),
            );
            object.insert(
                "output_commit_oid".to_owned(),
                json!(completed.output_commit_oid()),
            );
        }
    }
    value
}
