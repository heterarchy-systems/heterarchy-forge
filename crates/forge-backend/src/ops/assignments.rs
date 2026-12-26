//! Agent Assignment lifecycle ops. `agent.assignment.mutate` is the single
//! tagged entry point over the closed `AgentAssignmentMutation` family
//! (offer/claim/submit/review/cancel+acknowledge); `agent.assignment.get` and
//! `agent.assignment.list` are the bounded read projections. The mutation and
//! read authority carry the exact session identity, which forge-control
//! revalidates internally; the adapter only decodes bounded wire values.

use serde::Deserialize;
use serde_json::{Value, json};

use uuid::Uuid;

use forge_control::ForgeControlClient;
use forge_domain::{ActivityId, AgentAssignmentId, AgentInstanceId, AgentSessionId};

use crate::error::ForgeError;

use super::{Command, ParseResult, PrincipalDto, ScopeDto, decode_principal, decode_scope};

const DEFAULT_ASSIGNMENT_LIST_LIMIT: u32 = 64;

fn assignment_id_from_wire(value: Uuid) -> AgentAssignmentId {
    AgentAssignmentId::from_uuid(value)
}

fn assignment_record_json(assignment: &forge_domain::RegisteredAgentAssignment) -> Value {
    let target = assignment.target();
    let result = assignment.result();
    json!({
        "assignment_id": assignment.id().into_uuid(),
        "origin": format!("{:?}", assignment.origin()).to_ascii_lowercase(),
        "workspace_id": assignment.workspace_id().into_uuid(),
        "activity_id": assignment.activity_id().into_uuid(),
        "goal_id": assignment.goal_id().into_uuid(),
        "goal_created_at_ms": assignment.goal_created_at().get(),
        "goal_revision": assignment.goal_revision().get(),
        "dag_revision": assignment.dag_revision().get(),
        "dag_head_revision": assignment.dag_head_revision().get(),
        "node_id": assignment.node_id().into_uuid(),
        "node_revision": assignment.node_revision().get(),
        "target": {
            "agent_id": target.agent_id().into_uuid(),
            "session_id": target.session_id().into_uuid(),
            "agent_revision": target.agent_revision().get(),
        },
        "state": format!("{:?}", assignment.state()).to_ascii_lowercase(),
        "cancellation_requested": assignment.cancellation_requested(),
        "has_result": assignment.result().is_some(),
        "source_count": result.map_or(0, |value| value.sources().len()),
        "report": result.map(forge_domain::AgentAssignmentResult::report),
        "created_at_ms": assignment.created_at().get(),
        "updated_at_ms": assignment.updated_at().get(),
        "revision": assignment.revision().get(),
    })
}

fn assignment_summary_json(summary: &forge_domain::AgentAssignmentSummary) -> Value {
    json!({
        "assignment_id": summary.id().into_uuid(),
        "origin": format!("{:?}", summary.origin()).to_ascii_lowercase(),
        "workspace_id": summary.workspace_id().into_uuid(),
        "activity_id": summary.activity_id().into_uuid(),
        "goal_id": summary.goal_id().into_uuid(),
        "goal_revision": summary.goal_revision().get(),
        "dag_revision": summary.dag_revision().get(),
        "dag_head_revision": summary.dag_head_revision().get(),
        "node_id": summary.node_id().into_uuid(),
        "node_revision": summary.node_revision().get(),
        "target_agent_id": summary.target_agent_id().into_uuid(),
        "target_session_id": summary.target_session_id().into_uuid(),
        "state": format!("{:?}", summary.state()).to_ascii_lowercase(),
        "cancellation_requested": summary.cancellation_requested(),
        "has_result": summary.has_result(),
        "source_count": summary.source_count(),
        "created_at_ms": summary.created_at().get(),
        "updated_at_ms": summary.updated_at().get(),
        "revision": summary.revision().get(),
    })
}

pub(super) fn parse_agent_assignment_mutate(request_id: Uuid, payload: &Value) -> ParseResult {
    let (scope, mutation) = forge_wire::parse_agent_assignment_mutate_payload(payload)
        .map_err(|error| ForgeError::invalid_input(error.message()))?;
    Ok(Command::AgentAssignmentMutate {
        request_id,
        request: Box::new(forge_control::AgentAssignmentMutationRequest { scope, mutation }),
    })
}

pub(super) fn execute_agent_assignment_mutate(
    client: &ForgeControlClient,
    destination_id: Uuid,
    request: forge_control::AgentAssignmentMutationRequest,
) -> Result<Value, ForgeError> {
    let result = client
        .agent_assignment_mutate(request, destination_id)
        .map_err(|error| super::forge_error_of_client(&error))?;
    Ok(json!({
        "assignment": assignment_record_json(&result),
    }))
}

pub(super) fn parse_agent_assignment_get(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
        assignment_id: Uuid,
        session_id: Uuid,
        agent_id: Uuid,
        expected_agent_revision: i64,
        principal: PrincipalDto,
    }
    let body: Body = super::parse_body(payload, "agent.assignment.get payload is invalid")?;
    Ok(Command::AgentAssignmentGet {
        request_id,
        request: Box::new(forge_control::AgentAssignmentGetRequest {
            scope: decode_scope(&body.scope)?,
            activity_id: ActivityId::from_uuid(body.activity_id),
            assignment_id: assignment_id_from_wire(body.assignment_id),
            authority: forge_control::AgentAssignmentReadAuthority {
                session_id: AgentSessionId::from_uuid(body.session_id),
                agent_id: AgentInstanceId::from_uuid(body.agent_id),
                expected_agent_revision: forge_domain::AgentInstanceRevision::new(
                    body.expected_agent_revision,
                )
                .map_err(|_| ForgeError::invalid_input("the agent revision is invalid"))?,
                principal: decode_principal(&body.principal)?,
            },
        }),
    })
}

pub(super) fn execute_agent_assignment_get(
    client: &ForgeControlClient,
    request: forge_control::AgentAssignmentGetRequest,
) -> Result<Value, ForgeError> {
    let found = client
        .agent_assignment_get(request)
        .map_err(|error| super::forge_error_of_client(&error))?;
    let Some(assignment) = found else {
        return Ok(json!({ "found": false }));
    };
    Ok(json!({
        "found": true,
        "assignment": assignment_record_json(&assignment),
    }))
}

pub(super) fn parse_agent_assignment_list(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
        session_id: Uuid,
        agent_id: Uuid,
        expected_agent_revision: i64,
        principal: PrincipalDto,
        #[serde(default)]
        target_agent_id: Option<Uuid>,
        #[serde(default)]
        limit: Option<u32>,
    }
    let body: Body = super::parse_body(payload, "agent.assignment.list payload is invalid")?;
    let limit = body.limit.unwrap_or(DEFAULT_ASSIGNMENT_LIST_LIMIT);
    if limit == 0 || limit > forge_control::MAX_ASSIGNMENT_LIST_RESULTS {
        return Err(ForgeError::invalid_input(
            "the assignment list limit is out of range",
        ));
    }
    Ok(Command::AgentAssignmentList {
        request_id,
        request: Box::new(forge_control::AgentAssignmentListRequest {
            scope: decode_scope(&body.scope)?,
            activity_id: ActivityId::from_uuid(body.activity_id),
            target_agent_id: body.target_agent_id.map(AgentInstanceId::from_uuid),
            limit,
            authority: forge_control::AgentAssignmentReadAuthority {
                session_id: AgentSessionId::from_uuid(body.session_id),
                agent_id: AgentInstanceId::from_uuid(body.agent_id),
                expected_agent_revision: forge_domain::AgentInstanceRevision::new(
                    body.expected_agent_revision,
                )
                .map_err(|_| ForgeError::invalid_input("the agent revision is invalid"))?,
                principal: decode_principal(&body.principal)?,
            },
        }),
    })
}

pub(super) fn execute_agent_assignment_list(
    client: &ForgeControlClient,
    request: forge_control::AgentAssignmentListRequest,
) -> Result<Value, ForgeError> {
    let entries = client
        .agent_assignment_list(request)
        .map_err(|error| super::forge_error_of_client(&error))?;
    let assignments = entries
        .iter()
        .map(assignment_summary_json)
        .collect::<Vec<_>>();
    Ok(json!({
        "assignments": assignments,
        "assignment_count": assignments.len(),
    }))
}
