//! Closed wire parsers, readback hints, and `ForgeControlClient` dispatch for
//! DAG run workspace isolation, capture, convergence, settlement, and purge commands.

use forge_control::{
    DagRunConvergeRequest, DagRunConvergenceCandidate, DagRunMemberCaptureRequest,
    DagRunPurgeRequest, DagRunSettleRequest, DagRunSettlementGetRequest, DagRunWorkspaceGetRequest,
    DagRunWorkspaceProvisionRequest, ForgeControlClient,
};
use forge_domain::{ActivityId, AgentInstanceId, AgentSessionId, DagRunId, DagRunMemberId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::{
    CommandOp, ScopeDto, SessionActorDto, decode_hex, decode_principal, decode_scope,
    decode_timestamp, forge_error_of_client, parse_body,
};
use crate::error::{ForgeError, ReadbackHint};

pub mod wire;
pub use wire::{
    DagRunConvergenceCandidateDto, DagRunConvergenceOutcomeWire, DagRunMemberOutputWire,
    DagRunPurgeWire, DagRunSettleWire, DagRunSettledOutboxEntryWire, DagRunSettlementGetWire,
    DagRunSettlementReceiptWire, DagRunWorkspaceGetWire, DagRunWorkspaceModeWire,
    DagRunWorkspaceReceiptWire, SettlementJournalStateWire,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagRunCommand {
    WorkspaceProvision(DagRunWorkspaceProvisionRequest),
    WorkspaceGet(DagRunWorkspaceGetRequest),
    MemberCapture(DagRunMemberCaptureRequest),
    Converge(DagRunConvergeRequest),
    Settle(DagRunSettleRequest),
    SettlementGet(DagRunSettlementGetRequest),
    Purge(DagRunPurgeRequest),
}

impl DagRunCommand {
    pub const fn op(&self) -> CommandOp {
        match self {
            Self::WorkspaceProvision(_) => CommandOp::DagRunWorkspaceProvision,
            Self::WorkspaceGet(_) => CommandOp::DagRunWorkspaceGet,
            Self::MemberCapture(_) => CommandOp::DagRunMemberCapture,
            Self::Converge(_) => CommandOp::DagRunConverge,
            Self::Settle(_) => CommandOp::DagRunSettle,
            Self::SettlementGet(_) => CommandOp::DagRunSettlementGet,
            Self::Purge(_) => CommandOp::DagRunPurge,
        }
    }
}

pub(super) fn readback_hint(command: &DagRunCommand) -> Option<ReadbackHint> {
    match command {
        DagRunCommand::WorkspaceProvision(request) => Some(ReadbackHint::DagRunWorkspace {
            workspace_id: request.scope.workspace_id().into_uuid(),
            dag_run_id: request.dag_run_id.into_uuid(),
            member_id: request.member_id.into_uuid(),
        }),
        DagRunCommand::MemberCapture(request) => Some(ReadbackHint::DagRunWorkspace {
            workspace_id: request.scope.workspace_id().into_uuid(),
            dag_run_id: request.dag_run_id.into_uuid(),
            member_id: request.member_id.into_uuid(),
        }),
        DagRunCommand::Settle(request) => Some(ReadbackHint::DagRunSettlement {
            workspace_id: request.scope.workspace_id().into_uuid(),
            dag_run_id: request.dag_run_id.into_uuid(),
            settlement_id: request.settlement_id,
        }),
        DagRunCommand::WorkspaceGet(_)
        | DagRunCommand::Converge(_)
        | DagRunCommand::SettlementGet(_)
        | DagRunCommand::Purge(_) => None,
    }
}

pub(super) fn parse(op: CommandOp, payload: &Value) -> Result<DagRunCommand, ForgeError> {
    match op {
        CommandOp::DagRunWorkspaceProvision => parse_workspace_provision(payload),
        CommandOp::DagRunWorkspaceGet => parse_workspace_get(payload),
        CommandOp::DagRunMemberCapture => parse_member_capture(payload),
        CommandOp::DagRunConverge => parse_converge(payload),
        CommandOp::DagRunSettle => parse_settle(payload),
        CommandOp::DagRunSettlementGet => parse_settlement_get(payload),
        CommandOp::DagRunPurge => parse_purge(payload),
        _ => Err(ForgeError::invalid_input("unsupported dag_run operation")),
    }
}

pub(super) fn execute(
    client: &ForgeControlClient,
    command: &DagRunCommand,
) -> Result<Value, ForgeError> {
    match command {
        DagRunCommand::WorkspaceProvision(request) => {
            let receipt = client
                .dag_run_workspace_provision(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&wire::workspace_receipt_from_domain(&receipt))
        }
        DagRunCommand::WorkspaceGet(request) => {
            let receipt = client
                .dag_run_workspace_get(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&DagRunWorkspaceGetWire {
                workspace_id: request.scope.workspace_id().into_uuid(),
                dag_run_id: request.dag_run_id.into_uuid(),
                member_id: request.member_id.into_uuid(),
                found: receipt.is_some(),
                receipt: receipt.as_ref().map(wire::workspace_receipt_from_domain),
            })
        }
        DagRunCommand::MemberCapture(request) => {
            let receipt = client
                .dag_run_member_capture(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&wire::member_output_from_domain(&receipt))
        }
        DagRunCommand::Converge(request) => {
            let outcome = client
                .dag_run_converge(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&wire::convergence_outcome_from_domain(
                request.dag_run_id.into_uuid(),
                &outcome,
            ))
        }
        DagRunCommand::Settle(request) => {
            let outcome = client
                .dag_run_settle(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&wire::settle_from_domain(&outcome))
        }
        DagRunCommand::SettlementGet(request) => {
            let view = client
                .dag_run_settlement_get(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&wire::settlement_get_from_domain(
                request.scope.workspace_id().into_uuid(),
                request.dag_run_id.into_uuid(),
                &view,
            ))
        }
        DagRunCommand::Purge(request) => {
            client
                .dag_run_purge(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&DagRunPurgeWire {
                workspace_id: request.scope.workspace_id().into_uuid(),
                dag_run_id: request.dag_run_id.into_uuid(),
                purged: true,
            })
        }
    }
}

fn parse_workspace_provision(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        actor: SessionActorDto,
        dag_run_id: Uuid,
        member_id: Uuid,
        mode: DagRunWorkspaceModeWire,
        #[serde(default)]
        candidate_commit_oid: Option<String>,
        observed_at_ms: i64,
    }
    let body: Body = parse_body(payload, "dag_run.workspace_provision payload is invalid")?;
    ensure_actor_matches_scope(&body.actor, &body.scope)?;
    Ok(DagRunCommand::WorkspaceProvision(
        DagRunWorkspaceProvisionRequest {
            scope: decode_scope(&body.scope)?,
            session_id: AgentSessionId::from_uuid(body.actor.session_id),
            principal: decode_principal(&body.actor.principal)?,
            dag_run_id: DagRunId::from_uuid(body.dag_run_id),
            member_id: DagRunMemberId::from_uuid(body.member_id),
            mode: body.mode.into_domain(),
            candidate_commit_oid: body.candidate_commit_oid,
            observed_at: decode_timestamp(body.observed_at_ms)?,
        },
    ))
}

fn parse_workspace_get(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        dag_run_id: Uuid,
        member_id: Uuid,
    }
    let body: Body = parse_body(payload, "dag_run.workspace_get payload is invalid")?;
    Ok(DagRunCommand::WorkspaceGet(DagRunWorkspaceGetRequest {
        scope: decode_scope(&body.scope)?,
        dag_run_id: DagRunId::from_uuid(body.dag_run_id),
        member_id: DagRunMemberId::from_uuid(body.member_id),
    }))
}

fn parse_member_capture(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        actor: SessionActorDto,
        dag_run_id: Uuid,
        member_id: Uuid,
        captured_at_ms: i64,
    }
    let body: Body = parse_body(payload, "dag_run.member_capture payload is invalid")?;
    ensure_actor_matches_scope(&body.actor, &body.scope)?;
    Ok(DagRunCommand::MemberCapture(DagRunMemberCaptureRequest {
        scope: decode_scope(&body.scope)?,
        session_id: AgentSessionId::from_uuid(body.actor.session_id),
        principal: decode_principal(&body.actor.principal)?,
        dag_run_id: DagRunId::from_uuid(body.dag_run_id),
        member_id: DagRunMemberId::from_uuid(body.member_id),
        captured_at: decode_timestamp(body.captured_at_ms)?,
    }))
}

fn parse_converge(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        actor: SessionActorDto,
        dag_run_id: Uuid,
        candidates: Vec<DagRunConvergenceCandidateDto>,
        observed_at_ms: i64,
    }
    let body: Body = parse_body(payload, "dag_run.converge payload is invalid")?;
    ensure_actor_matches_scope(&body.actor, &body.scope)?;
    if body.candidates.len() > forge_control::MAX_DAG_RUN_CONVERGENCE_CANDIDATES {
        return Err(ForgeError::invalid_input(
            "dag_run convergence candidate list exceeds bound",
        ));
    }
    let candidates = body
        .candidates
        .into_iter()
        .map(|candidate| {
            Ok(DagRunConvergenceCandidate {
                member_id: DagRunMemberId::from_uuid(candidate.member_id),
                expected_output_commit_oid: candidate.expected_output_commit_oid,
                expected_diff_digest: decode_optional_digest_32(
                    candidate.expected_diff_digest.as_deref(),
                    "expected_diff_digest",
                )?,
            })
        })
        .collect::<Result<Vec<_>, ForgeError>>()?;
    Ok(DagRunCommand::Converge(DagRunConvergeRequest {
        scope: decode_scope(&body.scope)?,
        session_id: AgentSessionId::from_uuid(body.actor.session_id),
        principal: decode_principal(&body.actor.principal)?,
        dag_run_id: DagRunId::from_uuid(body.dag_run_id),
        candidates,
        observed_at: decode_timestamp(body.observed_at_ms)?,
    }))
}

fn parse_settle(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        #[serde(default)]
        activity_id: Option<Uuid>,
        actor: SessionActorDto,
        coordinator_agent_id: Uuid,
        dag_run_id: Uuid,
        settlement_id: Uuid,
        converged_commit_oid: String,
        #[serde(default)]
        expected_diff_digest: Option<String>,
        settled_at_ms: i64,
    }
    let body: Body = parse_body(payload, "dag_run.settle payload is invalid")?;
    ensure_actor_matches_scope(&body.actor, &body.scope)?;
    Ok(DagRunCommand::Settle(DagRunSettleRequest {
        scope: decode_scope(&body.scope)?,
        activity_id: body.activity_id.map(ActivityId::from_uuid),
        session_id: AgentSessionId::from_uuid(body.actor.session_id),
        principal: decode_principal(&body.actor.principal)?,
        coordinator_agent_id: AgentInstanceId::from_uuid(body.coordinator_agent_id),
        dag_run_id: DagRunId::from_uuid(body.dag_run_id),
        settlement_id: body.settlement_id,
        converged_commit_oid: body.converged_commit_oid,
        expected_diff_digest: decode_optional_digest_32(
            body.expected_diff_digest.as_deref(),
            "expected_diff_digest",
        )?,
        settled_at: decode_timestamp(body.settled_at_ms)?,
    }))
}

fn parse_settlement_get(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        dag_run_id: Uuid,
    }
    let body: Body = parse_body(payload, "dag_run.settlement_get payload is invalid")?;
    Ok(DagRunCommand::SettlementGet(DagRunSettlementGetRequest {
        scope: decode_scope(&body.scope)?,
        dag_run_id: DagRunId::from_uuid(body.dag_run_id),
    }))
}

fn parse_purge(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        actor: SessionActorDto,
        dag_run_id: Uuid,
    }
    let body: Body = parse_body(payload, "dag_run.purge payload is invalid")?;
    ensure_actor_matches_scope(&body.actor, &body.scope)?;
    Ok(DagRunCommand::Purge(DagRunPurgeRequest {
        scope: decode_scope(&body.scope)?,
        session_id: AgentSessionId::from_uuid(body.actor.session_id),
        principal: decode_principal(&body.actor.principal)?,
        dag_run_id: DagRunId::from_uuid(body.dag_run_id),
    }))
}

fn ensure_actor_matches_scope(actor: &SessionActorDto, scope: &ScopeDto) -> Result<(), ForgeError> {
    if actor.workspace_id != scope.workspace_id {
        return Err(ForgeError::invalid_input(
            "actor Workspace does not match command scope",
        ));
    }
    Ok(())
}

fn decode_optional_digest_32(
    hex_value: Option<&str>,
    field: &'static str,
) -> Result<Option<[u8; 32]>, ForgeError> {
    let Some(hex_str) = hex_value else {
        return Ok(None);
    };
    let bytes = decode_hex(hex_str)?;
    let Ok(digest) = <[u8; 32]>::try_from(bytes.as_slice()) else {
        return Err(ForgeError::invalid_input(format!(
            "{field} must be 64 hex characters"
        )));
    };
    Ok(Some(digest))
}

fn serialize_wire<T: Serialize>(value: &T) -> Result<Value, ForgeError> {
    serde_json::to_value(value).map_err(|_| ForgeError::internal())
}
