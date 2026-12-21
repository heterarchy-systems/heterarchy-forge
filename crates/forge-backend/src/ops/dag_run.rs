//! Closed wire parsers, readback hints, and `ForgeControlClient` dispatch for
//! DAG run workspace isolation, capture, convergence, settlement, and purge commands.

use forge_control::{
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest, DagRunConvergeRequest,
    DagRunConvergenceCandidate, DagRunMemberCaptureRequest, DagRunPurgeRequest,
    DagRunSettleRequest, DagRunSettlementGetRequest, DagRunWorkspaceGetRequest,
    DagRunWorkspaceProvisionRequest, ForgeControlClient,
};
use forge_domain::{
    ActivityId, AgentInstanceId, AgentInstanceRevision, AgentSessionId, DagNodeId, DagNodeRevision,
    DagRunCandidateAdmissionId, DagRunCandidateFileChange, DagRunCandidateProposal,
    DagRunCandidateProposalError, DagRunCandidateSettlementId, DagRunId, DagRunMemberId,
    DagRunScopedRepository, DagRunScopedSource, GitCommitId, GitObjectId, GoalId,
    GoalNodeAttribution, SourceWriteAuthority, WorkspaceRelativePath, WriterLeaseId,
    WriterLeaseRevision,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;
use std::str::FromStr;
use uuid::Uuid;

use super::{
    CommandOp, ScopeDto, SessionActorDto, decode_hex, decode_principal, decode_scope,
    decode_timestamp, forge_error_of_client, parse_body,
};
use crate::error::{ForgeError, ReadbackHint};

pub mod wire;
pub use wire::{
    DagRunCandidateAdmissionGetWire, DagRunCandidateAdmissionReceiptWire,
    DagRunCandidateSettlementGetWire, DagRunCandidateSettlementReceiptWire,
    DagRunConvergenceCandidateDto, DagRunConvergenceOutcomeWire, DagRunMemberOutputWire,
    DagRunPurgeWire, DagRunScopedSourceWire, DagRunSettleWire, DagRunSettledOutboxEntryWire,
    DagRunSettlementGetWire, DagRunSettlementReceiptWire, DagRunWorkspaceGetWire,
    DagRunWorkspaceModeWire, DagRunWorkspaceReceiptWire, SettlementJournalStateWire,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagRunCommand {
    CandidateAdmit(DagRunCandidateAdmissionRequest),
    CandidateAdmissionGet(DagRunCandidateAdmissionGetRequest),
    CandidateSettle(DagRunCandidateSettleRequest),
    CandidateSettlementGet(DagRunCandidateSettlementGetRequest),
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
            Self::CandidateAdmit(_) => CommandOp::DagRunCandidateAdmit,
            Self::CandidateAdmissionGet(_) => CommandOp::DagRunCandidateAdmissionGet,
            Self::CandidateSettle(_) => CommandOp::DagRunCandidateSettle,
            Self::CandidateSettlementGet(_) => CommandOp::DagRunCandidateSettlementGet,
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
        DagRunCommand::CandidateAdmit(request) => Some(ReadbackHint::DagRunCandidateAdmission {
            workspace_id: request.scope.workspace_id().into_uuid(),
            dag_run_id: request.dag_run_id.into_uuid(),
            member_id: request.member_id.into_uuid(),
            admission_id: request.admission_id.into_uuid(),
        }),
        DagRunCommand::CandidateSettle(request) => Some(ReadbackHint::DagRunCandidateSettlement {
            workspace_id: request.scope.workspace_id().into_uuid(),
            dag_run_id: request.dag_run_id.into_uuid(),
            member_id: request.member_id.into_uuid(),
            settlement_id: request.settlement_id.into_uuid(),
        }),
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
        DagRunCommand::CandidateAdmissionGet(_)
        | DagRunCommand::WorkspaceGet(_)
        | DagRunCommand::Converge(_)
        | DagRunCommand::CandidateSettlementGet(_)
        | DagRunCommand::SettlementGet(_)
        | DagRunCommand::Purge(_) => None,
    }
}

pub(super) fn parse(op: CommandOp, payload: &Value) -> Result<DagRunCommand, ForgeError> {
    match op {
        CommandOp::DagRunCandidateAdmit => parse_candidate_admit(payload),
        CommandOp::DagRunCandidateAdmissionGet => parse_candidate_admission_get(payload),
        CommandOp::DagRunCandidateSettle => parse_candidate_settle(payload),
        CommandOp::DagRunCandidateSettlementGet => parse_candidate_settlement_get(payload),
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

// Keep the closed DAG-run wire dispatcher exhaustive in one place.
#[allow(clippy::too_many_lines)]
pub(super) fn execute(
    client: &ForgeControlClient,
    command: &DagRunCommand,
) -> Result<Value, ForgeError> {
    match command {
        DagRunCommand::CandidateAdmit(request) => {
            let receipt = client
                .dag_run_candidate_admit(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&wire::candidate_admission_from_domain(&receipt))
        }
        DagRunCommand::CandidateAdmissionGet(request) => {
            let receipt = client
                .dag_run_candidate_admission_get(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&DagRunCandidateAdmissionGetWire {
                workspace_id: request.scope.workspace_id().into_uuid(),
                activity_id: request.activity_id.into_uuid(),
                dag_run_id: request.dag_run_id.into_uuid(),
                member_id: request.member_id.into_uuid(),
                admission_id: request.admission_id.into_uuid(),
                found: receipt.is_some(),
                receipt: receipt
                    .as_ref()
                    .map(wire::candidate_admission_from_domain)
                    .transpose()?,
            })
        }
        DagRunCommand::CandidateSettle(request) => {
            let receipt = client
                .dag_run_candidate_settle(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&wire::candidate_settlement_from_domain(&receipt))
        }
        DagRunCommand::CandidateSettlementGet(request) => {
            let view = client
                .dag_run_candidate_settlement_get(request.clone())
                .map_err(|error| forge_error_of_client(&error))?;
            serialize_wire(&wire::candidate_settlement_get_from_domain(
                request.scope.workspace_id().into_uuid(),
                request.dag_run_id.into_uuid(),
                request.member_id.into_uuid(),
                request.settlement_id.into_uuid(),
                &view,
            ))
        }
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

type ScopedSourceBody = DagRunScopedSourceWire;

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
        #[serde(default)]
        scoped_source: Option<ScopedSourceBody>,
        observed_at_ms: i64,
    }

    let body: Body = parse_body(payload, "dag_run.workspace_provision payload is invalid")?;
    ensure_actor_matches_scope(&body.actor, &body.scope)?;
    let scoped_source = body.scoped_source.map(decode_scoped_source).transpose()?;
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
            scoped_source,
        },
    ))
}

fn decode_scoped_source(body: ScopedSourceBody) -> Result<DagRunScopedSource, ForgeError> {
    let repositories = body
        .repositories
        .into_iter()
        .map(|repository| {
            if repository.expected_head_commit_oid.len() != 40
                || !repository
                    .expected_head_commit_oid
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            {
                return Err(ForgeError::invalid_input(
                    "scoped source HEAD must be a canonical lowercase SHA-1 OID",
                ));
            }
            let head =
                GitObjectId::from_str(&format!("sha1:{}", repository.expected_head_commit_oid))
                    .map_err(|_| ForgeError::invalid_input("scoped source HEAD is invalid"))?;
            let root = WorkspaceRelativePath::new(PathBuf::from(repository.root))
                .map_err(|_| ForgeError::invalid_input("scoped source root is invalid"))?;
            let untracked_paths = repository
                .untracked_paths
                .into_iter()
                .map(|path| {
                    WorkspaceRelativePath::new(PathBuf::from(path))
                        .map_err(|_| ForgeError::invalid_input("scoped untracked path is invalid"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            DagRunScopedRepository::new(
                root,
                GitCommitId::from_sha1_bytes(*head.as_bytes()),
                untracked_paths,
            )
            .map_err(|_| ForgeError::invalid_input("scoped source repository is invalid"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    DagRunScopedSource::new(repositories)
        .map_err(|_| ForgeError::invalid_input("scoped source input is invalid"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateAuthorityBody {
    agent_id: Uuid,
    expected_agent_revision: i64,
    goal_id: Uuid,
    expected_goal_revision: i64,
    dag_revision: i64,
    node_id: Uuid,
    expected_node_revision: i64,
    writer_lease_id: Uuid,
    expected_writer_lease_revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateMemberAuthorityBody {
    actor: SessionActorDto,
    authority: CandidateAuthorityBody,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CandidateFileChangeBody {
    Write {
        path: String,
        bytes: Vec<u8>,
        executable: bool,
    },
    Delete {
        path: String,
    },
}

fn parse_candidate_admit(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        actor: SessionActorDto,
        activity_id: Uuid,
        authority: CandidateAuthorityBody,
        dag_run_id: Uuid,
        member_id: Uuid,
        admission_id: Uuid,
        expected_source_scope_digest: String,
        expected_baseline_tree_blake3: String,
        changes: Vec<CandidateFileChangeBody>,
    }

    let body: Body = parse_body(payload, "dag_run.candidate_admit payload is invalid")?;
    ensure_actor_matches_scope(&body.actor, &body.scope)?;
    let expected_source_scope_digest = decode_required_digest_32(
        &body.expected_source_scope_digest,
        "expected_source_scope_digest",
    )?;
    if !is_canonical_digest(&body.expected_baseline_tree_blake3) {
        return Err(ForgeError::invalid_input(
            "expected_baseline_tree_blake3 must be canonical lowercase BLAKE3-256 hex",
        ));
    }
    let changes = body
        .changes
        .into_iter()
        .map(|change| match change {
            CandidateFileChangeBody::Write {
                path,
                bytes,
                executable,
            } => Ok(DagRunCandidateFileChange::Write {
                path: WorkspaceRelativePath::new(PathBuf::from(path))
                    .map_err(|_| ForgeError::invalid_input("candidate path is invalid"))?,
                bytes,
                executable,
            }),
            CandidateFileChangeBody::Delete { path } => Ok(DagRunCandidateFileChange::Delete {
                path: WorkspaceRelativePath::new(PathBuf::from(path))
                    .map_err(|_| ForgeError::invalid_input("candidate path is invalid"))?,
            }),
        })
        .collect::<Result<Vec<_>, ForgeError>>()?;
    let proposal = DagRunCandidateProposal::new(changes).map_err(|error| match error {
        DagRunCandidateProposalError::TooManyChanges
        | DagRunCandidateProposalError::ByteCapacity
        | DagRunCandidateProposalError::PathCapacity => {
            ForgeError::capacity_exceeded("DAG run candidate proposal")
        }
        _ => ForgeError::invalid_input("DAG run candidate proposal is invalid"),
    })?;
    let authority = decode_candidate_authority(
        &body.authority,
        AgentSessionId::from_uuid(body.actor.session_id),
        decode_principal(&body.actor.principal)?,
    )?;
    Ok(DagRunCommand::CandidateAdmit(
        DagRunCandidateAdmissionRequest {
            scope: decode_scope(&body.scope)?,
            activity_id: ActivityId::from_uuid(body.activity_id),
            authority,
            dag_run_id: DagRunId::from_uuid(body.dag_run_id),
            member_id: DagRunMemberId::from_uuid(body.member_id),
            admission_id: DagRunCandidateAdmissionId::from_uuid(body.admission_id),
            expected_source_scope_digest,
            expected_baseline_tree_blake3: body.expected_baseline_tree_blake3,
            proposal,
        },
    ))
}

fn decode_candidate_authority(
    body: &CandidateAuthorityBody,
    session_id: AgentSessionId,
    principal: forge_domain::AuthenticatedPrincipal,
) -> Result<SourceWriteAuthority, ForgeError> {
    let attribution = GoalNodeAttribution::new(
        GoalId::from_uuid(body.goal_id),
        forge_wire::ops::decode_goal_revision(body.expected_goal_revision)
            .map_err(|error| ForgeError::invalid_input(error.message()))?,
        forge_wire::ops::decode_dag_revision(body.dag_revision)
            .map_err(|error| ForgeError::invalid_input(error.message()))?,
        DagNodeId::from_uuid(body.node_id),
        DagNodeRevision::new(body.expected_node_revision)
            .map_err(|_| ForgeError::invalid_input("candidate DAG node revision is invalid"))?,
    );
    Ok(SourceWriteAuthority::new(
        AgentInstanceId::from_uuid(body.agent_id),
        AgentInstanceRevision::new(body.expected_agent_revision)
            .map_err(|_| ForgeError::invalid_input("candidate Agent revision is invalid"))?,
        principal,
        attribution,
        WriterLeaseId::from_uuid(body.writer_lease_id),
        WriterLeaseRevision::new(body.expected_writer_lease_revision)
            .map_err(|_| ForgeError::invalid_input("candidate Writer Lease revision is invalid"))?,
        session_id,
    ))
}

fn decode_candidate_admission_revisions(
    expected_agent_revision: Option<i64>,
    expected_writer_lease_revision: Option<i64>,
    current_authority: SourceWriteAuthority,
) -> Result<(AgentInstanceRevision, WriterLeaseRevision), ForgeError> {
    let agent_revision = expected_agent_revision
        .map(|revision| {
            AgentInstanceRevision::new(revision).map_err(|_| {
                ForgeError::invalid_input("candidate admission Agent revision is invalid")
            })
        })
        .transpose()?
        .unwrap_or(current_authority.expected_agent_revision());
    let writer_lease_revision = expected_writer_lease_revision
        .map(|revision| {
            WriterLeaseRevision::new(revision).map_err(|_| {
                ForgeError::invalid_input("candidate admission Writer Lease revision is invalid")
            })
        })
        .transpose()?
        .unwrap_or(current_authority.expected_writer_lease_revision());
    Ok((agent_revision, writer_lease_revision))
}

fn decode_candidate_settlement_paths(
    paths: Vec<String>,
) -> Result<Vec<WorkspaceRelativePath>, ForgeError> {
    let paths = paths
        .into_iter()
        .map(|path| {
            WorkspaceRelativePath::new(PathBuf::from(path))
                .map_err(|_| ForgeError::invalid_input("candidate settlement path is invalid"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if paths.is_empty() || paths.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(ForgeError::invalid_input(
            "candidate settlement paths must be non-empty, unique, and ordered",
        ));
    }
    Ok(paths)
}

fn parse_candidate_admission_get(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        actor: SessionActorDto,
        activity_id: Uuid,
        coordinator_agent_id: Uuid,
        dag_run_id: Uuid,
        member_id: Uuid,
        admission_id: Uuid,
    }
    let body: Body = parse_body(
        payload,
        "dag_run.candidate_admission_get payload is invalid",
    )?;
    ensure_actor_matches_scope(&body.actor, &body.scope)?;
    Ok(DagRunCommand::CandidateAdmissionGet(
        DagRunCandidateAdmissionGetRequest {
            scope: decode_scope(&body.scope)?,
            activity_id: ActivityId::from_uuid(body.activity_id),
            session_id: AgentSessionId::from_uuid(body.actor.session_id),
            principal: decode_principal(&body.actor.principal)?,
            coordinator_agent_id: AgentInstanceId::from_uuid(body.coordinator_agent_id),
            dag_run_id: DagRunId::from_uuid(body.dag_run_id),
            member_id: DagRunMemberId::from_uuid(body.member_id),
            admission_id: DagRunCandidateAdmissionId::from_uuid(body.admission_id),
        },
    ))
}

fn parse_candidate_settle(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        actor: SessionActorDto,
        activity_id: Uuid,
        coordinator_agent_id: Uuid,
        member_authority: CandidateMemberAuthorityBody,
        dag_run_id: Uuid,
        member_id: Uuid,
        admission_id: Uuid,
        settlement_id: Uuid,
        expected_admission_request_digest: String,
        #[serde(default)]
        expected_admission_agent_revision: Option<i64>,
        #[serde(default)]
        expected_admission_writer_lease_revision: Option<i64>,
        expected_source_scope_digest: String,
        expected_baseline_tree_blake3: String,
        expected_proposal_digest: String,
        expected_candidate_commit_oid: String,
        expected_candidate_tree_blake3: String,
        expected_candidate_diff_digest: String,
        approved_paths: Vec<String>,
    }

    let body: Body = parse_body(payload, "dag_run.candidate_settle payload is invalid")?;
    ensure_actor_matches_scope(&body.actor, &body.scope)?;
    ensure_actor_matches_scope(&body.member_authority.actor, &body.scope)?;
    let expected_admission_request_digest = decode_required_digest_32(
        &body.expected_admission_request_digest,
        "expected_admission_request_digest",
    )?;
    let expected_source_scope_digest = decode_required_digest_32(
        &body.expected_source_scope_digest,
        "expected_source_scope_digest",
    )?;
    let expected_proposal_digest =
        decode_required_digest_32(&body.expected_proposal_digest, "expected_proposal_digest")?;
    let expected_candidate_diff_digest = decode_required_digest_32(
        &body.expected_candidate_diff_digest,
        "expected_candidate_diff_digest",
    )?;
    if !is_canonical_digest(&body.expected_baseline_tree_blake3)
        || !is_canonical_digest(&body.expected_candidate_tree_blake3)
    {
        return Err(ForgeError::invalid_input(
            "candidate settlement tree digests must be canonical lowercase BLAKE3-256 hex",
        ));
    }
    if !(40..=64).contains(&body.expected_candidate_commit_oid.len())
        || !body
            .expected_candidate_commit_oid
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ForgeError::invalid_input(
            "candidate settlement commit OID is invalid",
        ));
    }
    let approved_paths = decode_candidate_settlement_paths(body.approved_paths)?;
    let member_authority = decode_candidate_authority(
        &body.member_authority.authority,
        AgentSessionId::from_uuid(body.member_authority.actor.session_id),
        decode_principal(&body.member_authority.actor.principal)?,
    )?;
    // Pre-renewal HTTP callers omitted these proof revisions, when they equal
    // the live compare-and-swap revisions.
    let (expected_admission_agent_revision, expected_admission_writer_lease_revision) =
        decode_candidate_admission_revisions(
            body.expected_admission_agent_revision,
            body.expected_admission_writer_lease_revision,
            member_authority,
        )?;
    Ok(DagRunCommand::CandidateSettle(
        DagRunCandidateSettleRequest {
            scope: decode_scope(&body.scope)?,
            activity_id: ActivityId::from_uuid(body.activity_id),
            session_id: AgentSessionId::from_uuid(body.actor.session_id),
            principal: decode_principal(&body.actor.principal)?,
            coordinator_agent_id: AgentInstanceId::from_uuid(body.coordinator_agent_id),
            member_authority,
            dag_run_id: DagRunId::from_uuid(body.dag_run_id),
            member_id: DagRunMemberId::from_uuid(body.member_id),
            admission_id: DagRunCandidateAdmissionId::from_uuid(body.admission_id),
            settlement_id: DagRunCandidateSettlementId::from_uuid(body.settlement_id),
            expected_admission_request_digest,
            expected_admission_agent_revision,
            expected_admission_writer_lease_revision,
            expected_source_scope_digest,
            expected_baseline_tree_blake3: body.expected_baseline_tree_blake3,
            expected_proposal_digest,
            expected_candidate_commit_oid: body.expected_candidate_commit_oid,
            expected_candidate_tree_blake3: body.expected_candidate_tree_blake3,
            expected_candidate_diff_digest,
            approved_paths,
        },
    ))
}

fn parse_candidate_settlement_get(payload: &Value) -> Result<DagRunCommand, ForgeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        dag_run_id: Uuid,
        member_id: Uuid,
        settlement_id: Uuid,
    }
    let body: Body = parse_body(
        payload,
        "dag_run.candidate_settlement_get payload is invalid",
    )?;
    Ok(DagRunCommand::CandidateSettlementGet(
        DagRunCandidateSettlementGetRequest {
            scope: decode_scope(&body.scope)?,
            dag_run_id: DagRunId::from_uuid(body.dag_run_id),
            member_id: DagRunMemberId::from_uuid(body.member_id),
            settlement_id: DagRunCandidateSettlementId::from_uuid(body.settlement_id),
        },
    ))
}

fn decode_required_digest_32(value: &str, field: &'static str) -> Result<[u8; 32], ForgeError> {
    if !is_canonical_digest(value) {
        return Err(ForgeError::invalid_input(format!(
            "{field} must be canonical lowercase 32-byte hexadecimal"
        )));
    }
    let bytes = decode_hex(value)?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| ForgeError::invalid_input(format!("{field} must be 64 hex characters")))
}

fn is_canonical_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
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
