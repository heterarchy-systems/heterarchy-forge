//! Pure wire command operations, shared DTOs, canonical helpers, and wire submodules.

use std::fmt;
use std::path::Path;

use forge_domain::{
    AcknowledgeAgentAssignmentCancellation, ActivityCoordinatorActor, ActivityCoordinatorRevision,
    ActivityId, AgentAssignmentId, AgentAssignmentResult, AgentAssignmentRevision,
    AgentAssignmentSourceRef, AgentAssignmentSourceUrl, AgentAssignmentTarget, AgentInstanceId,
    AgentInstanceRevision, AgentSessionId, AuthenticatedPrincipal, CancelAgentAssignment,
    ClaimAgentAssignment, DagHeadRevision, DagNodeId, DagNodeRevision, DagRevisionNumber,
    DirectTokenId, GoalId, GoalRevision, LocationId, LocationRevision, OAuthGrantId,
    OfferAgentAssignment, ReviewAgentAssignment, SubmitAgentAssignment, TimestampMillis,
    WorkCreditBudget, WorkspaceId, WorkspaceRevision,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::control::{AgentAssignmentMutation, ResolvedWorkspaceScope};
use crate::locator::WorkspaceLocator;

pub mod agent_operations_migration;
pub mod dag_run;
pub mod effect_facts;
pub mod evaluation_evidence;
pub mod home_transfers;

/// Pure wire decode failure with a redacted static or bounded message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireDecodeError {
    message: String,
}

impl WireDecodeError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for WireDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for WireDecodeError {}

/// One source for the closed operation names, parser and capability ordering.
macro_rules! define_command_ops {
    ($( $variant:ident => $name:literal, )+) => {
        /// Closed operation set over existing Forge control capabilities.
        #[must_use]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum CommandOp {
            $( $variant, )+
        }

        impl CommandOp {
            /// Canonical operation string in the envelope and capability document.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            pub fn parse(value: &str) -> Option<Self> {
                match value {
                    $( $name => Some(Self::$variant), )+
                    _ => None,
                }
            }

            /// All supported operations in capability-document order.
            pub const ALL: [Self; [$( stringify!($variant), )+].len()] = [
                $( Self::$variant, )+
            ];
        }
    };
}

define_command_ops! {
    LocationRemovalProbe => "location.removal_probe",
    LocationRemove => "location.remove",
    RecoveryLeaseGet => "recovery.lease.get",
    RecoveryMaintenanceRun => "recovery.maintenance.run",
    RecoveryMaintenanceGet => "recovery.maintenance.get",
    HomeTransferSourcePrepare => "home_transfer.source_prepare",
    HomeTransferSourceAbortUnstarted => "home_transfer.source_abort_unstarted",
    HomeTransferSourceGet => "home_transfer.source_get",
    EvaluationManifestSeal => "evaluation.manifest.seal",
    EvaluationManifestGet => "evaluation.manifest.get",
    EvaluationT1Close => "evaluation.t1.close",
    EvaluationT1Get => "evaluation.t1.get",
    EvaluationReviewCutCreate => "evaluation.review_cut.create",
    EvaluationReviewCutGet => "evaluation.review_cut.get",
    EvaluationSubmissionReceiptGet => "evaluation.submission_receipt.get",
    EvaluationReviewReceiptGet => "evaluation.review_receipt.get",
    RecoveryLeaseClaim => "recovery.lease.claim",
    RecoveryLeaseRenew => "recovery.lease.renew",
    RecoveryLeaseRelease => "recovery.lease.release",
    ActivityLeaseRenew => "activity.lease.renew",
    ActivityLeaseRelease => "activity.lease.release",
    ActivityLeaseRenewBatch => "activity.lease.renew_batch",
    ActivityLeaseReleaseBatch => "activity.lease.release_batch",
    AgentOperationsDelegate => "agent.operations.delegate",
    AgentOperationsDelegationGet => "agent.operations.delegation_get",
    AgentOperationsFreeze => "agent.operations.freeze",
    AgentOperationsFreezeGet => "agent.operations.freeze_get",
    AgentOperationsExport => "agent.operations.export",
    AgentOperationsFreezeRelease => "agent.operations.freeze_release",
    AgentBindingReserve => "agent.binding.reserve",
    AgentBindingReservationGet => "agent.binding.reservation_get",
    AgentBindingActivate => "agent.binding.activate",
    AgentBindingActivationGet => "agent.binding.activation_get",
    AgentBindingReject => "agent.binding.reject",
    AgentBindingRejectionGet => "agent.binding.rejection_get",
    AgentDepartureReconcile => "agent.departure.reconcile",
    AgentDepartureReconciliationGet => "agent.departure.reconciliation_get",
    ActivityGet => "activity.get",
    ActivityClose => "activity.close",
    QueueStatus => "queue.status",
    WorkspaceQueueStatus => "workspace.queue.status",
    WorkspaceQueueSettings => "workspace.queue.settings",
    WorkspaceQueueSettingsReplace => "workspace.queue.settings.replace",
    GoalList => "goal.list",
    GoalDelete => "goal.delete",
    GoalDeletePending => "goal.delete_pending",
    EffectFactOutbox => "effect_fact.outbox",
    LocationList => "location.list",
    WorkspaceList => "workspace.list",
    WorkspaceDiscover => "workspace.discover",
    WorkspaceResolve => "workspace.resolve",
    WorkspaceRegister => "workspace.register",
    WorkspaceRegistrationProbe => "workspace.registration_probe",
    WorkspaceInventory => "workspace.inventory",
    ActivityList => "activity.list",
    GoalRead => "goal.read",
    DagReadCurrent => "dag.read_current",
    NodeAssignmentRead => "node.assignment_read",
    AgentAssignmentOfferSeal => "agent.assignment_offer_seal",
    AgentAssignmentOfferSealGet => "agent.assignment_offer_seal_get",
    NodeStart => "node.start",
    NodeSealCandidate => "node.seal_candidate",
    NodeComplete => "node.complete",
    NodeWorkspace => "node.workspace",
    DagNodeReceiptGet => "dag.node_receipt.get",
    DagNodeReceiptRefsListCurrent => "dag.node_receipt_refs.list_current",
    DagSettle => "dag.settle",
    DagRunCandidateAdmit => "dag_run.candidate_admit",
    DagRunCandidateAdmissionGet => "dag_run.candidate_admission_get",
    DagRunCandidateSettle => "dag_run.candidate_settle",
    DagRunCandidateSettlementGet => "dag_run.candidate_settlement_get",
    DagRunWorkspaceProvision => "dag_run.workspace_provision",
    DagRunWorkspaceGet => "dag_run.workspace_get",
    DagRunMemberCapture => "dag_run.member_capture",
    DagRunConverge => "dag_run.converge",
    DagRunSettle => "dag_run.settle",
    DagRunSettlementGet => "dag_run.settlement_get",
    DagRunPurge => "dag_run.purge",
    CommandList => "command.list",
    ExecutionBegin => "execution.begin",
    ExecutionCancel => "execution.cancel",
    ExecutionRead => "execution.read",
    ExecutionOutput => "execution.output",
    ExecutionWait => "execution.wait",
    ExecutionGet => "execution.get",
    DiffRead => "diff.read",
    WriterLeaseAcquire => "writer_lease.acquire",
    WriterLeaseRenew => "writer_lease.renew",
    WriterLeaseRelease => "writer_lease.release",
    WriterLeaseGet => "writer_lease.get",
    WriterLeaseList => "writer_lease.list",
    GoalCreate => "goal.create",
    GoalRevise => "goal.revise",
    GoalTransition => "goal.transition",
    GoalComplete => "goal.complete",
    GoalMutationReadback => "goal.mutation_readback",
    GoalReview => "goal.review",
    DagPlanCommit => "dag.plan_commit",
    DagPlanReadback => "dag.plan_readback",
    LocationRegister => "location.register",
    LocationState => "location.state",
    WorkspaceDoctor => "workspace.doctor",
    VerificationProjection => "verification.projection",
    ExecutionInventory => "execution.inventory",
    ExecutionObserve => "execution.observe",
    ActivityBootstrap => "activity.bootstrap",
    ApprovalGet => "approval.get",
    ApprovalApproveOnce => "approval.approve_once",
    ApprovalReject => "approval.reject",
    ApprovalPending => "approval.pending",
    DiffList => "diff.list",
    DiffInventory => "diff.inventory",
    DiffDoctor => "diff.doctor",
    DiffRetentionPlan => "diff.retention_plan",
    DiffArtifactDoctor => "diff.artifact_doctor",
    WriterLeaseRecoveryRelease => "writer_lease.recovery_release",
    ActivitySuccessorCreate => "activity.successor_create",
    ActivitySuccessorGet => "activity.successor_get",
    ActivityCoordinatorGet => "activity.coordinator_get",
    ActivityCoordinatorActorGet => "activity.coordinator_actor_get",
    ActivityCoordinatorClaim => "activity.coordinator_claim",
    AgentList => "agent.list",
    AgentGetContext => "agent.get_context",
    AgentCoordinationGet => "agent.coordination_get",
    AgentInboxList => "agent.inbox_list",
    AgentSetFocus => "agent.set_focus",
    AgentPublishWork => "agent.publish_work",
    AgentAssignmentMutate => "agent.assignment.mutate",
    AgentAssignmentGet => "agent.assignment.get",
    AgentAssignmentList => "agent.assignment.list",
    CommandSubmit => "command.submit",
}

impl CommandOp {
    /// Session-bound commands carry an Orchestration session identity and
    /// require the Forge control session authority.
    pub const fn requires_session_authority(self) -> bool {
        matches!(
            self,
            Self::GoalDelete
                | Self::AgentBindingReserve
                | Self::AgentBindingReservationGet
                | Self::AgentBindingActivate
                | Self::AgentBindingActivationGet
                | Self::AgentBindingReject
                | Self::AgentBindingRejectionGet
                | Self::AgentDepartureReconcile
                | Self::AgentDepartureReconciliationGet
                | Self::AgentAssignmentOfferSeal
                | Self::AgentAssignmentOfferSealGet
                | Self::NodeStart
                | Self::NodeSealCandidate
                | Self::NodeComplete
                | Self::DagSettle
                | Self::DagRunWorkspaceProvision
                | Self::DagRunCandidateAdmit
                | Self::DagRunCandidateAdmissionGet
                | Self::DagRunCandidateSettle
                | Self::DagRunMemberCapture
                | Self::DagRunConverge
                | Self::DagRunSettle
                | Self::DagRunPurge
                | Self::ExecutionBegin
                | Self::WriterLeaseAcquire
                | Self::WriterLeaseRenew
                | Self::WriterLeaseRelease
                | Self::GoalCreate
                | Self::GoalRevise
                | Self::GoalTransition
                | Self::GoalComplete
                | Self::DagPlanCommit
                | Self::ExecutionCancel
                | Self::ExecutionRead
                | Self::ExecutionGet
                | Self::ExecutionWait
                | Self::ExecutionOutput
                | Self::ActivitySuccessorCreate
                | Self::ActivityCoordinatorClaim
                | Self::AgentInboxList
                | Self::AgentSetFocus
                | Self::AgentPublishWork
                | Self::AgentAssignmentMutate
                | Self::AgentAssignmentGet
                | Self::AgentAssignmentList
                | Self::CommandSubmit
        )
    }
}

/// Shared Workspace scope DTO. The scope is correlation data revalidated by
/// forge-control; the wire layer only decodes it.
#[must_use]
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeDto {
    pub workspace_id: Uuid,
    pub workspace_revision: i64,
    pub locator: LocatorDto,
}

/// Shared Activity attribution DTO.
#[must_use]
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActivityDto {
    pub activity_id: Uuid,
    pub runtime_instance_id: Uuid,
    pub observed_at_ms: i64,
}

#[must_use]
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LocatorDto {
    pub location_id: Uuid,
    pub expected_revision: i64,
    pub relative_root: String,
}

/// Stable authenticated principal identity carried by command payloads.
/// Raw bearer/access-token material never crosses this boundary; token and
/// OAuth variants contain only their durable identity UUID.
#[must_use]
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrincipalDto {
    kind: PrincipalKindDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant_id: Option<Uuid>,
}

impl PrincipalDto {
    pub const fn from_domain(value: AuthenticatedPrincipal) -> Self {
        match value {
            AuthenticatedPrincipal::TrustedStdio => Self {
                kind: PrincipalKindDto::TrustedStdio,
                token_id: None,
                grant_id: None,
            },
            AuthenticatedPrincipal::DirectToken(id) => Self {
                kind: PrincipalKindDto::DirectToken,
                token_id: Some(id.into_uuid()),
                grant_id: None,
            },
            AuthenticatedPrincipal::OAuthGrant(id) => Self {
                kind: PrincipalKindDto::OAuthGrant,
                token_id: None,
                grant_id: Some(id.into_uuid()),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PrincipalKindDto {
    TrustedStdio,
    DirectToken,
    #[serde(rename = "oauth_grant")]
    OAuthGrant,
}

/// Session actor identity inside session-bound payloads.
#[must_use]
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionActorDto {
    pub session_id: Uuid,
    pub principal: PrincipalDto,
    pub workspace_id: Uuid,
}

/// Canonical principal DTO projection.
pub const fn encode_principal(value: AuthenticatedPrincipal) -> PrincipalDto {
    PrincipalDto::from_domain(value)
}

/// Canonical principal JSON projection matching `activity.coordinator_actor_get`.
pub fn encode_principal_json(value: AuthenticatedPrincipal) -> Value {
    match value {
        AuthenticatedPrincipal::TrustedStdio => json!({ "kind": "trusted_stdio" }),
        AuthenticatedPrincipal::DirectToken(id) => {
            json!({ "kind": "direct_token", "token_id": id.into_uuid() })
        }
        AuthenticatedPrincipal::OAuthGrant(id) => {
            json!({ "kind": "oauth_grant", "grant_id": id.into_uuid() })
        }
    }
}

/// Strictly decode one wire [`PrincipalDto`] into [`AuthenticatedPrincipal`].
pub fn decode_principal(
    principal: &PrincipalDto,
) -> Result<AuthenticatedPrincipal, WireDecodeError> {
    match (principal.kind, principal.token_id, principal.grant_id) {
        (PrincipalKindDto::TrustedStdio, None, None) => Ok(AuthenticatedPrincipal::TrustedStdio),
        (PrincipalKindDto::DirectToken, Some(token_id), None) if !token_id.is_nil() => Ok(
            AuthenticatedPrincipal::DirectToken(DirectTokenId::from_uuid(token_id)),
        ),
        (PrincipalKindDto::OAuthGrant, None, Some(grant_id)) if !grant_id.is_nil() => Ok(
            AuthenticatedPrincipal::OAuthGrant(OAuthGrantId::from_uuid(grant_id)),
        ),
        _ => Err(WireDecodeError::new(
            "principal identity fields do not match principal kind",
        )),
    }
}

/// Strictly decode one wire [`ScopeDto`] into [`ResolvedWorkspaceScope`].
pub fn decode_scope(scope: &ScopeDto) -> Result<ResolvedWorkspaceScope, WireDecodeError> {
    let locator = WorkspaceLocator::new(
        LocationId::from_uuid(scope.locator.location_id),
        LocationRevision::new(scope.locator.expected_revision)
            .map_err(|_| WireDecodeError::new("scope location revision is invalid"))?,
        Path::new(scope.locator.relative_root.as_str()),
    )
    .map_err(|_| WireDecodeError::new("scope locator is invalid"))?;
    Ok(ResolvedWorkspaceScope::from_observation(
        WorkspaceId::from_uuid(scope.workspace_id),
        WorkspaceRevision::new(scope.workspace_revision)
            .map_err(|_| WireDecodeError::new("scope revision is invalid"))?,
        locator,
    ))
}

pub fn decode_timestamp(value: i64) -> Result<TimestampMillis, WireDecodeError> {
    TimestampMillis::new(value).map_err(|_| WireDecodeError::new("timestamp is invalid"))
}

pub fn decode_dag_revision(value: i64) -> Result<DagRevisionNumber, WireDecodeError> {
    DagRevisionNumber::new(value).map_err(|_| WireDecodeError::new("dag revision is invalid"))
}

pub fn decode_goal_revision(value: i64) -> Result<GoalRevision, WireDecodeError> {
    GoalRevision::new(value).map_err(|_| WireDecodeError::new("goal revision is invalid"))
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

pub fn decode_hex(value: &str) -> Result<Vec<u8>, WireDecodeError> {
    let bytes = value.as_bytes();
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(WireDecodeError::new("hex encoding must have even length"));
    }
    let mut decoded = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let Some(high) = hex_nibble(pair[0]) else {
            return Err(WireDecodeError::new("hex encoding is invalid"));
        };
        let Some(low) = hex_nibble(pair[1]) else {
            return Err(WireDecodeError::new("hex encoding is invalid"));
        };
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

const fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoordinatorDto {
    session_id: Uuid,
    agent_id: Uuid,
    expected_revision: i64,
    principal: PrincipalDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetDto {
    agent_id: Uuid,
    session_id: Uuid,
    expected_revision: i64,
    principal: PrincipalDto,
}

impl CoordinatorDto {
    fn into_actor(
        self,
        scope: &ResolvedWorkspaceScope,
        activity_id: ActivityId,
    ) -> Result<ActivityCoordinatorActor, WireDecodeError> {
        Ok(ActivityCoordinatorActor::new(
            scope.workspace_id(),
            activity_id,
            AgentInstanceId::from_uuid(self.agent_id),
            ActivityCoordinatorRevision::new(self.expected_revision)
                .map_err(|_| WireDecodeError::new("the coordinator revision is invalid"))?,
            decode_principal(&self.principal)?,
            AgentSessionId::from_uuid(self.session_id),
        ))
    }
}

impl TargetDto {
    fn into_target(self) -> Result<AgentAssignmentTarget, WireDecodeError> {
        Ok(AgentAssignmentTarget::new(
            AgentInstanceId::from_uuid(self.agent_id),
            AgentSessionId::from_uuid(self.session_id),
            decode_principal(&self.principal)?,
            AgentInstanceRevision::new(self.expected_revision)
                .map_err(|_| WireDecodeError::new("the agent revision is invalid"))?,
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentMutationBody {
    scope: ScopeDto,
    activity_id: Uuid,
    assignment_id: Uuid,
    observed_at_ms: i64,
    action: AssignmentActionDto,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum AssignmentActionDto {
    Offer {
        coordinator: CoordinatorDto,
        target: TargetDto,
        goal_id: Uuid,
        expected_goal_revision: i64,
        expected_goal_created_at_ms: i64,
        dag_revision: i64,
        expected_head_revision: i64,
        node_id: Uuid,
        expected_node_revision: i64,
        #[serde(default)]
        credit_budget: Option<i64>,
    },
    Claim {
        target: TargetDto,
        expected_assignment_revision: i64,
    },
    Submit {
        target: TargetDto,
        expected_assignment_revision: i64,
        report: String,
        #[serde(default)]
        sources: Vec<String>,
    },
    ReviewAccept {
        coordinator: CoordinatorDto,
        expected_assignment_revision: i64,
    },
    ReviewReject {
        coordinator: CoordinatorDto,
        expected_assignment_revision: i64,
    },
    CancelRequest {
        coordinator: CoordinatorDto,
        expected_assignment_revision: i64,
    },
    CancelAcknowledge {
        target: TargetDto,
        expected_assignment_revision: i64,
    },
}

fn decode_assignment_revision(value: i64) -> Result<AgentAssignmentRevision, WireDecodeError> {
    AgentAssignmentRevision::new(value)
        .map_err(|_| WireDecodeError::new("the assignment revision is invalid"))
}

/// Strictly parse an `agent.assignment.mutate` JSON command payload into its
/// validated `(ResolvedWorkspaceScope, AgentAssignmentMutation)` pair.
///
/// Both `forge-backend` and Orchestration's `node_assignment_admission` delegate
/// to this single parser so offer-payload validation stays identical without
/// pulling in `forge-backend`.
#[allow(
    clippy::too_many_lines,
    reason = "One arm per mutation keeps the closed action dispatch reviewable."
)]
pub fn parse_agent_assignment_mutate_payload(
    payload: &Value,
) -> Result<(ResolvedWorkspaceScope, AgentAssignmentMutation), WireDecodeError> {
    let body: AssignmentMutationBody = Deserialize::deserialize(payload)
        .map_err(|_| WireDecodeError::new("agent.assignment.mutate payload is invalid"))?;
    let scope = decode_scope(&body.scope)?;
    let assignment_id = AgentAssignmentId::from_uuid(body.assignment_id);
    let observed_at = decode_timestamp(body.observed_at_ms)?;
    let mutation = match body.action {
        AssignmentActionDto::Offer {
            coordinator,
            target,
            goal_id,
            expected_goal_revision,
            expected_goal_created_at_ms,
            dag_revision,
            expected_head_revision,
            node_id,
            expected_node_revision,
            credit_budget,
        } => {
            let invalid = || WireDecodeError::new("an assignment fence value is invalid");
            AgentAssignmentMutation::Offer(OfferAgentAssignment::new(
                assignment_id,
                coordinator.into_actor(&scope, ActivityId::from_uuid(body.activity_id))?,
                target.into_target()?,
                GoalId::from_uuid(goal_id),
                GoalRevision::new(expected_goal_revision).map_err(|_| invalid())?,
                decode_timestamp(expected_goal_created_at_ms)?,
                DagRevisionNumber::new(dag_revision).map_err(|_| invalid())?,
                DagHeadRevision::new(expected_head_revision).map_err(|_| invalid())?,
                DagNodeId::from_uuid(node_id),
                DagNodeRevision::new(expected_node_revision).map_err(|_| invalid())?,
                credit_budget
                    .map(WorkCreditBudget::try_from_i64)
                    .transpose()
                    .map_err(|_| WireDecodeError::new("the credit budget is out of range"))?,
                observed_at,
            ))
        }
        AssignmentActionDto::Claim {
            target,
            expected_assignment_revision,
        } => AgentAssignmentMutation::Claim(ClaimAgentAssignment::new(
            assignment_id,
            target.into_target()?,
            decode_assignment_revision(expected_assignment_revision)?,
            observed_at,
        )),
        AssignmentActionDto::Submit {
            target,
            expected_assignment_revision,
            report,
            sources,
        } => {
            let sources = sources
                .into_iter()
                .map(|value| {
                    AgentAssignmentSourceUrl::new(value)
                        .map(AgentAssignmentSourceRef::Url)
                        .map_err(|_| WireDecodeError::new("an assignment source URL is invalid"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let result = AgentAssignmentResult::new(report, sources, None)
                .map_err(|_| WireDecodeError::new("the assignment report is invalid"))?;
            AgentAssignmentMutation::Submit(SubmitAgentAssignment::new(
                assignment_id,
                target.into_target()?,
                decode_assignment_revision(expected_assignment_revision)?,
                result,
                observed_at,
            ))
        }
        AssignmentActionDto::ReviewAccept {
            coordinator,
            expected_assignment_revision,
        } => AgentAssignmentMutation::Accept(ReviewAgentAssignment::new(
            assignment_id,
            coordinator.into_actor(&scope, ActivityId::from_uuid(body.activity_id))?,
            decode_assignment_revision(expected_assignment_revision)?,
            observed_at,
        )),
        AssignmentActionDto::ReviewReject {
            coordinator,
            expected_assignment_revision,
        } => AgentAssignmentMutation::Reject(ReviewAgentAssignment::new(
            assignment_id,
            coordinator.into_actor(&scope, ActivityId::from_uuid(body.activity_id))?,
            decode_assignment_revision(expected_assignment_revision)?,
            observed_at,
        )),
        AssignmentActionDto::CancelRequest {
            coordinator,
            expected_assignment_revision,
        } => AgentAssignmentMutation::Cancel(CancelAgentAssignment::new(
            assignment_id,
            coordinator.into_actor(&scope, ActivityId::from_uuid(body.activity_id))?,
            decode_assignment_revision(expected_assignment_revision)?,
            observed_at,
        )),
        AssignmentActionDto::CancelAcknowledge {
            target,
            expected_assignment_revision,
        } => AgentAssignmentMutation::AcknowledgeCancellation(
            AcknowledgeAgentAssignmentCancellation::new(
                assignment_id,
                target.into_target()?,
                decode_assignment_revision(expected_assignment_revision)?,
                observed_at,
            ),
        ),
    };
    Ok((scope, mutation))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use forge_domain::{
        AuthenticatedPrincipal, DirectTokenId, LocationId, LocationRevision, OAuthGrantId,
    };
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::control::AgentAssignmentMutation;

    fn sample_scope_json() -> Value {
        json!({
            "workspace_id": Uuid::from_u128(0x10),
            "workspace_revision": 1,
            "locator": {
                "location_id": Uuid::from_u128(0x11),
                "expected_revision": 1,
                "relative_root": "."
            }
        })
    }

    #[test]
    fn principal_wire_round_trips_and_rejects_mismatched_or_nil_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let token =
            AuthenticatedPrincipal::DirectToken(DirectTokenId::from_uuid(Uuid::from_u128(7)));
        let grant = AuthenticatedPrincipal::OAuthGrant(OAuthGrantId::from_uuid(Uuid::from_u128(8)));
        for principal in [AuthenticatedPrincipal::TrustedStdio, token, grant] {
            let dto = encode_principal(principal);
            assert_eq!(decode_principal(&dto)?, principal);
            let encoded = encode_principal_json(principal);
            let round_tripped: PrincipalDto = serde_json::from_value(encoded)?;
            assert_eq!(decode_principal(&round_tripped)?, principal);
        }

        for invalid in [
            json!({"kind": "trusted_stdio", "token_id": Uuid::from_u128(1)}),
            json!({"kind": "direct_token"}),
            json!({"kind": "direct_token", "token_id": Uuid::nil()}),
            json!({"kind": "direct_token", "token_id": Uuid::from_u128(1), "grant_id": Uuid::from_u128(2)}),
            json!({"kind": "oauth_grant", "grant_id": Uuid::nil()}),
        ] {
            let dto: PrincipalDto = serde_json::from_value(invalid)?;
            assert!(decode_principal(&dto).is_err());
        }
        Ok(())
    }

    #[test]
    fn parse_agent_assignment_mutate_payload_decodes_offer_and_rejects_unknown_or_bad_fences()
    -> Result<(), Box<dyn std::error::Error>> {
        let token_id = Uuid::from_u128(0x20);
        let offer_payload = json!({
            "scope": sample_scope_json(),
            "activity_id": Uuid::from_u128(0x12),
            "assignment_id": Uuid::from_u128(0x13),
            "observed_at_ms": 500,
            "action": {
                "kind": "offer",
                "coordinator": {
                    "session_id": Uuid::from_u128(0x14),
                    "agent_id": Uuid::from_u128(0x15),
                    "expected_revision": 1,
                    "principal": {"kind": "direct_token", "token_id": token_id}
                },
                "target": {
                    "agent_id": Uuid::from_u128(0x16),
                    "session_id": Uuid::from_u128(0x17),
                    "expected_revision": 2,
                    "principal": {"kind": "trusted_stdio"}
                },
                "goal_id": Uuid::from_u128(0x18),
                "expected_goal_revision": 1,
                "expected_goal_created_at_ms": 100,
                "dag_revision": 1,
                "expected_head_revision": 1,
                "node_id": Uuid::from_u128(0x19),
                "expected_node_revision": 1,
                "credit_budget": 1
            }
        });
        let (scope, mutation) = parse_agent_assignment_mutate_payload(&offer_payload)?;
        assert_eq!(scope.workspace_id().into_uuid(), Uuid::from_u128(0x10));
        assert!(matches!(mutation, AgentAssignmentMutation::Offer(_)));

        let mut with_extra = offer_payload.clone();
        with_extra["extra"] = json!(true);
        assert!(parse_agent_assignment_mutate_payload(&with_extra).is_err());

        let mut bad_fence = offer_payload;
        bad_fence["action"]["expected_goal_revision"] = json!(0);
        assert!(parse_agent_assignment_mutate_payload(&bad_fence).is_err());

        let bad_locator = WorkspaceLocator::new(
            LocationId::from_uuid(Uuid::from_u128(1)),
            LocationRevision::INITIAL,
            Path::new("../escape"),
        );
        assert!(bad_locator.is_err());
        Ok(())
    }
}
