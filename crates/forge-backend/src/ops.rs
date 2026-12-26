//! Closed command enum: payload parsing, classification and control dispatch.
//!
//! Each op forwards its parsed DTO to exactly one forge-control capability and
//! projects the typed result into a bounded JSON readback.

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use forge_control::{
    DagNodeCompleteRequest, DagNodeCompletionReceiptGetRequest,
    DagNodeCompletionReceiptRefsListCurrentRequest, DagNodeSealCandidateRequest,
    DagNodeStartRequest, DagSettleRequest, ForgeControlClient, ProjectCommandListRequest,
    ResolvedWorkspaceScope,
};
use forge_domain::{
    ActivityId, DagNodeId, DagNodeRevision, DagRevisionNumber, ExecutionGrantRevision, ExecutionId,
    ExecutionRequestDigest, ForgeBackendId, GoalId, GoalRevision, OrchestrationIssuerId,
    RuntimeInstanceId, TimestampMillis,
};

use crate::error::ForgeError;

pub(super) fn checked_now_millis() -> Result<TimestampMillis, ForgeError> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ForgeError::internal())?
        .as_millis();
    let millis = i64::try_from(millis).map_err(|_| ForgeError::internal())?;
    TimestampMillis::new(millis).map_err(|_| ForgeError::internal())
}

pub mod activity_leases;
pub mod activity_lifecycle;
mod activity_projection;
pub mod agent_operations_migration;
pub mod agents;
mod approval;
mod assignment_offer_seal;
mod assignments;
pub mod binding_lifecycle;
mod binding_rejection;
mod dag_node_receipt;
mod dag_node_receipt_refs;
mod dag_nodes;
mod dag_plan;
pub mod dag_run;
mod diff_inventory;
mod diff_read;
pub mod effect_facts;
pub mod evaluation_evidence;
pub mod execution;
pub mod execution_evidence;
pub mod execution_observation;
pub mod execution_wait;
pub mod goal_cleanup;
mod goals;
pub(crate) mod home_transfers;
pub mod lease;
pub mod location_removal;
mod observability;
mod plan;
mod planning;
pub mod queue_observation;
pub mod queue_preference;
pub mod recovery_leases;
mod recovery_maintenance;

#[cfg(test)]
mod authority_metadata_tests;
mod registry;
mod workspace_catalog;

pub use forge_wire::ops::{
    ActivityDto, CommandOp, LocatorDto, PrincipalDto, ScopeDto, SessionActorDto, encode_hex,
    encode_principal, encode_principal_json,
};
pub use forge_wire::parse_agent_assignment_mutate_payload;

/// One typed command ready for the bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    LocationRemoval {
        request_id: Uuid,
        request: Box<location_removal::LocationRemovalCommand>,
    },
    RecoveryLease {
        request_id: Uuid,
        request: Box<recovery_leases::RecoveryLeaseCommand>,
    },
    RecoveryMaintenance {
        request_id: Uuid,
        request: Box<recovery_maintenance::RecoveryMaintenanceCommand>,
    },
    HomeTransferSource {
        request_id: Uuid,
        request: Box<forge_control::HomeTransferSourceCommand>,
    },
    EvaluationEvidence {
        request_id: Uuid,
        request: Box<evaluation_evidence::EvaluationEvidenceCommand>,
    },
    ActivityLeases {
        request_id: Uuid,
        request: Box<activity_leases::ActivityLeaseCommand>,
    },
    QueuePreference {
        request_id: Uuid,
        request: Box<queue_preference::QueuePreferenceCommand>,
    },
    BindingLifecycle {
        request_id: Uuid,
        request: Box<binding_lifecycle::BindingLifecycleCommand>,
    },
    BindingRejection {
        request_id: Uuid,
        request: Box<binding_rejection::BindingRejectionCommand>,
    },
    AgentOperationsMigration {
        request_id: Uuid,
        request: Box<agent_operations_migration::AgentOperationsMigrationCommand>,
    },
    ActivityLifecycle {
        request_id: Uuid,
        request: activity_lifecycle::ActivityLifecycleRequest,
    },
    QueueObservation {
        request_id: Uuid,
        request: queue_observation::QueueObservationRequest,
    },
    ActivityList {
        request_id: Uuid,
        request: Box<forge_control::WorkspaceActivityProjectionRequest>,
    },
    WorkspaceInventory {
        request_id: Uuid,
        location_id: forge_domain::LocationId,
        expected_revision: forge_domain::LocationRevision,
    },
    WorkspaceRegister {
        request_id: Uuid,
        request: Box<forge_control::WorkspaceRegistrationRequest>,
    },
    WorkspaceRegistrationProbe {
        request_id: Uuid,
        locator: forge_control::WorkspaceLocator,
    },
    GoalList {
        request_id: Uuid,
        request: Box<goal_cleanup::GoalListCommand>,
    },
    GoalDelete {
        request_id: Uuid,
        request: Box<goal_cleanup::GoalDeleteCommand>,
    },
    GoalDeletePending {
        request_id: Uuid,
        request: Box<goal_cleanup::GoalDeletionPendingCommand>,
    },
    EffectFactOutbox {
        request_id: Uuid,
        request: Box<effect_facts::EffectFactOutboxCommand>,
    },
    LocationList {
        request_id: Uuid,
    },
    WorkspaceList {
        request_id: Uuid,
        location_id: forge_domain::LocationId,
        expected_revision: forge_domain::LocationRevision,
    },
    WorkspaceDiscover {
        request_id: Uuid,
        location_id: forge_domain::LocationId,
        expected_revision: forge_domain::LocationRevision,
    },
    WorkspaceResolve {
        request_id: Uuid,
        location_id: Uuid,
        expected_revision: i64,
        relative_root: String,
    },
    GoalRead {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        goal_id: GoalId,
    },
    DagReadCurrent {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
    },
    NodeAssignmentRead {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        node_scope: forge_persistence::DagNodeEvidenceScope,
    },
    AgentAssignmentOfferSeal {
        request_id: Uuid,
        request: Box<assignment_offer_seal::AssignmentOfferSealCommand>,
    },
    AgentAssignmentOfferSealGet {
        request_id: Uuid,
        request: Box<assignment_offer_seal::AssignmentOfferSealCommand>,
    },
    NodeStart {
        request_id: Uuid,
        request: DagNodeStartRequest,
    },
    NodeSealCandidate {
        request_id: Uuid,
        request: DagNodeSealCandidateRequest,
    },
    NodeComplete {
        request_id: Uuid,
        request: DagNodeCompleteRequest,
    },
    NodeWorkspace {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
    },
    DagNodeReceiptGet {
        request_id: Uuid,
        request: DagNodeCompletionReceiptGetRequest,
    },
    DagNodeReceiptRefsListCurrent {
        request_id: Uuid,
        request: DagNodeCompletionReceiptRefsListCurrentRequest,
    },
    DagSettle {
        request_id: Uuid,
        request: DagSettleRequest,
    },
    DagRun {
        request_id: Uuid,
        request: Box<dag_run::DagRunCommand>,
    },
    CommandList {
        request_id: Uuid,
        request: ProjectCommandListRequest,
    },
    ExecutionBegin {
        request_id: Uuid,
        request: Box<execution::ExecutionBeginCommand>,
        execution_id: ExecutionId,
    },
    ExecutionCancel {
        request_id: Uuid,
        request: Box<execution::ExecutionCancelCommand>,
        execution_id: ExecutionId,
    },
    ExecutionRead {
        request_id: Uuid,
        request: Box<execution::ExecutionReadCommand>,
        execution_id: ExecutionId,
        after_sequence: u64,
        max_bytes: u64,
        max_events: usize,
    },
    ExecutionOutput {
        request_id: Uuid,
        request: Box<execution::ExecutionReadCommand>,
        execution_id: ExecutionId,
        after_sequence: u64,
        max_bytes: u64,
        max_events: usize,
    },
    ExecutionGet {
        request_id: Uuid,
        request: Box<execution_evidence::ExecutionGetCommand>,
        execution_id: ExecutionId,
    },
    ExecutionWait {
        request_id: Uuid,
        request: Box<execution_wait::ExecutionWaitCommand>,
        execution_id: ExecutionId,
    },
    DiffRead {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        diff_id: forge_domain::DiffId,
    },
    WriterLeaseAcquire {
        request_id: Uuid,
        request: Box<forge_control::WriterLeaseAcquireRequest>,
    },
    WriterLeaseRenew {
        request_id: Uuid,
        request: Box<forge_control::WriterLeaseRenewRequest>,
    },
    WriterLeaseRelease {
        request_id: Uuid,
        request: Box<forge_control::WriterLeaseReleaseRequest>,
    },
    WriterLeaseGet {
        request_id: Uuid,
        request: Box<lease::LeaseGetCommand>,
    },
    WriterLeaseList {
        request_id: Uuid,
        request: Box<forge_control::WriterLeaseListRequest>,
    },
    GoalMutation {
        request_id: Uuid,
        request: Box<forge_control::GoalMutationRequest>,
    },
    GoalMutationReadback {
        request_id: Uuid,
        request: Box<forge_control::GoalMutationReadbackRequest>,
    },
    GoalReview {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        goal_id: GoalId,
    },
    DagPlanCommit {
        request_id: Uuid,
        request: Box<forge_control::AgentDagPlanCommitRequest>,
    },
    DagPlanReadback {
        request_id: Uuid,
        request: Box<forge_control::DagPlanReadbackRequest>,
    },
    LocationRegister {
        request_id: Uuid,
        request: Box<forge_control::RegisterLocationRequest>,
    },
    LocationState {
        request_id: Uuid,
        request: Box<forge_domain::SetLocationState>,
    },
    WorkspaceDoctor {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
    },
    VerificationProjection {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
    },
    ExecutionInventory {
        request_id: Uuid,
        command: Box<execution_observation::InventoryCommand>,
    },
    ExecutionObserve {
        request_id: Uuid,
        command: Box<execution_observation::ObserveCommand>,
    },
    ActivityBootstrap {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: forge_domain::RuntimeInstanceId,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
    },
    ApprovalGet {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        approval_id: forge_domain::ApprovalRequestId,
    },
    ApprovalApproveOnce {
        request_id: Uuid,
        request: Box<forge_control::ApprovalOnceRequest>,
    },
    ApprovalReject {
        request_id: Uuid,
        request: Box<forge_control::ApprovalDecisionRequest>,
    },
    ApprovalPending {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
    },
    DiffList {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
    },
    DiffInventory {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
    },
    DiffDoctor {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        diff_id: forge_domain::DiffId,
    },
    DiffRetentionPlan {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        keep_recent: forge_domain::DiffRetentionKeepCount,
    },
    DiffArtifactDoctor {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
    },
    WriterLeaseRecoveryRelease {
        request_id: Uuid,
        request: Box<forge_control::WriterLeaseRecoveryReleaseRequest>,
    },
    ActivitySuccessorCreate {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        command: Box<forge_domain::CreateActivitySuccessor>,
        principal: forge_domain::AuthenticatedPrincipal,
    },
    ActivitySuccessorGet {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        predecessor_activity_id: ActivityId,
    },
    ActivityCoordinatorGet {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
    },
    ActivityCoordinatorActorGet {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        principal: forge_domain::AuthenticatedPrincipal,
    },
    ActivityCoordinatorClaim {
        request_id: Uuid,
        request: Box<forge_control::CoordinatorClaimRequest>,
    },
    AgentList {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
    },
    AgentGetContext {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        agent_id: forge_domain::AgentInstanceId,
    },
    AgentCoordinationGet {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
    },
    AgentInboxList {
        request_id: Uuid,
        request: Box<forge_control::AgentInboxListRequest>,
    },
    AgentSetFocus {
        request_id: Uuid,
        request: Box<forge_control::AgentFocusRequest>,
    },
    AgentPublishWork {
        request_id: Uuid,
        request: Box<forge_control::AgentWorkUpdateRequest>,
    },
    AgentAssignmentMutate {
        request_id: Uuid,
        request: Box<forge_control::AgentAssignmentMutationRequest>,
    },
    AgentAssignmentGet {
        request_id: Uuid,
        request: Box<forge_control::AgentAssignmentGetRequest>,
    },
    AgentAssignmentList {
        request_id: Uuid,
        request: Box<forge_control::AgentAssignmentListRequest>,
    },
    CommandSubmit {
        request_id: Uuid,
        request: Box<execution::ExecutionSubmissionCommand>,
    },
}

impl Command {
    pub const fn uses_activity_lease_lane(&self) -> bool {
        matches!(
            self,
            Self::ActivityLeases { .. }
                | Self::ActivityLifecycle { .. }
                | Self::ActivityBootstrap { .. }
        )
    }

    pub const fn request_id(&self) -> Uuid {
        match self {
            Self::LocationRemoval { request_id, .. }
            | Self::RecoveryLease { request_id, .. }
            | Self::RecoveryMaintenance { request_id, .. }
            | Self::HomeTransferSource { request_id, .. }
            | Self::EvaluationEvidence { request_id, .. }
            | Self::ActivityLeases { request_id, .. }
            | Self::QueuePreference { request_id, .. }
            | Self::BindingLifecycle { request_id, .. }
            | Self::BindingRejection { request_id, .. }
            | Self::AgentOperationsMigration { request_id, .. }
            | Self::ActivityLifecycle { request_id, .. }
            | Self::QueueObservation { request_id, .. }
            | Self::WorkspaceRegister { request_id, .. }
            | Self::ActivityList { request_id, .. }
            | Self::WorkspaceInventory { request_id, .. }
            | Self::WorkspaceRegistrationProbe { request_id, .. }
            | Self::EffectFactOutbox { request_id, .. }
            | Self::GoalDelete { request_id, .. }
            | Self::GoalDeletePending { request_id, .. }
            | Self::GoalList { request_id, .. }
            | Self::LocationList { request_id, .. }
            | Self::WorkspaceList { request_id, .. }
            | Self::WorkspaceDiscover { request_id, .. }
            | Self::WorkspaceResolve { request_id, .. }
            | Self::GoalRead { request_id, .. }
            | Self::DagReadCurrent { request_id, .. }
            | Self::NodeAssignmentRead { request_id, .. }
            | Self::AgentAssignmentOfferSeal { request_id, .. }
            | Self::AgentAssignmentOfferSealGet { request_id, .. }
            | Self::NodeStart { request_id, .. }
            | Self::NodeSealCandidate { request_id, .. }
            | Self::NodeComplete { request_id, .. }
            | Self::NodeWorkspace { request_id, .. }
            | Self::DagNodeReceiptGet { request_id, .. }
            | Self::DagNodeReceiptRefsListCurrent { request_id, .. }
            | Self::DagSettle { request_id, .. }
            | Self::DagRun { request_id, .. }
            | Self::CommandList { request_id, .. }
            | Self::ExecutionBegin { request_id, .. }
            | Self::ExecutionCancel { request_id, .. }
            | Self::ExecutionRead { request_id, .. }
            | Self::ExecutionOutput { request_id, .. }
            | Self::ExecutionGet { request_id, .. }
            | Self::ExecutionWait { request_id, .. }
            | Self::DiffRead { request_id, .. }
            | Self::WriterLeaseAcquire { request_id, .. }
            | Self::WriterLeaseRenew { request_id, .. }
            | Self::WriterLeaseRelease { request_id, .. }
            | Self::WriterLeaseGet { request_id, .. }
            | Self::WriterLeaseList { request_id, .. }
            | Self::GoalMutation { request_id, .. }
            | Self::GoalMutationReadback { request_id, .. }
            | Self::GoalReview { request_id, .. }
            | Self::DagPlanCommit { request_id, .. }
            | Self::DagPlanReadback { request_id, .. }
            | Self::LocationRegister { request_id, .. }
            | Self::LocationState { request_id, .. }
            | Self::WorkspaceDoctor { request_id, .. }
            | Self::VerificationProjection { request_id, .. }
            | Self::ExecutionInventory { request_id, .. }
            | Self::ExecutionObserve { request_id, .. }
            | Self::ActivityBootstrap { request_id, .. }
            | Self::ApprovalGet { request_id, .. }
            | Self::ApprovalApproveOnce { request_id, .. }
            | Self::ApprovalReject { request_id, .. }
            | Self::ApprovalPending { request_id, .. }
            | Self::DiffList { request_id, .. }
            | Self::DiffInventory { request_id, .. }
            | Self::DiffDoctor { request_id, .. }
            | Self::DiffRetentionPlan { request_id, .. }
            | Self::DiffArtifactDoctor { request_id, .. }
            | Self::WriterLeaseRecoveryRelease { request_id, .. }
            | Self::ActivitySuccessorCreate { request_id, .. }
            | Self::ActivitySuccessorGet { request_id, .. }
            | Self::ActivityCoordinatorGet { request_id, .. }
            | Self::ActivityCoordinatorActorGet { request_id, .. }
            | Self::ActivityCoordinatorClaim { request_id, .. }
            | Self::AgentList { request_id, .. }
            | Self::AgentGetContext { request_id, .. }
            | Self::AgentCoordinationGet { request_id, .. }
            | Self::AgentInboxList { request_id, .. }
            | Self::AgentSetFocus { request_id, .. }
            | Self::AgentPublishWork { request_id, .. }
            | Self::AgentAssignmentMutate { request_id, .. }
            | Self::AgentAssignmentGet { request_id, .. }
            | Self::AgentAssignmentList { request_id, .. }
            | Self::CommandSubmit { request_id, .. } => *request_id,
        }
    }

    /// The durable operation/readback identity when the command carries one.
    pub const fn execution_id(&self) -> Option<ExecutionId> {
        match self {
            Self::ExecutionBegin { execution_id, .. }
            | Self::ExecutionCancel { execution_id, .. }
            | Self::ExecutionRead { execution_id, .. }
            | Self::ExecutionGet { execution_id, .. }
            | Self::ExecutionWait { execution_id, .. }
            | Self::ExecutionOutput { execution_id, .. } => Some(*execution_id),
            _ => None,
        }
    }

    /// Durable identity retained from this validated request across a lost reply.
    #[allow(clippy::too_many_lines)]
    pub fn readback_hint(&self) -> Option<crate::error::ReadbackHint> {
        if let Self::HomeTransferSource { request, .. } = self {
            return home_transfers::readback_hint(request);
        }
        if let Self::EvaluationEvidence { request, .. } = self {
            return request.readback_hint();
        }
        if let Self::AgentAssignmentMutate { request, .. } = self {
            return assignments::readback_hint(request);
        }
        if matches!(
            self,
            Self::LocationState { .. }
                | Self::LocationRemoval { .. }
                | Self::RecoveryLease { .. }
                | Self::RecoveryMaintenance { .. }
        ) {
            return self.recovery_readback_hint();
        }
        if let Self::ActivityLeases { request, .. } = self {
            return Some(activity_leases::readback_hint(request));
        }
        if let Self::ActivityBootstrap {
            scope,
            activity_id,
            runtime_instance_id,
            ..
        } = self
        {
            return Some(observability::bootstrap_readback_hint(
                scope,
                *activity_id,
                *runtime_instance_id,
            ));
        }
        let approval_readback = match self {
            Self::ApprovalApproveOnce { request, .. } => {
                Some(crate::error::ReadbackHint::approval(
                    request.scope.workspace_id().into_uuid(),
                    request.approval_id.into_uuid(),
                    Some(request.grant_id.into_uuid()),
                ))
            }
            Self::ApprovalReject { request, .. } => Some(crate::error::ReadbackHint::approval(
                request.scope.workspace_id().into_uuid(),
                request.approval_id.into_uuid(),
                None,
            )),
            _ => None,
        };
        if approval_readback.is_some() {
            return approval_readback;
        }
        if let Self::QueuePreference { request, .. } = self {
            return Some(queue_preference::readback_hint(request));
        }
        if let Self::BindingLifecycle { request, .. } = self {
            return binding_lifecycle::readback_hint(request);
        }
        if let Self::BindingRejection { request, .. } = self {
            return binding_rejection::readback_hint(request);
        }
        if let Self::AgentOperationsMigration { request, .. } = self {
            return agent_operations_migration::readback_hint(request);
        }
        if let Self::ActivityLifecycle {
            request: activity_lifecycle::ActivityLifecycleRequest::Close(request),
            ..
        } = self
        {
            return Some(activity_lifecycle::close_readback_hint(request));
        }
        if let Self::WorkspaceRegister { request, .. } = self {
            return Some(registry::workspace_registration_readback_hint(request));
        }
        if let Self::GoalDelete { request, .. } = self {
            return Some(crate::error::ReadbackHint::goal_deletion(request.request));
        }
        if let Self::DagRun { request, .. } = self {
            return dag_run::readback_hint(request);
        }
        if let Self::GoalMutation { request, .. } = self {
            let command = &request.command;
            return Some(crate::error::ReadbackHint::GoalMutation {
                workspace_id: request.scope.workspace_id().into_uuid(),
                activity_id: command.actor().activity_id().into_uuid(),
                goal_id: command.goal_id().into_uuid(),
                mutation_request_id: command.request_id().into_uuid(),
                request_digest: encode_hex(command.digest().as_bytes()),
            });
        }
        if let Self::DagPlanCommit { request, .. } = self {
            return Some(crate::error::ReadbackHint::DagPlan {
                workspace_id: request.scope.workspace_id().into_uuid(),
                activity_id: request.request.actor().activity_id().into_uuid(),
                goal_id: request.request.goal().goal_id().into_uuid(),
                plan_request_id: request.request.id().into_uuid(),
                draft_digest: encode_hex(request.request.digest().as_bytes()),
            });
        }
        let lease_id = match self {
            Self::WriterLeaseAcquire { request, .. } => Some(request.command.lease_id()),
            Self::WriterLeaseRenew { request, .. } => Some(request.command.lease_id()),
            Self::WriterLeaseRelease { request, .. } => Some(request.command.lease_id()),
            Self::WriterLeaseGet { request, .. } => Some(request.request.lease_id),
            _ => None,
        };
        if let Some(id) = lease_id {
            return Some(crate::error::ReadbackHint::WriterLease {
                writer_lease_id: id.into_uuid(),
            });
        }
        self.execution_id()
            .map(|id| crate::error::ReadbackHint::Execution {
                execution_id: id.into_uuid(),
            })
    }

    fn recovery_readback_hint(&self) -> Option<crate::error::ReadbackHint> {
        match self {
            Self::LocationState { request, .. } => {
                Some(registry::location_state_readback_hint(request))
            }
            Self::RecoveryLease { request, .. } => request.readback_hint(),
            Self::LocationRemoval { request, .. } => request.readback_hint(),
            Self::RecoveryMaintenance { request, .. }
                if request.op() == CommandOp::RecoveryMaintenanceRun =>
            {
                Some(request.readback_hint())
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_lines)]
    pub const fn op(&self) -> CommandOp {
        match self {
            Self::LocationRemoval { request, .. } => request.op(),
            Self::RecoveryLease { request, .. } => request.op(),
            Self::RecoveryMaintenance { request, .. } => request.op(),
            Self::HomeTransferSource { request, .. } => home_transfers::operation_op(request),
            Self::EvaluationEvidence { request, .. } => request.op(),
            Self::ActivityLeases { request, .. } => request.op(),
            Self::QueuePreference { .. } => CommandOp::WorkspaceQueueSettingsReplace,
            Self::BindingLifecycle { request, .. } => request.op(),
            Self::BindingRejection { request, .. } => request.op(),
            Self::AgentOperationsMigration { request, .. } => request.op(),
            Self::ActivityLifecycle { request, .. } => match request {
                activity_lifecycle::ActivityLifecycleRequest::Read(_) => CommandOp::ActivityGet,
                activity_lifecycle::ActivityLifecycleRequest::Close(_) => CommandOp::ActivityClose,
            },
            Self::QueueObservation { request, .. } => request.op(),
            Self::WorkspaceRegister { .. } => CommandOp::WorkspaceRegister,
            Self::WorkspaceRegistrationProbe { .. } => CommandOp::WorkspaceRegistrationProbe,
            Self::WorkspaceInventory { .. } => CommandOp::WorkspaceInventory,
            Self::ActivityList { .. } => CommandOp::ActivityList,
            Self::GoalList { .. } => CommandOp::GoalList,
            Self::GoalDelete { .. } => CommandOp::GoalDelete,
            Self::GoalDeletePending { .. } => CommandOp::GoalDeletePending,
            Self::EffectFactOutbox { .. } => CommandOp::EffectFactOutbox,
            Self::LocationList { .. } => CommandOp::LocationList,
            Self::WorkspaceList { .. } => CommandOp::WorkspaceList,
            Self::WorkspaceDiscover { .. } => CommandOp::WorkspaceDiscover,
            Self::WorkspaceResolve { .. } => CommandOp::WorkspaceResolve,
            Self::GoalRead { .. } => CommandOp::GoalRead,
            Self::DagReadCurrent { .. } => CommandOp::DagReadCurrent,
            Self::NodeAssignmentRead { .. } => CommandOp::NodeAssignmentRead,
            Self::AgentAssignmentOfferSeal { .. } => CommandOp::AgentAssignmentOfferSeal,
            Self::AgentAssignmentOfferSealGet { .. } => CommandOp::AgentAssignmentOfferSealGet,
            Self::NodeStart { .. } => CommandOp::NodeStart,
            Self::NodeSealCandidate { .. } => CommandOp::NodeSealCandidate,
            Self::NodeComplete { .. } => CommandOp::NodeComplete,
            Self::NodeWorkspace { .. } => CommandOp::NodeWorkspace,
            Self::DagNodeReceiptGet { .. } => CommandOp::DagNodeReceiptGet,
            Self::DagNodeReceiptRefsListCurrent { .. } => CommandOp::DagNodeReceiptRefsListCurrent,
            Self::DagSettle { .. } => CommandOp::DagSettle,
            Self::DagRun { request, .. } => request.op(),
            Self::CommandList { .. } => CommandOp::CommandList,
            Self::ExecutionBegin { .. } => CommandOp::ExecutionBegin,
            Self::ExecutionCancel { .. } => CommandOp::ExecutionCancel,
            Self::ExecutionRead { .. } => CommandOp::ExecutionRead,
            Self::ExecutionOutput { .. } => CommandOp::ExecutionOutput,
            Self::ExecutionWait { .. } => CommandOp::ExecutionWait,
            Self::ExecutionGet { .. } => CommandOp::ExecutionGet,
            Self::DiffRead { .. } => CommandOp::DiffRead,
            Self::WriterLeaseAcquire { .. } => CommandOp::WriterLeaseAcquire,
            Self::WriterLeaseRenew { .. } => CommandOp::WriterLeaseRenew,
            Self::WriterLeaseRelease { .. } => CommandOp::WriterLeaseRelease,
            Self::WriterLeaseGet { .. } => CommandOp::WriterLeaseGet,
            Self::WriterLeaseList { .. } => CommandOp::WriterLeaseList,
            Self::GoalMutation { request, .. } => match request.command.kind() {
                forge_domain::GoalMutationKind::Create => CommandOp::GoalCreate,
                forge_domain::GoalMutationKind::Revise => CommandOp::GoalRevise,
                forge_domain::GoalMutationKind::Complete => CommandOp::GoalComplete,
                forge_domain::GoalMutationKind::Pause
                | forge_domain::GoalMutationKind::Resume
                | forge_domain::GoalMutationKind::Block
                | forge_domain::GoalMutationKind::Fail
                | forge_domain::GoalMutationKind::Cancel => CommandOp::GoalTransition,
            },
            Self::GoalMutationReadback { .. } => CommandOp::GoalMutationReadback,
            Self::GoalReview { .. } => CommandOp::GoalReview,
            Self::DagPlanCommit { .. } => CommandOp::DagPlanCommit,
            Self::DagPlanReadback { .. } => CommandOp::DagPlanReadback,
            Self::LocationRegister { .. } => CommandOp::LocationRegister,
            Self::LocationState { .. } => CommandOp::LocationState,
            Self::WorkspaceDoctor { .. } => CommandOp::WorkspaceDoctor,
            Self::VerificationProjection { .. } => CommandOp::VerificationProjection,
            Self::ExecutionInventory { .. } => CommandOp::ExecutionInventory,
            Self::ExecutionObserve { .. } => CommandOp::ExecutionObserve,
            Self::ActivityBootstrap { .. } => CommandOp::ActivityBootstrap,
            Self::ApprovalGet { .. } => CommandOp::ApprovalGet,
            Self::ApprovalApproveOnce { .. } => CommandOp::ApprovalApproveOnce,
            Self::ApprovalReject { .. } => CommandOp::ApprovalReject,
            Self::ApprovalPending { .. } => CommandOp::ApprovalPending,
            Self::DiffList { .. } => CommandOp::DiffList,
            Self::DiffInventory { .. } => CommandOp::DiffInventory,
            Self::DiffDoctor { .. } => CommandOp::DiffDoctor,
            Self::DiffRetentionPlan { .. } => CommandOp::DiffRetentionPlan,
            Self::DiffArtifactDoctor { .. } => CommandOp::DiffArtifactDoctor,
            Self::WriterLeaseRecoveryRelease { .. } => CommandOp::WriterLeaseRecoveryRelease,
            Self::ActivitySuccessorCreate { .. } => CommandOp::ActivitySuccessorCreate,
            Self::ActivitySuccessorGet { .. } => CommandOp::ActivitySuccessorGet,
            Self::ActivityCoordinatorGet { .. } => CommandOp::ActivityCoordinatorGet,
            Self::ActivityCoordinatorActorGet { .. } => CommandOp::ActivityCoordinatorActorGet,
            Self::ActivityCoordinatorClaim { .. } => CommandOp::ActivityCoordinatorClaim,
            Self::AgentList { .. } => CommandOp::AgentList,
            Self::AgentGetContext { .. } => CommandOp::AgentGetContext,
            Self::AgentCoordinationGet { .. } => CommandOp::AgentCoordinationGet,
            Self::AgentInboxList { .. } => CommandOp::AgentInboxList,
            Self::AgentSetFocus { .. } => CommandOp::AgentSetFocus,
            Self::AgentPublishWork { .. } => CommandOp::AgentPublishWork,
            Self::AgentAssignmentMutate { .. } => CommandOp::AgentAssignmentMutate,
            Self::AgentAssignmentGet { .. } => CommandOp::AgentAssignmentGet,
            Self::AgentAssignmentList { .. } => CommandOp::AgentAssignmentList,
            Self::CommandSubmit { .. } => CommandOp::CommandSubmit,
        }
    }
}

/// Decode failure while parsing one typed command payload.
pub type ParseResult = Result<Command, ForgeError>;

/// Parse one typed command from the envelope op + payload.
#[allow(
    clippy::too_many_lines,
    reason = "One arm per op keeps the closed parse dispatch reviewable."
)]
pub fn parse_command(op: CommandOp, request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    match op {
        CommandOp::LocationRemovalProbe | CommandOp::LocationRemove => {
            Ok(Command::LocationRemoval {
                request_id,
                request: Box::new(location_removal::parse(op, payload)?),
            })
        }
        CommandOp::RecoveryLeaseGet
        | CommandOp::RecoveryLeaseClaim
        | CommandOp::RecoveryLeaseRenew
        | CommandOp::RecoveryLeaseRelease => Ok(Command::RecoveryLease {
            request_id,
            request: Box::new(recovery_leases::parse(op, payload)?),
        }),
        CommandOp::RecoveryMaintenanceRun | CommandOp::RecoveryMaintenanceGet => {
            Ok(Command::RecoveryMaintenance {
                request_id,
                request: Box::new(recovery_maintenance::parse(op, payload)?),
            })
        }
        CommandOp::HomeTransferSourcePrepare
        | CommandOp::HomeTransferSourceAbortUnstarted
        | CommandOp::HomeTransferSourceGet => {
            if request_id.is_nil() {
                return Err(ForgeError::invalid_input(
                    "transport request identity must be non-nil",
                ));
            }
            Ok(Command::HomeTransferSource {
                request_id,
                request: Box::new(home_transfers::parse(op, payload)?),
            })
        }
        CommandOp::EvaluationManifestSeal
        | CommandOp::EvaluationManifestGet
        | CommandOp::EvaluationT1Close
        | CommandOp::EvaluationT1Get
        | CommandOp::EvaluationReviewCutCreate
        | CommandOp::EvaluationReviewCutGet
        | CommandOp::EvaluationSubmissionReceiptGet
        | CommandOp::EvaluationReviewReceiptGet => Ok(Command::EvaluationEvidence {
            request_id,
            request: Box::new(evaluation_evidence::parse(op, payload)?),
        }),
        CommandOp::ActivityLeaseRenew
        | CommandOp::ActivityLeaseRelease
        | CommandOp::ActivityLeaseRenewBatch
        | CommandOp::ActivityLeaseReleaseBatch => Ok(Command::ActivityLeases {
            request_id,
            request: Box::new(activity_leases::parse(op, payload)?),
        }),
        CommandOp::WorkspaceQueueSettingsReplace => Ok(Command::QueuePreference {
            request_id,
            request: Box::new(queue_preference::parse(payload)?),
        }),
        CommandOp::AgentOperationsDelegate
        | CommandOp::AgentOperationsDelegationGet
        | CommandOp::AgentBindingReserve
        | CommandOp::AgentBindingReservationGet
        | CommandOp::AgentBindingActivate
        | CommandOp::AgentBindingActivationGet
        | CommandOp::AgentDepartureReconcile
        | CommandOp::AgentDepartureReconciliationGet => Ok(Command::BindingLifecycle {
            request_id,
            request: Box::new(binding_lifecycle::parse(op, payload)?),
        }),
        CommandOp::AgentBindingReject | CommandOp::AgentBindingRejectionGet => {
            Ok(Command::BindingRejection {
                request_id,
                request: Box::new(binding_rejection::parse(op, request_id, payload)?),
            })
        }
        CommandOp::AgentOperationsFreeze
        | CommandOp::AgentOperationsFreezeGet
        | CommandOp::AgentOperationsExport
        | CommandOp::AgentOperationsFreezeRelease => Ok(Command::AgentOperationsMigration {
            request_id,
            request: Box::new(agent_operations_migration::parse(op, payload)?),
        }),
        CommandOp::ActivityGet | CommandOp::ActivityClose => Ok(Command::ActivityLifecycle {
            request_id,
            request: activity_lifecycle::parse(op, payload)?,
        }),
        CommandOp::QueueStatus
        | CommandOp::WorkspaceQueueStatus
        | CommandOp::WorkspaceQueueSettings => Ok(Command::QueueObservation {
            request_id,
            request: queue_observation::parse(op, payload)?,
        }),
        CommandOp::GoalList | CommandOp::GoalDelete | CommandOp::GoalDeletePending => {
            parse_goal_cleanup(op, request_id, payload)
        }
        CommandOp::EffectFactOutbox => Ok(Command::EffectFactOutbox {
            request_id,
            request: Box::new(effect_facts::parse(payload)?),
        }),
        CommandOp::LocationList => workspace_catalog::parse_location_list(request_id, payload),
        CommandOp::WorkspaceList => workspace_catalog::parse_workspace_list(request_id, payload),
        CommandOp::WorkspaceDiscover => {
            workspace_catalog::parse_workspace_discover(request_id, payload)
        }
        CommandOp::WorkspaceResolve => {
            workspace_catalog::parse_workspace_resolve(request_id, payload)
        }
        CommandOp::ActivityList => activity_projection::parse_activity_list(request_id, payload),
        CommandOp::WorkspaceInventory => registry::parse_workspace_inventory(request_id, payload),
        CommandOp::WorkspaceRegister => registry::parse_workspace_register(request_id, payload),
        CommandOp::WorkspaceRegistrationProbe => {
            registry::parse_workspace_registration_probe(request_id, payload)
        }
        CommandOp::GoalCreate
        | CommandOp::GoalRevise
        | CommandOp::GoalTransition
        | CommandOp::GoalComplete => parse_goal_mutation(op, request_id, payload),
        CommandOp::GoalMutationReadback => Ok(Command::GoalMutationReadback {
            request_id,
            request: Box::new(goals::parse_readback(payload)?),
        }),
        CommandOp::GoalReview => parse_goal_review(request_id, payload),
        CommandOp::DagPlanCommit => {
            require_payload_bound(payload, crate::config::MAX_BODY_BYTES, op.as_str())?;
            Ok(Command::DagPlanCommit {
                request_id,
                request: Box::new(dag_plan::parse_commit(payload)?),
            })
        }
        CommandOp::DagPlanReadback => Ok(Command::DagPlanReadback {
            request_id,
            request: Box::new(dag_plan::parse_readback(payload)?),
        }),
        CommandOp::GoalRead => parse_goal_read(request_id, payload),
        CommandOp::DagReadCurrent => dag_nodes::parse_dag_read(request_id, payload),
        CommandOp::NodeAssignmentRead => dag_nodes::parse_node_assignment_read(request_id, payload),
        CommandOp::AgentAssignmentOfferSeal => Ok(Command::AgentAssignmentOfferSeal {
            request_id,
            request: Box::new(assignment_offer_seal::parse(payload)?),
        }),
        CommandOp::AgentAssignmentOfferSealGet => Ok(Command::AgentAssignmentOfferSealGet {
            request_id,
            request: Box::new(assignment_offer_seal::parse(payload)?),
        }),
        CommandOp::NodeStart => dag_nodes::parse_node_start(request_id, payload),
        CommandOp::NodeSealCandidate => dag_nodes::parse_node_seal_candidate(request_id, payload),
        CommandOp::NodeComplete => dag_nodes::parse_node_complete(request_id, payload),
        CommandOp::NodeWorkspace => dag_nodes::parse_node_workspace(request_id, payload),
        CommandOp::DagNodeReceiptGet => Ok(Command::DagNodeReceiptGet {
            request_id,
            request: dag_node_receipt::parse(request_id, payload)?,
        }),
        CommandOp::DagNodeReceiptRefsListCurrent => Ok(Command::DagNodeReceiptRefsListCurrent {
            request_id,
            request: dag_node_receipt_refs::parse(request_id, payload)?,
        }),
        CommandOp::DagSettle => dag_nodes::parse_dag_settle(request_id, payload),
        CommandOp::DagRunCandidateAdmit
        | CommandOp::DagRunCandidateAdmissionGet
        | CommandOp::DagRunCandidateSettle
        | CommandOp::DagRunCandidateSettlementGet
        | CommandOp::DagRunWorkspaceProvision
        | CommandOp::DagRunWorkspaceGet
        | CommandOp::DagRunMemberCapture
        | CommandOp::DagRunConverge
        | CommandOp::DagRunSettle
        | CommandOp::DagRunSettlementGet
        | CommandOp::DagRunPurge => Ok(Command::DagRun {
            request_id,
            request: Box::new(dag_run::parse(op, payload)?),
        }),
        CommandOp::CommandList => parse_command_list(request_id, payload),
        CommandOp::ExecutionBegin
        | CommandOp::ExecutionCancel
        | CommandOp::ExecutionRead
        | CommandOp::ExecutionOutput
        | CommandOp::ExecutionGet
        | CommandOp::ExecutionWait => parse_execution_command(op, request_id, payload),
        CommandOp::DiffRead => diff_read::parse_diff_read(request_id, payload),
        CommandOp::WriterLeaseAcquire
        | CommandOp::WriterLeaseRenew
        | CommandOp::WriterLeaseRelease
        | CommandOp::WriterLeaseGet
        | CommandOp::WriterLeaseList => parse_writer_lease_command(op, request_id, payload),
        CommandOp::LocationRegister => Ok(Command::LocationRegister {
            request_id,
            request: Box::new(registry::parse_location_register_payload(payload)?),
        }),
        CommandOp::LocationState => Ok(Command::LocationState {
            request_id,
            request: Box::new(registry::parse_location_state_payload(payload)?),
        }),
        CommandOp::WorkspaceDoctor => registry::parse_workspace_doctor(request_id, payload),
        CommandOp::VerificationProjection => {
            registry::parse_verification_projection(request_id, payload)
        }
        CommandOp::ExecutionInventory => Ok(Command::ExecutionInventory {
            request_id,
            command: Box::new(execution_observation::parse_inventory(payload)?),
        }),
        CommandOp::ExecutionObserve => Ok(Command::ExecutionObserve {
            request_id,
            command: Box::new(execution_observation::parse_observe(payload)?),
        }),
        CommandOp::ActivityBootstrap => {
            observability::parse_activity_bootstrap(request_id, payload)
        }
        CommandOp::ApprovalGet => observability::parse_approval_get(request_id, payload),
        CommandOp::ApprovalApproveOnce => approval::parse_approve_once(request_id, payload),
        CommandOp::ApprovalReject => approval::parse_reject(request_id, payload),
        CommandOp::ApprovalPending => observability::parse_approval_pending(request_id, payload),
        CommandOp::DiffList => observability::parse_diff_list(request_id, payload),
        CommandOp::DiffInventory => diff_inventory::parse(request_id, payload),
        CommandOp::DiffDoctor => observability::parse_diff_doctor(request_id, payload),
        CommandOp::DiffRetentionPlan => {
            observability::parse_diff_retention_plan(request_id, payload)
        }
        CommandOp::DiffArtifactDoctor => {
            observability::parse_diff_artifact_doctor(request_id, payload)
        }
        CommandOp::WriterLeaseRecoveryRelease => Ok(Command::WriterLeaseRecoveryRelease {
            request_id,
            request: Box::new(lease::parse_recovery_release(payload)?),
        }),
        CommandOp::ActivitySuccessorCreate => {
            agents::parse_activity_successor_create(request_id, payload)
        }
        CommandOp::ActivitySuccessorGet => {
            agents::parse_activity_successor_get(request_id, payload)
        }
        CommandOp::ActivityCoordinatorGet => {
            agents::parse_activity_coordinator_get(request_id, payload)
        }
        CommandOp::ActivityCoordinatorActorGet => {
            agents::parse_activity_coordinator_actor_get(request_id, payload)
        }
        CommandOp::ActivityCoordinatorClaim => Ok(Command::ActivityCoordinatorClaim {
            request_id,
            request: Box::new(agents::parse_activity_coordinator_claim_payload(payload)?),
        }),
        CommandOp::AgentList => agents::parse_agent_list(request_id, payload),
        CommandOp::AgentGetContext => agents::parse_agent_get_context(request_id, payload),
        CommandOp::AgentCoordinationGet => {
            agents::parse_agent_coordination_get(request_id, payload)
        }
        CommandOp::AgentInboxList => Ok(Command::AgentInboxList {
            request_id,
            request: Box::new(agents::parse_agent_inbox_list_payload(payload)?),
        }),
        CommandOp::AgentSetFocus => agents::parse_agent_set_focus(request_id, payload),
        CommandOp::AgentPublishWork => agents::parse_agent_publish_work(request_id, payload),
        CommandOp::AgentAssignmentMutate => {
            assignments::parse_agent_assignment_mutate(request_id, payload)
        }
        CommandOp::AgentAssignmentGet => {
            assignments::parse_agent_assignment_get(request_id, payload)
        }
        CommandOp::AgentAssignmentList => {
            assignments::parse_agent_assignment_list(request_id, payload)
        }
        CommandOp::CommandSubmit => Ok(Command::CommandSubmit {
            request_id,
            request: Box::new(execution::parse_submission(
                payload,
                execution::SubmissionKind::SealedProjectCommand,
            )?),
        }),
    }
}

fn parse_goal_cleanup(op: CommandOp, request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    match op {
        CommandOp::GoalList => Ok(Command::GoalList {
            request_id,
            request: Box::new(goal_cleanup::parse_list(payload)?),
        }),
        CommandOp::GoalDelete => Ok(Command::GoalDelete {
            request_id,
            request: Box::new(goal_cleanup::parse_delete(payload)?),
        }),
        CommandOp::GoalDeletePending => Ok(Command::GoalDeletePending {
            request_id,
            request: Box::new(goal_cleanup::parse_pending(payload)?),
        }),
        _ => Err(ForgeError::internal()),
    }
}

fn parse_writer_lease_command(
    op: CommandOp,
    request_id: Uuid,
    payload: &serde_json::Value,
) -> ParseResult {
    match op {
        CommandOp::WriterLeaseAcquire => Ok(Command::WriterLeaseAcquire {
            request_id,
            request: Box::new(lease::parse_acquire(payload)?),
        }),
        CommandOp::WriterLeaseRenew => Ok(Command::WriterLeaseRenew {
            request_id,
            request: Box::new(lease::parse_renew(payload)?),
        }),
        CommandOp::WriterLeaseRelease => Ok(Command::WriterLeaseRelease {
            request_id,
            request: Box::new(lease::parse_release(payload)?),
        }),
        CommandOp::WriterLeaseGet => Ok(Command::WriterLeaseGet {
            request_id,
            request: Box::new(lease::parse_get(payload)?),
        }),
        CommandOp::WriterLeaseList => Ok(Command::WriterLeaseList {
            request_id,
            request: Box::new(lease::parse_list(payload)?),
        }),
        _ => Err(ForgeError::internal()),
    }
}

fn parse_execution_command(
    op: CommandOp,
    request_id: Uuid,
    payload: &serde_json::Value,
) -> ParseResult {
    match op {
        CommandOp::ExecutionBegin => parse_execution_begin(request_id, payload),
        CommandOp::ExecutionCancel => parse_execution_cancel(request_id, payload),
        CommandOp::ExecutionRead => parse_execution_read(request_id, payload),
        CommandOp::ExecutionOutput => parse_execution_output(request_id, payload),
        CommandOp::ExecutionGet => {
            let request = execution_evidence::parse(payload)?;
            Ok(Command::ExecutionGet {
                request_id,
                execution_id: request.execution_id(),
                request: Box::new(request),
            })
        }
        CommandOp::ExecutionWait => {
            let request = execution_wait::parse(payload)?;
            Ok(Command::ExecutionWait {
                request_id,
                execution_id: request.execution_id(),
                request: Box::new(request),
            })
        }
        _ => Err(ForgeError::internal()),
    }
}

fn parse_goal_mutation(
    op: CommandOp,
    request_id: Uuid,
    payload: &serde_json::Value,
) -> ParseResult {
    require_payload_bound(payload, crate::config::MAX_BODY_BYTES, op.as_str())?;
    let request = match op {
        CommandOp::GoalCreate => goals::parse_create(payload)?,
        CommandOp::GoalRevise => goals::parse_revise(payload)?,
        CommandOp::GoalTransition => goals::parse_transition(payload)?,
        CommandOp::GoalComplete => goals::parse_complete(payload)?,
        _ => return Err(ForgeError::internal()),
    };
    Ok(Command::GoalMutation {
        request_id,
        request: Box::new(request),
    })
}

fn parse_goal_read(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
        goal_id: Uuid,
    }
    let body: Body = parse_body(payload, "goal.read payload is invalid")?;
    Ok(Command::GoalRead {
        request_id,
        scope: decode_scope(&body.scope)?,
        activity_id: ActivityId::from_uuid(body.activity_id),
        goal_id: GoalId::from_uuid(body.goal_id),
    })
}

fn parse_goal_review(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
        goal_id: Uuid,
    }
    let body: Body = parse_body(payload, "goal.review payload is invalid")?;
    Ok(Command::GoalReview {
        request_id,
        scope: decode_scope(&body.scope)?,
        activity_id: ActivityId::from_uuid(body.activity_id),
        goal_id: GoalId::from_uuid(body.goal_id),
    })
}

fn parse_command_list(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity: ActivityDto,
    }
    let body: Body = parse_body(payload, "command.list payload is invalid")?;
    Ok(Command::CommandList {
        request_id,
        request: ProjectCommandListRequest {
            scope: decode_scope(&body.scope)?,
            activity: decode_file_activity(&body.activity)?,
        },
    })
}

fn parse_execution_begin(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    let request = execution::parse_begin(payload)?;
    let execution_id = request.authority.execution_id;
    Ok(Command::ExecutionBegin {
        request_id,
        request: Box::new(request),
        execution_id,
    })
}

fn parse_execution_read(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    let request = execution::parse_read(payload)?;
    let execution_id = request.authority.execution_id;
    Ok(Command::ExecutionRead {
        request_id,
        after_sequence: request.after_sequence,
        max_bytes: request.max_bytes,
        max_events: request.max_events,
        request: Box::new(request),
        execution_id,
    })
}

fn parse_execution_cancel(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    let request = execution::parse_cancel(payload)?;
    let execution_id = request.authority.execution_id;
    Ok(Command::ExecutionCancel {
        request_id,
        request: Box::new(request),
        execution_id,
    })
}

fn parse_execution_output(request_id: Uuid, payload: &serde_json::Value) -> ParseResult {
    let request = execution::parse_output(payload)?;
    let execution_id = request.authority.execution_id;
    Ok(Command::ExecutionOutput {
        request_id,
        after_sequence: request.after_sequence,
        max_bytes: request.max_bytes,
        max_events: request.max_events,
        request: Box::new(request),
        execution_id,
    })
}

pub(super) fn parse_body<T: for<'de> Deserialize<'de>>(
    payload: &serde_json::Value,
    message: &'static str,
) -> Result<T, ForgeError> {
    T::deserialize(payload).map_err(|_| ForgeError::invalid_input(message))
}

fn require_id(value: Uuid, label: &str) -> Result<Uuid, ForgeError> {
    if value.is_nil() {
        return Err(ForgeError::invalid_input(format!(
            "{label} must not be nil"
        )));
    }
    Ok(value)
}

fn require_payload_bound(
    payload: &serde_json::Value,
    max_bytes: usize,
    operation: &'static str,
) -> Result<(), ForgeError> {
    // Count serialized bytes without allocating a second copy of the payload.
    struct PayloadBudget(usize);
    impl std::io::Write for PayloadBudget {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or_else(|| std::io::Error::other("source mutation payload exceeds bound"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(PayloadBudget(max_bytes), payload).map_err(|_| {
        ForgeError::invalid_input(format!("{operation} payload exceeds {max_bytes} bytes"))
    })
}

/// The synchronous dispatch table: one command -> one forge-control client
/// call, projected into a bounded JSON result. Runs on bridge worker threads.
/// Client-side execution dependencies threaded through the bridge workers.
#[derive(Debug, Clone)]
pub struct BridgeClients {
    pub control: ForgeControlClient,
    pub execution: forge_control::ForgeExecutionCoordinatorClient,
    pub approval: forge_control::ForgeApprovalCoordinatorClient,
    pub runtime_instance_id: RuntimeInstanceId,
    pub backend_id: ForgeBackendId,
    pub issuer: OrchestrationIssuerId,
    pub product_cache_root: std::path::PathBuf,
    pub destination_id: Uuid,
}

pub(crate) fn execute_on_activity_lease(
    client: &forge_control::ActivityLeaseClient,
    command: &Command,
) -> Result<serde_json::Value, ForgeError> {
    match command {
        Command::ActivityLeases { request, .. } => activity_leases::execute(client, request),
        Command::ActivityLifecycle { request, .. } => {
            activity_lifecycle::execute_on_lease(client, request)
        }
        Command::ActivityBootstrap {
            scope,
            activity_id,
            runtime_instance_id,
            observed_at,
            lease_until,
            ..
        } => observability::execute_activity_bootstrap(
            client,
            scope,
            *activity_id,
            *runtime_instance_id,
            *observed_at,
            *lease_until,
        ),
        _ => Err(ForgeError::invalid_input(
            "command is outside the Activity lease lane",
        )),
    }
}

pub fn execute_on_bridge(
    clients: &BridgeClients,
    command: &Command,
) -> Result<serde_json::Value, ForgeError> {
    if let Command::RecoveryMaintenance { request, .. } = command {
        return recovery_maintenance::execute(clients, request);
    }
    if let Command::HomeTransferSource { request, .. } = command {
        return home_transfers::execute(clients, request);
    }
    if let Command::EvaluationEvidence { request, .. } = command {
        return evaluation_evidence::execute(clients, request);
    }
    let BridgeClients {
        control: client,
        execution,
        approval,
        runtime_instance_id,
        backend_id,
        issuer,
        product_cache_root,
        destination_id,
    } = clients;
    execute_on_bridge_inner(
        client,
        execution,
        approval,
        *runtime_instance_id,
        *backend_id,
        *issuer,
        product_cache_root,
        *destination_id,
        command,
    )
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "The dispatch table is one reviewed seam over the closed command family."
)]
fn execute_on_bridge_inner(
    client: &ForgeControlClient,
    execution: &forge_control::ForgeExecutionCoordinatorClient,
    approval: &forge_control::ForgeApprovalCoordinatorClient,
    runtime_instance_id: RuntimeInstanceId,
    backend_id: ForgeBackendId,
    issuer: OrchestrationIssuerId,
    product_cache_root: &std::path::Path,
    destination_id: Uuid,
    command: &Command,
) -> Result<serde_json::Value, ForgeError> {
    match command {
        Command::RecoveryMaintenance { .. } => Err(ForgeError::invalid_input(
            "recovery maintenance requires configured bridge owner",
        )),
        Command::HomeTransferSource { .. } => Err(ForgeError::invalid_input(
            "Home source operations require configured service identity",
        )),
        Command::EvaluationEvidence { .. } => Err(ForgeError::invalid_input(
            "evaluation evidence requires configured service identity",
        )),
        Command::LocationRemoval { request, .. } => location_removal::execute(client, request),
        Command::RecoveryLease { request, .. } => recovery_leases::execute(client, request),
        Command::ActivityLeases { .. }
        | Command::ActivityLifecycle { .. }
        | Command::ActivityBootstrap { .. } => Err(ForgeError::invalid_input(
            "Activity lease commands require the dedicated lane",
        )),
        Command::QueuePreference { request, .. } => queue_preference::execute(client, request),
        Command::BindingLifecycle { request, .. } => {
            binding_lifecycle::execute(client, issuer, destination_id, request)
        }
        Command::BindingRejection { request, .. } => {
            binding_rejection::execute(client, issuer, destination_id, request)
        }
        Command::AgentOperationsMigration { request, .. } => {
            agent_operations_migration::execute(client, backend_id, destination_id, request)
        }
        Command::QueueObservation { request, .. } => queue_observation::execute(client, request),
        Command::GoalList { request, .. } => goal_cleanup::execute_list(client, request),
        Command::GoalDelete { request, .. } => {
            goal_cleanup::execute_delete(client, product_cache_root, request)
        }
        Command::GoalDeletePending { request, .. } => {
            goal_cleanup::execute_pending(client, request)
        }
        Command::EffectFactOutbox { request, .. } => {
            effect_facts::execute(client, backend_id, destination_id, request)
        }
        Command::LocationList { .. } => workspace_catalog::execute_location_list(client),
        Command::ActivityList { request, .. } => {
            activity_projection::execute_activity_list(client, request)
        }
        Command::WorkspaceInventory {
            location_id,
            expected_revision,
            ..
        } => registry::execute_workspace_inventory(client, *location_id, *expected_revision),
        Command::WorkspaceRegister { request, .. } => {
            registry::execute_workspace_register(client, request)
        }
        Command::WorkspaceRegistrationProbe { locator, .. } => {
            registry::execute_workspace_registration_probe(client, locator)
        }
        Command::WorkspaceList {
            location_id,
            expected_revision,
            ..
        } => workspace_catalog::execute_workspace_list(client, *location_id, *expected_revision),
        Command::WorkspaceDiscover {
            location_id,
            expected_revision,
            ..
        } => {
            workspace_catalog::execute_workspace_discover(client, *location_id, *expected_revision)
        }
        Command::WorkspaceResolve {
            location_id,
            expected_revision,
            relative_root,
            ..
        } => workspace_catalog::execute_workspace_resolve(
            client,
            *location_id,
            *expected_revision,
            relative_root,
        ),
        Command::GoalRead {
            scope,
            activity_id,
            goal_id,
            ..
        } => execute_goal_read(client, scope, *activity_id, *goal_id),
        Command::DagReadCurrent { scope, goal_id, .. } => {
            dag_nodes::execute_dag_read(client, scope, *goal_id)
        }
        Command::NodeAssignmentRead {
            scope, node_scope, ..
        } => dag_nodes::execute_node_assignment_read(client, scope, *node_scope),
        Command::AgentAssignmentOfferSeal { request, .. } => {
            assignment_offer_seal::execute_seal(client, request)
        }
        Command::AgentAssignmentOfferSealGet { request, .. } => {
            assignment_offer_seal::execute_get(client, request)
        }
        Command::NodeStart { request, .. } => dag_nodes::execute_node_start(client, request),
        Command::NodeSealCandidate { request, .. } => {
            dag_nodes::execute_node_seal_candidate(client, request)
        }
        Command::NodeComplete { request, .. } => dag_nodes::execute_node_complete(client, request),
        Command::NodeWorkspace {
            scope,
            goal_id,
            dag_revision,
            node_id,
            ..
        } => dag_nodes::execute_node_workspace(client, scope, *goal_id, *dag_revision, *node_id),
        Command::DagNodeReceiptGet { request, .. } => dag_node_receipt::execute(client, request),
        Command::DagNodeReceiptRefsListCurrent { request, .. } => {
            dag_node_receipt_refs::execute(client, request)
        }
        Command::DagSettle { request, .. } => dag_nodes::execute_dag_settle(client, request),
        Command::DagRun { request, .. } => dag_run::execute(client, request),
        Command::CommandList { request, .. } => execute_command_list(client, request),
        Command::ExecutionBegin { request, .. } => {
            execution::execute_begin(client, approval, backend_id, issuer, request)
        }
        Command::ExecutionCancel { request, .. } => execution::execute_cancel(execution, request),
        Command::ExecutionRead { request, .. } | Command::ExecutionOutput { request, .. } => {
            execution::execute_read(client, request)
        }
        Command::ExecutionGet { request, .. } => execution_evidence::execute_get(client, request),
        Command::ExecutionWait { .. } => Err(ForgeError::invalid_input(
            "execution.wait requires async admission",
        )),
        Command::DiffRead { scope, diff_id, .. } => {
            diff_read::execute_diff_read(client, scope, *diff_id)
        }
        Command::WriterLeaseAcquire { request, .. } => lease::execute_acquire(client, request),
        Command::WriterLeaseRenew { request, .. } => lease::execute_renew(client, request),
        Command::WriterLeaseRelease { request, .. } => lease::execute_release(client, request),
        Command::WriterLeaseGet { request, .. } => lease::execute_get(client, request),
        Command::WriterLeaseList { request, .. } => lease::execute_list(client, request),
        Command::GoalMutation { request, .. } => goals::execute_mutation(client, request),
        Command::GoalMutationReadback { request, .. } => goals::execute_readback(client, request),
        Command::GoalReview {
            scope,
            activity_id,
            goal_id,
            ..
        } => goals::execute_review(client, scope, *activity_id, *goal_id),
        Command::DagPlanCommit { request, .. } => dag_plan::execute_commit(client, request),
        Command::DagPlanReadback { request, .. } => dag_plan::execute_readback(client, request),
        Command::LocationRegister { request, .. } => {
            registry::execute_location_register(client, request)
        }
        Command::LocationState { request, .. } => registry::execute_location_state(client, request),
        Command::WorkspaceDoctor { scope, .. } => registry::execute_workspace_doctor(client, scope),
        Command::VerificationProjection { scope, .. } => {
            registry::execute_verification_projection(client, scope)
        }
        Command::ExecutionInventory { command, .. } => {
            execution_observation::execute_inventory(client, command)
        }
        Command::ExecutionObserve { command, .. } => {
            execution_observation::execute_observe(client, command)
        }
        Command::ApprovalGet {
            scope, approval_id, ..
        } => observability::execute_approval_get(client, scope, *approval_id),
        Command::ApprovalApproveOnce { request, .. } => {
            approval::execute_approve_once(client, request)
        }
        Command::ApprovalReject { request, .. } => approval::execute_reject(client, request),
        Command::ApprovalPending { scope, .. } => {
            observability::execute_approval_pending(approval, scope)
        }
        Command::DiffInventory {
            scope, activity_id, ..
        } => diff_inventory::execute(client, scope, *activity_id),
        Command::DiffList {
            scope, activity_id, ..
        } => observability::execute_diff_list(client, scope, *activity_id),
        Command::DiffDoctor { scope, diff_id, .. } => {
            observability::execute_diff_doctor(client, scope, *diff_id)
        }
        Command::DiffRetentionPlan {
            scope, keep_recent, ..
        } => observability::execute_diff_retention_plan(client, scope, *keep_recent),
        Command::DiffArtifactDoctor { scope, .. } => {
            observability::execute_diff_artifact_doctor(client, scope)
        }
        Command::WriterLeaseRecoveryRelease { request, .. } => {
            lease::execute_recovery_release(client, request)
        }
        Command::ActivitySuccessorCreate {
            scope,
            command,
            principal,
            ..
        } => agents::execute_activity_successor_create(
            client,
            forge_control::ActivitySuccessorCreateRequest {
                scope: scope.clone(),
                command: **command,
                principal: *principal,
            },
        ),
        Command::ActivitySuccessorGet {
            scope,
            predecessor_activity_id,
            ..
        } => agents::execute_activity_successor_get(client, scope, *predecessor_activity_id),
        Command::ActivityCoordinatorGet {
            scope, activity_id, ..
        } => agents::execute_activity_coordinator_get(client, scope, *activity_id),
        Command::ActivityCoordinatorActorGet {
            scope,
            activity_id,
            principal,
            ..
        } => {
            agents::execute_activity_coordinator_actor_get(client, scope, *activity_id, *principal)
        }
        Command::ActivityCoordinatorClaim { request, .. } => {
            agents::execute_activity_coordinator_claim(client, (**request).clone())
        }
        Command::AgentList {
            scope, activity_id, ..
        } => agents::execute_agent_list(client, scope, *activity_id),
        Command::AgentGetContext {
            scope,
            activity_id,
            agent_id,
            ..
        } => agents::execute_agent_get_context(client, scope, *activity_id, *agent_id),
        Command::AgentCoordinationGet {
            scope, activity_id, ..
        } => agents::execute_agent_coordination_get(client, scope, *activity_id),
        Command::AgentInboxList { request, .. } => {
            agents::execute_agent_inbox_list(client, (**request).clone())
        }
        Command::AgentSetFocus { request, .. } => {
            agents::execute_agent_set_focus(client, (**request).clone())
        }
        Command::AgentPublishWork { request, .. } => {
            agents::execute_agent_publish_work(client, (**request).clone())
        }
        Command::AgentAssignmentMutate { request, .. } => {
            assignments::execute_agent_assignment_mutate(
                client,
                backend_id,
                destination_id,
                (**request).clone(),
            )
        }
        Command::AgentAssignmentGet { request, .. } => {
            assignments::execute_agent_assignment_get(client, (**request).clone())
        }
        Command::AgentAssignmentList { request, .. } => {
            assignments::execute_agent_assignment_list(client, (**request).clone())
        }
        Command::CommandSubmit { request, .. } => {
            execution::execute_submission(client, execution, approval, runtime_instance_id, request)
        }
    }
}

fn execute_goal_read(
    client: &ForgeControlClient,
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    goal_id: GoalId,
) -> Result<serde_json::Value, ForgeError> {
    let goal = client
        .goal_get(scope.clone(), activity_id, goal_id)
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(match goal {
        Some(goal) => plan::goal_json(&goal),
        None => json!({ "found": false }),
    })
}

fn execute_command_list(
    client: &ForgeControlClient,
    request: &ProjectCommandListRequest,
) -> Result<serde_json::Value, ForgeError> {
    let result = client
        .project_command_list(request.clone())
        .map_err(|error| forge_error_of_client(&error))?;
    let catalog_fingerprint = result.fingerprint().hash().into_bytes();
    let commands = result
        .commands()
        .iter()
        .map(|command| {
            let request_digest = result
                .request_digest(command.id())
                .map_err(|error| ForgeError::from_control_view(&error.view()))?;
            Ok(json!({
                "id": command.id().as_str(),
                "class": project_command_class_json(command.class()),
                "request_digest": encode_hex(request_digest.as_bytes()),
            }))
        })
        .collect::<Result<Vec<_>, ForgeError>>()?;
    Ok(json!({
        "activity_id": result.activity_id().into_uuid(),
        "command_count": result.commands().len(),
        "catalog_fingerprint": encode_hex(&catalog_fingerprint),
        "commands": commands,
    }))
}

/// Canonical per-command classification matching the sealed project-command
/// catalog semantics (`verify` reads the Workspace for disposable CI output;
/// `generated_package` emits a Forge-owned generated artifact).
const fn project_command_class_json(value: forge_domain::ProjectCommandClass) -> &'static str {
    match value {
        forge_domain::ProjectCommandClass::Verify => "verify",
        forge_domain::ProjectCommandClass::GeneratedPackage => "generated_package",
    }
}

pub(super) fn forge_error_of_client(error: &forge_control::ControlClientError) -> ForgeError {
    ForgeError::from_control_client_error(error)
}

pub(crate) fn decode_scope(scope: &ScopeDto) -> Result<ResolvedWorkspaceScope, ForgeError> {
    forge_wire::ops::decode_scope(scope).map_err(|error| ForgeError::invalid_input(error.message()))
}

pub(crate) fn scope_json(scope: &ResolvedWorkspaceScope) -> Result<serde_json::Value, ForgeError> {
    let relative_root = scope
        .locator()
        .relative_root()
        .to_str()
        .ok_or_else(ForgeError::internal)?;
    Ok(json!({
        "workspace_id": scope.workspace_id().into_uuid(),
        "workspace_revision": scope.workspace_revision().get(),
        "locator": {
            "location_id": scope.locator().location_id().into_uuid(),
            "expected_revision": scope.locator().expected_revision().get(),
            "relative_root": relative_root,
        },
    }))
}

pub(crate) fn encode_relative_path(path: &forge_domain::WorkspaceRelativePath) -> String {
    use base64::Engine as _;
    use std::os::unix::ffi::OsStrExt as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(path.as_path().as_os_str().as_bytes())
}

pub(crate) fn decode_relative_path(
    value: &str,
) -> Result<forge_domain::WorkspaceRelativePath, ForgeError> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::PathBuf;

    const fn base64_url_no_pad_len(byte_count: usize) -> usize {
        let full_triplets = (byte_count / 3) * 4;
        let remainder = byte_count % 3;
        full_triplets + if remainder == 0 { 0 } else { remainder + 1 }
    }

    if value.is_empty()
        || value.len() > base64_url_no_pad_len(forge_domain::MAX_WORKSPACE_RELATIVE_PATH_BYTES)
    {
        return Err(ForgeError::invalid_input("source path token is invalid"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ForgeError::invalid_input("source path token is invalid"))?;
    if URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(ForgeError::invalid_input(
            "source path token is not canonical",
        ));
    }
    forge_domain::WorkspaceRelativePath::new(PathBuf::from(OsString::from_vec(bytes)))
        .map_err(|_| ForgeError::invalid_input("source path is not confined"))
}

pub(crate) fn parse_content_hash(value: &str) -> Result<forge_domain::FileContentHash, ForgeError> {
    use std::str::FromStr as _;
    forge_domain::FileContentHash::from_str(value)
        .map_err(|_| ForgeError::invalid_input("source content hash is invalid"))
}

fn decode_file_activity(
    activity: &ActivityDto,
) -> Result<forge_control::FileActivityScope, ForgeError> {
    Ok(forge_control::FileActivityScope {
        activity_id: ActivityId::from_uuid(activity.activity_id),
        runtime_instance_id: forge_domain::RuntimeInstanceId::from_uuid(
            activity.runtime_instance_id,
        ),
        observed_at: decode_timestamp(activity.observed_at_ms)?,
    })
}

fn decode_approval_activity(
    activity: &ActivityDto,
) -> Result<forge_control::ApprovalActivityScope, ForgeError> {
    Ok(forge_control::ApprovalActivityScope {
        activity_id: ActivityId::from_uuid(activity.activity_id),
        runtime_instance_id: forge_domain::RuntimeInstanceId::from_uuid(
            activity.runtime_instance_id,
        ),
        observed_at: decode_timestamp(activity.observed_at_ms)?,
    })
}

pub(super) fn decode_principal(
    principal: &PrincipalDto,
) -> Result<forge_domain::AuthenticatedPrincipal, ForgeError> {
    forge_wire::ops::decode_principal(principal)
        .map_err(|error| ForgeError::invalid_input(error.message()))
}

fn decode_location_revision(value: i64) -> Result<forge_domain::LocationRevision, ForgeError> {
    forge_domain::LocationRevision::new(value)
        .map_err(|_| ForgeError::invalid_input("revision is invalid"))
}

pub(super) fn decode_goal_revision(value: i64) -> Result<GoalRevision, ForgeError> {
    forge_wire::ops::decode_goal_revision(value)
        .map_err(|error| ForgeError::invalid_input(error.message()))
}

fn decode_grant_revision(value: i64) -> Result<ExecutionGrantRevision, ForgeError> {
    ExecutionGrantRevision::new(value)
        .map_err(|_| ForgeError::invalid_input("grant revision is invalid"))
}

pub(super) fn decode_dag_revision(value: i64) -> Result<DagRevisionNumber, ForgeError> {
    forge_wire::ops::decode_dag_revision(value)
        .map_err(|error| ForgeError::invalid_input(error.message()))
}

fn decode_node_revision(value: i64) -> Result<DagNodeRevision, ForgeError> {
    DagNodeRevision::new(value).map_err(|_| ForgeError::invalid_input("node revision is invalid"))
}

pub(super) fn decode_timestamp(value: i64) -> Result<TimestampMillis, ForgeError> {
    forge_wire::ops::decode_timestamp(value)
        .map_err(|error| ForgeError::invalid_input(error.message()))
}

fn decode_sequence(value: u64) -> Result<forge_domain::ExecutionOutputSequence, ForgeError> {
    forge_domain::ExecutionOutputSequence::new(value)
        .map_err(|_| ForgeError::invalid_input("output sequence is invalid"))
}

fn decode_digest_hex(value: &str) -> Result<ExecutionRequestDigest, ForgeError> {
    let bytes = decode_hex(value)?;
    let Ok(digest) = <[u8; ExecutionRequestDigest::BYTE_LEN]>::try_from(bytes.as_slice()) else {
        return Err(ForgeError::invalid_input(
            "request digest must be 64 hex characters",
        ));
    };
    Ok(ExecutionRequestDigest::from_bytes(digest))
}

fn decode_catalog_fingerprint(
    value: &str,
) -> Result<forge_domain::ProjectCommandCatalogFingerprint, ForgeError> {
    let bytes = decode_hex(value)?;
    let Ok(hash) = <[u8; forge_domain::FileContentHash::BYTE_LEN]>::try_from(bytes.as_slice())
    else {
        return Err(ForgeError::invalid_input(
            "catalog fingerprint must be 64 hex characters",
        ));
    };
    Ok(forge_domain::ProjectCommandCatalogFingerprint::from_hash(
        forge_domain::FileContentHash::from_bytes(hash),
    ))
}

pub(crate) fn decode_hex(value: &str) -> Result<Vec<u8>, ForgeError> {
    forge_wire::ops::decode_hex(value).map_err(|error| ForgeError::invalid_input(error.message()))
}
