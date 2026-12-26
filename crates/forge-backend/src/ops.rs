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
    DagNodeStartRequest, DagSettleRequest, ForgeControlClient, ResolvedWorkspaceScope,
};
use forge_domain::{
    ActivityId, DagNodeId, DagNodeRevision, DagRevisionNumber, ForgeBackendId, GoalId,
    GoalRevision, OrchestrationIssuerId, TimestampMillis,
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
mod execution_observation;
pub mod goal_list;
mod goals;
pub mod lease;
pub mod location_removal;
mod observability;
mod plan;
mod planning;

#[cfg(test)]
mod authority_metadata_tests;
mod registry;
mod workspace_catalog;

pub use forge_wire::ops::{
    CommandOp, LocatorDto, PrincipalDto, ScopeDto, SessionActorDto, encode_hex, encode_principal,
    encode_principal_json,
};
pub use forge_wire::parse_agent_assignment_mutate_payload;

/// One typed command ready for the bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    LocationRemoval {
        request_id: Uuid,
        request: Box<location_removal::LocationRemovalCommand>,
    },
    ActivityLeases {
        request_id: Uuid,
        request: Box<activity_leases::ActivityLeaseCommand>,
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
        request: Box<goal_list::GoalListCommand>,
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
    ActivityBootstrap {
        request_id: Uuid,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: forge_domain::RuntimeInstanceId,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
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
            | Self::ActivityLeases { request_id, .. }
            | Self::BindingLifecycle { request_id, .. }
            | Self::BindingRejection { request_id, .. }
            | Self::AgentOperationsMigration { request_id, .. }
            | Self::ActivityLifecycle { request_id, .. }
            | Self::WorkspaceRegister { request_id, .. }
            | Self::ActivityList { request_id, .. }
            | Self::WorkspaceInventory { request_id, .. }
            | Self::WorkspaceRegistrationProbe { request_id, .. }
            | Self::EffectFactOutbox { request_id, .. }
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
            | Self::ActivityBootstrap { request_id, .. }
            | Self::DiffList { request_id, .. }
            | Self::DiffInventory { request_id, .. }
            | Self::DiffDoctor { request_id, .. }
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
            | Self::AgentAssignmentList { request_id, .. } => *request_id,
        }
    }

    /// Durable identity retained from this validated request across a lost reply.
    pub fn readback_hint(&self) -> Option<crate::error::ReadbackHint> {
        if let Self::LocationState { request, .. } = self {
            return Some(registry::location_state_readback_hint(request));
        }
        if let Self::LocationRemoval { request, .. } = self {
            return request.readback_hint();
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
        None
    }

    pub const fn op(&self) -> CommandOp {
        match self {
            Self::LocationRemoval { request, .. } => request.op(),
            Self::ActivityLeases { request, .. } => request.op(),
            Self::BindingLifecycle { request, .. } => request.op(),
            Self::BindingRejection { request, .. } => request.op(),
            Self::AgentOperationsMigration { request, .. } => request.op(),
            Self::ActivityLifecycle { request, .. } => match request {
                activity_lifecycle::ActivityLifecycleRequest::Read(_) => CommandOp::ActivityGet,
                activity_lifecycle::ActivityLifecycleRequest::Close(_) => CommandOp::ActivityClose,
            },
            Self::WorkspaceRegister { .. } => CommandOp::WorkspaceRegister,
            Self::WorkspaceRegistrationProbe { .. } => CommandOp::WorkspaceRegistrationProbe,
            Self::WorkspaceInventory { .. } => CommandOp::WorkspaceInventory,
            Self::ActivityList { .. } => CommandOp::ActivityList,
            Self::GoalList { .. } => CommandOp::GoalList,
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
            Self::ActivityBootstrap { .. } => CommandOp::ActivityBootstrap,
            Self::DiffList { .. } => CommandOp::DiffList,
            Self::DiffInventory { .. } => CommandOp::DiffInventory,
            Self::DiffDoctor { .. } => CommandOp::DiffDoctor,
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
        CommandOp::ActivityLeaseRenew
        | CommandOp::ActivityLeaseRelease
        | CommandOp::ActivityLeaseRenewBatch
        | CommandOp::ActivityLeaseReleaseBatch => Ok(Command::ActivityLeases {
            request_id,
            request: Box::new(activity_leases::parse(op, payload)?),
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
        | CommandOp::AgentOperationsFreezeRelease => Ok(Command::AgentOperationsMigration {
            request_id,
            request: Box::new(agent_operations_migration::parse(op, payload)?),
        }),
        CommandOp::ActivityGet | CommandOp::ActivityClose => Ok(Command::ActivityLifecycle {
            request_id,
            request: activity_lifecycle::parse(op, payload)?,
        }),
        CommandOp::GoalList => Ok(Command::GoalList {
            request_id,
            request: Box::new(goal_list::parse_list(payload)?),
        }),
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
        CommandOp::ActivityBootstrap => {
            observability::parse_activity_bootstrap(request_id, payload)
        }
        CommandOp::DiffList => observability::parse_diff_list(request_id, payload),
        CommandOp::DiffInventory => diff_inventory::parse(request_id, payload),
        CommandOp::DiffDoctor => observability::parse_diff_doctor(request_id, payload),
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
#[derive(Debug, Clone)]
pub struct BridgeClients {
    pub control: ForgeControlClient,
    pub backend_id: ForgeBackendId,
    pub issuer: OrchestrationIssuerId,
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

#[allow(
    clippy::too_many_lines,
    reason = "The dispatch table is one reviewed seam over the closed command family."
)]
pub fn execute_on_bridge(
    clients: &BridgeClients,
    command: Command,
) -> Result<serde_json::Value, ForgeError> {
    let BridgeClients {
        control: client,
        backend_id,
        issuer,
        destination_id,
    } = clients;
    let (backend_id, issuer, destination_id) = (*backend_id, *issuer, *destination_id);
    match command {
        Command::LocationRemoval { request, .. } => location_removal::execute(client, &request),
        Command::ActivityLeases { .. }
        | Command::ActivityLifecycle { .. }
        | Command::ActivityBootstrap { .. } => Err(ForgeError::invalid_input(
            "Activity lease commands require the dedicated lane",
        )),
        Command::BindingLifecycle { request, .. } => {
            binding_lifecycle::execute(client, issuer, destination_id, *request)
        }
        Command::BindingRejection { request, .. } => {
            binding_rejection::execute(client, issuer, destination_id, &request)
        }
        Command::AgentOperationsMigration { request, .. } => {
            agent_operations_migration::execute(client, backend_id, destination_id, &request)
        }
        Command::GoalList { request, .. } => goal_list::execute_list(client, *request),
        Command::EffectFactOutbox { request, .. } => {
            effect_facts::execute(client, backend_id, destination_id, *request)
        }
        Command::LocationList { .. } => workspace_catalog::execute_location_list(client),
        Command::ActivityList { request, .. } => {
            activity_projection::execute_activity_list(client, *request)
        }
        Command::WorkspaceInventory {
            location_id,
            expected_revision,
            ..
        } => registry::execute_workspace_inventory(client, location_id, expected_revision),
        Command::WorkspaceRegister { request, .. } => {
            registry::execute_workspace_register(client, *request)
        }
        Command::WorkspaceRegistrationProbe { locator, .. } => {
            registry::execute_workspace_registration_probe(client, locator)
        }
        Command::WorkspaceList {
            location_id,
            expected_revision,
            ..
        } => workspace_catalog::execute_workspace_list(client, location_id, expected_revision),
        Command::WorkspaceDiscover {
            location_id,
            expected_revision,
            ..
        } => workspace_catalog::execute_workspace_discover(client, location_id, expected_revision),
        Command::WorkspaceResolve {
            location_id,
            expected_revision,
            relative_root,
            ..
        } => workspace_catalog::execute_workspace_resolve(
            client,
            location_id,
            expected_revision,
            &relative_root,
        ),
        Command::GoalRead {
            scope,
            activity_id,
            goal_id,
            ..
        } => execute_goal_read(client, scope, activity_id, goal_id),
        Command::DagReadCurrent { scope, goal_id, .. } => {
            dag_nodes::execute_dag_read(client, scope, goal_id)
        }
        Command::NodeAssignmentRead {
            scope, node_scope, ..
        } => dag_nodes::execute_node_assignment_read(client, scope, node_scope),
        Command::AgentAssignmentOfferSeal { request, .. } => {
            assignment_offer_seal::execute_seal(client, &request)
        }
        Command::AgentAssignmentOfferSealGet { request, .. } => {
            assignment_offer_seal::execute_get(client, &request)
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
        } => dag_nodes::execute_node_workspace(client, scope, goal_id, dag_revision, node_id),
        Command::DagNodeReceiptGet { request, .. } => dag_node_receipt::execute(client, &request),
        Command::DagNodeReceiptRefsListCurrent { request, .. } => {
            dag_node_receipt_refs::execute(client, request)
        }
        Command::DagSettle { request, .. } => dag_nodes::execute_dag_settle(client, request),
        Command::DagRun { request, .. } => dag_run::execute(client, *request),
        Command::DiffRead { scope, diff_id, .. } => {
            diff_read::execute_diff_read(client, scope, diff_id)
        }
        Command::WriterLeaseAcquire { request, .. } => lease::execute_acquire(client, *request),
        Command::WriterLeaseRenew { request, .. } => lease::execute_renew(client, *request),
        Command::WriterLeaseRelease { request, .. } => lease::execute_release(client, *request),
        Command::WriterLeaseGet { request, .. } => lease::execute_get(client, *request),
        Command::WriterLeaseList { request, .. } => lease::execute_list(client, *request),
        Command::GoalMutation { request, .. } => goals::execute_mutation(client, *request),
        Command::GoalMutationReadback { request, .. } => goals::execute_readback(client, *request),
        Command::GoalReview {
            scope,
            activity_id,
            goal_id,
            ..
        } => goals::execute_review(client, scope, activity_id, goal_id),
        Command::DagPlanCommit { request, .. } => dag_plan::execute_commit(client, *request),
        Command::DagPlanReadback { request, .. } => dag_plan::execute_readback(client, &request),
        Command::LocationRegister { request, .. } => {
            registry::execute_location_register(client, *request)
        }
        Command::LocationState { request, .. } => {
            registry::execute_location_state(client, *request)
        }
        Command::WorkspaceDoctor { scope, .. } => registry::execute_workspace_doctor(client, scope),
        Command::DiffInventory {
            scope, activity_id, ..
        } => diff_inventory::execute(client, scope, activity_id),
        Command::DiffList {
            scope, activity_id, ..
        } => observability::execute_diff_list(client, scope, activity_id),
        Command::DiffDoctor { scope, diff_id, .. } => {
            observability::execute_diff_doctor(client, scope, diff_id)
        }
        Command::WriterLeaseRecoveryRelease { request, .. } => {
            lease::execute_recovery_release(client, *request)
        }
        Command::ActivitySuccessorCreate {
            scope,
            command,
            principal,
            ..
        } => agents::execute_activity_successor_create(
            client,
            forge_control::ActivitySuccessorCreateRequest {
                scope,
                command: *command,
                principal,
            },
        ),
        Command::ActivitySuccessorGet {
            scope,
            predecessor_activity_id,
            ..
        } => agents::execute_activity_successor_get(client, scope, predecessor_activity_id),
        Command::ActivityCoordinatorGet {
            scope, activity_id, ..
        } => agents::execute_activity_coordinator_get(client, scope, activity_id),
        Command::ActivityCoordinatorActorGet {
            scope,
            activity_id,
            principal,
            ..
        } => agents::execute_activity_coordinator_actor_get(client, scope, activity_id, principal),
        Command::ActivityCoordinatorClaim { request, .. } => {
            agents::execute_activity_coordinator_claim(client, *request)
        }
        Command::AgentList {
            scope, activity_id, ..
        } => agents::execute_agent_list(client, scope, activity_id),
        Command::AgentGetContext {
            scope,
            activity_id,
            agent_id,
            ..
        } => agents::execute_agent_get_context(client, scope, activity_id, agent_id),
        Command::AgentCoordinationGet {
            scope, activity_id, ..
        } => agents::execute_agent_coordination_get(client, scope, activity_id),
        Command::AgentInboxList { request, .. } => {
            agents::execute_agent_inbox_list(client, *request)
        }
        Command::AgentSetFocus { request, .. } => agents::execute_agent_set_focus(client, *request),
        Command::AgentPublishWork { request, .. } => {
            agents::execute_agent_publish_work(client, *request)
        }
        Command::AgentAssignmentMutate { request, .. } => {
            assignments::execute_agent_assignment_mutate(client, destination_id, *request)
        }
        Command::AgentAssignmentGet { request, .. } => {
            assignments::execute_agent_assignment_get(client, *request)
        }
        Command::AgentAssignmentList { request, .. } => {
            assignments::execute_agent_assignment_list(client, *request)
        }
    }
}

fn execute_goal_read(
    client: &ForgeControlClient,
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
    goal_id: GoalId,
) -> Result<serde_json::Value, ForgeError> {
    let goal = client
        .goal_get(scope, activity_id, goal_id)
        .map_err(|error| forge_error_of_client(&error))?;
    Ok(match goal {
        Some(goal) => plan::goal_json(&goal),
        None => json!({ "found": false }),
    })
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

fn decode_digest_hex(value: &str) -> Result<forge_domain::ExecutionRequestDigest, ForgeError> {
    let bytes = decode_hex(value)?;
    let Ok(digest) =
        <[u8; forge_domain::ExecutionRequestDigest::BYTE_LEN]>::try_from(bytes.as_slice())
    else {
        return Err(ForgeError::invalid_input(
            "request digest must be 64 hex characters",
        ));
    };
    Ok(forge_domain::ExecutionRequestDigest::from_bytes(digest))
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
