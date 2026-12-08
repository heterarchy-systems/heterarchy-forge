//! Pure DAG/assignment snapshot and offer-seal DTOs.

use forge_domain::{
    ActivityCoordinatorActor, ActivityCoordinatorRevision, ActivityId, AgentAssignmentId,
    AgentAssignmentSummary, AgentInstanceId, AgentSessionId, DagHeadRevision, DagNodeId,
    DagNodeRevision, DagRevisionNumber, GoalId, GoalRevision, RegisteredAgentAssignment,
    TimestampMillis, WorkspaceId,
};

/// Current Goal DAG head observed in a Workspace snapshot.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagHead {
    goal_id: GoalId,
    dag_revision: DagRevisionNumber,
    revision: DagHeadRevision,
    updated_at: TimestampMillis,
}

impl DagHead {
    #[doc(hidden)]
    pub const fn from_persisted_parts(
        goal_id: GoalId,
        dag_revision: DagRevisionNumber,
        revision: DagHeadRevision,
        updated_at: TimestampMillis,
    ) -> Self {
        Self {
            goal_id,
            dag_revision,
            revision,
            updated_at,
        }
    }

    pub const fn goal_id(self) -> GoalId {
        self.goal_id
    }

    pub const fn dag_revision(self) -> DagRevisionNumber {
        self.dag_revision
    }

    pub const fn revision(self) -> DagHeadRevision {
        self.revision
    }

    pub const fn updated_at(self) -> TimestampMillis {
        self.updated_at
    }
}

/// The immutable Goal/DAG revision/Node identity used by a node-evidence read.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DagNodeEvidenceScope {
    goal_id: GoalId,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
}

impl DagNodeEvidenceScope {
    pub const fn new(goal_id: GoalId, dag_revision: DagRevisionNumber, node_id: DagNodeId) -> Self {
        Self {
            goal_id,
            dag_revision,
            node_id,
        }
    }

    pub const fn goal_id(self) -> GoalId {
        self.goal_id
    }

    pub const fn dag_revision(self) -> DagRevisionNumber {
        self.dag_revision
    }

    pub const fn node_id(self) -> DagNodeId {
        self.node_id
    }
}

/// Exact Goal/DAG/node read context plus the current head and active assignment
/// observed in one Workspace read snapshot.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagNodeAssignmentSnapshot {
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_revision: GoalRevision,
    goal_created_at: TimestampMillis,
    dag_base_goal_revision: GoalRevision,
    scope: DagNodeEvidenceScope,
    head: DagHead,
    node_revision: DagNodeRevision,
    assignment: Option<AgentAssignmentSummary>,
}

impl DagNodeAssignmentSnapshot {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_persisted_parts(
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        goal_revision: GoalRevision,
        goal_created_at: TimestampMillis,
        dag_base_goal_revision: GoalRevision,
        scope: DagNodeEvidenceScope,
        head: DagHead,
        node_revision: DagNodeRevision,
        assignment: Option<AgentAssignmentSummary>,
    ) -> Self {
        Self {
            workspace_id,
            activity_id,
            goal_revision,
            goal_created_at,
            dag_base_goal_revision,
            scope,
            head,
            node_revision,
            assignment,
        }
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }

    pub const fn goal_revision(self) -> GoalRevision {
        self.goal_revision
    }

    pub const fn goal_created_at(self) -> TimestampMillis {
        self.goal_created_at
    }

    pub const fn dag_base_goal_revision(self) -> GoalRevision {
        self.dag_base_goal_revision
    }

    pub const fn scope(self) -> DagNodeEvidenceScope {
        self.scope
    }

    /// Current Goal DAG head observed alongside the requested historical node.
    pub const fn head(self) -> DagHead {
        self.head
    }

    pub const fn node_revision(self) -> DagNodeRevision {
        self.node_revision
    }

    pub const fn assignment(self) -> Option<AgentAssignmentSummary> {
        self.assignment
    }
}

/// Provenance of the first successful seal insert.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentAssignmentOfferSealAuthority {
    /// The seal was installed through the trusted native `LocalOperator` path.
    LocalOperator,
    /// The seal was installed by the exact current Activity Coordinator.
    Coordinator {
        agent_id: AgentInstanceId,
        session_id: AgentSessionId,
        expected_coordinator_revision: ActivityCoordinatorRevision,
    },
}

impl AgentAssignmentOfferSealAuthority {
    #[doc(hidden)]
    pub fn from_actor(actor: Option<ActivityCoordinatorActor>) -> Self {
        actor.map_or(Self::LocalOperator, |actor| Self::Coordinator {
            agent_id: actor.agent_id(),
            session_id: actor.session_id(),
            expected_coordinator_revision: actor.expected_revision(),
        })
    }
}

/// Bounded observation returned after sealing one exact Activity's future
/// Assignment admission. `current_assignment` is global to the Workspace and
/// can belong to a different Activity; `None` means absent now while sealed,
/// not that the Assignment was never offered.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAssignmentOfferSealSnapshot {
    workspace_id: WorkspaceId,
    requested_activity_id: ActivityId,
    assignment_id: AgentAssignmentId,
    sealed_at: TimestampMillis,
    authority: AgentAssignmentOfferSealAuthority,
    current_assignment: Option<RegisteredAgentAssignment>,
}

impl AgentAssignmentOfferSealSnapshot {
    #[doc(hidden)]
    pub const fn from_persisted_parts(
        workspace_id: WorkspaceId,
        requested_activity_id: ActivityId,
        assignment_id: AgentAssignmentId,
        sealed_at: TimestampMillis,
        authority: AgentAssignmentOfferSealAuthority,
        current_assignment: Option<RegisteredAgentAssignment>,
    ) -> Self {
        Self {
            workspace_id,
            requested_activity_id,
            assignment_id,
            sealed_at,
            authority,
            current_assignment,
        }
    }

    /// Workspace that owns the permanent seal.
    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    /// Activity whose future fresh offers are sealed.
    pub const fn requested_activity_id(&self) -> ActivityId {
        self.requested_activity_id
    }

    /// Globally unique Assignment ID checked by the seal.
    pub const fn assignment_id(&self) -> AgentAssignmentId {
        self.assignment_id
    }

    /// Timestamp of the first successful seal insert.
    pub const fn sealed_at(&self) -> TimestampMillis {
        self.sealed_at
    }

    /// Original validated authority metadata; retries never replace it.
    pub const fn seal_authority(&self) -> AgentAssignmentOfferSealAuthority {
        self.authority
    }

    pub fn current_assignment(&self) -> Option<&RegisteredAgentAssignment> {
        self.current_assignment.as_ref()
    }

    /// `None` means no current global row exists while this Activity is sealed.
    /// It is not historical evidence that no offer or completion ever occurred.
    pub const fn absent_now_sealed(&self) -> bool {
        self.current_assignment.is_none()
    }
}
