//! Read-only locators for completion receipts belonging to the current DAG nodes.

use forge_domain::{ActivityId, DagRevisionNumber, GoalId, GoalRevision, TimestampMillis};

use crate::ResolvedWorkspaceScope;

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCompletionReceiptRefsListCurrentRequest {
    pub scope: ResolvedWorkspaceScope,
    pub activity_id: ActivityId,
    pub goal_id: GoalId,
    pub expected_goal_created_at: TimestampMillis,
    pub expected_goal_revision: GoalRevision,
    pub expected_dag_revision: DagRevisionNumber,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCompletionReceiptRefsListCurrentSnapshot {
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
    goal_id: GoalId,
    expected_goal_created_at: TimestampMillis,
    expected_goal_revision: GoalRevision,
    expected_dag_revision: DagRevisionNumber,
    node_refs: Vec<forge_persistence::DagNodeCompletionReceiptRef>,
}

impl DagNodeCompletionReceiptRefsListCurrentSnapshot {
    pub(crate) fn from_current_read(
        request: &DagNodeCompletionReceiptRefsListCurrentRequest,
        node_refs: Vec<forge_persistence::DagNodeCompletionReceiptRef>,
    ) -> Self {
        Self {
            scope: request.scope.clone(),
            activity_id: request.activity_id,
            goal_id: request.goal_id,
            expected_goal_created_at: request.expected_goal_created_at,
            expected_goal_revision: request.expected_goal_revision,
            expected_dag_revision: request.expected_dag_revision,
            node_refs,
        }
    }

    pub fn scope(&self) -> &ResolvedWorkspaceScope {
        &self.scope
    }

    pub const fn activity_id(&self) -> ActivityId {
        self.activity_id
    }

    pub const fn goal_id(&self) -> GoalId {
        self.goal_id
    }

    pub const fn expected_goal_created_at(&self) -> TimestampMillis {
        self.expected_goal_created_at
    }

    pub const fn expected_goal_revision(&self) -> GoalRevision {
        self.expected_goal_revision
    }

    pub const fn expected_dag_revision(&self) -> DagRevisionNumber {
        self.expected_dag_revision
    }

    pub fn node_refs(&self) -> &[forge_persistence::DagNodeCompletionReceiptRef] {
        &self.node_refs
    }
}

impl crate::ForgeControl {
    /// List completion receipt references for the exact current DAG node
    /// generations without mutating Workspace state or inferring request IDs.
    ///
    /// # Errors
    /// Refuses stale Workspace, Activity, Goal lifetime/revision, or DAG-head
    /// selectors and propagates corrupt or unavailable persisted state.
    pub fn dag_node_completion_receipt_refs_list_current(
        &self,
        request: &DagNodeCompletionReceiptRefsListCurrentRequest,
    ) -> Result<DagNodeCompletionReceiptRefsListCurrentSnapshot, crate::ControlError> {
        if request.activity_id.into_uuid().is_nil() || request.goal_id.into_uuid().is_nil() {
            return Err(crate::ControlError::new(
                crate::ControlErrorCode::InvalidInput,
            ));
        }
        let (fresh_scope, _, store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let readback = store
            .dag_node_completion_receipt_refs_list_current(
                forge_persistence::CurrentDagNodeReceiptRefScope {
                    workspace_id: request.scope.workspace_id(),
                    workspace_revision: request.scope.workspace_revision(),
                    activity_id: request.activity_id,
                    goal_id: request.goal_id,
                    expected_goal_created_at: request.expected_goal_created_at,
                    expected_goal_revision: request.expected_goal_revision,
                    expected_dag_revision: request.expected_dag_revision,
                },
            )
            .map_err(crate::dag::map_dag_store_error)?;
        if !self.committed_scope_matches_with_store(&fresh_scope, &store) {
            return Err(crate::ControlError::new(
                crate::ControlErrorCode::WorkspaceRootConflict,
            ));
        }
        Ok(
            DagNodeCompletionReceiptRefsListCurrentSnapshot::from_current_read(
                request,
                readback.nodes().to_vec(),
            ),
        )
    }
}
