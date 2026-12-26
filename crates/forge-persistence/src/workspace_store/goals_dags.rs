use super::{
    ActivityCoordinatorActor, ActivityId, DagHeadRevision, DagRevision, DagRevisionNumber,
    ExecutionId, GoalCompletionReceipt, GoalEvidenceRecord, GoalId, GoalListLimit, GoalReview,
    GoalRevision, GoalStoreError, RegisteredDagNode, RegisteredGoal, TimestampMillis,
    TransactionBehavior, Uuid, WorkspaceId, WorkspaceRevision, WorkspaceStore, WorkspaceStoreError,
    decode_activity, decode_workspace, query_activity_row, query_workspace_row,
    validate_activity_workspace, validate_goal_actor, workspace_agent_assignments,
    workspace_coordinators, workspace_dags, workspace_goals,
};

impl WorkspaceStore {
    /// Insert one optional durable Goal contract. Goal creation does not start
    /// background work or grant effect authority.
    pub fn insert_goal(
        &mut self,
        actor: ActivityCoordinatorActor,
        goal: &RegisteredGoal,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredGoal, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        validate_goal_actor(actor, goal)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _binding = workspace_coordinators::authorize_live_in_transaction(
            &transaction,
            actor,
            admitted_at,
        )?;
        let result = workspace_goals::insert_goal_in_transaction(&transaction, goal)?;
        transaction.commit()?;
        self.confirm_planning_commit()?;
        Ok(result)
    }

    pub fn get_goal(&self, id: GoalId) -> Result<Option<RegisteredGoal>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_goals::get_goal(&self.connection, id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn list_goals(
        &self,
        workspace_id: WorkspaceId,
        activity_id: forge_domain::ActivityId,
        limit: GoalListLimit,
    ) -> Result<Vec<RegisteredGoal>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        if workspace.id() != workspace_id {
            return Err(GoalStoreError::WorkspaceMismatch.into());
        }
        let result =
            workspace_goals::list_goals(&self.connection, workspace_id, activity_id, limit)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Persist a pure-domain Goal lifecycle projection using exact revision
    /// compare-and-set. Completed Goals use [`Self::complete_goal`] instead.
    pub fn update_goal(
        &mut self,
        actor: ActivityCoordinatorActor,
        goal: &RegisteredGoal,
        expected_revision: GoalRevision,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredGoal, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        validate_goal_actor(actor, goal)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _binding = workspace_coordinators::authorize_live_in_transaction(
            &transaction,
            actor,
            admitted_at,
        )?;
        let result =
            workspace_goals::update_goal_in_transaction(&transaction, goal, expected_revision)?;
        transaction.commit()?;
        self.confirm_planning_commit()?;
        Ok(result)
    }

    /// Persist one user-owned Goal contract revision using exact revision CAS.
    /// Lifecycle state is preserved; terminal Goals are immutable.
    pub fn revise_goal_contract(
        &mut self,
        actor: ActivityCoordinatorActor,
        goal: &RegisteredGoal,
        expected_revision: GoalRevision,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredGoal, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        validate_goal_actor(actor, goal)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _binding = workspace_coordinators::authorize_live_in_transaction(
            &transaction,
            actor,
            admitted_at,
        )?;
        let result = workspace_goals::revise_goal_contract_in_transaction(
            &transaction,
            goal,
            expected_revision,
        )?;
        transaction.commit()?;
        self.confirm_planning_commit()?;
        Ok(result)
    }

    pub fn list_goal_evidence(
        &self,
        goal_id: GoalId,
        limit: usize,
    ) -> Result<Vec<GoalEvidenceRecord>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_goals::list_evidence(&self.connection, goal_id, limit)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn review_goal(&self, goal_id: GoalId) -> Result<GoalReview, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_goals::review_goal(&self.connection, goal_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn complete_goal(
        &mut self,
        actor: ActivityCoordinatorActor,
        goal: &RegisteredGoal,
        expected_revision: GoalRevision,
        review: &GoalReview,
        receipt: &GoalCompletionReceipt,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredGoal, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        validate_goal_actor(actor, goal)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _binding = workspace_coordinators::authorize_live_in_transaction(
            &transaction,
            actor,
            admitted_at,
        )?;
        let result = workspace_goals::complete_goal_in_transaction(
            &transaction,
            goal,
            expected_revision,
            review,
            receipt,
        )?;
        transaction.commit()?;
        self.confirm_planning_commit()?;
        Ok(result)
    }

    pub fn insert_dag_revision(
        &mut self,
        revision: &DagRevision,
        nodes: &[RegisteredDagNode],
        lineage: &[forge_domain::DagNodeLineage],
        expected_head_revision: Option<DagHeadRevision>,
    ) -> Result<crate::StoredDagRevision, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::insert_revision(
            &mut self.connection,
            revision,
            nodes,
            lineage,
            expected_head_revision,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn get_current_dag(
        &self,
        goal_id: GoalId,
    ) -> Result<Option<crate::StoredDagRevision>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::get_current(&self.connection, goal_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn get_dag_revision(
        &self,
        goal_id: GoalId,
        number: DagRevisionNumber,
    ) -> Result<Option<crate::StoredDagRevision>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::get_revision(&self.connection, goal_id, number)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read exact Goal/DAG/node assignment context and the current head from
    /// one `SQLite` snapshot. A historical requested revision remains readable;
    /// callers can compare `scope().dag_revision()` with `head().dag_revision()`
    /// before sending work to the participant.
    pub fn dag_node_assignment_snapshot(
        &self,
        scope: crate::DagNodeEvidenceScope,
    ) -> Result<Option<crate::DagNodeAssignmentSnapshot>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self.connection.unchecked_transaction()?;
        let result: Result<Option<crate::DagNodeAssignmentSnapshot>, WorkspaceStoreError> =
            (|| {
                let workspace = query_workspace_row(&transaction)?
                    .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
                    .and_then(decode_workspace)?;
                let Some(goal) = workspace_goals::get_goal(&transaction, scope.goal_id())? else {
                    return Ok(None);
                };
                if goal.workspace_id() != workspace.id() {
                    return Err(GoalStoreError::WorkspaceMismatch.into());
                }
                let activity_raw = query_activity_row(&transaction, goal.activity_id())?
                    .ok_or(WorkspaceStoreError::ActivityNotFound(goal.activity_id()))?;
                let activity = decode_activity(&activity_raw)?;
                validate_activity_workspace(&activity, workspace.id())?;
                let Some(dag) = workspace_dags::get_revision_in_transaction(
                    &transaction,
                    scope.goal_id(),
                    scope.dag_revision(),
                )?
                else {
                    return Ok(None);
                };
                let Some(node) = dag.nodes().iter().find(|node| node.id() == scope.node_id())
                else {
                    return Ok(None);
                };
                let assignment = workspace_agent_assignments::active_for_node(
                    &transaction,
                    workspace.id(),
                    scope,
                    goal.timestamps().created_at(),
                )?;
                Ok(Some(
                    crate::DagNodeAssignmentSnapshot::from_persisted_parts(
                        goal.workspace_id(),
                        goal.activity_id(),
                        goal.revision(),
                        goal.timestamps().created_at(),
                        dag.revision().base_goal_revision(),
                        crate::DagNodeEvidenceScope::new(
                            goal.id(),
                            dag.revision().number(),
                            node.id(),
                        ),
                        dag.head(),
                        node.revision(),
                        assignment,
                    ),
                ))
            })();
        let result = result?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one bounded page of immutable evidence attributed to an exact
    pub fn start_dag_node(
        &mut self,
        request: workspace_dags::DagNodeTransition,
    ) -> Result<RegisteredDagNode, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::start_node(&mut self.connection, request)?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Start one current DAG node through the exact session/principal Agent
    /// admission boundary. The underlying deterministic transition remains
    /// available through [`Self::start_dag_node`] for trusted internal paths.
    pub fn start_dag_node_authorized(
        &mut self,
        request: workspace_dags::DagNodeTransition,
        session_id: forge_domain::AgentSessionId,
        principal: forge_domain::AuthenticatedPrincipal,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredDagNode, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::start_node_authorized(
            &mut self.connection,
            request,
            session_id,
            principal,
            admitted_at,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn complete_dag_node(
        &mut self,
        request: workspace_dags::DagNodeTransition,
    ) -> Result<RegisteredDagNode, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::complete_node(&mut self.connection, request)?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Complete one current DAG node through the exact session/principal Agent
    /// admission boundary. The underlying deterministic transition remains
    /// available through [`Self::complete_dag_node`] for trusted internal
    /// paths.
    pub fn complete_dag_node_authorized(
        &mut self,
        request: workspace_dags::DagNodeTransition,
        session_id: forge_domain::AgentSessionId,
        principal: forge_domain::AuthenticatedPrincipal,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredDagNode, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::complete_node_authorized(
            &mut self.connection,
            request,
            session_id,
            principal,
            admitted_at,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn begin_dag_node_completion_authorized(
        &mut self,
        request: workspace_dags::DagNodeTransition,
        session_id: forge_domain::AgentSessionId,
        principal: forge_domain::AuthenticatedPrincipal,
        admitted_at: TimestampMillis,
        write: &crate::DagNodeCompletionReceiptWrite,
    ) -> Result<crate::DagNodeCompletionReceipt, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::begin_node_completion_authorized(
            &mut self.connection,
            request,
            session_id,
            principal,
            admitted_at,
            write,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn complete_dag_node_authorized_with_receipt(
        &mut self,
        request: workspace_dags::DagNodeTransition,
        session_id: forge_domain::AgentSessionId,
        principal: forge_domain::AuthenticatedPrincipal,
        admitted_at: TimestampMillis,
        write: &crate::DagNodeCompletionReceiptWrite,
        handoff: &crate::DagNodeCompletionHandoff,
    ) -> Result<RegisteredDagNode, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::complete_node_authorized_with_receipt(
            &mut self.connection,
            request,
            session_id,
            principal,
            admitted_at,
            write,
            handoff,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn dag_node_completion_receipt(
        &self,
        request_id: Uuid,
    ) -> Result<Option<crate::DagNodeCompletionReceipt>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::node_completion_receipt(&self.connection, request_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn seal_dag_node_candidate_authorized(
        &mut self,
        request: workspace_dags::DagNodeTransition,
        session_id: forge_domain::AgentSessionId,
        principal: forge_domain::AuthenticatedPrincipal,
        admitted_at: TimestampMillis,
        write: &crate::DagNodeCandidateWrite,
    ) -> Result<crate::DagNodeCandidateRecord, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::seal_node_candidate_authorized(
            &mut self.connection,
            request,
            session_id,
            principal,
            admitted_at,
            write,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_verified_dag_node_authorized_with_receipt(
        &mut self,
        request: workspace_dags::DagNodeTransition,
        session_id: forge_domain::AgentSessionId,
        principal: forge_domain::AuthenticatedPrincipal,
        admitted_at: TimestampMillis,
        write: &crate::DagNodeCompletionReceiptWrite,
        handoff: &crate::DagNodeCompletionHandoff,
        candidate_request_id: Uuid,
        gate_execution_id: ExecutionId,
    ) -> Result<RegisteredDagNode, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::complete_verified_node_authorized_with_receipt(
            &mut self.connection,
            request,
            session_id,
            principal,
            admitted_at,
            write,
            handoff,
            candidate_request_id,
            gate_execution_id,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn bind_dag_node_candidate_verification(
        &mut self,
        binding: &crate::DagNodeCandidateVerificationBinding,
    ) -> Result<crate::DagNodeCandidateVerificationBinding, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result =
            workspace_dags::bind_node_candidate_verification(&mut self.connection, binding)?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn mark_dag_node_candidate_rejected(
        &mut self,
        candidate_request_id: Uuid,
        reason: &str,
        gate_execution_id: Option<ExecutionId>,
    ) -> Result<crate::DagNodeCandidateRecord, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::mark_node_candidate_rejected(
            &mut self.connection,
            candidate_request_id,
            reason,
            gate_execution_id,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn dag_node_candidate_by_request_id(
        &self,
        candidate_request_id: Uuid,
    ) -> Result<Option<crate::DagNodeCandidateRecord>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = crate::workspace_dag_node_candidates::get_by_request_id(
            &self.connection,
            candidate_request_id,
        )
        .map_err(crate::DagStoreError::from)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn dag_node_candidate_by_completion_request_id(
        &self,
        completion_request_id: Uuid,
    ) -> Result<Option<crate::DagNodeCandidateRecord>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = crate::workspace_dag_node_candidates::get_by_completion_request_id(
            &self.connection,
            completion_request_id,
        )
        .map_err(crate::DagStoreError::from)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn latest_dag_node_candidate(
        &self,
        workspace_id: WorkspaceId,
        workspace_revision: WorkspaceRevision,
        activity_id: ActivityId,
        goal_id: GoalId,
        goal_created_at: TimestampMillis,
        goal_revision: GoalRevision,
        dag_revision: DagRevisionNumber,
        node_id: forge_domain::DagNodeId,
        node_created_at: TimestampMillis,
        expected_node_revision: forge_domain::DagNodeRevision,
    ) -> Result<Option<crate::DagNodeCandidateRecord>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = crate::workspace_dag_node_candidates::get_latest_for_node(
            &self.connection,
            workspace_id,
            workspace_revision,
            activity_id,
            goal_id,
            goal_created_at,
            goal_revision,
            dag_revision,
            node_id,
            node_created_at,
            expected_node_revision,
        )
        .map_err(crate::DagStoreError::from)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn dag_node_candidate_verification_binding(
        &self,
        execution_id: ExecutionId,
    ) -> Result<Option<crate::DagNodeCandidateVerificationBinding>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = crate::workspace_dag_node_candidates::get_verification_binding(
            &self.connection,
            execution_id,
        )
        .map_err(crate::DagStoreError::from)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn latest_dag_node_candidate_verification_binding(
        &self,
        candidate_request_id: Uuid,
    ) -> Result<Option<crate::DagNodeCandidateVerificationBinding>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result =
            crate::workspace_dag_node_candidates::get_latest_verification_binding_for_candidate(
                &self.connection,
                candidate_request_id,
            )
            .map_err(crate::DagStoreError::from)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn has_verified_dag_node(
        &self,
        goal_id: GoalId,
        goal_created_at: TimestampMillis,
        dag_revision: DagRevisionNumber,
        node_id: forge_domain::DagNodeId,
        node_created_at: TimestampMillis,
    ) -> Result<bool, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = crate::workspace_dag_node_candidates::has_verified_for_node(
            &self.connection,
            goal_id,
            goal_created_at,
            dag_revision,
            node_id,
            node_created_at,
        )
        .map_err(crate::DagStoreError::from)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn update_dag_node(
        &mut self,
        requested: &RegisteredDagNode,
        expected_revision: forge_domain::DagNodeRevision,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredDagNode, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_dags::update_node_authorized(
            &mut self.connection,
            requested,
            expected_revision,
            admitted_at,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }
}
