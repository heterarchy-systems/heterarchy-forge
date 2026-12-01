use forge_domain::{
    ActivityId, AgentListLimit, AgentSessionId, AuthenticatedPrincipal, DagNodeId,
    DagNodeLifecycle, DagNodeRevision, DagRevisionNumber, ExecutionCompletionStatus, ExecutionId,
    ExecutionObservationSelection, ExecutionOutputCursor, ExecutionState, GoalAttribution, GoalId,
    GoalNodeAttribution, GoalRevision, GoalStatusKind, MAX_EXECUTION_OUTPUT_READ_BYTES,
    MAX_EXECUTION_OUTPUT_READ_EVENTS, ProjectCommandClass, RegisteredDagNode, TimestampMillis,
    VerificationOutputIntegrity, VerificationRunDisposition, VerificationRunState,
};
use forge_persistence::{
    CoordinatorStoreError, DagNodeAssignmentSnapshot, DagNodeCandidateAcceptanceState,
    DagNodeCandidateRecord, DagNodeCandidateWrite, DagNodeEvidenceScope, DagNodeTransition,
    DagStoreError, DagTransitionScope, StoredDagRevision, WorkspaceStore, WorkspaceStoreError,
};
use forge_workspace::{
    DagSettlementReceipt, ExistingWorkspaceStateLayout, NodeWorkspaceError,
    NodeWorkspaceManifestDelta, NodeWorkspaceReceipt, NodeWorkspaceWriteScopeCheck,
    complete_and_handoff_node_workspace_in, handoff_verified_node_downstreams_in,
    inspect_dag_settlement, inspect_node_workspace, inspect_node_workspace_candidate_delta,
    inspect_node_workspace_manifest_delta, promote_verified_candidate_manifest_in,
    provision_node_workspace_in, seal_node_workspace_candidate_in, settle_dag_revision_workspace,
    validate_node_workspace_candidate_write_scope,
};

use crate::dag_node_candidate::{DagNodeAcceptanceSnapshot, DagNodeSealCandidateRequest};
use crate::error::{ControlError, ControlErrorCode};
use crate::service::{ForgeControl, ResolvedWorkspaceScope};

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeStartRequest {
    pub scope: ResolvedWorkspaceScope,
    pub activity_id: ActivityId,
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
    pub goal_id: GoalId,
    pub expected_goal_revision: GoalRevision,
    pub expected_dag_revision: DagRevisionNumber,
    pub node_id: DagNodeId,
    pub expected_revision: DagNodeRevision,
    pub observed_at: TimestampMillis,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCompleteRequest {
    pub request_id: uuid::Uuid,
    pub scope: ResolvedWorkspaceScope,
    pub activity_id: ActivityId,
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
    pub goal_id: GoalId,
    pub expected_goal_revision: GoalRevision,
    pub expected_dag_revision: DagRevisionNumber,
    pub node_id: DagNodeId,
    pub expected_revision: DagNodeRevision,
    pub execution_id: Option<ExecutionId>,
    pub provider_snapshot_id: Option<uuid::Uuid>,
    pub observed_at: TimestampMillis,
}

impl DagNodeCompleteRequest {
    pub fn request_digest(&self, goal_created_at: TimestampMillis) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"forge.dag.node.complete.v1\0");
        hasher.update(self.request_id.as_bytes());
        hasher.update(self.scope.workspace_id().into_uuid().as_bytes());
        hash_i64(&mut hasher, self.scope.workspace_revision().get());
        hasher.update(self.scope.locator().location_id().into_uuid().as_bytes());
        hash_i64(&mut hasher, self.scope.locator().expected_revision().get());
        let relative_root = self
            .scope
            .locator()
            .relative_root()
            .as_os_str()
            .as_encoded_bytes();
        hash_bytes(&mut hasher, relative_root);
        hasher.update(self.activity_id.into_uuid().as_bytes());
        hasher.update(self.session_id.into_uuid().as_bytes());
        match self.principal {
            AuthenticatedPrincipal::TrustedStdio => {
                hasher.update(&[0]);
            }
            AuthenticatedPrincipal::DirectToken(id) => {
                hasher.update(&[1]);
                hasher.update(id.into_uuid().as_bytes());
            }
            AuthenticatedPrincipal::OAuthGrant(id) => {
                hasher.update(&[2]);
                hasher.update(id.into_uuid().as_bytes());
            }
        }
        hasher.update(self.goal_id.into_uuid().as_bytes());
        hash_i64(&mut hasher, goal_created_at.get());
        hash_i64(&mut hasher, self.expected_goal_revision.get());
        hash_i64(&mut hasher, self.expected_dag_revision.get());
        hasher.update(self.node_id.into_uuid().as_bytes());
        hash_i64(&mut hasher, self.expected_revision.get());
        hash_i64(&mut hasher, self.observed_at.get());
        hash_optional_uuid(&mut hasher, self.execution_id.map(ExecutionId::into_uuid));
        hash_optional_uuid(&mut hasher, self.provider_snapshot_id);
        *hasher.finalize().as_bytes()
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCompletionReceiptGetRequest {
    pub scope: ResolvedWorkspaceScope,
    pub activity_id: ActivityId,
    pub goal_id: GoalId,
    pub expected_goal_created_at: TimestampMillis,
    pub expected_goal_revision: GoalRevision,
    pub dag_revision: DagRevisionNumber,
    pub node_id: DagNodeId,
    pub expected_node_revision: DagNodeRevision,
    pub completion_request_id: uuid::Uuid,
    pub execution_id: Option<ExecutionId>,
    pub provider_snapshot_id: Option<uuid::Uuid>,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeReceiptHeader {
    state: forge_persistence::DagNodeCompletionReceiptState,
    goal_created_at: TimestampMillis,
    request_digest: [u8; 32],
    observed_at: TimestampMillis,
    completed_node_revision: Option<DagNodeRevision>,
    execution_id: Option<ExecutionId>,
    provider_snapshot_id: Option<uuid::Uuid>,
}

impl DagNodeReceiptHeader {
    pub const fn state(&self) -> forge_persistence::DagNodeCompletionReceiptState {
        self.state
    }

    pub const fn goal_created_at(&self) -> TimestampMillis {
        self.goal_created_at
    }

    pub const fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }

    pub const fn observed_at(&self) -> TimestampMillis {
        self.observed_at
    }

    pub const fn completed_node_revision(&self) -> Option<DagNodeRevision> {
        self.completed_node_revision
    }

    pub const fn execution_id(&self) -> Option<ExecutionId> {
        self.execution_id
    }

    pub const fn provider_snapshot_id(&self) -> Option<uuid::Uuid> {
        self.provider_snapshot_id
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCompletionReceiptSnapshot {
    receipt: Option<DagNodeReceiptHeader>,
    goal_lifetime_current: bool,
    node: Option<RegisteredDagNode>,
    handoff: Option<NodeWorkspaceManifestDelta>,
    execution: Option<forge_persistence::ExecutionEvidenceRead>,
    node_acceptance: DagNodeAcceptanceSnapshot,
    goal_settlement: Option<DagSettlementReceipt>,
}

impl DagNodeCompletionReceiptSnapshot {
    pub const fn receipt(&self) -> Option<&DagNodeReceiptHeader> {
        self.receipt.as_ref()
    }

    pub const fn goal_lifetime_current(&self) -> bool {
        self.goal_lifetime_current
    }

    pub const fn node(&self) -> Option<&RegisteredDagNode> {
        self.node.as_ref()
    }

    pub const fn handoff(&self) -> Option<&NodeWorkspaceManifestDelta> {
        self.handoff.as_ref()
    }

    pub const fn execution(&self) -> Option<&forge_persistence::ExecutionEvidenceRead> {
        self.execution.as_ref()
    }

    pub const fn node_acceptance(&self) -> &DagNodeAcceptanceSnapshot {
        &self.node_acceptance
    }

    pub const fn goal_settlement(&self) -> Option<&DagSettlementReceipt> {
        self.goal_settlement.as_ref()
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeUpdateRequest {
    pub scope: ResolvedWorkspaceScope,
    pub node: RegisteredDagNode,
    pub expected_revision: DagNodeRevision,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagSettleRequest {
    pub scope: ResolvedWorkspaceScope,
    pub activity_id: ActivityId,
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
    pub goal_id: GoalId,
    pub expected_goal_revision: GoalRevision,
    pub expected_dag_revision: DagRevisionNumber,
    pub settlement_id: uuid::Uuid,
    pub observed_at: TimestampMillis,
}

impl ForgeControl {
    pub fn dag_get_current(
        &self,
        scope: &ResolvedWorkspaceScope,
        goal_id: GoalId,
    ) -> Result<Option<StoredDagRevision>, ControlError> {
        self.read_dag(scope, |store| store.get_current_dag(goal_id))
    }

    /// Observe one exact node and its active assignment without granting work.
    ///
    /// # Errors
    /// Revalidates the Workspace root and propagates corrupt or unavailable state.
    pub fn dag_node_assignment_snapshot(
        &self,
        scope: &ResolvedWorkspaceScope,
        node_scope: DagNodeEvidenceScope,
    ) -> Result<Option<DagNodeAssignmentSnapshot>, ControlError> {
        self.read_dag(scope, |store| {
            store.dag_node_assignment_snapshot(node_scope)
        })
    }

    pub fn dag_get_revision(
        &self,
        scope: &ResolvedWorkspaceScope,
        goal_id: GoalId,
        number: DagRevisionNumber,
    ) -> Result<Option<StoredDagRevision>, ControlError> {
        self.read_dag(scope, |store| store.get_dag_revision(goal_id, number))
    }

    /// Inspect the isolated working tree receipt and handoff provenance for one
    /// DAG node without mutating Workspace or catalog state.
    ///
    /// # Errors
    /// Revalidates the Workspace root and propagates corrupt manifest or store state.
    pub fn dag_node_workspace(
        &self,
        scope: &ResolvedWorkspaceScope,
        goal_id: GoalId,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
    ) -> Result<Option<NodeWorkspaceReceipt>, ControlError> {
        let (fresh_scope, layout, store) = self.open_dag_workspace_with_layout(scope)?;
        let receipt = inspect_node_workspace(&layout, goal_id, dag_revision, node_id)
            .map_err(map_node_workspace_error)?;
        if !self.committed_scope_matches_with_store(&fresh_scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(receipt)
    }

    /// Read one exact request-bound node-completion or sealed-candidate receipt
    /// and its immutable source evidence.
    #[allow(clippy::too_many_lines)]
    pub fn dag_node_completion_receipt_get(
        &self,
        request: &DagNodeCompletionReceiptGetRequest,
    ) -> Result<DagNodeCompletionReceiptSnapshot, ControlError> {
        if request.completion_request_id.is_nil() {
            return Err(ControlError::new(ControlErrorCode::InvalidInput));
        }
        let (fresh_scope, layout, store) = self.open_dag_workspace_with_layout(&request.scope)?;
        let receipt = store
            .dag_node_completion_receipt(request.completion_request_id)
            .map_err(map_dag_store_error)?;
        let Some(receipt) = receipt else {
            if let Some(candidate) = store
                .dag_node_candidate_by_request_id(request.completion_request_id)
                .map_err(map_dag_store_error)?
            {
                return self.dag_node_candidate_receipt_snapshot(
                    &fresh_scope,
                    &layout,
                    &store,
                    request,
                    &candidate,
                );
            }
            if !self.committed_scope_matches_with_store(&fresh_scope, &store) {
                return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
            }
            return Ok(DagNodeCompletionReceiptSnapshot {
                receipt: None,
                goal_lifetime_current: false,
                node: None,
                handoff: None,
                execution: None,
                node_acceptance: DagNodeAcceptanceSnapshot::Unknown {
                    reason: "no_node_scoped_gate_receipt",
                },
                goal_settlement: None,
            });
        };
        if !receipt_matches_read_request(&receipt, request) {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }

        let current_goal = store
            .get_goal(request.goal_id)
            .map_err(map_dag_store_error)?;
        let goal_lifetime_current = current_goal.as_ref().is_some_and(|goal| {
            goal.workspace_id() == request.scope.workspace_id()
                && goal.activity_id() == request.activity_id
                && goal.timestamps().created_at() == receipt.goal_created_at()
        });
        let stored = if goal_lifetime_current {
            store
                .get_dag_revision(request.goal_id, request.dag_revision)
                .map_err(map_dag_store_error)?
        } else {
            None
        };
        let node = stored
            .as_ref()
            .and_then(|stored| {
                stored
                    .nodes()
                    .iter()
                    .find(|node| node.id() == request.node_id)
            })
            .cloned();
        if let Some(node) = &node {
            let expected_lifecycle = match receipt.state() {
                forge_persistence::DagNodeCompletionReceiptState::Pending => {
                    DagNodeLifecycle::Active
                }
                forge_persistence::DagNodeCompletionReceiptState::Sealed => {
                    DagNodeLifecycle::Completed
                }
            };
            let expected_revision = receipt
                .completed_node_revision()
                .unwrap_or(receipt.expected_node_revision());
            if node.revision() != expected_revision || node.lifecycle() != &expected_lifecycle {
                return Err(ControlError::new(ControlErrorCode::DagConflict));
            }
        }

        let handoff = if goal_lifetime_current
            && receipt.state() == forge_persistence::DagNodeCompletionReceiptState::Sealed
        {
            let delta = inspect_node_workspace_manifest_delta(
                &layout,
                request.goal_id,
                request.dag_revision,
                request.node_id,
            )
            .map_err(map_node_workspace_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
            if !handoff_matches_receipt(&receipt, &delta) {
                return Err(ControlError::new(ControlErrorCode::DagConflict));
            }
            Some(delta)
        } else {
            None
        };

        let execution = if goal_lifetime_current {
            read_terminal_node_execution(&store, request, receipt.execution_id())?
        } else {
            None
        };
        let node_acceptance = evaluate_sealed_receipt_node_acceptance(
            &layout,
            &store,
            request,
            &receipt,
            goal_lifetime_current,
            node.as_ref(),
            handoff.as_ref(),
            execution.as_ref(),
        )?;
        let goal_settlement = if goal_lifetime_current
            && receipt.state() == forge_persistence::DagNodeCompletionReceiptState::Sealed
        {
            inspect_dag_settlement(&layout, request.goal_id, request.dag_revision)
                .map_err(map_node_workspace_error)?
        } else {
            None
        };
        if !self.committed_scope_matches_with_store(&fresh_scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(DagNodeCompletionReceiptSnapshot {
            receipt: Some(DagNodeReceiptHeader {
                state: receipt.state(),
                goal_created_at: receipt.goal_created_at(),
                request_digest: *receipt.request_digest(),
                observed_at: receipt.observed_at(),
                completed_node_revision: receipt.completed_node_revision(),
                execution_id: receipt.execution_id(),
                provider_snapshot_id: receipt.provider_snapshot_id(),
            }),
            goal_lifetime_current,
            node,
            handoff,
            execution,
            node_acceptance,
            goal_settlement,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn dag_node_candidate_receipt_snapshot(
        &self,
        fresh_scope: &ResolvedWorkspaceScope,
        layout: &ExistingWorkspaceStateLayout,
        store: &WorkspaceStore,
        request: &DagNodeCompletionReceiptGetRequest,
        candidate: &DagNodeCandidateRecord,
    ) -> Result<DagNodeCompletionReceiptSnapshot, ControlError> {
        let latest_binding = store
            .latest_dag_node_candidate_verification_binding(candidate.candidate_request_id())
            .map_err(map_dag_store_error)?;
        let effective_execution_id = candidate.gate_execution_id().or_else(|| {
            latest_binding
                .as_ref()
                .map(forge_persistence::DagNodeCandidateVerificationBinding::execution_id)
        });
        if candidate.candidate_request_id() != request.completion_request_id
            || candidate.workspace_id() != request.scope.workspace_id()
            || candidate.workspace_revision() != request.scope.workspace_revision()
            || candidate.activity_id() != request.activity_id
            || candidate.goal_id() != request.goal_id
            || candidate.goal_created_at() != request.expected_goal_created_at
            || candidate.goal_revision() != request.expected_goal_revision
            || candidate.dag_revision() != request.dag_revision
            || candidate.node_id() != request.node_id
            || candidate.expected_node_revision() != request.expected_node_revision
            || candidate.provider_snapshot_id() != request.provider_snapshot_id
            || effective_execution_id != request.execution_id
        {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }

        let current_goal = store
            .get_goal(request.goal_id)
            .map_err(map_dag_store_error)?;
        let goal_lifetime_current = current_goal.as_ref().is_some_and(|goal| {
            goal.workspace_id() == request.scope.workspace_id()
                && goal.activity_id() == request.activity_id
                && goal.timestamps().created_at() == candidate.goal_created_at()
        });
        let stored = if goal_lifetime_current {
            store
                .get_dag_revision(request.goal_id, request.dag_revision)
                .map_err(map_dag_store_error)?
        } else {
            None
        };
        let node = stored
            .as_ref()
            .and_then(|stored| {
                stored
                    .nodes()
                    .iter()
                    .find(|node| node.id() == request.node_id)
            })
            .cloned();

        let (handoff, manifest_ok) = if goal_lifetime_current {
            match inspect_node_workspace_candidate_delta(
                layout,
                request.goal_id,
                request.dag_revision,
                request.node_id,
            ) {
                Ok(Some(delta)) => {
                    let matches = delta.input_commit_oid() == candidate.input_commit_oid()
                        && delta.input_tree_blake3() == candidate.input_tree_blake3()
                        && delta.input_file_count() == candidate.input_file_count()
                        && delta.output_commit_oid() == candidate.candidate_commit_oid()
                        && delta.output_tree_blake3() == candidate.candidate_tree_blake3()
                        && delta.output_file_count() == candidate.candidate_file_count();
                    (matches.then_some(delta), matches)
                }
                Ok(None) | Err(_) => (None, false),
            }
        } else {
            (None, false)
        };

        let execution = if goal_lifetime_current {
            read_optional_terminal_node_execution(store, request, effective_execution_id)?
        } else {
            None
        };

        let declaration = node
            .as_ref()
            .and_then(|value| value.definition().verification());
        let node_acceptance = match (goal_lifetime_current, declaration) {
            (true, Some(declaration)) => {
                if !manifest_ok {
                    DagNodeAcceptanceSnapshot::Rejected {
                        reason: "manifest_mismatch".to_owned(),
                        candidate_commit_oid: candidate.candidate_commit_oid().to_owned(),
                        candidate_tree_blake3: candidate.candidate_tree_blake3().to_owned(),
                        candidate_file_count: candidate.candidate_file_count(),
                        gate_command_id: declaration.command_id().clone(),
                        catalog_fingerprint: declaration.catalog_fingerprint(),
                        execution_id: effective_execution_id,
                        violation_path: None,
                    }
                } else if !candidate.write_scope_confined() {
                    DagNodeAcceptanceSnapshot::Rejected {
                        reason: "write_scope_violation".to_owned(),
                        candidate_commit_oid: candidate.candidate_commit_oid().to_owned(),
                        candidate_tree_blake3: candidate.candidate_tree_blake3().to_owned(),
                        candidate_file_count: candidate.candidate_file_count(),
                        gate_command_id: declaration.command_id().clone(),
                        catalog_fingerprint: declaration.catalog_fingerprint(),
                        execution_id: effective_execution_id,
                        violation_path: candidate.violation_path().map(str::to_owned),
                    }
                } else if candidate.acceptance_state() == DagNodeCandidateAcceptanceState::Rejected
                {
                    DagNodeAcceptanceSnapshot::Rejected {
                        reason: candidate
                            .acceptance_reason()
                            .unwrap_or("gate_verification_failed")
                            .to_owned(),
                        candidate_commit_oid: candidate.candidate_commit_oid().to_owned(),
                        candidate_tree_blake3: candidate.candidate_tree_blake3().to_owned(),
                        candidate_file_count: candidate.candidate_file_count(),
                        gate_command_id: declaration.command_id().clone(),
                        catalog_fingerprint: declaration.catalog_fingerprint(),
                        execution_id: effective_execution_id,
                        violation_path: candidate.violation_path().map(str::to_owned),
                    }
                } else if execution
                    .as_ref()
                    .is_some_and(|read| execution_record_failed(read.record()))
                {
                    DagNodeAcceptanceSnapshot::Rejected {
                        reason: "gate_verification_failed".to_owned(),
                        candidate_commit_oid: candidate.candidate_commit_oid().to_owned(),
                        candidate_tree_blake3: candidate.candidate_tree_blake3().to_owned(),
                        candidate_file_count: candidate.candidate_file_count(),
                        gate_command_id: declaration.command_id().clone(),
                        catalog_fingerprint: declaration.catalog_fingerprint(),
                        execution_id: effective_execution_id,
                        violation_path: None,
                    }
                } else {
                    DagNodeAcceptanceSnapshot::Pending {
                        reason: "awaiting_verification_gate",
                        candidate_commit_oid: candidate.candidate_commit_oid().to_owned(),
                        candidate_tree_blake3: candidate.candidate_tree_blake3().to_owned(),
                        candidate_file_count: candidate.candidate_file_count(),
                        gate_command_id: declaration.command_id().clone(),
                        catalog_fingerprint: declaration.catalog_fingerprint(),
                    }
                }
            }
            (false, _) => DagNodeAcceptanceSnapshot::Unknown {
                reason: "goal_lifetime_not_current",
            },
            (true, None) => DagNodeAcceptanceSnapshot::Unknown {
                reason: "no_node_scoped_gate_receipt",
            },
        };

        if !self.committed_scope_matches_with_store(fresh_scope, store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(DagNodeCompletionReceiptSnapshot {
            receipt: Some(DagNodeReceiptHeader {
                state: forge_persistence::DagNodeCompletionReceiptState::Pending,
                goal_created_at: candidate.goal_created_at(),
                request_digest: *candidate.request_digest(),
                observed_at: candidate.sealed_at(),
                completed_node_revision: None,
                execution_id: effective_execution_id,
                provider_snapshot_id: candidate.provider_snapshot_id(),
            }),
            goal_lifetime_current,
            node,
            handoff,
            execution,
            node_acceptance,
            goal_settlement: None,
        })
    }

    /// Seal an active declared DAG node's isolated working tree into an
    /// unverified candidate (`Stopped`) without completing the node or handing
    /// off to downstream dependents.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn dag_node_seal_candidate(
        &self,
        request: &DagNodeSealCandidateRequest,
        admitted_at: TimestampMillis,
    ) -> Result<DagNodeCandidateRecord, ControlError> {
        if request.request_id.is_nil() {
            return Err(ControlError::new(ControlErrorCode::InvalidInput));
        }
        let (scope, layout, mut store) = self.open_dag_workspace_with_layout(&request.scope)?;
        let goal = store
            .get_goal(request.goal_id)
            .map_err(map_dag_store_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
        if goal.workspace_id() != scope.workspace_id() {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceIdentityConflict,
            ));
        }
        let goal_created_at = goal.timestamps().created_at();
        let request_digest = request.request_digest(goal_created_at);
        if let Some(existing) = store
            .dag_node_candidate_by_request_id(request.request_id)
            .map_err(map_dag_store_error)?
        {
            if existing.request_digest() != &request_digest
                || existing.workspace_id() != scope.workspace_id()
                || existing.workspace_revision() != request.scope.workspace_revision()
                || existing.activity_id() != request.activity_id
                || existing.goal_id() != request.goal_id
                || existing.goal_revision() != request.expected_goal_revision
                || existing.dag_revision() != request.expected_dag_revision
                || existing.node_id() != request.node_id
                || existing.expected_node_revision() != request.expected_revision
                || existing.provider_snapshot_id() != request.provider_snapshot_id
            {
                return Err(ControlError::new(ControlErrorCode::DagConflict));
            }
            if !self.committed_scope_matches_with_store(&scope, &store) {
                return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
            }
            return Ok(existing);
        }

        let _session = self.agent_session_resolve(crate::AgentSessionResolveRequest {
            session_id: request.session_id,
            principal: request.principal,
        })?;
        let stored = store
            .get_dag_revision(request.goal_id, request.expected_dag_revision)
            .map_err(map_dag_store_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
        let node = stored
            .nodes()
            .iter()
            .find(|node| node.id() == request.node_id)
            .cloned()
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
        if *node.lifecycle() != DagNodeLifecycle::Active
            || node.revision() != request.expected_revision
        {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }
        let declaration = node
            .definition()
            .verification()
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;

        let upstreams = upstream_node_ids(&stored, request.node_id);
        let sealed = seal_node_workspace_candidate_in(
            &layout,
            request.goal_id,
            request.expected_dag_revision,
            request.node_id,
            &upstreams,
            request.observed_at,
        )
        .map_err(map_node_workspace_error)?;
        let scope_check = validate_node_workspace_candidate_write_scope(
            &layout,
            request.goal_id,
            request.expected_dag_revision,
            request.node_id,
            sealed.input_commit_oid(),
            sealed.candidate_commit_oid(),
            sealed.candidate_tree_blake3(),
            sealed.candidate_file_count(),
            declaration.write_paths(),
        )
        .map_err(map_node_workspace_error)?;
        let (write_scope_confined, violation_path) = match scope_check {
            NodeWorkspaceWriteScopeCheck::Confined => (true, None),
            NodeWorkspaceWriteScopeCheck::OutOfScope { violation_path } => {
                (false, Some(violation_path))
            }
        };

        let write = DagNodeCandidateWrite::new(
            request.request_id,
            request_digest,
            scope.workspace_id(),
            request.scope.workspace_revision(),
            request.activity_id,
            request.goal_id,
            goal_created_at,
            request.expected_goal_revision,
            request.expected_dag_revision,
            request.node_id,
            node.created_at(),
            request.expected_revision,
            request.provider_snapshot_id,
            sealed.input_commit_oid().to_owned(),
            sealed.input_tree_blake3().to_owned(),
            sealed.input_file_count(),
            sealed.candidate_commit_oid().to_owned(),
            sealed.candidate_tree_blake3().to_owned(),
            sealed.candidate_file_count(),
            request.observed_at,
            write_scope_confined,
            violation_path,
        )
        .map_err(|error| ControlError::with_source(ControlErrorCode::DagConflict, error))?;
        let transition = DagNodeTransition::new(
            DagTransitionScope::new(
                scope.workspace_id(),
                request.activity_id,
                request.goal_id,
                request.expected_goal_revision,
                request.expected_dag_revision,
            ),
            request.node_id,
            request.expected_revision,
            request.observed_at,
        );
        let record = store
            .seal_dag_node_candidate_authorized(
                transition,
                request.session_id,
                request.principal,
                admitted_at,
                &write,
            )
            .map_err(map_dag_store_error)?;
        self.confirm_dag_write(&scope, &store)?;
        Ok(record)
    }

    pub(crate) fn dag_node_start(
        &self,
        request: &DagNodeStartRequest,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredDagNode, ControlError> {
        let _session = self.agent_session_resolve(crate::AgentSessionResolveRequest {
            session_id: request.session_id,
            principal: request.principal,
        })?;
        let (scope, layout, mut store) = self.open_dag_workspace_with_layout(&request.scope)?;
        let node = store
            .start_dag_node_authorized(
                DagNodeTransition::new(
                    DagTransitionScope::new(
                        scope.workspace_id(),
                        request.activity_id,
                        request.goal_id,
                        request.expected_goal_revision,
                        request.expected_dag_revision,
                    ),
                    request.node_id,
                    request.expected_revision,
                    request.observed_at,
                ),
                request.session_id,
                request.principal,
                admitted_at,
            )
            .map_err(map_dag_store_error)?;
        if let Some(stored) = store
            .get_dag_revision(request.goal_id, request.expected_dag_revision)
            .map_err(map_dag_store_error)?
        {
            let upstreams = upstream_node_ids(&stored, request.node_id);
            let _receipt = provision_node_workspace_in(
                &layout,
                Some(&self.node_worktrees_root),
                Some(scope.workspace_id()),
                request.goal_id,
                request.expected_dag_revision,
                request.node_id,
                &upstreams,
                request.observed_at,
            )
            .map_err(map_node_workspace_error)?;
        }
        self.confirm_dag_write(&scope, &store)?;
        Ok(node)
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn dag_node_complete(
        &self,
        request: &DagNodeCompleteRequest,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredDagNode, ControlError> {
        if request.request_id.is_nil() {
            return Err(ControlError::new(ControlErrorCode::InvalidInput));
        }
        let (scope, layout, mut store) = self.open_dag_workspace_with_layout(&request.scope)?;
        let goal = store
            .get_goal(request.goal_id)
            .map_err(map_dag_store_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
        if goal.workspace_id() != scope.workspace_id() {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceIdentityConflict,
            ));
        }
        let goal_created_at = goal.timestamps().created_at();
        let request_digest = request.request_digest(goal_created_at);
        let existing = store
            .dag_node_completion_receipt(request.request_id)
            .map_err(map_dag_store_error)?;
        if let Some(receipt) = &existing {
            if receipt.request_digest() != &request_digest
                || receipt.workspace_id() != scope.workspace_id()
                || receipt.workspace_revision() != request.scope.workspace_revision()
                || receipt.activity_id() != request.activity_id
                || receipt.goal_id() != request.goal_id
                || receipt.goal_revision() != request.expected_goal_revision
                || receipt.dag_revision() != request.expected_dag_revision
                || receipt.node_id() != request.node_id
                || receipt.expected_node_revision() != request.expected_revision
                || receipt.execution_id() != request.execution_id
                || receipt.provider_snapshot_id() != request.provider_snapshot_id
            {
                return Err(ControlError::new(ControlErrorCode::DagConflict));
            }
            if receipt.state() == forge_persistence::DagNodeCompletionReceiptState::Sealed {
                let node = node_for_completion_receipt(&store, receipt)?;
                if !self.committed_scope_matches_with_store(&scope, &store) {
                    return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
                }
                return Ok(node);
            }
        }

        let _session = self.agent_session_resolve(crate::AgentSessionResolveRequest {
            session_id: request.session_id,
            principal: request.principal,
        })?;
        let stored = store
            .get_dag_revision(request.goal_id, request.expected_dag_revision)
            .map_err(map_dag_store_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
        let target_node = stored
            .nodes()
            .iter()
            .find(|node| node.id() == request.node_id)
            .cloned()
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
        if let Some(declaration) = target_node.definition().verification().cloned() {
            return self.complete_declared_dag_node(
                &scope,
                &layout,
                &mut store,
                request,
                admitted_at,
                goal_created_at,
                request_digest,
                &stored,
                &target_node,
                &declaration,
                existing.as_ref(),
            );
        }

        let workspace_receipt = inspect_node_workspace(
            &layout,
            request.goal_id,
            request.expected_dag_revision,
            request.node_id,
        )
        .map_err(map_node_workspace_error)?
        .ok_or_else(|| {
            map_node_workspace_error(NodeWorkspaceError::WorkspaceNotProvisioned {
                goal_id: request.goal_id,
                dag_revision: request.expected_dag_revision,
                node_id: request.node_id,
            })
        })?;
        if existing.is_none() && workspace_receipt.completed().is_some() {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }
        let input_commit_oid = existing.as_ref().map_or_else(
            || workspace_receipt.input_commit_oid().to_owned(),
            |value| value.input_commit_oid().to_owned(),
        );
        let input_tree_blake3 = existing.as_ref().map_or_else(
            || workspace_receipt.initial_tree_blake3().to_owned(),
            |value| value.input_tree_blake3().to_owned(),
        );
        let input_file_count = existing.as_ref().map_or(
            workspace_receipt.initial_file_count(),
            forge_persistence::DagNodeCompletionReceipt::input_file_count,
        );
        let write = forge_persistence::DagNodeCompletionReceiptWrite::new(
            request.request_id,
            request_digest,
            goal_created_at,
            request.scope.workspace_revision(),
            request.execution_id,
            request.provider_snapshot_id,
            input_commit_oid,
            input_tree_blake3,
            input_file_count,
            request.observed_at,
        )
        .map_err(|error| ControlError::with_source(ControlErrorCode::DagConflict, error))?;

        if let Some(execution_id) = request.execution_id {
            let execution = store
                .get_execution(execution_id)
                .map_err(map_dag_store_error)?
                .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
            let expected_attribution = GoalNodeAttribution::new(
                request.goal_id,
                request.expected_goal_revision,
                request.expected_dag_revision,
                request.node_id,
                request.expected_revision,
            );
            if execution.id() != execution_id
                || execution.workspace_id() != scope.workspace_id()
                || execution.activity_id() != request.activity_id
                || !execution.state().is_terminal()
                || execution.outcome().is_none()
                || execution.provenance().is_none_or(|provenance| {
                    provenance.execution_id() != execution_id
                        || provenance.attribution() != expected_attribution
                })
            {
                return Err(ControlError::new(ControlErrorCode::DagConflict));
            }
        }

        let transition = DagNodeTransition::new(
            DagTransitionScope::new(
                scope.workspace_id(),
                request.activity_id,
                request.goal_id,
                request.expected_goal_revision,
                request.expected_dag_revision,
            ),
            request.node_id,
            request.expected_revision,
            request.observed_at,
        );
        let receipt = store
            .begin_dag_node_completion_authorized(
                transition,
                request.session_id,
                request.principal,
                admitted_at,
                &write,
            )
            .map_err(map_dag_store_error)?;
        if receipt.state() == forge_persistence::DagNodeCompletionReceiptState::Sealed {
            let node = node_for_completion_receipt(&store, &receipt)?;
            if !self.committed_scope_matches_with_store(&scope, &store) {
                return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
            }
            return Ok(node);
        }

        let stored = store
            .get_dag_revision(request.goal_id, request.expected_dag_revision)
            .map_err(map_dag_store_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
        let completed_upstreams = upstream_node_ids(&stored, request.node_id);
        let ready_downstreams = ready_downstream_nodes(&stored, request.node_id);
        let completion = complete_and_handoff_node_workspace_in(
            &layout,
            Some(&self.node_worktrees_root),
            Some(scope.workspace_id()),
            request.goal_id,
            request.expected_dag_revision,
            request.node_id,
            &completed_upstreams,
            &ready_downstreams,
            request.observed_at,
        )
        .map_err(map_node_workspace_error)?;
        let completed_receipt = completion.completed();
        let completed_state = completed_receipt
            .completed()
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
        let handoff = forge_persistence::DagNodeCompletionHandoff::new(
            completed_receipt.input_commit_oid().to_owned(),
            completed_receipt.initial_tree_blake3().to_owned(),
            completed_receipt.initial_file_count(),
            completed_state.output_commit_oid().to_owned(),
            completed_state.final_tree_blake3().to_owned(),
            completed_state.final_file_count(),
            completed_state.completed_at(),
        )
        .map_err(|error| ControlError::with_source(ControlErrorCode::DagConflict, error))?;
        let node = store
            .complete_dag_node_authorized_with_receipt(
                transition,
                request.session_id,
                request.principal,
                admitted_at,
                &write,
                &handoff,
            )
            .map_err(map_dag_store_error)?;
        self.confirm_dag_write(&scope, &store)?;
        Ok(node)
    }

    pub(crate) fn dag_node_update(
        &self,
        request: &DagNodeUpdateRequest,
        admitted_at: TimestampMillis,
    ) -> Result<RegisteredDagNode, ControlError> {
        let (scope, layout, mut store) = self.open_dag_workspace_with_layout(&request.scope)?;
        if let Some(stored) = store
            .get_current_dag(request.node.goal_id())
            .map_err(map_dag_store_error)?
            && stored.revision().number() == request.node.dag_revision()
            && let Some(existing) = stored
                .nodes()
                .iter()
                .find(|existing| existing.id() == request.node.id())
            && *request.node.lifecycle() == DagNodeLifecycle::Completed
            && existing.definition().verification().is_some()
        {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }
        let mut completed_in_fs = false;
        if *request.node.lifecycle() == DagNodeLifecycle::Completed
            && let Some(stored) = store
                .get_current_dag(request.node.goal_id())
                .map_err(map_dag_store_error)?
            && stored.revision().number() == request.node.dag_revision()
            && stored.nodes().iter().any(|existing| {
                existing.id() == request.node.id()
                    && *existing.lifecycle() == DagNodeLifecycle::Active
                    && existing.revision() == request.expected_revision
            })
        {
            let upstreams = upstream_node_ids(&stored, request.node.id());
            let ready_downstreams = ready_downstream_nodes(&stored, request.node.id());
            let _completion = complete_and_handoff_node_workspace_in(
                &layout,
                Some(&self.node_worktrees_root),
                Some(scope.workspace_id()),
                request.node.goal_id(),
                request.node.dag_revision(),
                request.node.id(),
                &upstreams,
                &ready_downstreams,
                request.node.updated_at(),
            )
            .map_err(map_node_workspace_error)?;
            completed_in_fs = true;
        }
        let node = store
            .update_dag_node(&request.node, request.expected_revision, admitted_at)
            .map_err(map_dag_store_error)?;
        if matches!(
            node.lifecycle(),
            DagNodeLifecycle::Active | DagNodeLifecycle::Completed
        ) && let Some(stored) = store
            .get_dag_revision(node.goal_id(), node.dag_revision())
            .map_err(map_dag_store_error)?
        {
            let upstreams = upstream_node_ids(&stored, node.id());
            if *node.lifecycle() == DagNodeLifecycle::Completed {
                if !completed_in_fs {
                    let ready_downstreams = ready_downstream_nodes(&stored, node.id());
                    let _completion = complete_and_handoff_node_workspace_in(
                        &layout,
                        Some(&self.node_worktrees_root),
                        Some(scope.workspace_id()),
                        node.goal_id(),
                        node.dag_revision(),
                        node.id(),
                        &upstreams,
                        &ready_downstreams,
                        node.updated_at(),
                    )
                    .map_err(map_node_workspace_error)?;
                }
            } else {
                let _receipt = provision_node_workspace_in(
                    &layout,
                    Some(&self.node_worktrees_root),
                    Some(scope.workspace_id()),
                    node.goal_id(),
                    node.dag_revision(),
                    node.id(),
                    &upstreams,
                    node.updated_at(),
                )
                .map_err(map_node_workspace_error)?;
            }
        }
        self.confirm_dag_write(&scope, &store)?;
        Ok(node)
    }

    /// Explicitly settle all terminal sink node outputs of a completed DAG
    /// revision back into the canonical `<workspace_root>` via 3-way merge
    /// against the pinned revision baseline and a journaled `ConfinedWorkspace`
    /// CAS write.
    pub fn dag_settle(
        &self,
        request: &DagSettleRequest,
        admitted_at: TimestampMillis,
    ) -> Result<DagSettlementReceipt, ControlError> {
        let _session = self.agent_session_resolve(crate::AgentSessionResolveRequest {
            session_id: request.session_id,
            principal: request.principal,
        })?;
        let (scope, layout, mut store) = self.open_dag_workspace_with_layout(&request.scope)?;
        let attachments = store
            .list_agent_attachments(
                Some(request.activity_id),
                admitted_at,
                AgentListLimit::DEFAULT,
            )
            .map_err(crate::agent::map_agent_store_error)?;
        let coordinator_agent = attachments
            .iter()
            .find(|projection| {
                projection.agent().workspace_id() == scope.workspace_id()
                    && projection.agent().activity_id() == request.activity_id
                    && projection.agent().session_id() == Some(request.session_id)
                    && projection.agent().principal() == request.principal
                    && projection.agent().attachment_state().is_attached()
                    && projection.activity().liveness() == forge_domain::ActivityLiveness::Live
            })
            .ok_or_else(|| ControlError::new(ControlErrorCode::AgentSessionConflict))?;

        let goal = store
            .get_goal(request.goal_id)
            .map_err(crate::goal::map_goal_store_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
        if goal.workspace_id() != scope.workspace_id() {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceIdentityConflict,
            ));
        }
        if goal.activity_id() != request.activity_id
            || goal.revision() != request.expected_goal_revision
            || goal.status().kind() != GoalStatusKind::Active
        {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }

        let stored = store
            .get_current_dag(request.goal_id)
            .map_err(map_dag_store_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
        if stored.revision().number() != request.expected_dag_revision {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }
        if !stored
            .nodes()
            .iter()
            .all(|node| *node.lifecycle() == DagNodeLifecycle::Completed)
        {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }
        let goal_created_at = goal.timestamps().created_at();
        for node in stored.nodes() {
            if node.definition().verification().is_some()
                && !store
                    .has_verified_dag_node(
                        request.goal_id,
                        goal_created_at,
                        request.expected_dag_revision,
                        node.id(),
                        node.created_at(),
                    )
                    .map_err(map_dag_store_error)?
            {
                return Err(ControlError::new(ControlErrorCode::DagConflict));
            }
        }

        let sinks = terminal_sink_node_ids(&stored);
        let settlement_id = request.settlement_id.to_string();
        let receipt = settle_dag_revision_workspace(
            &layout,
            &settlement_id,
            request.goal_id,
            request.expected_dag_revision,
            &sinks,
            request.observed_at,
        )
        .map_err(map_node_workspace_error)?;
        if receipt.state() == forge_workspace::DagSettlementJournalState::Applied {
            let fact = build_dag_settled_effect_fact(
                &receipt,
                scope.workspace_id(),
                request.activity_id,
                request.expected_goal_revision,
                coordinator_agent.agent().id(),
                request.session_id,
            )?;
            store
                .append_dag_settled_effect_fact(&fact)
                .map_err(map_dag_store_error)?;
        }
        self.confirm_dag_write(&scope, &store)?;
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn complete_declared_dag_node(
        &self,
        scope: &ResolvedWorkspaceScope,
        layout: &ExistingWorkspaceStateLayout,
        store: &mut WorkspaceStore,
        request: &DagNodeCompleteRequest,
        admitted_at: TimestampMillis,
        goal_created_at: TimestampMillis,
        request_digest: [u8; 32],
        stored: &StoredDagRevision,
        target_node: &RegisteredDagNode,
        declaration: &forge_domain::DagNodeVerificationDeclaration,
        existing_receipt: Option<&forge_persistence::DagNodeCompletionReceipt>,
    ) -> Result<RegisteredDagNode, ControlError> {
        if *target_node.lifecycle() != DagNodeLifecycle::Active
            || target_node.revision() != request.expected_revision
        {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }

        let Some(candidate) = store
            .latest_dag_node_candidate(
                scope.workspace_id(),
                request.scope.workspace_revision(),
                request.activity_id,
                request.goal_id,
                goal_created_at,
                request.expected_goal_revision,
                request.expected_dag_revision,
                request.node_id,
                target_node.created_at(),
                request.expected_revision,
            )
            .map_err(map_dag_store_error)?
        else {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        };

        if candidate.provider_snapshot_id() != request.provider_snapshot_id {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }

        let Ok(scope_check) = validate_node_workspace_candidate_write_scope(
            layout,
            request.goal_id,
            request.expected_dag_revision,
            request.node_id,
            candidate.input_commit_oid(),
            candidate.candidate_commit_oid(),
            candidate.candidate_tree_blake3(),
            candidate.candidate_file_count(),
            declaration.write_paths(),
        ) else {
            let _ = store.mark_dag_node_candidate_rejected(
                candidate.candidate_request_id(),
                "manifest_mismatch",
                request.execution_id,
            );
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        };
        if !candidate.write_scope_confined()
            || !matches!(scope_check, NodeWorkspaceWriteScopeCheck::Confined)
        {
            let _ = store.mark_dag_node_candidate_rejected(
                candidate.candidate_request_id(),
                "write_scope_violation",
                request.execution_id,
            );
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }

        let Some(execution_id) = request.execution_id else {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        };
        let Some(binding) = store
            .dag_node_candidate_verification_binding(execution_id)
            .map_err(map_dag_store_error)?
        else {
            let _ = store.mark_dag_node_candidate_rejected(
                candidate.candidate_request_id(),
                "gate_input_mismatch",
                Some(execution_id),
            );
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        };
        if binding.candidate_request_id() != candidate.candidate_request_id()
            || binding.candidate_commit_oid() != candidate.candidate_commit_oid()
            || binding.candidate_tree_blake3() != candidate.candidate_tree_blake3()
            || binding.candidate_file_count() != candidate.candidate_file_count()
        {
            let _ = store.mark_dag_node_candidate_rejected(
                candidate.candidate_request_id(),
                "manifest_mismatch",
                Some(execution_id),
            );
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }

        let selection = ExecutionObservationSelection::new(
            request.activity_id,
            Some(GoalAttribution::new(
                request.goal_id,
                request.expected_goal_revision,
            )),
        );
        let Ok(execution_evidence) = store.execution_evidence_read(
            selection,
            execution_id,
            ExecutionOutputCursor::initial(execution_id),
            MAX_EXECUTION_OUTPUT_READ_BYTES,
            MAX_EXECUTION_OUTPUT_READ_EVENTS,
        ) else {
            let _ = store.mark_dag_node_candidate_rejected(
                candidate.candidate_request_id(),
                "gate_verification_failed",
                Some(execution_id),
            );
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        };
        let expected_attribution = GoalNodeAttribution::new(
            request.goal_id,
            request.expected_goal_revision,
            request.expected_dag_revision,
            request.node_id,
            request.expected_revision,
        );
        if !execution_record_verified_pass(
            execution_evidence.record(),
            scope.workspace_id(),
            request.activity_id,
            execution_id,
            expected_attribution,
            declaration,
            &binding,
        ) {
            let _ = store.mark_dag_node_candidate_rejected(
                candidate.candidate_request_id(),
                "gate_verification_failed",
                Some(execution_id),
            );
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }

        let write = forge_persistence::DagNodeCompletionReceiptWrite::new(
            request.request_id,
            request_digest,
            goal_created_at,
            request.scope.workspace_revision(),
            Some(execution_id),
            request.provider_snapshot_id,
            candidate.input_commit_oid().to_owned(),
            candidate.input_tree_blake3().to_owned(),
            candidate.input_file_count(),
            request.observed_at,
        )
        .map_err(|error| ControlError::with_source(ControlErrorCode::DagConflict, error))?;
        let transition = DagNodeTransition::new(
            DagTransitionScope::new(
                scope.workspace_id(),
                request.activity_id,
                request.goal_id,
                request.expected_goal_revision,
                request.expected_dag_revision,
            ),
            request.node_id,
            request.expected_revision,
            request.observed_at,
        );
        let receipt = if let Some(existing) = existing_receipt {
            existing.clone()
        } else {
            store
                .begin_dag_node_completion_authorized(
                    transition,
                    request.session_id,
                    request.principal,
                    admitted_at,
                    &write,
                )
                .map_err(map_dag_store_error)?
        };
        if receipt.state() == forge_persistence::DagNodeCompletionReceiptState::Sealed {
            let node = node_for_completion_receipt(store, &receipt)?;
            if !self.committed_scope_matches_with_store(scope, store) {
                return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
            }
            return Ok(node);
        }

        let completed_upstreams = upstream_node_ids(stored, request.node_id);
        let ready_downstreams = ready_downstream_nodes(stored, request.node_id);
        let promoted = promote_verified_candidate_manifest_in(
            layout,
            request.goal_id,
            request.expected_dag_revision,
            request.node_id,
            &completed_upstreams,
            candidate.input_commit_oid(),
            candidate.candidate_commit_oid(),
            candidate.candidate_tree_blake3(),
            candidate.candidate_file_count(),
            request.observed_at,
        )
        .map_err(map_node_workspace_error)?;
        let completed_state = promoted
            .completed()
            .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
        let handoff = forge_persistence::DagNodeCompletionHandoff::new(
            promoted.input_commit_oid().to_owned(),
            promoted.initial_tree_blake3().to_owned(),
            promoted.initial_file_count(),
            completed_state.output_commit_oid().to_owned(),
            completed_state.final_tree_blake3().to_owned(),
            completed_state.final_file_count(),
            completed_state.completed_at(),
        )
        .map_err(|error| ControlError::with_source(ControlErrorCode::DagConflict, error))?;
        let node = store
            .complete_verified_dag_node_authorized_with_receipt(
                transition,
                request.session_id,
                request.principal,
                admitted_at,
                &write,
                &handoff,
                candidate.candidate_request_id(),
                execution_id,
            )
            .map_err(map_dag_store_error)?;
        let _downstreams = handoff_verified_node_downstreams_in(
            layout,
            Some(&self.node_worktrees_root),
            Some(scope.workspace_id()),
            request.goal_id,
            request.expected_dag_revision,
            &ready_downstreams,
            request.observed_at,
        )
        .map_err(map_node_workspace_error)?;
        self.confirm_dag_write(scope, store)?;
        Ok(node)
    }

    fn read_dag<T>(
        &self,
        scope: &ResolvedWorkspaceScope,
        read: impl FnOnce(&WorkspaceStore) -> Result<T, WorkspaceStoreError>,
    ) -> Result<T, ControlError> {
        let (fresh_scope, store) = self.open_dag_workspace(scope)?;
        let result = read(&store).map_err(map_dag_store_error)?;
        if !self.committed_scope_matches_with_store(&fresh_scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(result)
    }

    fn open_dag_workspace(
        &self,
        scope: &ResolvedWorkspaceScope,
    ) -> Result<(ResolvedWorkspaceScope, WorkspaceStore), ControlError> {
        self.open_dag_workspace_with_layout(scope)
            .map(|(fresh_scope, _, store)| (fresh_scope, store))
    }

    fn open_dag_workspace_with_layout(
        &self,
        scope: &ResolvedWorkspaceScope,
    ) -> Result<
        (
            ResolvedWorkspaceScope,
            ExistingWorkspaceStateLayout,
            WorkspaceStore,
        ),
        ControlError,
    > {
        self.open_exact_workspace_with_layout(scope)
    }

    fn confirm_dag_write(
        &self,
        scope: &ResolvedWorkspaceScope,
        store: &WorkspaceStore,
    ) -> Result<(), ControlError> {
        self.confirm_scope_write(scope, store)
    }
}

fn node_for_completion_receipt(
    store: &WorkspaceStore,
    receipt: &forge_persistence::DagNodeCompletionReceipt,
) -> Result<RegisteredDagNode, ControlError> {
    let stored = store
        .get_dag_revision(receipt.goal_id(), receipt.dag_revision())
        .map_err(map_dag_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
    let node = stored
        .nodes()
        .iter()
        .find(|node| node.id() == receipt.node_id())
        .cloned()
        .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
    if receipt.state() != forge_persistence::DagNodeCompletionReceiptState::Sealed
        || receipt.completed_node_revision() != Some(node.revision())
        || *node.lifecycle() != DagNodeLifecycle::Completed
    {
        return Err(ControlError::new(ControlErrorCode::DagConflict));
    }
    Ok(node)
}

fn upstream_node_ids(stored: &StoredDagRevision, node_id: DagNodeId) -> Vec<DagNodeId> {
    let mut upstreams = stored
        .revision()
        .edges()
        .iter()
        .filter(|edge| edge.downstream() == node_id)
        .map(|edge| edge.upstream())
        .collect::<Vec<_>>();
    upstreams.sort_by_key(|id| id.into_uuid().as_u128());
    upstreams.dedup();
    upstreams
}

pub(crate) fn terminal_sink_node_ids(stored: &StoredDagRevision) -> Vec<DagNodeId> {
    let mut sinks = stored
        .nodes()
        .iter()
        .map(RegisteredDagNode::id)
        .filter(|candidate_id| {
            !stored
                .revision()
                .edges()
                .iter()
                .any(|edge| edge.upstream() == *candidate_id)
        })
        .collect::<Vec<_>>();
    sinks.sort_by_key(|id| id.into_uuid().as_u128());
    sinks.dedup();
    sinks
}

fn ready_downstream_nodes(
    stored: &StoredDagRevision,
    completed_node_id: DagNodeId,
) -> Vec<(DagNodeId, Vec<DagNodeId>)> {
    let mut direct_downstreams = stored
        .revision()
        .edges()
        .iter()
        .filter(|edge| edge.upstream() == completed_node_id)
        .map(|edge| edge.downstream())
        .collect::<Vec<_>>();
    direct_downstreams.sort_by_key(|id| id.into_uuid().as_u128());
    direct_downstreams.dedup();

    let mut ready = Vec::new();
    for downstream_id in direct_downstreams {
        let Some(downstream_node) = stored
            .nodes()
            .iter()
            .find(|node| node.id() == downstream_id)
        else {
            continue;
        };
        if *downstream_node.lifecycle() != DagNodeLifecycle::Pending {
            continue;
        }
        let upstreams = upstream_node_ids(stored, downstream_id);
        let all_upstreams_completed = upstreams.iter().all(|upstream_id| {
            *upstream_id == completed_node_id
                || stored
                    .nodes()
                    .iter()
                    .find(|node| node.id() == *upstream_id)
                    .is_some_and(|node| *node.lifecycle() == DagNodeLifecycle::Completed)
        });
        if all_upstreams_completed {
            ready.push((downstream_id, upstreams));
        }
    }
    ready
}

pub(crate) fn map_node_workspace_error(error: NodeWorkspaceError) -> ControlError {
    let code = match &error {
        NodeWorkspaceError::HandoffMergeConflict { .. }
        | NodeWorkspaceError::HandoffInputUnavailable { .. }
        | NodeWorkspaceError::WorkspaceNotProvisioned { .. }
        | NodeWorkspaceError::UpstreamSetMismatch { .. } => ControlErrorCode::DagConflict,
        NodeWorkspaceError::UnsupportedWorkspaceEntry { .. }
        | NodeWorkspaceError::InvalidRelativePath { .. } => ControlErrorCode::InvalidPathKind,
        NodeWorkspaceError::SettlementBaselineConflict { .. }
        | NodeWorkspaceError::SettlementRecoveryRequired { .. }
        | NodeWorkspaceError::StateLayout(_) => ControlErrorCode::WorkspaceRootConflict,
        NodeWorkspaceError::Io { .. }
        | NodeWorkspaceError::GitCommandFailed { .. }
        | NodeWorkspaceError::CorruptManifest { .. } => ControlErrorCode::PersistenceFailure,
    };
    ControlError::with_source(code, error)
}

pub(crate) fn map_dag_store_error(error: WorkspaceStoreError) -> ControlError {
    let code = match &error {
        WorkspaceStoreError::Dag(
            DagStoreError::GoalMissing | DagStoreError::HeadMissing | DagStoreError::NodeMissing,
        ) => ControlErrorCode::DagNotFound,
        WorkspaceStoreError::Dag(DagStoreError::AgentAuthorizationConflict) => {
            ControlErrorCode::AgentSessionConflict
        }
        WorkspaceStoreError::Dag(DagStoreError::Coordinator(
            CoordinatorStoreError::ActivityNotLive(_)
            | CoordinatorStoreError::ActivityLeaseNotLive(_),
        )) => ControlErrorCode::ActivityLeaseConflict,
        WorkspaceStoreError::Dag(DagStoreError::Coordinator(
            CoordinatorStoreError::ActivityNotFound(_),
        )) => ControlErrorCode::ActivityNotFound,
        WorkspaceStoreError::Dag(DagStoreError::Coordinator(
            CoordinatorStoreError::ActivityWorkspaceMismatch,
        )) => ControlErrorCode::WorkspaceIdentityConflict,
        WorkspaceStoreError::Dag(DagStoreError::Coordinator(
            CoordinatorStoreError::CorruptRecord(_) | CoordinatorStoreError::Sqlite(_),
        )) => ControlErrorCode::PersistenceFailure,
        WorkspaceStoreError::Dag(DagStoreError::Coordinator(_)) => {
            ControlErrorCode::CoordinatorConflict
        }
        WorkspaceStoreError::Dag(
            DagStoreError::NodeCompletionReceipt(
                forge_persistence::DagNodeCompletionReceiptStoreError::InvalidInput,
            )
            | DagStoreError::NodeCandidate(
                forge_persistence::DagNodeCandidateStoreError::InvalidInput,
            ),
        ) => ControlErrorCode::InvalidInput,
        WorkspaceStoreError::Dag(
            DagStoreError::NodeCompletionReceipt(
                forge_persistence::DagNodeCompletionReceiptStoreError::IdentityConflict
                | forge_persistence::DagNodeCompletionReceiptStoreError::PendingReceiptMissing,
            )
            | DagStoreError::NodeCandidate(
                forge_persistence::DagNodeCandidateStoreError::IdentityConflict
                | forge_persistence::DagNodeCandidateStoreError::NotFound,
            )
            | DagStoreError::GoalConflict
            | DagStoreError::IdentityConflict
            | DagStoreError::HeadConflict
            | DagStoreError::ProjectionMismatch
            | DagStoreError::CompletedNodeDropped(_)
            | DagStoreError::CompletedNodeChanged(_)
            | DagStoreError::RevisionOverflow
            | DagStoreError::Transition(_)
            | DagStoreError::NodeConflict
            | DagStoreError::HistoricalRevisionImmutable
            | DagStoreError::GoalEvidenceMissing
            | DagStoreError::LineageConflict
            | DagStoreError::LineageMissing(_),
        ) => ControlErrorCode::DagConflict,
        WorkspaceStoreError::WorkspaceRevisionConflict { .. } => {
            ControlErrorCode::WorkspaceRevisionConflict
        }
        WorkspaceStoreError::WorkspaceRootBindingConflict { .. }
        | WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. }
        | WorkspaceStoreError::WorkspaceRootFingerprintChanged { .. }
        | WorkspaceStoreError::WorkspaceRootCanonicalPathChanged { .. } => {
            ControlErrorCode::WorkspaceRootConflict
        }
        _ => ControlErrorCode::PersistenceFailure,
    };
    ControlError::with_source(code, error)
}

fn build_dag_settled_effect_fact(
    receipt: &DagSettlementReceipt,
    workspace_id: forge_domain::WorkspaceId,
    activity_id: forge_domain::ActivityId,
    goal_revision: forge_domain::GoalRevision,
    coordinator_agent_id: forge_domain::AgentInstanceId,
    coordinator_session_id: forge_domain::AgentSessionId,
) -> Result<forge_persistence::DagSettledEffectFact, ControlError> {
    let settlement_id = uuid::Uuid::parse_str(receipt.settlement_id())
        .map_err(|_| ControlError::new(ControlErrorCode::PersistenceFailure))?;
    let settled_tree_digest = decode_hex_digest(receipt.settled_tree_blake3())?;
    forge_persistence::DagSettledEffectFact::from_parts(
        forge_persistence::DagSettledEffectFactParts {
            settlement_id,
            workspace_id,
            activity_id,
            goal_id: receipt.goal_id(),
            goal_revision,
            dag_revision: receipt.dag_revision(),
            settled_file_count: receipt.settled_file_count(),
            settled_tree_digest,
            coordinator_agent_id,
            coordinator_session_id: Some(coordinator_session_id),
            settled_at: receipt.settled_at(),
        },
    )
    .map_err(|error| ControlError::with_source(ControlErrorCode::PersistenceFailure, error))
}

pub(crate) fn decode_hex_digest(hex: &str) -> Result<[u8; 32], ControlError> {
    if hex.len() != 64 {
        return Err(ControlError::new(ControlErrorCode::PersistenceFailure));
    }
    let mut out = [0_u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        let chunk = &hex[index * 2..index * 2 + 2];
        *slot = u8::from_str_radix(chunk, 16)
            .map_err(|_| ControlError::new(ControlErrorCode::PersistenceFailure))?;
    }
    Ok(out)
}

fn hash_i64(hasher: &mut blake3::Hasher, value: i64) {
    hasher.update(&value.to_le_bytes());
}

fn hash_bytes(hasher: &mut blake3::Hasher, value: &[u8]) {
    hash_i64(hasher, i64::try_from(value.len()).unwrap_or(i64::MAX));
    hasher.update(value);
}

fn hash_optional_uuid(hasher: &mut blake3::Hasher, value: Option<uuid::Uuid>) {
    match value {
        Some(value) => {
            hasher.update(&[1]);
            hasher.update(value.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn receipt_matches_read_request(
    receipt: &forge_persistence::DagNodeCompletionReceipt,
    request: &DagNodeCompletionReceiptGetRequest,
) -> bool {
    receipt.request_id() == request.completion_request_id
        && receipt.workspace_id() == request.scope.workspace_id()
        && receipt.workspace_revision() == request.scope.workspace_revision()
        && receipt.activity_id() == request.activity_id
        && receipt.goal_id() == request.goal_id
        && receipt.goal_created_at() == request.expected_goal_created_at
        && receipt.goal_revision() == request.expected_goal_revision
        && receipt.dag_revision() == request.dag_revision
        && receipt.node_id() == request.node_id
        && receipt.expected_node_revision() == request.expected_node_revision
        && receipt.execution_id() == request.execution_id
        && receipt.provider_snapshot_id() == request.provider_snapshot_id
}

fn handoff_matches_receipt(
    receipt: &forge_persistence::DagNodeCompletionReceipt,
    handoff: &NodeWorkspaceManifestDelta,
) -> bool {
    receipt.input_commit_oid() == handoff.input_commit_oid()
        && receipt.input_tree_blake3() == handoff.input_tree_blake3()
        && receipt.input_file_count() == handoff.input_file_count()
        && receipt.output_commit_oid() == Some(handoff.output_commit_oid())
        && receipt.output_tree_blake3() == Some(handoff.output_tree_blake3())
        && receipt.output_file_count() == Some(handoff.output_file_count())
        && receipt.completed_at() == Some(handoff.completed_at())
}

fn read_terminal_node_execution(
    store: &WorkspaceStore,
    request: &DagNodeCompletionReceiptGetRequest,
    execution_id: Option<ExecutionId>,
) -> Result<Option<forge_persistence::ExecutionEvidenceRead>, ControlError> {
    let Some(execution_id) = execution_id else {
        return Ok(None);
    };
    let Some(record) = store
        .get_execution(execution_id)
        .map_err(map_dag_store_error)?
    else {
        return Ok(None);
    };
    let expected_attribution = GoalNodeAttribution::new(
        request.goal_id,
        request.expected_goal_revision,
        request.dag_revision,
        request.node_id,
        request.expected_node_revision,
    );
    let provenance = record.provenance();
    if record.workspace_id() != request.scope.workspace_id()
        || record.activity_id() != request.activity_id
        || !record.state().is_terminal()
        || record.outcome().is_none()
        || provenance.is_none_or(|value| {
            value.execution_id() != execution_id || value.attribution() != expected_attribution
        })
    {
        return Err(ControlError::new(ControlErrorCode::DagConflict));
    }
    let selection = ExecutionObservationSelection::new(
        request.activity_id,
        Some(GoalAttribution::new(
            request.goal_id,
            request.expected_goal_revision,
        )),
    );
    store
        .execution_evidence_read(
            selection,
            execution_id,
            ExecutionOutputCursor::initial(execution_id),
            MAX_EXECUTION_OUTPUT_READ_BYTES,
            MAX_EXECUTION_OUTPUT_READ_EVENTS,
        )
        .map(Some)
        .map_err(map_dag_store_error)
}

fn read_optional_terminal_node_execution(
    store: &WorkspaceStore,
    request: &DagNodeCompletionReceiptGetRequest,
    execution_id: Option<ExecutionId>,
) -> Result<Option<forge_persistence::ExecutionEvidenceRead>, ControlError> {
    let Some(execution_id) = execution_id else {
        return Ok(None);
    };
    let Some(record) = store
        .get_execution(execution_id)
        .map_err(map_dag_store_error)?
    else {
        return Ok(None);
    };
    if !record.state().is_terminal() || record.outcome().is_none() {
        return Ok(None);
    }
    read_terminal_node_execution(store, request, Some(execution_id))
}

fn execution_record_failed(record: &forge_persistence::ExecutionEvidenceRecord) -> bool {
    let header = record.header();
    matches!(
        header.state(),
        ExecutionState::Failed
            | ExecutionState::TimedOut
            | ExecutionState::Cancelled
            | ExecutionState::Interrupted
    ) || header.terminal().is_some_and(|terminal| {
        terminal.termination().status() != ExecutionCompletionStatus::Exited
            || terminal.termination().exit_code() != Some(0)
    }) || record.verification().is_some_and(|verification| {
        matches!(
            verification.run().state(),
            VerificationRunState::Terminal(status)
                if matches!(
                    status.disposition(),
                    VerificationRunDisposition::Rejected
                        | VerificationRunDisposition::Incomplete
                        | VerificationRunDisposition::RecoveryRequired
                )
        )
    })
}

fn execution_record_verified_pass(
    record: &forge_persistence::ExecutionEvidenceRecord,
    workspace_id: forge_domain::WorkspaceId,
    activity_id: ActivityId,
    execution_id: ExecutionId,
    expected_attribution: GoalNodeAttribution,
    declaration: &forge_domain::DagNodeVerificationDeclaration,
    binding: &forge_persistence::DagNodeCandidateVerificationBinding,
) -> bool {
    let header = record.header();
    if header.id() != execution_id
        || header.workspace_id() != workspace_id
        || header.activity_id() != activity_id
        || header.state() != ExecutionState::Completed
        || !header.state().is_terminal()
    {
        return false;
    }
    let Some(terminal) = header.terminal() else {
        return false;
    };
    if terminal.termination().status() != ExecutionCompletionStatus::Exited
        || terminal.termination().exit_code() != Some(0)
    {
        return false;
    }
    let Some(provenance) = header.provenance() else {
        return false;
    };
    if provenance.execution_id() != execution_id
        || provenance.attribution() != expected_attribution
        || provenance.command_id() != declaration.command_id()
    {
        return false;
    }
    let Some(project_command) = provenance.project_command() else {
        return false;
    };
    if project_command.class() != ProjectCommandClass::Verify
        || project_command.catalog_fingerprint() != declaration.catalog_fingerprint()
    {
        return false;
    }
    let Some(verification) = record.verification() else {
        return false;
    };
    let run = verification.run();
    let VerificationRunState::Terminal(status) = run.state() else {
        return false;
    };
    run.execution_id() == execution_id
        && run.workspace_id() == workspace_id
        && status.disposition() == VerificationRunDisposition::Accepted
        && status.output_integrity() == Some(VerificationOutputIntegrity::Complete)
        && run.catalog_fingerprint() == Some(declaration.catalog_fingerprint())
        && run.input().input_id() == binding.verification_input_id()
        && run.input().fingerprint().to_string() == binding.verification_input_fingerprint()
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_sealed_receipt_node_acceptance(
    layout: &ExistingWorkspaceStateLayout,
    store: &WorkspaceStore,
    request: &DagNodeCompletionReceiptGetRequest,
    receipt: &forge_persistence::DagNodeCompletionReceipt,
    goal_lifetime_current: bool,
    node: Option<&RegisteredDagNode>,
    handoff: Option<&NodeWorkspaceManifestDelta>,
    execution: Option<&forge_persistence::ExecutionEvidenceRead>,
) -> Result<DagNodeAcceptanceSnapshot, ControlError> {
    if !goal_lifetime_current
        || receipt.state() != forge_persistence::DagNodeCompletionReceiptState::Sealed
    {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "no_node_scoped_gate_receipt",
        });
    }
    let Some(node) = node else {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "no_node_scoped_gate_receipt",
        });
    };
    let Some(declaration) = node.definition().verification() else {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "no_node_scoped_gate_receipt",
        });
    };
    let Some(candidate) = store
        .dag_node_candidate_by_completion_request_id(receipt.request_id())
        .map_err(map_dag_store_error)?
    else {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "no_node_scoped_gate_receipt",
        });
    };
    let (Some(gate_execution_id), Some(accepted_at), Some(handoff), Some(execution)) = (
        candidate.gate_execution_id(),
        candidate.accepted_at(),
        handoff,
        execution,
    ) else {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "node_acceptance_evidence_mismatch",
        });
    };
    if candidate.acceptance_state() != DagNodeCandidateAcceptanceState::Verified
        || !candidate.write_scope_confined()
        || receipt.execution_id() != Some(gate_execution_id)
        || candidate.workspace_id() != request.scope.workspace_id()
        || candidate.workspace_revision() != request.scope.workspace_revision()
        || candidate.activity_id() != request.activity_id
        || candidate.goal_id() != request.goal_id
        || candidate.goal_created_at() != request.expected_goal_created_at
        || candidate.goal_revision() != request.expected_goal_revision
        || candidate.dag_revision() != request.dag_revision
        || candidate.node_id() != request.node_id
        || candidate.node_created_at() != node.created_at()
        || candidate.expected_node_revision() != request.expected_node_revision
        || handoff.input_commit_oid() != candidate.input_commit_oid()
        || handoff.input_tree_blake3() != candidate.input_tree_blake3()
        || handoff.input_file_count() != candidate.input_file_count()
        || handoff.output_commit_oid() != candidate.candidate_commit_oid()
        || handoff.output_tree_blake3() != candidate.candidate_tree_blake3()
        || handoff.output_file_count() != candidate.candidate_file_count()
    {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "node_acceptance_evidence_mismatch",
        });
    }
    let Some(binding) = store
        .dag_node_candidate_verification_binding(gate_execution_id)
        .map_err(map_dag_store_error)?
    else {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "node_acceptance_evidence_mismatch",
        });
    };
    if binding.candidate_request_id() != candidate.candidate_request_id()
        || binding.candidate_commit_oid() != candidate.candidate_commit_oid()
        || binding.candidate_tree_blake3() != candidate.candidate_tree_blake3()
        || binding.candidate_file_count() != candidate.candidate_file_count()
    {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "node_acceptance_evidence_mismatch",
        });
    }
    let expected_attribution = GoalNodeAttribution::new(
        request.goal_id,
        request.expected_goal_revision,
        request.dag_revision,
        request.node_id,
        request.expected_node_revision,
    );
    if !execution_record_verified_pass(
        execution.record(),
        request.scope.workspace_id(),
        request.activity_id,
        gate_execution_id,
        expected_attribution,
        declaration,
        &binding,
    ) {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "node_acceptance_evidence_mismatch",
        });
    }
    let scope_confined = matches!(
        validate_node_workspace_candidate_write_scope(
            layout,
            request.goal_id,
            request.dag_revision,
            request.node_id,
            candidate.input_commit_oid(),
            candidate.candidate_commit_oid(),
            candidate.candidate_tree_blake3(),
            candidate.candidate_file_count(),
            declaration.write_paths(),
        ),
        Ok(NodeWorkspaceWriteScopeCheck::Confined)
    );
    if !scope_confined {
        return Ok(DagNodeAcceptanceSnapshot::Unknown {
            reason: "node_acceptance_evidence_mismatch",
        });
    }

    Ok(DagNodeAcceptanceSnapshot::Verified {
        declaration_version: declaration.version(),
        gate_command_id: declaration.command_id().clone(),
        catalog_fingerprint: declaration.catalog_fingerprint(),
        execution_id: gate_execution_id,
        verification_input_id: binding.verification_input_id(),
        verification_input_fingerprint: binding.verification_input_fingerprint().to_owned(),
        input_commit_oid: candidate.input_commit_oid().to_owned(),
        input_tree_blake3: candidate.input_tree_blake3().to_owned(),
        candidate_commit_oid: candidate.candidate_commit_oid().to_owned(),
        candidate_tree_blake3: candidate.candidate_tree_blake3().to_owned(),
        candidate_file_count: candidate.candidate_file_count(),
        declared_write_paths: declaration.write_paths().to_vec(),
        accepted_at,
    })
}
