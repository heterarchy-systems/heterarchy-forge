use forge_domain::{
    ActivityId, ActivityLiveness, ActivityProjection, AgentInstanceId, AgentSessionId,
    AuthenticatedPrincipal, DagRunId, SourceWriteAuthority, TimestampMillis, WorkspaceRelativePath,
    WriterLeaseStatus,
};
use forge_persistence::{
    DagRunSettledEffectFact, DagRunSettledEffectFactParts, DagRunSettledOutboxEntry,
    EffectFactOutboxError, MAX_DAG_RUN_SETTLED_QUERY_LIMIT, WorkspaceStore, WorkspaceStoreError,
};
use forge_workspace::{
    DagRunCandidateAdmissionReceipt, DagRunCandidateSettlementReceipt, DagRunConvergenceOutcome,
    DagRunMemberOutputReceipt, DagRunSettlementReceipt, DagRunWorkspaceError,
    DagRunWorkspaceReceipt, SettlementJournalState, capture_dag_run_member_output,
    converge_dag_run_candidates, inspect_dag_run_candidate_admission,
    inspect_dag_run_candidate_settlement, inspect_dag_run_member_workspace,
    inspect_dag_run_scoped_source, inspect_dag_run_settlement,
    prepare_dag_run_candidate_settlement, prepare_dag_run_member_candidate,
    provision_dag_run_member_workspace_scoped_in, publish_dag_run_candidate_settlement,
    publish_dag_run_member_candidate, purge_dag_run_workspaces, settle_dag_run_workspace,
};

use crate::AgentSessionResolveRequest;
use crate::agent::map_agent_store_error;
use crate::dag::{decode_hex_digest, map_dag_store_error};
use crate::error::{ControlError, ControlErrorCode};
use crate::service::{ForgeControl, ResolvedWorkspaceScope};

pub use forge_wire::{
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest, DagRunConvergeRequest,
    DagRunConvergenceCandidate, DagRunMemberCaptureRequest, DagRunPurgeRequest,
    DagRunSettleRequest, DagRunSettlementGetRequest, DagRunWorkspaceGetRequest,
    DagRunWorkspaceProvisionRequest, MAX_DAG_RUN_CONVERGENCE_CANDIDATES,
};

const MAX_DAG_RUN_OUTBOX_SCAN_PAGES: usize = 1024;

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunSettleOutcome {
    pub receipt: DagRunSettlementReceipt,
    pub outbox_sequence: Option<u64>,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunSettlementView {
    pub receipt: Option<DagRunSettlementReceipt>,
    pub outbox_entry: Option<DagRunSettledOutboxEntry>,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunCandidateSettlementView {
    pub receipt: Option<DagRunCandidateSettlementReceipt>,
}

impl ForgeControl {
    /// Provision an isolated DAG run member workspace (`Inherit`, `Share`, or `Branch`)
    /// pinned to the workspace baseline or converged candidate state.
    ///
    /// # Errors
    /// Rejects unresolved/closed sessions, stale scopes, malformed OIDs/IDs,
    /// forbidden SSD roots, and conflicting re-provisioning.
    pub fn dag_run_workspace_provision(
        &self,
        request: &DagRunWorkspaceProvisionRequest,
    ) -> Result<DagRunWorkspaceReceipt, ControlError> {
        require_non_nil(request.dag_run_id.into_uuid())?;
        require_non_nil(request.member_id.into_uuid())?;
        if let Some(ref oid) = request.candidate_commit_oid {
            validate_commit_oid(oid)?;
        }
        self.resolve_dag_run_session(request.session_id, request.principal)?;
        let (scope, layout, store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let receipt = provision_dag_run_member_workspace_scoped_in(
            &layout,
            self.dag_run_worktrees_root.as_deref(),
            Some(scope.workspace_id()),
            request.dag_run_id,
            request.member_id,
            request.mode,
            request.candidate_commit_oid.as_deref(),
            request.observed_at,
            request.scoped_source.as_ref(),
        )
        .map_err(map_dag_run_workspace_error)?;
        self.confirm_scope_write(&scope, &store)?;
        Ok(receipt)
    }

    /// Inspect one provisioned DAG run member workspace without side effects.
    ///
    /// # Errors
    /// Rejects malformed IDs, drifted scopes, and corrupt workspace manifests.
    pub fn dag_run_workspace_get(
        &self,
        request: &DagRunWorkspaceGetRequest,
    ) -> Result<Option<DagRunWorkspaceReceipt>, ControlError> {
        require_non_nil(request.dag_run_id.into_uuid())?;
        require_non_nil(request.member_id.into_uuid())?;
        let (scope, layout, store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let receipt =
            inspect_dag_run_member_workspace(&layout, request.dag_run_id, request.member_id)
                .map_err(map_dag_run_workspace_error)?;
        if let Some(receipt) = receipt.as_ref()
            && let Some(digest) = receipt.source_scope_digest()
        {
            let baseline =
                forge_workspace::inspect_dag_run_scoped_source(&layout, request.dag_run_id)
                    .map_err(map_dag_run_workspace_error)?
                    .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
            if baseline.digest() != digest {
                return Err(ControlError::new(ControlErrorCode::DagConflict));
            }
            forge_workspace::verify_dag_run_scoped_source_unchanged(&layout, request.dag_run_id)
                .map_err(map_dag_run_workspace_error)?;
        }
        if !self.committed_scope_matches_with_store(&scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(receipt)
    }

    /// Admit a bounded exact proposal into a Forge-owned Branch candidate for one scoped Inherit member.
    /// The existing provider input remains unchanged, and an identical admission retry returns its receipt.
    pub fn dag_run_candidate_admit(
        &self,
        request: &DagRunCandidateAdmissionRequest,
    ) -> Result<DagRunCandidateAdmissionReceipt, ControlError> {
        require_non_nil(request.dag_run_id.into_uuid())?;
        require_non_nil(request.member_id.into_uuid())?;
        require_non_nil(request.admission_id.into_uuid())?;
        require_non_nil(request.activity_id.into_uuid())?;
        require_non_nil(request.authority.agent_id().into_uuid())?;
        require_non_nil(request.authority.writer_lease_id().into_uuid())?;
        require_non_nil(request.authority.session_id().into_uuid())?;
        if !is_canonical_digest(&request.expected_baseline_tree_blake3) {
            return Err(ControlError::new(ControlErrorCode::InvalidInput));
        }
        self.resolve_dag_run_session(
            request.authority.session_id(),
            request.authority.principal(),
        )?;
        let (scope, layout, mut store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let request_digest = dag_run_candidate_admission_request_digest(request);
        if let Some(receipt) =
            inspect_dag_run_candidate_admission(&layout, request.dag_run_id, request.member_id)
                .map_err(map_dag_run_workspace_error)?
        {
            if receipt.workspace_id() != scope.workspace_id()
                || receipt.admission_id() != request.admission_id
                || receipt.request_digest() != request_digest
            {
                return Err(ControlError::new(ControlErrorCode::FileConflict));
            }
            if !self.committed_scope_matches_with_store(&scope, &store) {
                return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
            }
            return Ok(receipt);
        }
        let initial_check_at = crate::worker::runtime_timestamp_millis()?;
        verify_candidate_admission_authority(&mut store, request, initial_check_at)?;
        let preparation = prepare_dag_run_member_candidate(
            &layout,
            scope.workspace_id(),
            request.activity_id,
            request.dag_run_id,
            request.member_id,
            request.admission_id,
            request.expected_source_scope_digest,
            &request.expected_baseline_tree_blake3,
            request_digest,
            &request.proposal,
        )
        .map_err(map_dag_run_workspace_error)?;
        self.resolve_dag_run_session(
            request.authority.session_id(),
            request.authority.principal(),
        )?;
        let admitted_at = crate::worker::runtime_timestamp_millis()?;
        verify_candidate_admission_authority(&mut store, request, admitted_at)?;
        let receipt = publish_dag_run_member_candidate(&layout, preparation, admitted_at)
            .map_err(map_dag_run_workspace_error)?;
        self.confirm_scope_write(&scope, &store)?;
        Ok(receipt)
    }

    /// Read one exact immutable candidate admission for the current attached
    /// Coordinator. This never replays the member's candidate write request.
    pub fn dag_run_candidate_admission_get(
        &self,
        request: &DagRunCandidateAdmissionGetRequest,
    ) -> Result<Option<DagRunCandidateAdmissionReceipt>, ControlError> {
        for id in [
            request.activity_id.into_uuid(),
            request.session_id.into_uuid(),
            request.coordinator_agent_id.into_uuid(),
            request.dag_run_id.into_uuid(),
            request.member_id.into_uuid(),
            request.admission_id.into_uuid(),
        ] {
            require_non_nil(id)?;
        }
        let (scope, layout, store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let coordinator = self
            .activity_coordinator_actor(&crate::CoordinatorActorRequest {
                scope: scope.clone(),
                activity_id: request.activity_id,
                principal: request.principal,
            })?
            .ok_or_else(|| ControlError::new(ControlErrorCode::CoordinatorNotFound))?;
        if coordinator.workspace_id() != scope.workspace_id()
            || coordinator.activity_id() != request.activity_id
            || coordinator.agent_id() != request.coordinator_agent_id
        {
            return Err(ControlError::new(ControlErrorCode::CoordinatorConflict));
        }
        if coordinator.session_id() != request.session_id
            || coordinator.principal() != request.principal
        {
            return Err(ControlError::new(ControlErrorCode::AgentSessionConflict));
        }
        self.resolve_dag_run_session(request.session_id, request.principal)?;
        let observed_at = crate::worker::runtime_timestamp_millis()?;
        let activity = store
            .get_activity(request.activity_id)
            .map_err(map_dag_store_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::ActivityNotFound))?;
        if ActivityProjection::from_activity(activity, observed_at).liveness()
            != ActivityLiveness::Live
        {
            return Err(ControlError::new(ControlErrorCode::ActivityLeaseConflict));
        }

        let receipt =
            inspect_dag_run_candidate_admission(&layout, request.dag_run_id, request.member_id)
                .map_err(map_candidate_admission_read_error)?;
        if receipt.as_ref().is_some_and(|receipt| {
            receipt.workspace_id() != scope.workspace_id()
                || receipt.dag_run_id() != request.dag_run_id
                || receipt.member_id() != request.member_id
                || receipt.admission_id() != request.admission_id
                || receipt.activity_id() != request.activity_id
        }) {
            return Err(ControlError::new(ControlErrorCode::FileConflict));
        }
        if receipt.is_some() {
            forge_workspace::verify_dag_run_scoped_source_unchanged(&layout, request.dag_run_id)
                .map_err(map_candidate_admission_read_error)?;
        }
        if !self.committed_scope_matches_with_store(&scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(receipt)
    }

    /// Explicitly settle the exact changed paths from one scoped Branch candidate.
    /// Candidate preparation remains isolated until this Coordinator-authorized
    /// request revalidates the member's exact current Writer Lease. The admission
    /// revisions remain bound separately from the current compare-and-swap proof,
    /// so the same active lease can be renewed without changing candidate provenance.
    /// An exact retry uses the same current authority snapshot. A retry with a
    /// changed snapshot conflicts under the same settlement ID, so read the receipt
    /// instead of retrying after current authority changes.
    pub fn dag_run_candidate_settle(
        &self,
        request: &DagRunCandidateSettleRequest,
    ) -> Result<DagRunCandidateSettlementReceipt, ControlError> {
        for id in [
            request.activity_id.into_uuid(),
            request.session_id.into_uuid(),
            request.coordinator_agent_id.into_uuid(),
            request.dag_run_id.into_uuid(),
            request.member_id.into_uuid(),
            request.admission_id.into_uuid(),
            request.settlement_id.into_uuid(),
            request.member_authority.agent_id().into_uuid(),
            request.member_authority.writer_lease_id().into_uuid(),
            request.member_authority.session_id().into_uuid(),
        ] {
            require_non_nil(id)?;
        }
        if !is_canonical_digest(&request.expected_baseline_tree_blake3)
            || !is_canonical_digest(&request.expected_candidate_tree_blake3)
        {
            return Err(ControlError::new(ControlErrorCode::InvalidInput));
        }
        validate_commit_oid(&request.expected_candidate_commit_oid)?;
        if request.approved_paths.is_empty()
            || request
                .approved_paths
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(ControlError::new(ControlErrorCode::InvalidInput));
        }
        let approved_paths = request
            .approved_paths
            .iter()
            .map(|path| {
                path.as_path()
                    .to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| ControlError::new(ControlErrorCode::InvalidInput))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let request_digest = dag_run_candidate_settlement_request_digest(request);
        let (scope, layout, mut store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let admission =
            inspect_dag_run_candidate_admission(&layout, request.dag_run_id, request.member_id)
                .map_err(map_dag_run_workspace_error)?
                .ok_or_else(|| ControlError::new(ControlErrorCode::FileConflict))?;
        let admitted_request_digest = dag_run_candidate_settlement_admission_digest(request);
        if admission.workspace_id() != scope.workspace_id()
            || admission.activity_id() != request.activity_id
            || admission.dag_run_id() != request.dag_run_id
            || admission.member_id() != request.member_id
            || admission.admission_id() != request.admission_id
            || admission.request_digest() != request.expected_admission_request_digest
            || admitted_request_digest != request.expected_admission_request_digest
            || admission.source_scope_digest() != request.expected_source_scope_digest
            || admission.baseline_tree_blake3() != request.expected_baseline_tree_blake3
            || admission.proposal_digest() != request.expected_proposal_digest
            || admission.output().output_commit_oid() != request.expected_candidate_commit_oid
            || admission.output().final_tree_blake3() != request.expected_candidate_tree_blake3
            || admission.output().diff_digest() != request.expected_candidate_diff_digest
        {
            return Err(ControlError::new(ControlErrorCode::FileConflict));
        }

        let preparation = prepare_dag_run_candidate_settlement(
            &layout,
            &admission,
            request.settlement_id,
            request_digest,
            &approved_paths,
        )
        .map_err(map_dag_run_workspace_error)?;

        let settled_at = crate::worker::runtime_timestamp_millis()?;
        verify_candidate_settlement_authority(
            self,
            &mut store,
            &scope,
            request,
            &request.approved_paths,
            settled_at,
        )?;
        let receipt = publish_dag_run_candidate_settlement(&layout, preparation, settled_at)
            .map_err(map_dag_run_workspace_error)?;
        self.confirm_scope_write(&scope, &store)?;
        Ok(receipt)
    }

    /// Read one exact candidate settlement journal without applying or repairing
    /// any file effects.
    pub fn dag_run_candidate_settlement_get(
        &self,
        request: &DagRunCandidateSettlementGetRequest,
    ) -> Result<DagRunCandidateSettlementView, ControlError> {
        require_non_nil(request.dag_run_id.into_uuid())?;
        require_non_nil(request.member_id.into_uuid())?;
        require_non_nil(request.settlement_id.into_uuid())?;
        let (scope, layout, store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let receipt = inspect_dag_run_candidate_settlement(
            &layout,
            request.dag_run_id,
            request.member_id,
            request.settlement_id,
        )
        .map_err(map_dag_run_workspace_error)?;
        if receipt
            .as_ref()
            .is_some_and(|receipt| receipt.workspace_id() != scope.workspace_id())
            || !self.committed_scope_matches_with_store(&scope, &store)
        {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(DagRunCandidateSettlementView { receipt })
    }

    /// Capture one DAG run member's completed snapshot, changed paths, and transition diff digest.
    ///
    /// # Errors
    /// Rejects unresolved/closed sessions, read-only `Inherit` mutations,
    /// unprovisioned members, and drifted workspace scopes.
    pub fn dag_run_member_capture(
        &self,
        request: &DagRunMemberCaptureRequest,
    ) -> Result<DagRunMemberOutputReceipt, ControlError> {
        require_non_nil(request.dag_run_id.into_uuid())?;
        require_non_nil(request.member_id.into_uuid())?;
        self.resolve_dag_run_session(request.session_id, request.principal)?;
        let (scope, layout, store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let receipt = capture_dag_run_member_output(
            &layout,
            request.dag_run_id,
            request.member_id,
            request.captured_at,
        )
        .map_err(map_dag_run_workspace_error)?;
        self.confirm_scope_write(&scope, &store)?;
        Ok(receipt)
    }

    /// Deterministically 3-way merge ordered captured DAG run member outputs against the
    /// pinned DAG run baseline without modifying `<workspace_root>`.
    ///
    /// # Errors
    /// Rejects unresolved/closed sessions, empty or oversized candidate lists,
    /// uncaptured members, candidate CAS mismatches, and duplicate members.
    pub fn dag_run_converge(
        &self,
        request: &DagRunConvergeRequest,
    ) -> Result<DagRunConvergenceOutcome, ControlError> {
        require_non_nil(request.dag_run_id.into_uuid())?;
        if request.candidates.is_empty()
            || request.candidates.len() > MAX_DAG_RUN_CONVERGENCE_CANDIDATES
        {
            return Err(ControlError::new(ControlErrorCode::InvalidInput));
        }
        for candidate in &request.candidates {
            require_non_nil(candidate.member_id.into_uuid())?;
            if let Some(ref oid) = candidate.expected_output_commit_oid {
                validate_commit_oid(oid)?;
            }
        }
        self.resolve_dag_run_session(request.session_id, request.principal)?;
        let (scope, layout, store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let mut receipts = Vec::with_capacity(request.candidates.len());
        for candidate in &request.candidates {
            let member =
                inspect_dag_run_member_workspace(&layout, request.dag_run_id, candidate.member_id)
                    .map_err(map_dag_run_workspace_error)?
                    .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
            let completed = member
                .completed()
                .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
            if let Some(ref expected_oid) = candidate.expected_output_commit_oid
                && completed.output_commit_oid() != expected_oid
            {
                return Err(ControlError::new(ControlErrorCode::DagConflict));
            }
            if let Some(expected_digest) = candidate.expected_diff_digest
                && completed.diff_digest() != expected_digest
            {
                return Err(ControlError::new(ControlErrorCode::DagConflict));
            }
            receipts.push(completed.clone());
        }
        let outcome = converge_dag_run_candidates(
            &layout,
            request.dag_run_id,
            &receipts,
            request.observed_at,
        )
        .map_err(map_dag_run_workspace_error)?;
        self.confirm_scope_write(&scope, &store)?;
        Ok(outcome)
    }

    /// Atomically settle a converged DAG run candidate into `<workspace_root>`
    /// and durably emit `DagRunSettledEffectFact` (`DAG_RUN_SETTLED_KIND = 6`) when delegated.
    ///
    /// # Errors
    /// Rejects unresolved/closed sessions, coordinator authority conflicts, replay identity
    /// conflicts, baseline drift, digest mismatches, and unconfirmed post-commit scope drift.
    pub fn dag_run_settle(
        &self,
        request: &DagRunSettleRequest,
        admitted_at: TimestampMillis,
    ) -> Result<DagRunSettleOutcome, ControlError> {
        require_non_nil(request.dag_run_id.into_uuid())?;
        require_non_nil(request.settlement_id)?;
        require_non_nil(request.coordinator_agent_id.into_uuid())?;
        if let Some(activity_id) = request.activity_id {
            require_non_nil(activity_id.into_uuid())?;
        }
        validate_commit_oid(&request.converged_commit_oid)?;
        self.resolve_dag_run_session(request.session_id, request.principal)?;
        let (scope, layout, mut store) = self.open_exact_workspace_with_layout(&request.scope)?;
        verify_dag_run_settlement_authority(&store, &scope, request, admitted_at)?;

        let settlement_id = request.settlement_id.to_string();
        if inspect_dag_run_scoped_source(&layout, request.dag_run_id)
            .map_err(map_dag_run_workspace_error)?
            .is_some()
        {
            if let Some(receipt) = inspect_dag_run_settlement(&layout, request.dag_run_id)
                .map_err(map_dag_run_workspace_error)?
            {
                let exact_replay = receipt.settlement_id() == settlement_id
                    && receipt.converged_commit_oid() == request.converged_commit_oid
                    && receipt.settled_at() == request.settled_at
                    && request
                        .expected_diff_digest
                        .is_none_or(|expected| expected == receipt.converged_diff_digest());
                if exact_replay {
                    let outbox_sequence =
                        find_dag_run_settled_outbox_entry(&store, request.dag_run_id)?
                            .map(DagRunSettledOutboxEntry::sequence);
                    if !self.committed_scope_matches_with_store(&scope, &store) {
                        return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
                    }
                    return Ok(DagRunSettleOutcome {
                        receipt,
                        outbox_sequence,
                    });
                }
            }
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }
        let receipt = settle_dag_run_workspace(
            &layout,
            &settlement_id,
            request.dag_run_id,
            &request.converged_commit_oid,
            request.expected_diff_digest,
            request.settled_at,
        )
        .map_err(map_dag_run_workspace_error)?;
        if receipt.settlement_id() != settlement_id {
            return Err(ControlError::new(ControlErrorCode::AgentDagReplayConflict));
        }

        let outbox_sequence = if receipt.state() == SettlementJournalState::Applied {
            let fact = build_dag_run_settled_effect_fact(
                &receipt,
                scope.workspace_id(),
                request.activity_id,
                request.coordinator_agent_id,
                request.session_id,
            )?;
            store
                .append_dag_run_settled_effect_fact(&fact)
                .map_err(map_dag_run_store_error)?
                .map(DagRunSettledOutboxEntry::sequence)
        } else {
            None
        };
        self.confirm_scope_write(&scope, &store)?;
        Ok(DagRunSettleOutcome {
            receipt,
            outbox_sequence,
        })
    }

    /// Inspect one DAG run settlement journal and matching durable `DagRunSettled` outbox record.
    ///
    /// # Errors
    /// Rejects malformed IDs, drifted scopes, corrupt journals, or outbox read errors.
    pub fn dag_run_settlement_get(
        &self,
        request: &DagRunSettlementGetRequest,
    ) -> Result<DagRunSettlementView, ControlError> {
        require_non_nil(request.dag_run_id.into_uuid())?;
        let (scope, layout, store) = self.open_exact_workspace_with_layout(&request.scope)?;
        let receipt = inspect_dag_run_settlement(&layout, request.dag_run_id)
            .map_err(map_dag_run_workspace_error)?;
        let outbox_entry = find_dag_run_settled_outbox_entry(&store, request.dag_run_id)?;
        if !self.committed_scope_matches_with_store(&scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(DagRunSettlementView {
            receipt,
            outbox_entry,
        })
    }

    /// Purge ephemeral DAG run member worktrees, baseline/member manifests, and settlement journals
    /// while preserving committed Git snapshots and durable outbox entries.
    ///
    /// # Errors
    /// Rejects unresolved/closed sessions, malformed IDs, I/O errors, or drifted scopes.
    pub fn dag_run_purge(&self, request: &DagRunPurgeRequest) -> Result<(), ControlError> {
        require_non_nil(request.dag_run_id.into_uuid())?;
        self.resolve_dag_run_session(request.session_id, request.principal)?;
        let (scope, layout, store) = self.open_exact_workspace_with_layout(&request.scope)?;
        purge_dag_run_workspaces(
            &layout,
            self.dag_run_worktrees_root.as_deref(),
            Some(scope.workspace_id()),
            request.dag_run_id,
        )
        .map_err(map_dag_run_workspace_error)?;
        self.confirm_scope_write(&scope, &store)
    }

    fn resolve_dag_run_session(
        &self,
        session_id: AgentSessionId,
        principal: AuthenticatedPrincipal,
    ) -> Result<(), ControlError> {
        require_non_nil(session_id.into_uuid())?;
        let _session = self.agent_session_resolve(AgentSessionResolveRequest {
            session_id,
            principal,
        })?;
        Ok(())
    }
}

fn verify_dag_run_settlement_authority(
    store: &WorkspaceStore,
    scope: &ResolvedWorkspaceScope,
    request: &DagRunSettleRequest,
    admitted_at: TimestampMillis,
) -> Result<(), ControlError> {
    let agent = store
        .get_agent(request.coordinator_agent_id)
        .map_err(map_agent_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::AgentNotFound))?;
    if agent.workspace_id() != scope.workspace_id() {
        return Err(ControlError::new(
            ControlErrorCode::WorkspaceIdentityConflict,
        ));
    }
    if agent.session_id() != Some(request.session_id)
        || agent.principal() != request.principal
        || !agent.attachment_state().is_attached()
    {
        return Err(ControlError::new(ControlErrorCode::AgentSessionConflict));
    }
    if let Some(requested_activity) = request.activity_id
        && agent.activity_id() != requested_activity
    {
        return Err(ControlError::new(ControlErrorCode::AgentSessionConflict));
    }
    let activity_id = request.activity_id.unwrap_or_else(|| agent.activity_id());
    let activity = store
        .get_activity(activity_id)
        .map_err(map_dag_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::ActivityNotFound))?;
    if ActivityProjection::from_activity(activity, admitted_at).liveness() != ActivityLiveness::Live
    {
        return Err(ControlError::new(ControlErrorCode::ActivityLeaseConflict));
    }
    let coordinator = store
        .get_activity_coordinator(activity_id)
        .map_err(map_agent_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::CoordinatorNotFound))?;
    if coordinator.agent_id() != request.coordinator_agent_id {
        return Err(ControlError::new(ControlErrorCode::CoordinatorConflict));
    }
    Ok(())
}

fn find_dag_run_settled_outbox_entry(
    store: &WorkspaceStore,
    dag_run_id: DagRunId,
) -> Result<Option<DagRunSettledOutboxEntry>, ControlError> {
    let mut after = 0_u64;
    for _ in 0..MAX_DAG_RUN_OUTBOX_SCAN_PAGES {
        let page = store
            .dag_run_settled_effect_facts(after, MAX_DAG_RUN_SETTLED_QUERY_LIMIT)
            .map_err(map_dag_run_store_error)?;
        if let Some(found) = page
            .iter()
            .find(|entry| entry.fact().dag_run_id() == dag_run_id)
            .copied()
        {
            return Ok(Some(found));
        }
        let Some(last) = page.last() else {
            return Ok(None);
        };
        if u32::try_from(page.len()).ok() != Some(MAX_DAG_RUN_SETTLED_QUERY_LIMIT) {
            return Ok(None);
        }
        after = last.sequence();
    }
    Err(ControlError::new(ControlErrorCode::CapacityExceeded))
}

fn build_dag_run_settled_effect_fact(
    receipt: &DagRunSettlementReceipt,
    workspace_id: forge_domain::WorkspaceId,
    activity_id: Option<ActivityId>,
    coordinator_agent_id: AgentInstanceId,
    coordinator_session_id: AgentSessionId,
) -> Result<DagRunSettledEffectFact, ControlError> {
    let settlement_id = uuid::Uuid::parse_str(receipt.settlement_id())
        .map_err(|_| ControlError::new(ControlErrorCode::PersistenceFailure))?;
    let settled_tree_digest = decode_hex_digest(receipt.settled_tree_blake3())?;
    DagRunSettledEffectFact::from_parts(DagRunSettledEffectFactParts {
        settlement_id,
        workspace_id,
        activity_id,
        dag_run_id: receipt.dag_run_id(),
        settled_file_count: receipt.settled_file_count(),
        settled_tree_digest,
        converged_diff_digest: receipt.converged_diff_digest(),
        coordinator_agent_id,
        coordinator_session_id: Some(coordinator_session_id),
        settled_at: receipt.settled_at(),
    })
    .map_err(|error| ControlError::with_source(ControlErrorCode::PersistenceFailure, error))
}

fn require_non_nil(id: uuid::Uuid) -> Result<(), ControlError> {
    if id.is_nil() {
        return Err(ControlError::new(ControlErrorCode::InvalidInput));
    }
    Ok(())
}

fn verify_candidate_admission_authority(
    store: &mut WorkspaceStore,
    request: &DagRunCandidateAdmissionRequest,
    admitted_at: TimestampMillis,
) -> Result<(), ControlError> {
    let paths = request
        .proposal
        .changes()
        .iter()
        .map(|change| change.path().clone())
        .collect::<Vec<_>>();
    verify_source_write_authority(
        store,
        &request.scope,
        request.activity_id,
        request.authority,
        &paths,
        admitted_at,
    )
}

fn verify_candidate_settlement_authority(
    control: &ForgeControl,
    store: &mut WorkspaceStore,
    scope: &ResolvedWorkspaceScope,
    request: &DagRunCandidateSettleRequest,
    paths: &[WorkspaceRelativePath],
    observed_at: TimestampMillis,
) -> Result<(), ControlError> {
    control.resolve_dag_run_session(request.session_id, request.principal)?;
    let coordinator = control
        .activity_coordinator_actor(&crate::CoordinatorActorRequest {
            scope: scope.clone(),
            activity_id: request.activity_id,
            principal: request.principal,
        })?
        .ok_or_else(|| ControlError::new(ControlErrorCode::CoordinatorNotFound))?;
    if coordinator.workspace_id() != scope.workspace_id()
        || coordinator.activity_id() != request.activity_id
        || coordinator.agent_id() != request.coordinator_agent_id
    {
        return Err(ControlError::new(ControlErrorCode::CoordinatorConflict));
    }
    if coordinator.session_id() != request.session_id
        || coordinator.principal() != request.principal
    {
        return Err(ControlError::new(ControlErrorCode::AgentSessionConflict));
    }
    let activity = store
        .get_activity(request.activity_id)
        .map_err(map_dag_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::ActivityNotFound))?;
    if ActivityProjection::from_activity(activity, observed_at).liveness() != ActivityLiveness::Live
    {
        return Err(ControlError::new(ControlErrorCode::ActivityLeaseConflict));
    }
    control.resolve_dag_run_session(
        request.member_authority.session_id(),
        request.member_authority.principal(),
    )?;
    verify_source_write_authority(
        store,
        scope,
        request.activity_id,
        request.member_authority,
        paths,
        observed_at,
    )
}

fn verify_source_write_authority(
    store: &mut WorkspaceStore,
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    authority: forge_domain::SourceWriteAuthority,
    paths: &[forge_domain::WorkspaceRelativePath],
    admitted_at: TimestampMillis,
) -> Result<(), ControlError> {
    let workspace = store.workspace().map_err(map_dag_run_store_error)?;
    if workspace.id() != scope.workspace_id() {
        return Err(ControlError::new(
            ControlErrorCode::WorkspaceIdentityConflict,
        ));
    }
    let activity = store
        .get_activity(activity_id)
        .map_err(map_dag_run_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::ActivityNotFound))?;
    if activity.state() != forge_domain::ActivityState::Open {
        return Err(ControlError::new(ControlErrorCode::ActivityConflict));
    }

    let agent = store
        .get_agent(authority.agent_id())
        .map_err(map_agent_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::AgentNotFound))?;
    if agent.workspace_id() != workspace.id()
        || agent.activity_id() != activity_id
        || agent.revision() != authority.expected_agent_revision()
        || agent.attachment_state().is_detached()
    {
        return Err(ControlError::new(ControlErrorCode::AgentConflict));
    }
    if agent.session_id() != Some(authority.session_id())
        || agent.principal() != authority.principal()
    {
        return Err(ControlError::new(ControlErrorCode::AgentSessionConflict));
    }
    let attribution = authority.attribution();
    let expected_focus_goal = forge_domain::GoalAttribution::new(
        attribution.goal_id(),
        attribution.expected_goal_revision(),
    );
    let expected_focus_node = forge_domain::AgentFocusNode::new(
        attribution.node_id(),
        attribution.expected_node_revision(),
    );
    let focus = agent.focus();
    if focus.goal() != Some(expected_focus_goal)
        || focus.dag_revision() != Some(attribution.dag_revision())
        || focus.node() != Some(expected_focus_node)
    {
        return Err(ControlError::new(ControlErrorCode::AgentFocusConflict));
    }

    let goal = store
        .get_goal(attribution.goal_id())
        .map_err(map_dag_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::GoalNotFound))?;
    if goal.workspace_id() != workspace.id()
        || goal.activity_id() != activity_id
        || goal.revision() != attribution.expected_goal_revision()
    {
        return Err(ControlError::new(ControlErrorCode::GoalConflict));
    }
    let dag = store
        .get_dag_revision(attribution.goal_id(), attribution.dag_revision())
        .map_err(map_dag_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::DagNotFound))?;
    let node = dag
        .nodes()
        .iter()
        .find(|node| node.id() == attribution.node_id())
        .ok_or_else(|| ControlError::new(ControlErrorCode::DagConflict))?;
    if *node.lifecycle() != forge_domain::DagNodeLifecycle::Active
        || node.revision() != attribution.expected_node_revision()
    {
        return Err(ControlError::new(ControlErrorCode::DagConflict));
    }

    let lease = store
        .get_writer_lease(authority.writer_lease_id())
        .map_err(map_dag_run_store_error)?
        .ok_or_else(|| ControlError::new(ControlErrorCode::WriterLeaseNotFound))?;
    if lease.workspace_id() != workspace.id()
        || lease.activity_id() != activity_id
        || lease.agent_id() != authority.agent_id()
        || lease.revision() != authority.expected_writer_lease_revision()
        || lease.status(admitted_at) != WriterLeaseStatus::Active
    {
        return Err(ControlError::new(ControlErrorCode::WriterLeaseConflict));
    }
    if store
        .list_active_writer_leases()
        .map_err(map_dag_run_store_error)?
        .iter()
        .any(|other| other.id() != lease.id() && other.scope().overlaps(lease.scope()))
    {
        return Err(ControlError::new(ControlErrorCode::WriterLeaseConflict));
    }
    if paths.iter().any(|path| !lease.scope().covers(path)) {
        return Err(ControlError::new(ControlErrorCode::WriterLeaseConflict));
    }
    Ok(())
}

fn dag_run_candidate_admission_request_digest(
    request: &DagRunCandidateAdmissionRequest,
) -> [u8; 32] {
    dag_run_candidate_admission_request_digest_parts(
        &request.scope,
        request.activity_id,
        request.dag_run_id,
        request.member_id,
        request.admission_id,
        request.expected_source_scope_digest,
        &request.expected_baseline_tree_blake3,
        request.proposal.digest(),
        request.authority,
    )
}

fn dag_run_candidate_settlement_admission_digest(
    request: &DagRunCandidateSettleRequest,
) -> [u8; 32] {
    let authority = request.member_authority;
    let admitted_authority = SourceWriteAuthority::new(
        authority.agent_id(),
        request.expected_admission_agent_revision,
        authority.principal(),
        authority.attribution(),
        authority.writer_lease_id(),
        request.expected_admission_writer_lease_revision,
        authority.session_id(),
    );
    dag_run_candidate_admission_request_digest_parts(
        &request.scope,
        request.activity_id,
        request.dag_run_id,
        request.member_id,
        request.admission_id,
        request.expected_source_scope_digest,
        &request.expected_baseline_tree_blake3,
        request.expected_proposal_digest,
        admitted_authority,
    )
}

// These fields are the exact original POST authority and proposal binding.
#[allow(clippy::too_many_arguments)]
fn dag_run_candidate_admission_request_digest_parts(
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    dag_run_id: DagRunId,
    member_id: forge_domain::DagRunMemberId,
    admission_id: forge_domain::DagRunCandidateAdmissionId,
    expected_source_scope_digest: [u8; 32],
    expected_baseline_tree_blake3: &str,
    proposal_digest: [u8; 32],
    authority: forge_domain::SourceWriteAuthority,
) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"heterarchy-forge:dag-run-candidate-admission:v1\0");
    hash.update(scope.workspace_id().into_uuid().as_bytes());
    hash.update(&scope.workspace_revision().get().to_be_bytes());
    hash.update(scope.locator().to_string().as_bytes());
    hash.update(activity_id.into_uuid().as_bytes());
    hash.update(dag_run_id.into_uuid().as_bytes());
    hash.update(member_id.into_uuid().as_bytes());
    hash.update(admission_id.into_uuid().as_bytes());
    hash.update(&expected_source_scope_digest);
    hash_length_prefixed(&mut hash, expected_baseline_tree_blake3.as_bytes());
    hash.update(&proposal_digest);
    hash_source_write_authority(&mut hash, authority);
    *hash.finalize().as_bytes()
}

fn dag_run_candidate_settlement_request_digest(request: &DagRunCandidateSettleRequest) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"heterarchy-forge:dag-run-candidate-settlement:v1\0");
    hash.update(request.scope.workspace_id().into_uuid().as_bytes());
    hash.update(&request.scope.workspace_revision().get().to_be_bytes());
    hash.update(request.scope.locator().to_string().as_bytes());
    hash.update(request.activity_id.into_uuid().as_bytes());
    hash.update(request.session_id.into_uuid().as_bytes());
    hash_authenticated_principal(&mut hash, request.principal);
    hash.update(request.coordinator_agent_id.into_uuid().as_bytes());
    hash.update(request.dag_run_id.into_uuid().as_bytes());
    hash.update(request.member_id.into_uuid().as_bytes());
    hash.update(request.admission_id.into_uuid().as_bytes());
    hash.update(request.settlement_id.into_uuid().as_bytes());
    hash.update(&request.expected_admission_request_digest);
    hash.update(
        &request
            .expected_admission_agent_revision
            .get()
            .to_be_bytes(),
    );
    hash.update(
        &request
            .expected_admission_writer_lease_revision
            .get()
            .to_be_bytes(),
    );
    hash.update(&request.expected_source_scope_digest);
    hash_length_prefixed(&mut hash, request.expected_baseline_tree_blake3.as_bytes());
    hash.update(&request.expected_proposal_digest);
    hash_length_prefixed(&mut hash, request.expected_candidate_commit_oid.as_bytes());
    hash_length_prefixed(&mut hash, request.expected_candidate_tree_blake3.as_bytes());
    hash.update(&request.expected_candidate_diff_digest);
    hash.update(
        &u64::try_from(request.approved_paths.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for path in &request.approved_paths {
        let raw = path.as_path().as_os_str().as_encoded_bytes();
        hash_length_prefixed(&mut hash, raw);
    }
    hash_source_write_authority(&mut hash, request.member_authority);
    *hash.finalize().as_bytes()
}

fn hash_source_write_authority(
    hash: &mut blake3::Hasher,
    authority: forge_domain::SourceWriteAuthority,
) {
    hash.update(authority.agent_id().into_uuid().as_bytes());
    hash.update(&authority.expected_agent_revision().get().to_be_bytes());
    hash_authenticated_principal(hash, authority.principal());
    let attribution = authority.attribution();
    hash.update(attribution.goal_id().into_uuid().as_bytes());
    hash.update(&attribution.expected_goal_revision().get().to_be_bytes());
    hash.update(&attribution.dag_revision().get().to_be_bytes());
    hash.update(attribution.node_id().into_uuid().as_bytes());
    hash.update(&attribution.expected_node_revision().get().to_be_bytes());
    hash.update(authority.writer_lease_id().into_uuid().as_bytes());
    hash.update(
        &authority
            .expected_writer_lease_revision()
            .get()
            .to_be_bytes(),
    );
    hash.update(authority.session_id().into_uuid().as_bytes());
}

fn hash_authenticated_principal(hash: &mut blake3::Hasher, principal: AuthenticatedPrincipal) {
    match principal {
        AuthenticatedPrincipal::TrustedStdio => hash.update(&[0]),
        AuthenticatedPrincipal::DirectToken(id) => {
            hash.update(&[1]);
            hash.update(id.into_uuid().as_bytes())
        }
        AuthenticatedPrincipal::OAuthGrant(id) => {
            hash.update(&[2]);
            hash.update(id.into_uuid().as_bytes())
        }
    };
}

fn hash_length_prefixed(hash: &mut blake3::Hasher, value: &[u8]) {
    hash.update(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
    hash.update(value);
}

fn is_canonical_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn validate_commit_oid(oid: &str) -> Result<(), ControlError> {
    if !(40..=64).contains(&oid.len()) || !oid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ControlError::new(ControlErrorCode::InvalidInput));
    }
    Ok(())
}

pub(crate) fn map_dag_run_workspace_error(error: DagRunWorkspaceError) -> ControlError {
    let code = match &error {
        DagRunWorkspaceError::Io { .. }
        | DagRunWorkspaceError::GitCommandFailed { .. }
        | DagRunWorkspaceError::CandidateAdmissionRecoveryRequired { .. }
        | DagRunWorkspaceError::CorruptManifest { .. } => ControlErrorCode::PersistenceFailure,
        DagRunWorkspaceError::InvalidRelativePath { .. }
        | DagRunWorkspaceError::UnsupportedWorkspaceEntry { .. }
        | DagRunWorkspaceError::InvalidScopedSource { .. }
        | DagRunWorkspaceError::ScopedSourceBounds => ControlErrorCode::InvalidPathKind,
        DagRunWorkspaceError::CandidateAdmissionPathDenied => ControlErrorCode::FilePathDenied,
        DagRunWorkspaceError::CandidateAdmissionConflict
        | DagRunWorkspaceError::CandidateAdmissionBaselineMismatch
        | DagRunWorkspaceError::CandidateAdmissionNoEffect
        | DagRunWorkspaceError::CandidateAdmissionChanged => ControlErrorCode::FileConflict,
        DagRunWorkspaceError::CandidateSettlementConflict
        | DagRunWorkspaceError::CandidateSettlementBaselineMismatch
        | DagRunWorkspaceError::CandidateSettlementApprovalMismatch => {
            ControlErrorCode::FileConflict
        }
        DagRunWorkspaceError::CandidateSettlementJournalCapacity => {
            ControlErrorCode::CapacityExceeded
        }
        DagRunWorkspaceError::CandidateSettlementRecoveryRequired { .. }
        | DagRunWorkspaceError::CandidateSettlementFilesystem(_) => {
            ControlErrorCode::PersistenceFailure
        }
        DagRunWorkspaceError::ScopedSettlementRequiresApproval => ControlErrorCode::DagConflict,
        DagRunWorkspaceError::CandidateFilesystem(error) => match error {
            forge_workspace::CanonicalVerificationError::SymlinkRejected { .. }
            | forge_workspace::CanonicalVerificationError::HardlinkRejected { .. }
            | forge_workspace::CanonicalVerificationError::CrossDeviceEntry { .. }
            | forge_workspace::CanonicalVerificationError::SpecialFileRejected { .. }
            | forge_workspace::CanonicalVerificationError::InvalidRelativePath { .. }
            | forge_workspace::CanonicalVerificationError::PathTraversal { .. }
            | forge_workspace::CanonicalVerificationError::ReservedRootPath { .. }
            | forge_workspace::CanonicalVerificationError::DuplicateCandidatePath { .. }
            | forge_workspace::CanonicalVerificationError::ScratchTargetDetected { .. }
            | forge_workspace::CanonicalVerificationError::InvalidSourceRoot { .. }
            | forge_workspace::CanonicalVerificationError::InvalidSlotRoot { .. } => {
                ControlErrorCode::FilePathDenied
            }
            forge_workspace::CanonicalVerificationError::OversizedFile { .. } => {
                ControlErrorCode::FileCapacityExceeded
            }
            forge_workspace::CanonicalVerificationError::TargetPathConflict { .. } => {
                ControlErrorCode::FileConflict
            }
            forge_workspace::CanonicalVerificationError::Io { .. }
            | forge_workspace::CanonicalVerificationError::PreimageSlotMismatch { .. } => {
                ControlErrorCode::PersistenceFailure
            }
        },
        DagRunWorkspaceError::ForbiddenSsdWorktreeRoot { .. }
        | DagRunWorkspaceError::WorktreeInsideWorkspaceRoot { .. }
        | DagRunWorkspaceError::InvalidExternalWorktreeRoot { .. } => {
            ControlErrorCode::InvalidInput
        }
        DagRunWorkspaceError::BaselineNotPinned { .. }
        | DagRunWorkspaceError::MemberWorkspaceNotProvisioned { .. }
        | DagRunWorkspaceError::MemberModeMismatch { .. }
        | DagRunWorkspaceError::InheritWorkspaceMutated { .. }
        | DagRunWorkspaceError::InheritCannotContributeCandidate { .. }
        | DagRunWorkspaceError::ScopedSourceChanged
        | DagRunWorkspaceError::ScopedSourceMismatch
        | DagRunWorkspaceError::EmptyConvergenceCandidates { .. }
        | DagRunWorkspaceError::DuplicateConvergenceMember { .. }
        | DagRunWorkspaceError::ConvergenceCandidateMismatch { .. }
        | DagRunWorkspaceError::SettlementDiffDigestMismatch { .. } => {
            ControlErrorCode::DagConflict
        }
        DagRunWorkspaceError::SettlementBaselineConflict { .. }
        | DagRunWorkspaceError::SettlementRecoveryRequired { .. }
        | DagRunWorkspaceError::StateLayout(_) => ControlErrorCode::WorkspaceRootConflict,
        DagRunWorkspaceError::ScopedWriteModeDenied => ControlErrorCode::AuthorizationRequired,
    };
    ControlError::with_source(code, error)
}

fn map_candidate_admission_read_error(error: DagRunWorkspaceError) -> ControlError {
    match &error {
        DagRunWorkspaceError::InheritWorkspaceMutated { .. }
        | DagRunWorkspaceError::CandidateAdmissionConflict
        | DagRunWorkspaceError::CandidateAdmissionBaselineMismatch
        | DagRunWorkspaceError::CandidateAdmissionChanged
        | DagRunWorkspaceError::ScopedSourceChanged
        | DagRunWorkspaceError::ScopedSourceMismatch => {
            ControlError::with_source(ControlErrorCode::FileConflict, error)
        }
        _ => map_dag_run_workspace_error(error),
    }
}

fn map_dag_run_store_error(error: WorkspaceStoreError) -> ControlError {
    if let WorkspaceStoreError::EffectFactOutbox(ref outbox) = error {
        let code = match outbox {
            EffectFactOutboxError::ReplayConflict => ControlErrorCode::AgentDagReplayConflict,
            EffectFactOutboxError::InvalidCursor | EffectFactOutboxError::InvalidLimit { .. } => {
                ControlErrorCode::InvalidInput
            }
            EffectFactOutboxError::Delegation(_) => ControlErrorCode::AgentConflict,
            _ => ControlErrorCode::PersistenceFailure,
        };
        return ControlError::with_source(code, error);
    }
    map_dag_store_error(error)
}

#[cfg(test)]
mod tests;
