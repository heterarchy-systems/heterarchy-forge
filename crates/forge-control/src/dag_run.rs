use forge_domain::{
    ActivityId, ActivityLiveness, ActivityProjection, AgentInstanceId, AgentSessionId,
    AuthenticatedPrincipal, DagRunId, TimestampMillis,
};
use forge_persistence::{
    DagRunSettledEffectFact, DagRunSettledEffectFactParts, DagRunSettledOutboxEntry,
    EffectFactOutboxError, MAX_DAG_RUN_SETTLED_QUERY_LIMIT, WorkspaceStore, WorkspaceStoreError,
};
use forge_workspace::{
    DagRunConvergenceOutcome, DagRunMemberOutputReceipt, DagRunSettlementReceipt,
    DagRunWorkspaceError, DagRunWorkspaceReceipt, SettlementJournalState,
    capture_dag_run_member_output, converge_dag_run_candidates, inspect_dag_run_member_workspace,
    inspect_dag_run_settlement, provision_dag_run_member_workspace_in, purge_dag_run_workspaces,
    settle_dag_run_workspace,
};

use crate::AgentSessionResolveRequest;
use crate::agent::map_agent_store_error;
use crate::dag::{decode_hex_digest, map_dag_store_error};
use crate::error::{ControlError, ControlErrorCode};
use crate::service::{ForgeControl, ResolvedWorkspaceScope};

pub use forge_wire::{
    DagRunConvergeRequest, DagRunConvergenceCandidate, DagRunMemberCaptureRequest,
    DagRunPurgeRequest, DagRunSettleRequest, DagRunSettlementGetRequest, DagRunWorkspaceGetRequest,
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
        let receipt = provision_dag_run_member_workspace_in(
            &layout,
            self.dag_run_worktrees_root.as_deref(),
            Some(scope.workspace_id()),
            request.dag_run_id,
            request.member_id,
            request.mode,
            request.candidate_commit_oid.as_deref(),
            request.observed_at,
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
        if !self.committed_scope_matches_with_store(&scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(receipt)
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
        | DagRunWorkspaceError::CorruptManifest { .. } => ControlErrorCode::PersistenceFailure,
        DagRunWorkspaceError::InvalidRelativePath { .. }
        | DagRunWorkspaceError::UnsupportedWorkspaceEntry { .. } => {
            ControlErrorCode::InvalidPathKind
        }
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
        | DagRunWorkspaceError::EmptyConvergenceCandidates { .. }
        | DagRunWorkspaceError::DuplicateConvergenceMember { .. }
        | DagRunWorkspaceError::ConvergenceCandidateMismatch { .. }
        | DagRunWorkspaceError::SettlementDiffDigestMismatch { .. } => {
            ControlErrorCode::DagConflict
        }
        DagRunWorkspaceError::SettlementBaselineConflict { .. }
        | DagRunWorkspaceError::SettlementRecoveryRequired { .. }
        | DagRunWorkspaceError::StateLayout(_) => ControlErrorCode::WorkspaceRootConflict,
    };
    ControlError::with_source(code, error)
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
