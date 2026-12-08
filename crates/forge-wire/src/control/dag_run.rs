//! Pure DAG run workspace isolation, convergence, settlement, and purge request DTOs.

use forge_domain::{
    ActivityId, AgentInstanceId, AgentSessionId, AuthenticatedPrincipal, DagRunId, DagRunMemberId,
    DagRunWorkspaceMode, TimestampMillis,
};
use uuid::Uuid;

use super::scope::ResolvedWorkspaceScope;

/// Maximum number of DAG run convergence candidates accepted in one request.
pub const MAX_DAG_RUN_CONVERGENCE_CANDIDATES: usize = 64;

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunWorkspaceProvisionRequest {
    pub scope: ResolvedWorkspaceScope,
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
    pub dag_run_id: DagRunId,
    pub member_id: DagRunMemberId,
    pub mode: DagRunWorkspaceMode,
    pub candidate_commit_oid: Option<String>,
    pub observed_at: TimestampMillis,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunWorkspaceGetRequest {
    pub scope: ResolvedWorkspaceScope,
    pub dag_run_id: DagRunId,
    pub member_id: DagRunMemberId,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunMemberCaptureRequest {
    pub scope: ResolvedWorkspaceScope,
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
    pub dag_run_id: DagRunId,
    pub member_id: DagRunMemberId,
    pub captured_at: TimestampMillis,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunConvergenceCandidate {
    pub member_id: DagRunMemberId,
    pub expected_output_commit_oid: Option<String>,
    pub expected_diff_digest: Option<[u8; 32]>,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunConvergeRequest {
    pub scope: ResolvedWorkspaceScope,
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
    pub dag_run_id: DagRunId,
    pub candidates: Vec<DagRunConvergenceCandidate>,
    pub observed_at: TimestampMillis,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunSettleRequest {
    pub scope: ResolvedWorkspaceScope,
    pub activity_id: Option<ActivityId>,
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
    pub coordinator_agent_id: AgentInstanceId,
    pub dag_run_id: DagRunId,
    pub settlement_id: Uuid,
    pub converged_commit_oid: String,
    pub expected_diff_digest: Option<[u8; 32]>,
    pub settled_at: TimestampMillis,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunSettlementGetRequest {
    pub scope: ResolvedWorkspaceScope,
    pub dag_run_id: DagRunId,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunPurgeRequest {
    pub scope: ResolvedWorkspaceScope,
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
    pub dag_run_id: DagRunId,
}
