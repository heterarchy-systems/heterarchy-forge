//! Pure effect-fact outbox DTOs and validation helpers.

use forge_domain::{
    ActivityId, ActivityLeaseRevision, AgentAssignmentId, AgentAssignmentOrigin,
    AgentAssignmentSourceRef, AgentAssignmentState, AgentInstanceId, AgentInstanceRevision,
    AgentSessionId, ChangeSetId, ChangeSetRevision, ChangeSetState, DagNodeId, DagNodeRevision,
    DagRevisionNumber, DagRunId, DiffEvidenceState, DiffId, DiffRevision, ExecutionId,
    ExecutionRevision, ExecutionState, FileMutationFailureCode, GoalEvidenceRef, GoalId,
    GoalRevision, MAX_AGENT_ASSIGNMENT_SOURCES, RegisteredAgentAssignment, RegisteredExecution,
    RuntimeInstanceId, TimestampMillis, VerificationInputFingerprint, VerificationInputId,
    VerificationOutputFingerprint, VerificationOutputIntegrity, VerificationRun,
    VerificationRunDisposition, WorkCreditBudget, WorkspaceId, WorkspaceRevision,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const DIGEST_BYTES: usize = 32;
const SOURCE_DIGEST_DOMAIN: &[u8] = b"heterarchy-forge.assignment-submitted.sources.v1\0";

/// Effect-fact kind tag for `dag.settle` terminal settlements inside `effect_fact_outbox_entries`.
pub const DAG_SETTLED_KIND: i64 = 5;

/// Effect-fact kind tag for `dag_run.settle` terminal settlements inside `effect_fact_outbox_entries`.
pub const DAG_RUN_SETTLED_KIND: i64 = 6;

/// Maximum page size accepted by DAG run settled outbox queries, matching the unified outbox bound.
pub const MAX_DAG_RUN_SETTLED_QUERY_LIMIT: u32 = 64;

/// Pure validation failure when constructing effect-fact DTOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EffectFactValidationError {
    #[error("effect fact outbox record is corrupt: {0}")]
    CorruptRecord(&'static str),
    #[error("execution is not in a terminal state")]
    ExecutionNotTerminal,
    #[error("verification run does not match the execution identity")]
    VerificationIdentityConflict,
    #[error("verification run is not in a terminal state")]
    VerificationNotTerminal,
    #[error("assignment is not in an accepted or rejected terminal state")]
    AssignmentNotReviewed,
    #[error("assignment is not in the offered state")]
    AssignmentNotOffered,
    #[error("assignment is not in the submitted state")]
    AssignmentNotSubmitted,
    #[error("continuation assignment cannot emit a Coordinator offer fact")]
    ContinuationAdmissionFactRequired,
}

/// Invalid shape of a provenance reference value, before receipt admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AssignmentSourceRefError {
    #[error("source reference ordinal is outside the bounded source list")]
    Ordinal,
    #[error("source reference evidence identity must be non-nil")]
    EvidenceIdentity,
}

/// One immutable, ordered provenance reference carried by a submitted fact.
/// The ordinal is the position in the complete source list, including URL
/// entries that are intentionally not retained here.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssignmentSubmittedSourceRef {
    ordinal: u8,
    evidence: GoalEvidenceRef,
}

impl AssignmentSubmittedSourceRef {
    /// Construct one bounded evidence reference value, without asserting that
    /// any source receipt or referenced evidence exists.
    pub fn new(ordinal: u8, evidence: GoalEvidenceRef) -> Result<Self, AssignmentSourceRefError> {
        if usize::from(ordinal) >= MAX_AGENT_ASSIGNMENT_SOURCES {
            return Err(AssignmentSourceRefError::Ordinal);
        }
        let id = match evidence {
            GoalEvidenceRef::ChangeSet(id) => id.into_uuid(),
            GoalEvidenceRef::Execution(id) => id.into_uuid(),
            GoalEvidenceRef::Approval(id) => id.into_uuid(),
            GoalEvidenceRef::Checkpoint(id) => id.into_uuid(),
        };
        if id.is_nil() {
            return Err(AssignmentSourceRefError::EvidenceIdentity);
        }
        Ok(Self { ordinal, evidence })
    }

    pub const fn ordinal(self) -> u8 {
        self.ordinal
    }

    pub const fn evidence(self) -> GoalEvidenceRef {
        self.evidence
    }
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectFactVerificationEvidence {
    input_id: VerificationInputId,
    input_fingerprint: VerificationInputFingerprint,
    disposition: VerificationRunDisposition,
    output_integrity: Option<VerificationOutputIntegrity>,
    output_fingerprint: Option<VerificationOutputFingerprint>,
}

impl EffectFactVerificationEvidence {
    #[doc(hidden)]
    pub const fn from_persisted_parts(
        input_id: VerificationInputId,
        input_fingerprint: VerificationInputFingerprint,
        disposition: VerificationRunDisposition,
        output_integrity: Option<VerificationOutputIntegrity>,
        output_fingerprint: Option<VerificationOutputFingerprint>,
    ) -> Self {
        Self {
            input_id,
            input_fingerprint,
            disposition,
            output_integrity,
            output_fingerprint,
        }
    }

    #[doc(hidden)]
    pub fn from_run(run: &VerificationRun) -> Result<Self, EffectFactValidationError> {
        let status = run
            .terminal_status()
            .ok_or(EffectFactValidationError::VerificationNotTerminal)?;
        Ok(Self {
            input_id: run.input_id(),
            input_fingerprint: run.input_fingerprint(),
            disposition: status.disposition(),
            output_integrity: status.output_integrity(),
            output_fingerprint: status.output_fingerprint(),
        })
    }

    pub const fn input_id(self) -> VerificationInputId {
        self.input_id
    }

    pub const fn input_fingerprint(self) -> VerificationInputFingerprint {
        self.input_fingerprint
    }

    pub const fn disposition(self) -> VerificationRunDisposition {
        self.disposition
    }

    pub const fn output_integrity(self) -> Option<VerificationOutputIntegrity> {
        self.output_integrity
    }

    pub const fn output_fingerprint(self) -> Option<VerificationOutputFingerprint> {
        self.output_fingerprint
    }
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionTerminalEffectFact {
    execution_id: ExecutionId,
    activity_id: ActivityId,
    execution_revision: ExecutionRevision,
    state: ExecutionState,
    observed_at: TimestampMillis,
    agent_id: AgentInstanceId,
    agent_revision: AgentInstanceRevision,
    session_id: Option<AgentSessionId>,
    goal_id: GoalId,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    node_revision: DagNodeRevision,
    verification: Option<EffectFactVerificationEvidence>,
}

impl ExecutionTerminalEffectFact {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_persisted_parts(
        execution_id: ExecutionId,
        activity_id: ActivityId,
        execution_revision: ExecutionRevision,
        state: ExecutionState,
        observed_at: TimestampMillis,
        agent_id: AgentInstanceId,
        agent_revision: AgentInstanceRevision,
        session_id: Option<AgentSessionId>,
        goal_id: GoalId,
        goal_revision: GoalRevision,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
        node_revision: DagNodeRevision,
        verification: Option<EffectFactVerificationEvidence>,
    ) -> Self {
        Self {
            execution_id,
            activity_id,
            execution_revision,
            state,
            observed_at,
            agent_id,
            agent_revision,
            session_id,
            goal_id,
            goal_revision,
            dag_revision,
            node_id,
            node_revision,
            verification,
        }
    }

    #[doc(hidden)]
    pub fn from_execution(
        execution: &RegisteredExecution,
        verification: Option<&VerificationRun>,
    ) -> Result<Option<Self>, EffectFactValidationError> {
        if !execution.state().is_terminal() {
            return Err(EffectFactValidationError::ExecutionNotTerminal);
        }
        let Some(provenance) = execution.provenance() else {
            return Ok(None);
        };
        if let Some(run) = verification
            && (run.execution_id() != execution.id()
                || run.workspace_id() != execution.workspace_id())
        {
            return Err(EffectFactValidationError::VerificationIdentityConflict);
        }
        let attribution = provenance.attribution();
        let verification = verification
            .map(EffectFactVerificationEvidence::from_run)
            .transpose()?;
        Ok(Some(Self {
            execution_id: execution.id(),
            activity_id: execution.activity_id(),
            execution_revision: execution.revision(),
            state: execution.state(),
            observed_at: execution.timestamps().updated_at(),
            agent_id: provenance.agent_id(),
            agent_revision: provenance.agent_revision(),
            session_id: provenance.session_id(),
            goal_id: attribution.goal_id(),
            goal_revision: attribution.expected_goal_revision(),
            dag_revision: attribution.dag_revision(),
            node_id: attribution.node_id(),
            node_revision: attribution.expected_node_revision(),
            verification,
        }))
    }

    pub const fn execution_id(self) -> ExecutionId {
        self.execution_id
    }

    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }

    pub const fn execution_revision(self) -> ExecutionRevision {
        self.execution_revision
    }

    pub const fn state(self) -> ExecutionState {
        self.state
    }

    pub const fn observed_at(self) -> TimestampMillis {
        self.observed_at
    }

    pub const fn agent_id(self) -> AgentInstanceId {
        self.agent_id
    }

    pub const fn agent_revision(self) -> AgentInstanceRevision {
        self.agent_revision
    }

    pub const fn session_id(self) -> Option<AgentSessionId> {
        self.session_id
    }

    pub const fn goal_id(self) -> GoalId {
        self.goal_id
    }

    pub const fn goal_revision(self) -> GoalRevision {
        self.goal_revision
    }

    pub const fn dag_revision(self) -> DagRevisionNumber {
        self.dag_revision
    }

    pub const fn node_id(self) -> DagNodeId {
        self.node_id
    }

    pub const fn node_revision(self) -> DagNodeRevision {
        self.node_revision
    }

    pub const fn verification(self) -> Option<EffectFactVerificationEvidence> {
        self.verification
    }
}

/// Durable terminal fact for one historical Activity-attributed `ChangeSet`.
/// Kept for wire and readback compatibility with migrated legacy rows.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeSetTerminalEffectFact {
    change_set_id: ChangeSetId,
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
    activity_id: ActivityId,
    runtime_instance_id: RuntimeInstanceId,
    activity_lease_revision: ActivityLeaseRevision,
    change_set_revision: ChangeSetRevision,
    state: ChangeSetState,
    failure_code: Option<FileMutationFailureCode>,
    diff_id: DiffId,
    diff_state: DiffEvidenceState,
    diff_revision: DiffRevision,
    observed_at: TimestampMillis,
    producer_agent_id: Option<AgentInstanceId>,
    producer_session_id: Option<AgentSessionId>,
}

impl ChangeSetTerminalEffectFact {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_persisted_parts(
        change_set_id: ChangeSetId,
        workspace_id: WorkspaceId,
        workspace_revision: WorkspaceRevision,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        activity_lease_revision: ActivityLeaseRevision,
        change_set_revision: ChangeSetRevision,
        state: ChangeSetState,
        failure_code: Option<FileMutationFailureCode>,
        diff_id: DiffId,
        diff_state: DiffEvidenceState,
        diff_revision: DiffRevision,
        observed_at: TimestampMillis,
        producer_agent_id: Option<AgentInstanceId>,
        producer_session_id: Option<AgentSessionId>,
    ) -> Self {
        Self {
            change_set_id,
            workspace_id,
            workspace_revision,
            activity_id,
            runtime_instance_id,
            activity_lease_revision,
            change_set_revision,
            state,
            failure_code,
            diff_id,
            diff_state,
            diff_revision,
            observed_at,
            producer_agent_id,
            producer_session_id,
        }
    }

    pub const fn change_set_id(self) -> ChangeSetId {
        self.change_set_id
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn workspace_revision(self) -> WorkspaceRevision {
        self.workspace_revision
    }

    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }

    pub const fn runtime_instance_id(self) -> RuntimeInstanceId {
        self.runtime_instance_id
    }

    pub const fn activity_lease_revision(self) -> ActivityLeaseRevision {
        self.activity_lease_revision
    }

    pub const fn change_set_revision(self) -> ChangeSetRevision {
        self.change_set_revision
    }

    pub const fn state(self) -> ChangeSetState {
        self.state
    }

    pub const fn failure_code(self) -> Option<FileMutationFailureCode> {
        self.failure_code
    }

    pub const fn diff_id(self) -> DiffId {
        self.diff_id
    }

    pub const fn diff_state(self) -> DiffEvidenceState {
        self.diff_state
    }

    pub const fn diff_revision(self) -> DiffRevision {
        self.diff_revision
    }

    pub const fn observed_at(self) -> TimestampMillis {
        self.observed_at
    }

    pub const fn producer_agent_id(self) -> Option<AgentInstanceId> {
        self.producer_agent_id
    }

    pub const fn producer_session_id(self) -> Option<AgentSessionId> {
        self.producer_session_id
    }
}

/// Terminal Main review outcome recorded by one assignment-review fact.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssignmentReviewedOutcome {
    Accepted,
    Rejected,
}

/// Durable terminal fact for one explicit Main assignment review.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssignmentReviewedEffectFact {
    assignment_id: AgentAssignmentId,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_id: GoalId,
    node_id: DagNodeId,
    target_agent_id: AgentInstanceId,
    target_session_id: Option<AgentSessionId>,
    outcome: AssignmentReviewedOutcome,
    credit_budget: Option<WorkCreditBudget>,
    reviewer_agent_id: AgentInstanceId,
    reviewer_session_id: Option<AgentSessionId>,
    result_digest: Option<[u8; DIGEST_BYTES]>,
    observed_at: TimestampMillis,
}

impl AssignmentReviewedEffectFact {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_persisted_parts(
        assignment_id: AgentAssignmentId,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        goal_id: GoalId,
        node_id: DagNodeId,
        target_agent_id: AgentInstanceId,
        target_session_id: Option<AgentSessionId>,
        outcome: AssignmentReviewedOutcome,
        credit_budget: Option<WorkCreditBudget>,
        reviewer_agent_id: AgentInstanceId,
        reviewer_session_id: Option<AgentSessionId>,
        result_digest: Option<[u8; DIGEST_BYTES]>,
        observed_at: TimestampMillis,
    ) -> Self {
        Self {
            assignment_id,
            workspace_id,
            activity_id,
            goal_id,
            node_id,
            target_agent_id,
            target_session_id,
            outcome,
            credit_budget,
            reviewer_agent_id,
            reviewer_session_id,
            result_digest,
            observed_at,
        }
    }

    #[doc(hidden)]
    pub fn from_assignment_review(
        assignment: &RegisteredAgentAssignment,
    ) -> Result<Self, EffectFactValidationError> {
        let outcome = match assignment.state() {
            AgentAssignmentState::Accepted => AssignmentReviewedOutcome::Accepted,
            AgentAssignmentState::Rejected => AssignmentReviewedOutcome::Rejected,
            AgentAssignmentState::Offered
            | AgentAssignmentState::Running
            | AgentAssignmentState::Submitted
            | AgentAssignmentState::Cancelled
            | AgentAssignmentState::Interrupted => {
                return Err(EffectFactValidationError::AssignmentNotReviewed);
            }
        };
        let review = assignment
            .reviewed_by()
            .ok_or(EffectFactValidationError::CorruptRecord(
                "effect_fact.assignment_reviewer",
            ))?;
        let result_digest = assignment
            .result()
            .map(|result| Sha256::digest(result.report().as_bytes()).into());
        Ok(Self {
            assignment_id: assignment.id(),
            workspace_id: assignment.workspace_id(),
            activity_id: assignment.activity_id(),
            goal_id: assignment.goal_id(),
            node_id: assignment.node_id(),
            target_agent_id: assignment.target().agent_id(),
            target_session_id: Some(assignment.target().session_id()),
            outcome,
            credit_budget: assignment.credit_budget(),
            reviewer_agent_id: review.agent_id(),
            reviewer_session_id: Some(review.session_id()),
            result_digest,
            observed_at: assignment.updated_at(),
        })
    }

    pub const fn assignment_id(self) -> AgentAssignmentId {
        self.assignment_id
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }

    pub const fn goal_id(self) -> GoalId {
        self.goal_id
    }

    pub const fn node_id(self) -> DagNodeId {
        self.node_id
    }

    pub const fn target_agent_id(self) -> AgentInstanceId {
        self.target_agent_id
    }

    pub const fn target_session_id(self) -> Option<AgentSessionId> {
        self.target_session_id
    }

    pub const fn outcome(self) -> AssignmentReviewedOutcome {
        self.outcome
    }

    pub const fn credit_budget(self) -> Option<WorkCreditBudget> {
        self.credit_budget
    }

    pub const fn reviewer_agent_id(self) -> AgentInstanceId {
        self.reviewer_agent_id
    }

    pub const fn reviewer_session_id(self) -> Option<AgentSessionId> {
        self.reviewer_session_id
    }

    pub const fn result_digest(self) -> Option<[u8; DIGEST_BYTES]> {
        self.result_digest
    }

    pub const fn observed_at(self) -> TimestampMillis {
        self.observed_at
    }
}

/// Durable first-work receipt for one assignment offer.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssignmentOfferedEffectFact {
    assignment_id: AgentAssignmentId,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_id: GoalId,
    node_id: DagNodeId,
    target_agent_id: AgentInstanceId,
    target_session_id: Option<AgentSessionId>,
    credit_budget: Option<WorkCreditBudget>,
    offered_at: TimestampMillis,
}

impl AssignmentOfferedEffectFact {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_persisted_parts(
        assignment_id: AgentAssignmentId,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        goal_id: GoalId,
        node_id: DagNodeId,
        target_agent_id: AgentInstanceId,
        target_session_id: Option<AgentSessionId>,
        credit_budget: Option<WorkCreditBudget>,
        offered_at: TimestampMillis,
    ) -> Self {
        Self {
            assignment_id,
            workspace_id,
            activity_id,
            goal_id,
            node_id,
            target_agent_id,
            target_session_id,
            credit_budget,
            offered_at,
        }
    }

    #[doc(hidden)]
    pub fn from_assignment_offer(
        assignment: &RegisteredAgentAssignment,
    ) -> Result<Self, EffectFactValidationError> {
        if assignment.origin() != AgentAssignmentOrigin::CoordinatorOffer {
            return Err(EffectFactValidationError::ContinuationAdmissionFactRequired);
        }
        if assignment.state() != AgentAssignmentState::Offered {
            return Err(EffectFactValidationError::AssignmentNotOffered);
        }
        Ok(Self {
            assignment_id: assignment.id(),
            workspace_id: assignment.workspace_id(),
            activity_id: assignment.activity_id(),
            goal_id: assignment.goal_id(),
            node_id: assignment.node_id(),
            target_agent_id: assignment.target().agent_id(),
            target_session_id: Some(assignment.target().session_id()),
            credit_budget: assignment.credit_budget(),
            offered_at: assignment.updated_at(),
        })
    }

    pub const fn assignment_id(self) -> AgentAssignmentId {
        self.assignment_id
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }

    pub const fn goal_id(self) -> GoalId {
        self.goal_id
    }

    pub const fn node_id(self) -> DagNodeId {
        self.node_id
    }

    pub const fn target_agent_id(self) -> AgentInstanceId {
        self.target_agent_id
    }

    pub const fn target_session_id(self) -> Option<AgentSessionId> {
        self.target_session_id
    }

    pub const fn credit_budget(self) -> Option<WorkCreditBudget> {
        self.credit_budget
    }

    pub const fn offered_at(self) -> TimestampMillis {
        self.offered_at
    }
}

/// Ordered source summary carried inside [`AssignmentSubmittedEffectFact`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubmissionSources {
    count: u8,
    kinds: [u8; MAX_AGENT_ASSIGNMENT_SOURCES],
    digest: Option<[u8; DIGEST_BYTES]>,
}

impl SubmissionSources {
    const fn empty() -> Self {
        Self {
            count: 0,
            kinds: [0; MAX_AGENT_ASSIGNMENT_SOURCES],
            digest: None,
        }
    }

    pub fn from_sources(
        sources: &[AgentAssignmentSourceRef],
    ) -> Result<Self, EffectFactValidationError> {
        let mut encoded = Self::empty();
        encoded.count = checked_source_count(sources.len())?;
        if sources.is_empty() {
            return Ok(encoded);
        }
        let mut hash = Sha256::new();
        hash.update(SOURCE_DIGEST_DOMAIN);
        hash.update(u64::from(encoded.count).to_be_bytes());
        for (ordinal, source) in sources.iter().enumerate() {
            match source {
                AgentAssignmentSourceRef::Url(url) => {
                    hash.update([0]);
                    let length = u64::try_from(url.as_str().len()).map_err(|_| {
                        EffectFactValidationError::CorruptRecord("effect_fact.source_length")
                    })?;
                    hash.update(length.to_be_bytes());
                    hash.update(url.as_str().as_bytes());
                }
                AgentAssignmentSourceRef::Provenance(evidence) => {
                    encoded.kinds[ordinal] = 1;
                    hash.update([1]);
                    hash.update(17_u64.to_be_bytes());
                    let (tag, id) = match evidence {
                        GoalEvidenceRef::ChangeSet(id) => (0, id.into_uuid()),
                        GoalEvidenceRef::Execution(id) => (1, id.into_uuid()),
                        GoalEvidenceRef::Approval(id) => (2, id.into_uuid()),
                        GoalEvidenceRef::Checkpoint(id) => (3, id.into_uuid()),
                    };
                    hash.update([tag]);
                    hash.update(id.as_bytes());
                }
            }
        }
        encoded.digest = Some(hash.finalize().into());
        Ok(encoded)
    }

    pub fn decode(
        count: i64,
        kinds: Option<&[u8]>,
        digests: Option<&[u8]>,
    ) -> Result<Self, EffectFactValidationError> {
        let count = usize::try_from(count)
            .map_err(|_| EffectFactValidationError::CorruptRecord("effect_fact.source_count"))?;
        let mut sources = Self::empty();
        sources.count = checked_source_count(count)?;
        if count == 0 && kinds.is_none() && digests.is_none() {
            return Ok(sources);
        }
        let (Some(kinds), Some(digests)) = (kinds, digests) else {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.sources",
            ));
        };
        if count == 0
            || kinds.len() != count
            || digests.len() != DIGEST_BYTES
            || kinds.iter().any(|&kind| kind > 1)
        {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.sources",
            ));
        }
        sources.kinds[..count].copy_from_slice(kinds);
        sources.digest =
            Some(digests.try_into().map_err(|_| {
                EffectFactValidationError::CorruptRecord("effect_fact.source_digests")
            })?);
        Ok(sources)
    }

    pub fn kinds(&self) -> Option<&[u8]> {
        (self.count != 0).then(|| &self.kinds[..usize::from(self.count)])
    }

    pub const fn digests(&self) -> Option<[u8; DIGEST_BYTES]> {
        self.digest
    }
}

fn checked_source_count(count: usize) -> Result<u8, EffectFactValidationError> {
    if count > MAX_AGENT_ASSIGNMENT_SOURCES {
        return Err(EffectFactValidationError::CorruptRecord(
            "effect_fact.source_count",
        ));
    }
    u8::try_from(count)
        .map_err(|_| EffectFactValidationError::CorruptRecord("effect_fact.source_count"))
}

/// Immutable submission evidence, with at most 32 ordered source kinds.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssignmentSubmittedEffectFact {
    assignment_id: AgentAssignmentId,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_id: GoalId,
    node_id: DagNodeId,
    target_agent_id: AgentInstanceId,
    target_session_id: Option<AgentSessionId>,
    sources: SubmissionSources,
    result_digest: Option<[u8; DIGEST_BYTES]>,
    submitted_at: TimestampMillis,
}

impl AssignmentSubmittedEffectFact {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_persisted_parts(
        assignment_id: AgentAssignmentId,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        goal_id: GoalId,
        node_id: DagNodeId,
        target_agent_id: AgentInstanceId,
        target_session_id: Option<AgentSessionId>,
        sources: SubmissionSources,
        result_digest: Option<[u8; DIGEST_BYTES]>,
        submitted_at: TimestampMillis,
    ) -> Self {
        Self {
            assignment_id,
            workspace_id,
            activity_id,
            goal_id,
            node_id,
            target_agent_id,
            target_session_id,
            sources,
            result_digest,
            submitted_at,
        }
    }

    #[doc(hidden)]
    pub fn from_assignment_submit(
        assignment: &RegisteredAgentAssignment,
        submitted_at: TimestampMillis,
    ) -> Result<Self, EffectFactValidationError> {
        match assignment.state() {
            AgentAssignmentState::Submitted
            | AgentAssignmentState::Accepted
            | AgentAssignmentState::Rejected => {}
            AgentAssignmentState::Offered
            | AgentAssignmentState::Running
            | AgentAssignmentState::Cancelled
            | AgentAssignmentState::Interrupted => {
                return Err(EffectFactValidationError::AssignmentNotSubmitted);
            }
        }
        let result = assignment
            .result()
            .ok_or(EffectFactValidationError::AssignmentNotSubmitted)?;
        Ok(Self {
            assignment_id: assignment.id(),
            workspace_id: assignment.workspace_id(),
            activity_id: assignment.activity_id(),
            goal_id: assignment.goal_id(),
            node_id: assignment.node_id(),
            target_agent_id: assignment.target().agent_id(),
            target_session_id: Some(assignment.target().session_id()),
            sources: SubmissionSources::from_sources(result.sources())?,
            result_digest: Some(Sha256::digest(result.report().as_bytes()).into()),
            submitted_at,
        })
    }

    pub const fn assignment_id(&self) -> AgentAssignmentId {
        self.assignment_id
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(&self) -> ActivityId {
        self.activity_id
    }

    pub const fn goal_id(&self) -> GoalId {
        self.goal_id
    }

    pub const fn node_id(&self) -> DagNodeId {
        self.node_id
    }

    pub const fn target_agent_id(&self) -> AgentInstanceId {
        self.target_agent_id
    }

    pub const fn target_session_id(&self) -> Option<AgentSessionId> {
        self.target_session_id
    }

    pub const fn source_count(&self) -> u8 {
        self.sources.count
    }

    /// SHA-256 of the ordered source listing, or `None` when empty.
    pub fn source_digests(&self) -> Option<[u8; DIGEST_BYTES]> {
        self.sources.digests()
    }

    /// Ordered one-byte source tags: 0 URL, 1 provenance; `None` when empty.
    pub fn source_kinds(&self) -> Option<&[u8]> {
        self.sources.kinds()
    }

    pub const fn result_digest(&self) -> Option<[u8; DIGEST_BYTES]> {
        self.result_digest
    }

    pub const fn submitted_at(&self) -> TimestampMillis {
        self.submitted_at
    }
}

/// Parameters constructing one [`DagSettledEffectFact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagSettledEffectFactParts {
    pub settlement_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub activity_id: ActivityId,
    pub goal_id: GoalId,
    pub goal_revision: GoalRevision,
    pub dag_revision: DagRevisionNumber,
    pub settled_file_count: u64,
    pub settled_tree_digest: [u8; DIGEST_BYTES],
    pub coordinator_agent_id: AgentInstanceId,
    pub coordinator_session_id: Option<AgentSessionId>,
    pub settled_at: TimestampMillis,
}

/// Immutable terminal settlement fact emitted when `dag.settle` reaches `Applied`.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DagSettledEffectFact {
    settlement_id: Uuid,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    settled_file_count: u64,
    settled_tree_digest: [u8; DIGEST_BYTES],
    coordinator_agent_id: AgentInstanceId,
    coordinator_session_id: Option<AgentSessionId>,
    settled_at: TimestampMillis,
}

impl DagSettledEffectFact {
    /// Construct and validate a terminal `DagSettled` outbox fact.
    pub fn from_parts(parts: DagSettledEffectFactParts) -> Result<Self, EffectFactValidationError> {
        if parts.settlement_id.is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.settlement_id",
            ));
        }
        if parts.workspace_id.into_uuid().is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.workspace_id",
            ));
        }
        if parts.activity_id.into_uuid().is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.activity_id",
            ));
        }
        if parts.goal_id.into_uuid().is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.goal_id",
            ));
        }
        if parts.coordinator_agent_id.into_uuid().is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.coordinator_agent_id",
            ));
        }
        if parts
            .coordinator_session_id
            .is_some_and(|id| id.into_uuid().is_nil())
        {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.coordinator_session_id",
            ));
        }
        if parts.settled_tree_digest == [0_u8; DIGEST_BYTES] {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.settled_tree_digest",
            ));
        }
        if i64::try_from(parts.settled_file_count).is_err() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.settled_file_count",
            ));
        }
        Ok(Self {
            settlement_id: parts.settlement_id,
            workspace_id: parts.workspace_id,
            activity_id: parts.activity_id,
            goal_id: parts.goal_id,
            goal_revision: parts.goal_revision,
            dag_revision: parts.dag_revision,
            settled_file_count: parts.settled_file_count,
            settled_tree_digest: parts.settled_tree_digest,
            coordinator_agent_id: parts.coordinator_agent_id,
            coordinator_session_id: parts.coordinator_session_id,
            settled_at: parts.settled_at,
        })
    }

    pub const fn settlement_id(self) -> Uuid {
        self.settlement_id
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }

    pub const fn goal_id(self) -> GoalId {
        self.goal_id
    }

    pub const fn goal_revision(self) -> GoalRevision {
        self.goal_revision
    }

    pub const fn dag_revision(self) -> DagRevisionNumber {
        self.dag_revision
    }

    pub const fn settled_file_count(self) -> u64 {
        self.settled_file_count
    }

    pub const fn settled_tree_digest(self) -> [u8; DIGEST_BYTES] {
        self.settled_tree_digest
    }

    pub const fn coordinator_agent_id(self) -> AgentInstanceId {
        self.coordinator_agent_id
    }

    pub const fn coordinator_session_id(self) -> Option<AgentSessionId> {
        self.coordinator_session_id
    }

    pub const fn settled_at(self) -> TimestampMillis {
        self.settled_at
    }
}

/// Parameters constructing one [`DagRunSettledEffectFact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagRunSettledEffectFactParts {
    pub settlement_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub activity_id: Option<ActivityId>,
    pub dag_run_id: DagRunId,
    pub settled_file_count: u64,
    pub settled_tree_digest: [u8; DIGEST_BYTES],
    pub converged_diff_digest: [u8; DIGEST_BYTES],
    pub coordinator_agent_id: AgentInstanceId,
    pub coordinator_session_id: Option<AgentSessionId>,
    pub settled_at: TimestampMillis,
}

/// Immutable terminal settlement fact emitted when a DAG run settles to `<workspace_root>`.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DagRunSettledEffectFact {
    settlement_id: Uuid,
    workspace_id: WorkspaceId,
    activity_id: Option<ActivityId>,
    dag_run_id: DagRunId,
    settled_file_count: u64,
    settled_tree_digest: [u8; DIGEST_BYTES],
    converged_diff_digest: [u8; DIGEST_BYTES],
    coordinator_agent_id: AgentInstanceId,
    coordinator_session_id: Option<AgentSessionId>,
    settled_at: TimestampMillis,
}

impl DagRunSettledEffectFact {
    /// Construct and validate a terminal `DagRunSettled` outbox fact.
    pub fn from_parts(
        parts: DagRunSettledEffectFactParts,
    ) -> Result<Self, EffectFactValidationError> {
        if parts.settlement_id.is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.dag_run_settlement_id",
            ));
        }
        if parts.workspace_id.into_uuid().is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.workspace_id",
            ));
        }
        if parts.activity_id.is_some_and(|id| id.into_uuid().is_nil()) {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.activity_id",
            ));
        }
        if parts.dag_run_id.into_uuid().is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.dag_run_id",
            ));
        }
        if parts.coordinator_agent_id.into_uuid().is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.coordinator_agent_id",
            ));
        }
        if parts
            .coordinator_session_id
            .is_some_and(|id| id.into_uuid().is_nil())
        {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.coordinator_session_id",
            ));
        }
        if parts.settled_tree_digest == [0_u8; DIGEST_BYTES] {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.settled_tree_digest",
            ));
        }
        if parts.converged_diff_digest == [0_u8; DIGEST_BYTES] {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.converged_diff_digest",
            ));
        }
        if i64::try_from(parts.settled_file_count).is_err() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.settled_file_count",
            ));
        }
        Ok(Self {
            settlement_id: parts.settlement_id,
            workspace_id: parts.workspace_id,
            activity_id: parts.activity_id,
            dag_run_id: parts.dag_run_id,
            settled_file_count: parts.settled_file_count,
            settled_tree_digest: parts.settled_tree_digest,
            converged_diff_digest: parts.converged_diff_digest,
            coordinator_agent_id: parts.coordinator_agent_id,
            coordinator_session_id: parts.coordinator_session_id,
            settled_at: parts.settled_at,
        })
    }

    pub const fn settlement_id(self) -> Uuid {
        self.settlement_id
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(self) -> Option<ActivityId> {
        self.activity_id
    }

    pub const fn dag_run_id(self) -> DagRunId {
        self.dag_run_id
    }

    pub const fn settled_file_count(self) -> u64 {
        self.settled_file_count
    }

    pub const fn settled_tree_digest(self) -> [u8; DIGEST_BYTES] {
        self.settled_tree_digest
    }

    pub const fn converged_diff_digest(self) -> [u8; DIGEST_BYTES] {
        self.converged_diff_digest
    }

    pub const fn coordinator_agent_id(self) -> AgentInstanceId {
        self.coordinator_agent_id
    }

    pub const fn coordinator_session_id(self) -> Option<AgentSessionId> {
        self.coordinator_session_id
    }

    pub const fn settled_at(self) -> TimestampMillis {
        self.settled_at
    }
}

/// Sequenced outbox record returned when enqueuing or querying `DAG_RUN_SETTLED_KIND = 6` entries.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagRunSettledOutboxEntry {
    sequence: u64,
    migration_id: Uuid,
    destination_id: Uuid,
    workspace_id: WorkspaceId,
    fact: DagRunSettledEffectFact,
}

impl DagRunSettledOutboxEntry {
    #[doc(hidden)]
    pub fn from_persisted_parts(
        sequence: u64,
        migration_id: Uuid,
        destination_id: Uuid,
        workspace_id: WorkspaceId,
        fact: DagRunSettledEffectFact,
    ) -> Result<Self, EffectFactValidationError> {
        if sequence == 0 || i64::try_from(sequence).is_err() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.sequence",
            ));
        }
        if migration_id.is_nil() || destination_id.is_nil() || workspace_id.into_uuid().is_nil() {
            return Err(EffectFactValidationError::CorruptRecord(
                "effect_fact.header",
            ));
        }
        Ok(Self {
            sequence,
            migration_id,
            destination_id,
            workspace_id,
            fact,
        })
    }

    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    pub const fn migration_id(self) -> Uuid {
        self.migration_id
    }

    pub const fn destination_id(self) -> Uuid {
        self.destination_id
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn fact(&self) -> &DagRunSettledEffectFact {
        &self.fact
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectFact {
    ExecutionTerminal(Box<ExecutionTerminalEffectFact>),
    ChangeSetTerminal(Box<ChangeSetTerminalEffectFact>),
    AssignmentReviewed(Box<AssignmentReviewedEffectFact>),
    AssignmentOffered(Box<AssignmentOfferedEffectFact>),
    AssignmentSubmitted(Box<AssignmentSubmittedEffectFact>),
    DagSettled(Box<DagSettledEffectFact>),
    DagRunSettled(Box<DagRunSettledEffectFact>),
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectFactOutboxEntry {
    sequence: u64,
    migration_id: Uuid,
    destination_id: Uuid,
    workspace_id: WorkspaceId,
    fact: EffectFact,
    submitted_source_refs: Option<Box<[AssignmentSubmittedSourceRef]>>,
}

impl EffectFactOutboxEntry {
    #[doc(hidden)]
    pub const fn from_persisted_parts(
        sequence: u64,
        migration_id: Uuid,
        destination_id: Uuid,
        workspace_id: WorkspaceId,
        fact: EffectFact,
        submitted_source_refs: Option<Box<[AssignmentSubmittedSourceRef]>>,
    ) -> Self {
        Self {
            sequence,
            migration_id,
            destination_id,
            workspace_id,
            fact,
            submitted_source_refs,
        }
    }

    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub const fn migration_id(&self) -> Uuid {
        self.migration_id
    }

    pub const fn destination_id(&self) -> Uuid {
        self.destination_id
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn fact(&self) -> &EffectFact {
        &self.fact
    }

    pub fn submitted_source_refs(&self) -> Option<&[AssignmentSubmittedSourceRef]> {
        self.submitted_source_refs.as_deref()
    }
}
