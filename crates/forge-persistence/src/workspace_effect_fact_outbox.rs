//! Durable source-of-truth effect facts exported after Agent operations delegation.
//!
//! Schema v78 consolidates all effect fact kinds (`0..=6`) into a single
//! transactional SQLite table `effect_fact_outbox_entries` with a checksummed
//! typed binary `payload` BLOB and `UNIQUE(fact_kind, entity_id)` idempotency
//! fence, eliminating all per-kind child tables and `.fact` binary sidecars.

use forge_domain::{
    ActivityId, ActivityLeaseRevision, AgentAssignmentId, AgentInstanceId, AgentInstanceRevision,
    AgentSessionId, ChangeSetId, ChangeSetRevision, ChangeSetState, DagNodeId, DagNodeRevision,
    DagRevisionNumber, DiffEvidenceState, DiffId, DiffRevision, ExecutionId, ExecutionRevision,
    ExecutionState, FileMutationFailureCode, GoalId, GoalRevision, RegisteredAgentAssignment,
    RegisteredExecution, RuntimeInstanceId, TimestampMillis, VerificationInputFingerprint,
    VerificationInputId, VerificationOutputFingerprint, VerificationOutputIntegrity,
    VerificationRun, VerificationRunDisposition, WorkCreditBudget, WorkspaceId, WorkspaceRevision,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

mod assignment_submitted;
pub(crate) mod codec;
mod dag_settled;
pub(crate) mod legacy_migration;

pub(crate) use assignment_submitted::append_assignment_submitted;
pub use assignment_submitted::{
    AssignmentSourceRefError, AssignmentSubmittedEffectFact, AssignmentSubmittedSourceRef,
};
pub(crate) use dag_settled::append_dag_settled;
pub use dag_settled::{DagSettledEffectFact, DagSettledEffectFactParts};
pub(crate) use legacy_migration::{
    PreloadedLegacySidecars, migrate_to_v78, preload_legacy_settled_sidecars,
};

pub(crate) const MAX_PAGE_SIZE: u32 = 64;
const MAX_SCHEMA_SQL_BYTES: i64 = 16 * 1024;
pub(crate) const UUID_BYTES: usize = 16;
pub(crate) const DIGEST_BYTES: usize = 32;
pub(crate) const EXECUTION_TERMINAL_KIND: i64 = 0;
pub(crate) const CHANGE_SET_TERMINAL_KIND: i64 = 1;
pub(crate) const ASSIGNMENT_REVIEWED_KIND: i64 = 2;
pub(crate) const ASSIGNMENT_OFFERED_KIND: i64 = 3;
pub(crate) const ASSIGNMENT_SUBMITTED_KIND: i64 = 4;
pub const DAG_SETTLED_KIND: i64 = 5;

pub(crate) const ENTRIES_SQL: &str = "CREATE TABLE effect_fact_outbox_entries (sequence INTEGER PRIMARY KEY NOT NULL CHECK(sequence >= 1), migration_id BLOB NOT NULL CHECK(length(migration_id) = 16 AND migration_id != zeroblob(16)), destination_id BLOB NOT NULL CHECK(length(destination_id) = 16 AND destination_id != zeroblob(16)), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16 AND workspace_id != zeroblob(16)), fact_kind INTEGER NOT NULL CHECK(fact_kind BETWEEN 0 AND 6), entity_id BLOB NOT NULL CHECK(length(entity_id) = 16 AND entity_id != zeroblob(16)), payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 16384), UNIQUE(fact_kind, entity_id))";
pub(crate) const WORKSPACE_SEQUENCE_INDEX_SQL: &str = "CREATE INDEX effect_fact_outbox_workspace_sequence_idx ON effect_fact_outbox_entries(workspace_id, sequence ASC)";

const OBJECTS: [(&str, &str, &str); 2] = [
    ("table", "effect_fact_outbox_entries", ENTRIES_SQL),
    (
        "index",
        "effect_fact_outbox_workspace_sequence_idx",
        WORKSPACE_SEQUENCE_INDEX_SQL,
    ),
];

const SCHEMA_OBJECTS: [(&str, &str); 2] = [
    ("table", "effect_fact_outbox_entries"),
    ("index", "effect_fact_outbox_workspace_sequence_idx"),
];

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
    pub(crate) const fn from_parts(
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

    fn from_run(run: &VerificationRun) -> Result<Self, EffectFactOutboxError> {
        let status = run
            .terminal_status()
            .ok_or(EffectFactOutboxError::VerificationNotTerminal)?;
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
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn from_parts(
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

    fn from_execution(
        execution: &RegisteredExecution,
        verification: Option<&VerificationRun>,
    ) -> Result<Option<Self>, EffectFactOutboxError> {
        if !execution.state().is_terminal() {
            return Err(EffectFactOutboxError::ExecutionNotTerminal);
        }
        let Some(provenance) = execution.provenance() else {
            return Ok(None);
        };
        if let Some(run) = verification
            && (run.execution_id() != execution.id()
                || run.workspace_id() != execution.workspace_id())
        {
            return Err(EffectFactOutboxError::VerificationIdentityConflict);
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
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn from_parts(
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

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectFact {
    ExecutionTerminal(Box<ExecutionTerminalEffectFact>),
    ChangeSetTerminal(Box<ChangeSetTerminalEffectFact>),
    AssignmentReviewed(Box<AssignmentReviewedEffectFact>),
    AssignmentOffered(Box<AssignmentOfferedEffectFact>),
    AssignmentSubmitted(Box<AssignmentSubmittedEffectFact>),
    DagSettled(Box<DagSettledEffectFact>),
    SwarmSettled(Box<crate::SwarmSettledEffectFact>),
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
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn from_parts(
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

    fn from_assignment_review(
        assignment: &RegisteredAgentAssignment,
    ) -> Result<Self, EffectFactOutboxError> {
        let outcome = match assignment.state() {
            forge_domain::AgentAssignmentState::Accepted => AssignmentReviewedOutcome::Accepted,
            forge_domain::AgentAssignmentState::Rejected => AssignmentReviewedOutcome::Rejected,
            forge_domain::AgentAssignmentState::Offered
            | forge_domain::AgentAssignmentState::Running
            | forge_domain::AgentAssignmentState::Submitted
            | forge_domain::AgentAssignmentState::Cancelled
            | forge_domain::AgentAssignmentState::Interrupted => {
                return Err(EffectFactOutboxError::AssignmentNotReviewed);
            }
        };
        let review = assignment
            .reviewed_by()
            .ok_or(EffectFactOutboxError::CorruptRecord(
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
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn from_parts(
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

    fn from_assignment_offer(
        assignment: &RegisteredAgentAssignment,
    ) -> Result<Self, EffectFactOutboxError> {
        if assignment.origin() != forge_domain::AgentAssignmentOrigin::CoordinatorOffer {
            return Err(EffectFactOutboxError::ContinuationAdmissionFactRequired);
        }
        if assignment.state() != forge_domain::AgentAssignmentState::Offered {
            return Err(EffectFactOutboxError::AssignmentNotOffered);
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
    pub(super) const fn from_parts(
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

/// Canonical schema objects for the single-table v78 effect-fact outbox.
pub(crate) const fn schema_objects() -> [(&'static str, &'static str); 2] {
    SCHEMA_OBJECTS
}

pub(crate) fn create_schema(connection: &Connection) -> Result<(), EffectFactOutboxError> {
    connection.execute_batch(ENTRIES_SQL)?;
    connection.execute_batch(WORKSPACE_SEQUENCE_INDEX_SQL)?;
    Ok(())
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), EffectFactOutboxError> {
    for &(kind, name, expected_sql) in &OBJECTS {
        let length: Option<i64> = connection
            .query_row(
                "SELECT length(CAST(sql AS BLOB)) FROM sqlite_schema WHERE type=?1 AND name=?2",
                params![kind, name],
                |row| row.get(0),
            )
            .optional()?;
        let Some(length) = length else {
            return Err(EffectFactOutboxError::DamagedSchema(name));
        };
        if !(0..=MAX_SCHEMA_SQL_BYTES).contains(&length) {
            return Err(EffectFactOutboxError::SchemaSqlTooLarge {
                object: name,
                actual: length,
                maximum: MAX_SCHEMA_SQL_BYTES,
            });
        }
        let actual: String = connection.query_row(
            "SELECT substr(sql,1,?3) FROM sqlite_schema WHERE type=?1 AND name=?2",
            params![kind, name, MAX_SCHEMA_SQL_BYTES],
            |row| row.get(0),
        )?;
        if normalize_sql(&actual) != normalize_sql(expected_sql) {
            return Err(EffectFactOutboxError::DamagedSchema(name));
        }
    }
    Ok(())
}

fn append_unique_entry(
    connection: &Connection,
    workspace_id: WorkspaceId,
    fact: EffectFact,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let Some(delegation) = source_delegation(connection, workspace_id)? else {
        return Ok(());
    };
    let fact_kind = codec::fact_kind_for_fact(&fact);
    let entity_id = codec::entity_id_for_fact(&fact);
    if let Some((sequence, raw_migration, raw_destination, raw_workspace, payload)) = connection
        .query_row(
            "SELECT sequence, substr(migration_id,1,17), substr(destination_id,1,17), substr(workspace_id,1,17), payload FROM effect_fact_outbox_entries WHERE fact_kind=?1 AND entity_id=?2",
            params![fact_kind, entity_id.as_bytes()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?
    {
        let existing = decode_entry_row(
            sequence,
            &raw_migration,
            &raw_destination,
            &raw_workspace,
            fact_kind,
            entity_id.as_bytes(),
            &payload,
        )?;
        let expected = EffectFactOutboxEntry {
            sequence: decode_sequence(sequence)?,
            migration_id: delegation.migration_id(),
            destination_id: delegation.destination_id(),
            workspace_id: delegation.workspace_id(),
            fact,
            submitted_source_refs: None,
        };
        return if existing == expected {
            Ok(())
        } else {
            Err(EffectFactOutboxError::ReplayConflict)
        };
    }

    let payload = codec::encode_payload(&fact, None)?;
    connection.execute(
        "INSERT INTO effect_fact_outbox_entries(migration_id,destination_id,workspace_id,fact_kind,entity_id,payload) VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            delegation.migration_id().as_bytes(),
            delegation.destination_id().as_bytes(),
            delegation.workspace_id().into_uuid().as_bytes(),
            fact_kind,
            entity_id.as_bytes(),
            payload.as_slice(),
        ],
    )?;
    Ok(())
}

pub(crate) fn append_execution_terminal(
    connection: &Connection,
    execution: &RegisteredExecution,
    verification: Option<&VerificationRun>,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let Some(fact) = ExecutionTerminalEffectFact::from_execution(execution, verification)? else {
        return Ok(());
    };
    append_unique_entry(
        connection,
        execution.workspace_id(),
        EffectFact::ExecutionTerminal(Box::new(fact)),
    )
}

pub(crate) fn execution_terminal_sequence(
    connection: &Connection,
    execution_id: ExecutionId,
    execution_revision: ExecutionRevision,
    observed_at: TimestampMillis,
) -> Result<Option<i64>, EffectFactOutboxError> {
    let Some((sequence, raw_migration, raw_destination, raw_workspace, payload)) = connection
        .query_row(
            "SELECT sequence, substr(migration_id,1,17), substr(destination_id,1,17), substr(workspace_id,1,17), payload \
             FROM effect_fact_outbox_entries WHERE fact_kind=?1 AND entity_id=?2",
            params![EXECUTION_TERMINAL_KIND, execution_id.into_uuid().as_bytes()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    let entry = decode_entry_row(
        sequence,
        &raw_migration,
        &raw_destination,
        &raw_workspace,
        EXECUTION_TERMINAL_KIND,
        execution_id.into_uuid().as_bytes(),
        &payload,
    )?;
    let EffectFact::ExecutionTerminal(fact) = entry.fact() else {
        return Err(EffectFactOutboxError::CorruptRecord("fact_kind"));
    };
    if fact.execution_id() == execution_id
        && fact.execution_revision() == execution_revision
        && fact.observed_at() == observed_at
    {
        Ok(Some(sequence))
    } else {
        Ok(None)
    }
}

pub(crate) fn has_execution_terminal_fact(
    connection: &Connection,
    sequence: i64,
    execution_id: ExecutionId,
    activity_id: ActivityId,
    execution_revision: ExecutionRevision,
    execution_state: ExecutionState,
    observed_at: TimestampMillis,
) -> Result<bool, EffectFactOutboxError> {
    let Some((raw_migration, raw_destination, raw_workspace, payload)) = connection
        .query_row(
            "SELECT substr(migration_id,1,17), substr(destination_id,1,17), substr(workspace_id,1,17), payload \
             FROM effect_fact_outbox_entries WHERE sequence=?1 AND fact_kind=?2 AND entity_id=?3",
            params![
                sequence,
                EXECUTION_TERMINAL_KIND,
                execution_id.into_uuid().as_bytes(),
            ],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(false);
    };
    let entry = decode_entry_row(
        sequence,
        &raw_migration,
        &raw_destination,
        &raw_workspace,
        EXECUTION_TERMINAL_KIND,
        execution_id.into_uuid().as_bytes(),
        &payload,
    )?;
    let EffectFact::ExecutionTerminal(fact) = entry.fact() else {
        return Err(EffectFactOutboxError::CorruptRecord("fact_kind"));
    };
    Ok(fact.execution_id() == execution_id
        && fact.activity_id() == activity_id
        && fact.execution_revision() == execution_revision
        && fact.state() == execution_state
        && fact.observed_at() == observed_at)
}

pub(crate) fn append_assignment_reviewed(
    connection: &Connection,
    assignment: &RegisteredAgentAssignment,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let fact = AssignmentReviewedEffectFact::from_assignment_review(assignment)?;
    append_unique_entry(
        connection,
        fact.workspace_id(),
        EffectFact::AssignmentReviewed(Box::new(fact)),
    )
}

pub(crate) fn append_assignment_offered(
    connection: &Connection,
    assignment: &RegisteredAgentAssignment,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let fact = AssignmentOfferedEffectFact::from_assignment_offer(assignment)?;
    append_unique_entry(
        connection,
        fact.workspace_id(),
        EffectFact::AssignmentOffered(Box::new(fact)),
    )
}

pub(crate) fn read(
    connection: &Connection,
    workspace_id: WorkspaceId,
    after: u64,
    limit: u32,
) -> Result<Vec<EffectFactOutboxEntry>, EffectFactOutboxError> {
    if limit == 0 || limit > MAX_PAGE_SIZE {
        return Err(EffectFactOutboxError::InvalidLimit { limit });
    }
    let after = i64::try_from(after).map_err(|_| EffectFactOutboxError::InvalidCursor)?;
    let mut statement = connection.prepare(
        "SELECT sequence, substr(migration_id,1,17), substr(destination_id,1,17), substr(workspace_id,1,17), fact_kind, substr(entity_id,1,17), payload FROM effect_fact_outbox_entries WHERE workspace_id=?1 AND sequence>?2 ORDER BY sequence ASC LIMIT ?3",
    )?;
    let mut rows = statement.query(params![
        workspace_id.into_uuid().as_bytes(),
        after,
        i64::from(limit)
    ])?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next()? {
        let sequence: i64 = row.get(0)?;
        let migration: Vec<u8> = row.get(1)?;
        let destination: Vec<u8> = row.get(2)?;
        let workspace: Vec<u8> = row.get(3)?;
        let fact_kind: i64 = row.get(4)?;
        let entity_id: Vec<u8> = row.get(5)?;
        let payload: Vec<u8> = row.get(6)?;
        entries.push(decode_entry_row(
            sequence,
            &migration,
            &destination,
            &workspace,
            fact_kind,
            &entity_id,
            &payload,
        )?);
    }
    Ok(entries)
}

fn decode_entry_row(
    sequence: i64,
    raw_migration: &[u8],
    raw_destination: &[u8],
    raw_workspace: &[u8],
    fact_kind: i64,
    raw_entity_id: &[u8],
    payload: &[u8],
) -> Result<EffectFactOutboxEntry, EffectFactOutboxError> {
    let migration_id = decode_uuid(raw_migration, "effect_fact.migration_id")?;
    let destination_id = decode_uuid(raw_destination, "effect_fact.destination_id")?;
    let workspace_id =
        WorkspaceId::from_uuid(decode_uuid(raw_workspace, "effect_fact.workspace_id")?);
    let entity_id = decode_uuid(raw_entity_id, "effect_fact.entity_id")?;
    let (fact, submitted_source_refs) =
        codec::decode_payload(payload, fact_kind, workspace_id, entity_id)?;
    Ok(EffectFactOutboxEntry {
        sequence: decode_sequence(sequence)?,
        migration_id,
        destination_id,
        workspace_id,
        fact,
        submitted_source_refs,
    })
}

pub(crate) fn source_delegation(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> Result<
    Option<crate::workspace_agent_delegation::AgentOperationsDelegation>,
    EffectFactOutboxError,
> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < crate::workspace_agent_delegation::AGENT_OPERATIONS_DELEGATION_SCHEMA_VERSION {
        return Ok(None);
    }
    crate::workspace_agent_delegation::get(connection, workspace_id).map_err(Into::into)
}

pub(crate) fn decode_sequence(sequence: i64) -> Result<u64, EffectFactOutboxError> {
    u64::try_from(sequence)
        .ok()
        .filter(|&seq| seq >= 1)
        .ok_or(EffectFactOutboxError::CorruptRecord("effect_fact.sequence"))
}

pub(crate) fn decode_uuid(
    bytes: &[u8],
    field: &'static str,
) -> Result<Uuid, EffectFactOutboxError> {
    if bytes.len() != UUID_BYTES {
        return Err(EffectFactOutboxError::CorruptRecord(field));
    }
    Uuid::from_slice(bytes).map_err(|_| EffectFactOutboxError::CorruptRecord(field))
}

fn normalize_sql(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

#[derive(Debug, Error)]
pub enum EffectFactOutboxError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Delegation(#[from] crate::workspace_agent_delegation::AgentOperationsDelegationError),
    #[error("effect fact append requires the caller-owned source transaction")]
    MissingTransaction,
    #[error("effect fact execution is not terminal")]
    ExecutionNotTerminal,
    #[error("effect fact change set is not terminal")]
    ChangeSetNotTerminal,
    #[error("effect fact assignment has no terminal review")]
    AssignmentNotReviewed,
    #[error("effect fact assignment is not an outstanding offer")]
    AssignmentNotOffered,
    #[error("cut continuation requires its own durable admission fact")]
    ContinuationAdmissionFactRequired,
    #[error("effect fact assignment has no durable submission snapshot")]
    AssignmentNotSubmitted,
    #[error("effect fact diff evidence is not terminal")]
    DiffNotTerminal,
    #[error("effect fact verification run is not terminal")]
    VerificationNotTerminal,
    #[error("effect fact verification identity does not match the terminal execution")]
    VerificationIdentityConflict,
    #[error("effect fact retry conflicts with the durable identity")]
    ReplayConflict,
    #[error("effect fact cursor exceeds SQLite range")]
    InvalidCursor,
    #[error("effect fact page limit {limit} is outside 1..={MAX_PAGE_SIZE}")]
    InvalidLimit { limit: u32 },
    #[error("effect fact schema object is damaged: {0}")]
    DamagedSchema(&'static str),
    #[error("effect fact schema object {object} is {actual} bytes; maximum is {maximum}")]
    SchemaSqlTooLarge {
        object: &'static str,
        actual: i64,
        maximum: i64,
    },
    #[error("effect fact record is corrupt: {0}")]
    CorruptRecord(&'static str),
}
