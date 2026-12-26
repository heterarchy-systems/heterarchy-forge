//! Workspace-local durable authority for connected Agent assignments.
//!
//! This module records offers, exact claims, bounded participant results, and
//! explicit Main review. It does not create Goals/DAGs, provision worktrees,
//! launch providers, or infer native effect completion.

use forge_domain::{
    AcknowledgeAgentAssignmentCancellation, ActivityCoordinatorActor, ActivityId,
    AgentAssignmentCoordinator, AgentAssignmentId, AgentAssignmentResult,
    AgentAssignmentResultError, AgentAssignmentRevision, AgentAssignmentSourceRef,
    AgentAssignmentSourceUrl, AgentAssignmentState, AgentAssignmentSummary, AgentAssignmentTarget,
    AgentAssignmentTransitionError, AgentAssignmentWorktreeReceipt, AgentInstanceId,
    AgentInstanceRevision, AgentSessionId, AuthenticatedPrincipal, CancelAgentAssignment,
    ClaimAgentAssignment, DagHeadRevision, DagNodeId, DagNodeRevision, DagRevisionNumber,
    EvaluationClockReading, EvaluationReviewReceipt, EvaluationSubmissionReceipt, ForgeBackendId,
    GoalEvidenceRef, GoalId, GoalRevision, InterruptAgentAssignment, MAX_AGENT_ASSIGNMENT_SOURCES,
    MAX_AGENT_ASSIGNMENTS_PER_WORKSPACE, OfferAgentAssignment, RegisteredAgentAssignment,
    ReviewAgentAssignment, SubmitAgentAssignment, TimestampMillis, WorkCreditBudget, WorkspaceId,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use thiserror::Error;
use uuid::Uuid;

use crate::workspace_agents::{self, AgentStoreError};
use crate::workspace_coordinators::{self, CoordinatorStoreError};
use crate::workspace_dags::{self, DagStoreError};
use crate::workspace_goals::{self, GoalStoreError};

mod codec;
mod schema;
mod table_sql;

use codec::{decode_assignment, decode_raw, decode_summary};
pub(crate) use schema::{create_schema, migrate_v78_schema, schema_objects, validate_schema};
pub(crate) use table_sql::{AGENT_ASSIGNMENTS_COPY_COLUMNS_SQL, AGENT_ASSIGNMENTS_TABLE_SQL};

pub use forge_wire::{
    AgentAssignmentOfferSealAuthority, AgentAssignmentOfferSealSnapshot, DagNodeAssignmentSnapshot,
};

pub(crate) const AGENT_ASSIGNMENT_SOURCES_TABLE_SQL: &str = "CREATE TABLE agent_assignment_sources (assignment_id BLOB NOT NULL REFERENCES agent_assignments(assignment_id), ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 0 AND 31), source_kind INTEGER NOT NULL CHECK(source_kind IN (0, 1)), source_url TEXT CHECK(source_url IS NULL OR length(CAST(source_url AS BLOB)) BETWEEN 1 AND 2048), provenance_kind INTEGER CHECK(provenance_kind IS NULL OR provenance_kind IN (0, 1, 2, 3)), provenance_id BLOB CHECK(provenance_id IS NULL OR length(provenance_id) = 16), PRIMARY KEY(assignment_id, ordinal), CHECK((source_kind = 0 AND source_url IS NOT NULL AND provenance_kind IS NULL AND provenance_id IS NULL) OR (source_kind = 1 AND source_url IS NULL AND provenance_kind IS NOT NULL AND provenance_id IS NOT NULL)))";
pub(crate) const AGENT_ASSIGNMENTS_WORKSPACE_STATE_INDEX_SQL: &str = "CREATE INDEX agent_assignments_workspace_state_idx ON agent_assignments(workspace_id, state, updated_at_ms DESC, assignment_id DESC)";
pub(crate) const AGENT_ASSIGNMENTS_WORKSPACE_ACTIVITY_INDEX_SQL: &str = "CREATE INDEX agent_assignments_workspace_activity_idx ON agent_assignments(workspace_id, activity_id, updated_at_ms DESC, assignment_id DESC)";
pub(crate) const AGENT_ASSIGNMENTS_ACTIVE_NODE_INDEX_SQL: &str = "CREATE UNIQUE INDEX agent_assignments_active_node_idx ON agent_assignments(workspace_id, goal_id, dag_revision, node_id) WHERE state IN (0, 1, 2)";
pub(crate) const AGENT_ASSIGNMENTS_ACTIVE_AGENT_INDEX_SQL: &str = "CREATE UNIQUE INDEX agent_assignments_active_agent_idx ON agent_assignments(workspace_id, target_agent_id) WHERE state IN (0, 1, 2)";
pub(crate) const AGENT_ASSIGNMENT_OFFER_SEALS_TABLE_SQL: &str = "CREATE TABLE agent_assignment_offer_seals (workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), activity_id BLOB NOT NULL REFERENCES activities(activity_id) CHECK(length(activity_id) = 16), assignment_id BLOB NOT NULL CHECK(length(assignment_id) = 16), authority_kind INTEGER NOT NULL CHECK(authority_kind IN (0, 1)), coordinator_agent_id BLOB CHECK(coordinator_agent_id IS NULL OR length(coordinator_agent_id) = 16), coordinator_session_id BLOB CHECK(coordinator_session_id IS NULL OR length(coordinator_session_id) = 16), expected_coordinator_revision INTEGER CHECK(expected_coordinator_revision IS NULL OR expected_coordinator_revision >= 1), sealed_at_ms INTEGER NOT NULL CHECK(sealed_at_ms >= 0), PRIMARY KEY(workspace_id, activity_id, assignment_id), CHECK((authority_kind = 0 AND coordinator_agent_id IS NULL AND coordinator_session_id IS NULL AND expected_coordinator_revision IS NULL) OR (authority_kind = 1 AND coordinator_agent_id IS NOT NULL AND coordinator_session_id IS NOT NULL AND expected_coordinator_revision IS NOT NULL)))";
const AGENT_ASSIGNMENT_OFFER_SEALS_NO_UPDATE_TRIGGER_SQL: &str = "CREATE TRIGGER agent_assignment_offer_seals_no_update BEFORE UPDATE ON agent_assignment_offer_seals BEGIN SELECT RAISE(ABORT, 'assignment offer seals are immutable'); END";
const AGENT_ASSIGNMENT_OFFER_SEALS_NO_DELETE_TRIGGER_SQL: &str = "CREATE TRIGGER agent_assignment_offer_seals_no_delete BEFORE DELETE ON agent_assignment_offer_seals BEGIN SELECT RAISE(ABORT, 'assignment offer seals are permanent'); END";

const ID_BYTES: usize = 16;
const GIT_OBJECT_BYTES: usize = 20;
const MAX_SCHEMA_SQL_BYTES: usize = 16 * 1024;
const MAX_SCHEMA_METADATA_ROWS: usize = 64;
const MAX_LIST_RESULTS: u32 = 256;

const ASSIGNMENT_QUERY: &str = "SELECT assignment_id, workspace_id, activity_id, goal_id,
       goal_created_at_ms, goal_revision, dag_revision, dag_head_revision, node_id, node_revision,
       coordinator_agent_id, coordinator_session_id, coordinator_principal_kind,
       coordinator_principal_id, coordinator_revision, target_agent_id, target_session_id,
       target_principal_kind, target_principal_id, target_agent_revision, state,
       cancellation_requested, report, worktree_root_fingerprint,
       worktree_repository_fingerprint, worktree_baseline, reviewed_agent_id,
       reviewed_session_id, reviewed_principal_kind, reviewed_principal_id, reviewed_revision,
       created_at_ms, updated_at_ms, revision, credit_budget
FROM agent_assignments
WHERE assignment_id = ?1";

const ACTIVE_ASSIGNMENT_FOR_NODE_SUMMARY_QUERY: &str =
    "SELECT assignment_id, workspace_id, activity_id, goal_id, goal_revision,
       dag_revision, dag_head_revision, node_id, node_revision,
       target_agent_id, target_session_id, state, cancellation_requested,
       report IS NOT NULL,
       (SELECT COUNT(*) FROM agent_assignment_sources AS s
        WHERE s.assignment_id = a.assignment_id),
       created_at_ms, updated_at_ms, revision, goal_created_at_ms
FROM agent_assignments AS a
WHERE workspace_id = ?1 AND goal_id = ?2 AND dag_revision = ?3 AND node_id = ?4
  AND state IN (0, 1, 2)";

const SOURCES_QUERY: &str =
    "SELECT ordinal, source_kind, source_url, provenance_kind, provenance_id
FROM agent_assignment_sources
WHERE assignment_id = ?1
ORDER BY ordinal ASC";

pub(crate) fn get(
    connection: &Connection,
    assignment_id: AgentAssignmentId,
) -> Result<Option<RegisteredAgentAssignment>, AgentAssignmentStoreError> {
    let Some(raw) = connection
        .query_row(
            ASSIGNMENT_QUERY,
            params![assignment_id.into_uuid().as_bytes()],
            decode_raw,
        )
        .optional()?
    else {
        return Ok(None);
    };
    decode_assignment(connection, raw).map(Some)
}

pub(crate) fn get_in_transaction(
    connection: &Connection,
    assignment_id: AgentAssignmentId,
) -> Result<Option<RegisteredAgentAssignment>, AgentAssignmentStoreError> {
    get(connection, assignment_id)
}

pub(crate) fn list_for_activity(
    connection: &Connection,
    workspace_id: WorkspaceId,
    activity_id: forge_domain::ActivityId,
    target_agent_id: Option<AgentInstanceId>,
    limit: u32,
) -> Result<Vec<AgentAssignmentSummary>, AgentAssignmentStoreError> {
    list_summaries(
        connection,
        workspace_id,
        Some(activity_id),
        target_agent_id,
        limit,
    )
}

pub(crate) fn active_for_node(
    connection: &Connection,
    workspace_id: WorkspaceId,
    scope: crate::DagNodeEvidenceScope,
    goal_created_at: TimestampMillis,
) -> Result<Option<AgentAssignmentSummary>, AgentAssignmentStoreError> {
    let workspace_bytes = workspace_id.into_uuid().into_bytes();
    let goal_bytes = scope.goal_id().into_uuid().into_bytes();
    let node_bytes = scope.node_id().into_uuid().into_bytes();
    let mut statement = connection.prepare(ACTIVE_ASSIGNMENT_FOR_NODE_SUMMARY_QUERY)?;
    let mut rows = statement.query(params![
        workspace_bytes.as_slice(),
        goal_bytes.as_slice(),
        scope.dag_revision().get(),
        node_bytes.as_slice(),
    ])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if decode_timestamp("assignment.goal_created_at_ms", row.get(18)?)? != goal_created_at {
        return Err(AgentAssignmentStoreError::GoalConflict);
    }
    decode_summary(row, workspace_id).map(Some)
}

fn list_summaries(
    connection: &Connection,
    workspace_id: WorkspaceId,
    activity_id: Option<forge_domain::ActivityId>,
    target_agent_id: Option<AgentInstanceId>,
    limit: u32,
) -> Result<Vec<AgentAssignmentSummary>, AgentAssignmentStoreError> {
    let limit = limit.min(MAX_LIST_RESULTS);
    let mut statement = connection.prepare(
        "SELECT assignment_id, workspace_id, activity_id, goal_id, goal_revision,
                dag_revision, dag_head_revision, node_id, node_revision,
                target_agent_id, target_session_id, state, cancellation_requested,
                report IS NOT NULL,
                (SELECT COUNT(*) FROM agent_assignment_sources AS s
                 WHERE s.assignment_id = a.assignment_id),
                created_at_ms, updated_at_ms, revision
         FROM agent_assignments AS a
         WHERE workspace_id = ?1
           AND (?2 IS NULL OR activity_id = ?2)
           AND (?3 IS NULL OR target_agent_id = ?3)
         ORDER BY updated_at_ms DESC, assignment_id DESC
         LIMIT ?4",
    )?;
    let workspace_bytes = workspace_id.into_uuid().into_bytes();
    let activity_bytes = activity_id.map(|id| id.into_uuid().into_bytes().to_vec());
    let target_bytes = target_agent_id.map(|id| id.into_uuid().into_bytes().to_vec());
    let mut rows = statement.query(params![
        workspace_bytes.as_slice(),
        activity_bytes.as_deref(),
        target_bytes.as_deref(),
        limit,
    ])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        result.push(decode_summary(row, workspace_id)?);
    }
    Ok(result)
}

pub(crate) fn seal_offer(
    connection: &mut Connection,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    assignment_id: AgentAssignmentId,
    actor: Option<ActivityCoordinatorActor>,
    observed_at: TimestampMillis,
) -> Result<AgentAssignmentOfferSealSnapshot, AgentAssignmentStoreError> {
    validate_offer_seal_identity(workspace_id, activity_id, assignment_id)?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    validate_offer_seal_activity_scope(&transaction, workspace_id, activity_id)?;
    if let Some(actor) = actor {
        validate_offer_seal_actor(workspace_id, activity_id, actor)?;
        validate_current_coordinator(&transaction, actor)?;
    }
    let authority = AgentAssignmentOfferSealAuthority::from_actor(actor);
    let (authority_kind, coordinator_agent_id, coordinator_session_id, coordinator_revision) =
        match authority {
            AgentAssignmentOfferSealAuthority::LocalOperator => (0, None, None, None),
            AgentAssignmentOfferSealAuthority::Coordinator {
                agent_id,
                session_id,
                expected_coordinator_revision,
            } => (
                1,
                Some(agent_id.into_uuid().as_bytes().to_vec()),
                Some(session_id.into_uuid().as_bytes().to_vec()),
                Some(expected_coordinator_revision.get()),
            ),
        };
    transaction.execute(
        "INSERT INTO agent_assignment_offer_seals(\
            workspace_id, activity_id, assignment_id, authority_kind, coordinator_agent_id, \
            coordinator_session_id, expected_coordinator_revision, sealed_at_ms\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         ON CONFLICT(workspace_id, activity_id, assignment_id) DO NOTHING",
        params![
            workspace_id.into_uuid().as_bytes(),
            activity_id.into_uuid().as_bytes(),
            assignment_id.into_uuid().as_bytes(),
            authority_kind,
            coordinator_agent_id,
            coordinator_session_id,
            coordinator_revision,
            observed_at.get(),
        ],
    )?;
    let snapshot =
        offer_seal_snapshot_in_transaction(&transaction, workspace_id, activity_id, assignment_id)?
            .ok_or(AgentAssignmentStoreError::CorruptRecord(
                "agent_assignment_offer_seals.inserted",
            ))?;
    transaction.commit().map_err(|source| {
        AgentAssignmentStoreError::OfferSealCommitUnconfirmed {
            workspace_id,
            activity_id,
            assignment_id,
            source: Box::new(source),
        }
    })?;
    Ok(snapshot)
}

pub(crate) fn get_offer_seal(
    connection: &Connection,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    assignment_id: AgentAssignmentId,
    actor: Option<ActivityCoordinatorActor>,
    _observed_at: TimestampMillis,
) -> Result<Option<AgentAssignmentOfferSealSnapshot>, AgentAssignmentStoreError> {
    validate_offer_seal_identity(workspace_id, activity_id, assignment_id)?;
    let transaction = connection.unchecked_transaction()?;
    validate_offer_seal_activity_scope(&transaction, workspace_id, activity_id)?;
    if let Some(actor) = actor {
        validate_offer_seal_actor(workspace_id, activity_id, actor)?;
        validate_current_coordinator(&transaction, actor)?;
    }
    let snapshot =
        offer_seal_snapshot_in_transaction(&transaction, workspace_id, activity_id, assignment_id)?;
    transaction.commit()?;
    Ok(snapshot)
}

fn offer_seal_snapshot_in_transaction(
    transaction: &Transaction<'_>,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    assignment_id: AgentAssignmentId,
) -> Result<Option<AgentAssignmentOfferSealSnapshot>, AgentAssignmentStoreError> {
    let seal_row = transaction
        .query_row(
            "SELECT sealed_at_ms, authority_kind, coordinator_agent_id, coordinator_session_id, \
                    expected_coordinator_revision \
             FROM agent_assignment_offer_seals \
             WHERE workspace_id = ?1 AND activity_id = ?2 AND assignment_id = ?3",
            params![
                workspace_id.into_uuid().as_bytes(),
                activity_id.into_uuid().as_bytes(),
                assignment_id.into_uuid().as_bytes(),
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((
        sealed_at_ms,
        authority_kind,
        coordinator_agent_id,
        coordinator_session_id,
        coordinator_revision,
    )) = seal_row
    else {
        return Ok(None);
    };
    let sealed_at = TimestampMillis::new(sealed_at_ms)
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord("assignment_offer_seal.sealed_at"))?;
    let authority = decode_offer_seal_authority(
        authority_kind,
        coordinator_agent_id.as_deref(),
        coordinator_session_id.as_deref(),
        coordinator_revision,
    )?;
    let current_assignment = get_in_transaction(transaction, assignment_id)?;
    if current_assignment
        .as_ref()
        .is_some_and(|assignment| assignment.workspace_id() != workspace_id)
    {
        return Err(AgentAssignmentStoreError::WorkspaceMismatch);
    }
    Ok(Some(
        AgentAssignmentOfferSealSnapshot::from_persisted_parts(
            workspace_id,
            activity_id,
            assignment_id,
            sealed_at,
            authority,
            current_assignment,
        ),
    ))
}

fn decode_offer_seal_authority(
    kind: i64,
    coordinator_agent_id: Option<&[u8]>,
    coordinator_session_id: Option<&[u8]>,
    coordinator_revision: Option<i64>,
) -> Result<AgentAssignmentOfferSealAuthority, AgentAssignmentStoreError> {
    match (
        kind,
        coordinator_agent_id,
        coordinator_session_id,
        coordinator_revision,
    ) {
        (0, None, None, None) => Ok(AgentAssignmentOfferSealAuthority::LocalOperator),
        (1, Some(agent_id), Some(session_id), Some(revision)) => {
            Ok(AgentAssignmentOfferSealAuthority::Coordinator {
                agent_id: AgentInstanceId::from_uuid(decode_uuid(
                    "assignment_offer_seal.coordinator_agent_id",
                    agent_id,
                )?),
                session_id: AgentSessionId::from_uuid(decode_uuid(
                    "assignment_offer_seal.coordinator_session_id",
                    session_id,
                )?),
                expected_coordinator_revision: decode_activity_coordinator_revision(revision)?,
            })
        }
        _ => Err(AgentAssignmentStoreError::CorruptRecord(
            "assignment_offer_seal.authority",
        )),
    }
}

fn validate_offer_seal_identity(
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    assignment_id: AgentAssignmentId,
) -> Result<(), AgentAssignmentStoreError> {
    if workspace_id.into_uuid().is_nil()
        || activity_id.into_uuid().is_nil()
        || assignment_id.into_uuid().is_nil()
    {
        return Err(AgentAssignmentStoreError::InvalidOfferSealIdentity);
    }
    Ok(())
}

fn validate_offer_seal_activity_scope(
    transaction: &Transaction<'_>,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
) -> Result<(), AgentAssignmentStoreError> {
    let activity_workspace: Option<Vec<u8>> = transaction
        .query_row(
            "SELECT substr(workspace_id, 1, 17) FROM activities WHERE activity_id = ?1",
            params![activity_id.into_uuid().as_bytes()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(activity_workspace) = activity_workspace else {
        return Err(AgentAssignmentStoreError::ActivityMismatch);
    };
    let actual_workspace = WorkspaceId::from_uuid(decode_uuid(
        "agent_assignment_offer_seals.activity_workspace_id",
        &activity_workspace,
    )?);
    if actual_workspace != workspace_id {
        return Err(AgentAssignmentStoreError::ActivityMismatch);
    }
    Ok(())
}

fn validate_offer_seal_actor(
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    actor: ActivityCoordinatorActor,
) -> Result<(), AgentAssignmentStoreError> {
    if actor.workspace_id() != workspace_id || actor.activity_id() != activity_id {
        return Err(AgentAssignmentStoreError::ActivityMismatch);
    }
    Ok(())
}

pub(crate) fn offer(
    connection: &mut Connection,
    command: &OfferAgentAssignment,
    admitted_at: TimestampMillis,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let actor = command.coordinator();
    validate_current_coordinator_live(&transaction, actor, admitted_at)?;
    let target = command.target();
    if let Some(existing) = get_in_transaction(&transaction, command.assignment_id())? {
        if offer_payload_matches(&existing, command) {
            transaction.commit()?;
            return Ok(existing);
        }
        return Err(AgentAssignmentStoreError::IdentityConflict);
    }
    if offer_seal_exists(
        &transaction,
        actor.workspace_id(),
        actor.activity_id(),
        command.assignment_id(),
    )? {
        return Err(AgentAssignmentStoreError::OfferAdmissionSealed {
            activity_id: actor.activity_id(),
            assignment_id: command.assignment_id(),
        });
    }
    if actor.agent_id() == target.agent_id() {
        return Err(AgentAssignmentStoreError::CoordinatorTargetSameAgent);
    }
    let _ = workspace_agents::ensure_bound_attached_agent(
        &transaction,
        actor.workspace_id(),
        actor.activity_id(),
        target.agent_id(),
        target.session_id(),
        target.principal(),
        Some(target.agent_revision()),
    )?;
    let goal = validate_goal_scope(
        &transaction,
        actor.workspace_id(),
        actor.activity_id(),
        command.goal_id(),
        command.expected_goal_revision(),
        command.expected_goal_created_at(),
    )?;
    let current = validate_dag_scope(
        &transaction,
        &goal,
        command.dag_revision(),
        command.expected_head_revision(),
        command.node_id(),
        command.expected_node_revision(),
        true,
    )?;
    let active_count: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM agent_assignments WHERE workspace_id = ?1 AND state IN (0, 1, 2)",
        params![actor.workspace_id().into_uuid().as_bytes()],
        |row| row.get(0),
    )?;
    if usize::try_from(active_count).unwrap_or(usize::MAX) >= MAX_AGENT_ASSIGNMENTS_PER_WORKSPACE {
        return Err(AgentAssignmentStoreError::ActiveLimit);
    }
    let assignment = RegisteredAgentAssignment::offered(
        command.assignment_id(),
        actor.workspace_id(),
        actor.activity_id(),
        goal.id(),
        goal.timestamps().created_at(),
        goal.revision(),
        current.revision().number(),
        current.head().revision(),
        command.node_id(),
        command.expected_node_revision(),
        AgentAssignmentCoordinator::from_actor(actor),
        target,
        command.credit_budget(),
        command.observed_at(),
    )?;
    insert_assignment(&transaction, &assignment)?;
    let result = get_in_transaction(&transaction, assignment.id())?.ok_or(
        AgentAssignmentStoreError::CorruptRecord("assignment.inserted"),
    )?;
    // The durable first-work receipt belongs to the same caller transaction as
    // the insert above; a fact failure rolls the offer back with it.
    crate::workspace_effect_fact_outbox::append_assignment_offered(&transaction, &result)?;
    transaction
        .commit()
        .map_err(|source| AgentAssignmentStoreError::OfferCommitUnconfirmed {
            workspace_id: assignment.workspace_id(),
            activity_id: assignment.activity_id(),
            assignment_id: assignment.id(),
            source: Box::new(source),
        })?;
    Ok(result)
}

pub(crate) fn offer_seal_exists(
    transaction: &Transaction<'_>,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    assignment_id: AgentAssignmentId,
) -> Result<bool, AgentAssignmentStoreError> {
    transaction
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_assignment_offer_seals WHERE workspace_id = ?1 AND activity_id = ?2 AND assignment_id = ?3)",
            params![
                workspace_id.into_uuid().as_bytes(),
                activity_id.into_uuid().as_bytes(),
                assignment_id.into_uuid().as_bytes(),
            ],
            |row| row.get(0),
        )
        .map_err(Into::into)
}

fn offer_payload_matches(
    current: &RegisteredAgentAssignment,
    command: &OfferAgentAssignment,
) -> bool {
    let actor = command.coordinator();
    current.id() == command.assignment_id()
        && current.workspace_id() == actor.workspace_id()
        && current.activity_id() == actor.activity_id()
        && current.goal_id() == command.goal_id()
        && current.goal_created_at() == command.expected_goal_created_at()
        && current.goal_revision() == command.expected_goal_revision()
        && current.dag_revision() == command.dag_revision()
        && current.dag_head_revision() == command.expected_head_revision()
        && current.node_id() == command.node_id()
        && current.node_revision() == command.expected_node_revision()
        && current.coordinator() == AgentAssignmentCoordinator::from_actor(actor)
        && current.target() == command.target()
        && current.credit_budget() == command.credit_budget()
        && current.created_at() == command.observed_at()
}

pub(crate) fn claim(
    connection: &mut Connection,
    command: &ClaimAgentAssignment,
    admitted_at: TimestampMillis,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = get_in_transaction(&transaction, command.assignment_id())?.ok_or(
        AgentAssignmentStoreError::AssignmentNotFound(command.assignment_id()),
    )?;
    let agent = validate_claim_context(&transaction, &current, command, admitted_at)?;
    crate::workspace_home_transfers::guards::ensure_actor_open(
        &transaction,
        current.workspace_id(),
        command.target().agent_id(),
        Some(command.target().session_id()),
    )
    .map_err(|error| AgentAssignmentStoreError::HomeTransfer(Box::new(error)))?;
    start_claimed_node_and_focus(&transaction, &current, command, &agent)?;
    let updated = current.claim(
        command.target(),
        command.expected_revision(),
        command.observed_at(),
    )?;
    update_assignment(&transaction, &current, &updated)?;
    let result = get_in_transaction(&transaction, updated.id())?.ok_or(
        AgentAssignmentStoreError::CorruptRecord("assignment.claimed"),
    )?;
    transaction.commit()?;
    Ok(result)
}

fn validate_claim_context(
    transaction: &Transaction<'_>,
    current: &RegisteredAgentAssignment,
    command: &ClaimAgentAssignment,
    admitted_at: TimestampMillis,
) -> Result<forge_domain::RegisteredAgentInstance, AgentAssignmentStoreError> {
    if current.target().agent_revision() != command.target().agent_revision() {
        return Err(AgentAssignmentStoreError::TargetRevisionConflict);
    }
    if current.target().agent_id() != command.target().agent_id()
        || current.target().session_id() != command.target().session_id()
        || current.target().principal() != command.target().principal()
    {
        return Err(AgentAssignmentStoreError::TargetConflict);
    }
    let offer_actor = actor_for_assignment(current);
    validate_current_coordinator_live(transaction, offer_actor, admitted_at)?;
    let agent = workspace_agents::ensure_bound_attached_agent(
        transaction,
        current.workspace_id(),
        current.activity_id(),
        command.target().agent_id(),
        command.target().session_id(),
        command.target().principal(),
        Some(command.target().agent_revision()),
    )?;
    let goal = validate_goal_scope(
        transaction,
        current.workspace_id(),
        current.activity_id(),
        current.goal_id(),
        current.goal_revision(),
        current.goal_created_at(),
    )?;
    let _ = validate_dag_scope(
        transaction,
        &goal,
        current.dag_revision(),
        current.dag_head_revision(),
        current.node_id(),
        current.node_revision(),
        true,
    )?;
    validate_no_active_effects(
        transaction,
        current.workspace_id(),
        current.target().agent_id(),
    )?;
    Ok(agent)
}

fn start_claimed_node_and_focus(
    transaction: &Transaction<'_>,
    current: &RegisteredAgentAssignment,
    command: &ClaimAgentAssignment,
    agent: &forge_domain::RegisteredAgentInstance,
) -> Result<(), AgentAssignmentStoreError> {
    let scope = workspace_dags::DagTransitionScope::new(
        current.workspace_id(),
        current.activity_id(),
        current.goal_id(),
        current.goal_revision(),
        current.dag_revision(),
    );
    let transition = workspace_dags::DagNodeTransition::new(
        scope,
        current.node_id(),
        current.node_revision(),
        command.observed_at(),
    );
    let updated_node = workspace_dags::start_node_authorized_in_transaction(
        transaction,
        transition,
        command.target().session_id(),
        command.target().principal(),
    )?;
    if updated_node.revision() == current.node_revision() {
        return Err(AgentAssignmentStoreError::CorruptRecord(
            "assignment.claimed_node_revision",
        ));
    }
    let focus = forge_domain::AgentFocus::new(
        Some(forge_domain::GoalAttribution::new(
            current.goal_id(),
            current.goal_revision(),
        )),
        Some(current.dag_revision()),
        Some(forge_domain::AgentFocusNode::new(
            current.node_id(),
            updated_node.revision(),
        )),
    )?;
    let focus_command = forge_domain::SetAgentFocus::new(
        agent.id(),
        current.activity_id(),
        agent.revision(),
        focus,
        command.observed_at(),
    );
    let _focused = workspace_agents::set_focus_in_transaction(transaction, &focus_command)?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum AssignmentCommitRecovery {
    Existing,
    EvaluationEvidence,
}

pub(crate) fn submit(
    connection: &mut Connection,
    command: &SubmitAgentAssignment,
    admitted_at: TimestampMillis,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    submit_with_evidence(
        connection,
        command,
        admitted_at,
        |_transaction, _previous, _updated| Ok(None),
        AssignmentCommitRecovery::Existing,
    )
    .map(|(assignment, _receipt)| assignment)
}

pub(crate) fn submit_with_source_clock<C>(
    connection: &mut Connection,
    command: &SubmitAgentAssignment,
    admitted_at: TimestampMillis,
    actual_backend: ForgeBackendId,
    sample_clock: C,
) -> Result<
    (
        RegisteredAgentAssignment,
        Option<EvaluationSubmissionReceipt>,
    ),
    AgentAssignmentStoreError,
>
where
    C: FnOnce() -> EvaluationClockReading,
{
    submit_with_evidence(
        connection,
        command,
        admitted_at,
        move |transaction, previous, updated| {
            crate::workspace_evaluation_evidence::record_submission_in_transaction(
                transaction,
                actual_backend,
                previous,
                updated,
                sample_clock,
            )
            .map_err(|error| AgentAssignmentStoreError::EvaluationEvidence(Box::new(error)))
        },
        AssignmentCommitRecovery::EvaluationEvidence,
    )
}

fn submit_with_evidence<F>(
    connection: &mut Connection,
    command: &SubmitAgentAssignment,
    admitted_at: TimestampMillis,
    record_evidence: F,
    commit_recovery: AssignmentCommitRecovery,
) -> Result<
    (
        RegisteredAgentAssignment,
        Option<EvaluationSubmissionReceipt>,
    ),
    AgentAssignmentStoreError,
>
where
    F: FnOnce(
        &Transaction<'_>,
        &RegisteredAgentAssignment,
        &RegisteredAgentAssignment,
    ) -> Result<Option<EvaluationSubmissionReceipt>, AgentAssignmentStoreError>,
{
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = get_in_transaction(&transaction, command.assignment_id())?.ok_or(
        AgentAssignmentStoreError::AssignmentNotFound(command.assignment_id()),
    )?;
    workspace_coordinators::ensure_live_activity_in_transaction(
        &transaction,
        current.activity_id(),
        current.workspace_id(),
        admitted_at,
    )?;
    ensure_target_endpoint(&current, command.target())?;
    let _agent = workspace_agents::ensure_bound_attached_agent(
        &transaction,
        current.workspace_id(),
        current.activity_id(),
        command.target().agent_id(),
        command.target().session_id(),
        command.target().principal(),
        Some(command.target().agent_revision()),
    )?;
    require_evaluation_source_clock(&transaction, &current, commit_recovery)?;
    let updated = current.submit(
        command.target(),
        command.expected_revision(),
        command.result().clone(),
        command.observed_at(),
    )?;
    // Sample the trusted source clock only after the exact assignment transition
    // has validated and immediately before the mutation is persisted.
    let receipt = record_evidence(&transaction, &current, &updated)?;
    update_assignment(&transaction, &current, &updated)?;
    insert_sources(
        &transaction,
        updated.id(),
        current.goal_id(),
        command.result(),
    )?;
    let result = get_in_transaction(&transaction, updated.id())?.ok_or(
        AgentAssignmentStoreError::CorruptRecord("assignment.submitted"),
    )?;
    // The durable submitted-result receipt is part of the same transaction as
    // the assignment CAS and its source rows. A fact failure must roll back
    // the complete submit so a retry cannot observe a partial lifecycle.
    crate::workspace_effect_fact_outbox::append_assignment_submitted(&transaction, &result)?;
    transaction.commit().map_err(|source| {
        if matches!(
            commit_recovery,
            AssignmentCommitRecovery::EvaluationEvidence
        ) {
            AgentAssignmentStoreError::EvaluationEvidenceCommitUnconfirmed {
                identity: crate::EvaluationEvidenceMutationIdentity::Submission {
                    assignment_id: result.id(),
                    submitted_revision: result.revision(),
                },
                source: Box::new(source),
            }
        } else {
            AgentAssignmentStoreError::Sqlite(source)
        }
    })?;
    Ok((result, receipt))
}

pub(crate) fn accept(
    connection: &mut Connection,
    command: &ReviewAgentAssignment,
    admitted_at: TimestampMillis,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    review_with_evidence(
        connection,
        command,
        true,
        admitted_at,
        |_transaction, _previous, _updated| Ok(None),
        AssignmentCommitRecovery::Existing,
    )
    .map(|(assignment, _receipt)| assignment)
}

pub(crate) fn accept_with_source_clock<C>(
    connection: &mut Connection,
    command: &ReviewAgentAssignment,
    admitted_at: TimestampMillis,
    actual_backend: ForgeBackendId,
    sample_clock: C,
) -> Result<(RegisteredAgentAssignment, Option<EvaluationReviewReceipt>), AgentAssignmentStoreError>
where
    C: FnOnce() -> EvaluationClockReading,
{
    review_with_evidence(
        connection,
        command,
        true,
        admitted_at,
        move |transaction, previous, updated| {
            crate::workspace_evaluation_evidence::record_review_in_transaction(
                transaction,
                actual_backend,
                previous,
                updated,
                sample_clock,
            )
            .map_err(|error| AgentAssignmentStoreError::EvaluationEvidence(Box::new(error)))
        },
        AssignmentCommitRecovery::EvaluationEvidence,
    )
}

pub(crate) fn reject(
    connection: &mut Connection,
    command: &ReviewAgentAssignment,
    admitted_at: TimestampMillis,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    review_with_evidence(
        connection,
        command,
        false,
        admitted_at,
        |_transaction, _previous, _updated| Ok(None),
        AssignmentCommitRecovery::Existing,
    )
    .map(|(assignment, _receipt)| assignment)
}

pub(crate) fn reject_with_source_clock<C>(
    connection: &mut Connection,
    command: &ReviewAgentAssignment,
    admitted_at: TimestampMillis,
    actual_backend: ForgeBackendId,
    sample_clock: C,
) -> Result<(RegisteredAgentAssignment, Option<EvaluationReviewReceipt>), AgentAssignmentStoreError>
where
    C: FnOnce() -> EvaluationClockReading,
{
    review_with_evidence(
        connection,
        command,
        false,
        admitted_at,
        move |transaction, previous, updated| {
            crate::workspace_evaluation_evidence::record_review_in_transaction(
                transaction,
                actual_backend,
                previous,
                updated,
                sample_clock,
            )
            .map_err(|error| AgentAssignmentStoreError::EvaluationEvidence(Box::new(error)))
        },
        AssignmentCommitRecovery::EvaluationEvidence,
    )
}

fn review_with_evidence<F>(
    connection: &mut Connection,
    command: &ReviewAgentAssignment,
    accepted: bool,
    admitted_at: TimestampMillis,
    record_evidence: F,
    commit_recovery: AssignmentCommitRecovery,
) -> Result<(RegisteredAgentAssignment, Option<EvaluationReviewReceipt>), AgentAssignmentStoreError>
where
    F: FnOnce(
        &Transaction<'_>,
        &RegisteredAgentAssignment,
        &RegisteredAgentAssignment,
    ) -> Result<Option<EvaluationReviewReceipt>, AgentAssignmentStoreError>,
{
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = get_in_transaction(&transaction, command.assignment_id())?.ok_or(
        AgentAssignmentStoreError::AssignmentNotFound(command.assignment_id()),
    )?;
    validate_current_coordinator_live(&transaction, command.coordinator(), admitted_at)?;
    require_evaluation_source_clock(&transaction, &current, commit_recovery)?;
    let updated = if accepted {
        current.accept(
            command.coordinator(),
            command.expected_revision(),
            command.observed_at(),
        )?
    } else {
        current.reject(
            command.coordinator(),
            command.expected_revision(),
            command.observed_at(),
        )?
    };
    // The source receipt binds this exact post-review version before any row is
    // stored; a later SQL failure rolls the receipt back with the CAS.
    let receipt = record_evidence(&transaction, &current, &updated)?;
    update_assignment(&transaction, &current, &updated)?;
    let result = get_in_transaction(&transaction, updated.id())?.ok_or(
        AgentAssignmentStoreError::CorruptRecord("assignment.reviewed"),
    )?;
    // The durable review fact belongs to the same caller transaction as the
    // state CAS above; a fact failure rolls the review back with it.
    crate::workspace_effect_fact_outbox::append_assignment_reviewed(&transaction, &result)?;
    transaction.commit().map_err(|source| {
        if matches!(
            commit_recovery,
            AssignmentCommitRecovery::EvaluationEvidence
        ) {
            AgentAssignmentStoreError::EvaluationEvidenceCommitUnconfirmed {
                identity: crate::EvaluationEvidenceMutationIdentity::Review {
                    assignment_id: result.id(),
                    submitted_revision: command.expected_revision(),
                    review_revision: result.revision(),
                },
                source: Box::new(source),
            }
        } else {
            AgentAssignmentStoreError::Sqlite(source)
        }
    })?;
    Ok((result, receipt))
}

fn require_evaluation_source_clock(
    transaction: &Transaction<'_>,
    current: &RegisteredAgentAssignment,
    commit_recovery: AssignmentCommitRecovery,
) -> Result<(), AgentAssignmentStoreError> {
    if matches!(commit_recovery, AssignmentCommitRecovery::Existing)
        && crate::workspace_evaluation_evidence::assignment_requires_source_clock_in_transaction(
            transaction,
            current.workspace_id(),
            current.id(),
        )
        .map_err(|error| AgentAssignmentStoreError::EvaluationEvidence(Box::new(error)))?
    {
        return Err(
            AgentAssignmentStoreError::EvaluationEvidenceObservationRequired {
                workspace_id: current.workspace_id(),
                assignment_id: current.id(),
            },
        );
    }
    Ok(())
}

pub(crate) fn cancel(
    connection: &mut Connection,
    command: &CancelAgentAssignment,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = get_in_transaction(&transaction, command.assignment_id())?.ok_or(
        AgentAssignmentStoreError::AssignmentNotFound(command.assignment_id()),
    )?;
    validate_current_coordinator(&transaction, command.coordinator())?;
    let updated = current.request_cancel(
        command.coordinator(),
        command.expected_revision(),
        command.observed_at(),
    )?;
    update_assignment(&transaction, &current, &updated)?;
    let result = get_in_transaction(&transaction, updated.id())?.ok_or(
        AgentAssignmentStoreError::CorruptRecord("assignment.cancelled"),
    )?;
    transaction.commit()?;
    Ok(result)
}

pub(crate) fn acknowledge_cancellation(
    connection: &mut Connection,
    command: &AcknowledgeAgentAssignmentCancellation,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = get_in_transaction(&transaction, command.assignment_id())?.ok_or(
        AgentAssignmentStoreError::AssignmentNotFound(command.assignment_id()),
    )?;
    ensure_target_endpoint(&current, command.target())?;
    let _ = workspace_agents::ensure_bound_attached_agent(
        &transaction,
        current.workspace_id(),
        current.activity_id(),
        command.target().agent_id(),
        command.target().session_id(),
        command.target().principal(),
        Some(command.target().agent_revision()),
    )?;
    validate_no_active_effects(
        &transaction,
        current.workspace_id(),
        command.target().agent_id(),
    )?;
    let updated = current.acknowledge_cancel(
        command.target(),
        command.expected_revision(),
        command.observed_at(),
    )?;
    update_assignment(&transaction, &current, &updated)?;
    let result = get_in_transaction(&transaction, updated.id())?.ok_or(
        AgentAssignmentStoreError::CorruptRecord("assignment.cancel_ack"),
    )?;
    transaction.commit()?;
    Ok(result)
}

pub(crate) fn interrupt(
    connection: &mut Connection,
    command: &InterruptAgentAssignment,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = get_in_transaction(&transaction, command.assignment_id())?.ok_or(
        AgentAssignmentStoreError::AssignmentNotFound(command.assignment_id()),
    )?;
    let updated = current.interrupt(command.expected_revision(), command.observed_at())?;
    update_assignment(&transaction, &current, &updated)?;
    let result = get_in_transaction(&transaction, updated.id())?.ok_or(
        AgentAssignmentStoreError::CorruptRecord("assignment.interrupted"),
    )?;
    transaction.commit()?;
    Ok(result)
}

fn actor_for_assignment(assignment: &RegisteredAgentAssignment) -> ActivityCoordinatorActor {
    ActivityCoordinatorActor::new(
        assignment.workspace_id(),
        assignment.activity_id(),
        assignment.coordinator().agent_id(),
        assignment.coordinator().revision(),
        assignment.coordinator().principal(),
        assignment.coordinator().session_id(),
    )
}

fn validate_current_coordinator(
    connection: &Connection,
    actor: ActivityCoordinatorActor,
) -> Result<(), AgentAssignmentStoreError> {
    let _ = workspace_coordinators::authorize_in_transaction(connection, actor)?;
    Ok(())
}

fn validate_current_coordinator_live(
    connection: &Connection,
    actor: ActivityCoordinatorActor,
    admitted_at: TimestampMillis,
) -> Result<(), AgentAssignmentStoreError> {
    let _ = workspace_coordinators::authorize_live_in_transaction(connection, actor, admitted_at)?;
    Ok(())
}

fn ensure_target_endpoint(
    assignment: &RegisteredAgentAssignment,
    target: AgentAssignmentTarget,
) -> Result<(), AgentAssignmentStoreError> {
    let expected = assignment.target();
    if expected.agent_id() != target.agent_id()
        || expected.session_id() != target.session_id()
        || expected.principal() != target.principal()
    {
        return Err(AgentAssignmentStoreError::TargetConflict);
    }
    Ok(())
}

fn validate_goal_scope(
    connection: &Connection,
    workspace_id: WorkspaceId,
    activity_id: forge_domain::ActivityId,
    goal_id: GoalId,
    expected_revision: GoalRevision,
    expected_created_at: TimestampMillis,
) -> Result<forge_domain::RegisteredGoal, AgentAssignmentStoreError> {
    let goal = workspace_goals::get_goal(connection, goal_id)?
        .ok_or(AgentAssignmentStoreError::GoalConflict)?;
    if goal.workspace_id() != workspace_id
        || goal.activity_id() != activity_id
        || goal.revision() != expected_revision
        || goal.timestamps().created_at() != expected_created_at
        || !matches!(
            goal.status().kind(),
            forge_domain::GoalStatusKind::Active | forge_domain::GoalStatusKind::Paused
        )
    {
        return Err(AgentAssignmentStoreError::GoalConflict);
    }
    Ok(goal)
}

fn validate_dag_scope(
    connection: &Connection,
    goal: &forge_domain::RegisteredGoal,
    expected_dag_revision: DagRevisionNumber,
    expected_head_revision: DagHeadRevision,
    node_id: DagNodeId,
    expected_node_revision: DagNodeRevision,
    require_pending: bool,
) -> Result<workspace_dags::StoredDagRevision, AgentAssignmentStoreError> {
    let current = workspace_dags::get_current_in_transaction(connection, goal.id())?
        .ok_or(AgentAssignmentStoreError::DagConflict)?;
    if current.revision().number() != expected_dag_revision
        || current.head().dag_revision() != expected_dag_revision
        || current.head().revision() != expected_head_revision
    {
        return Err(AgentAssignmentStoreError::DagConflict);
    }
    let node = current
        .nodes()
        .iter()
        .find(|node| node.id() == node_id)
        .ok_or(AgentAssignmentStoreError::NodeConflict)?;
    if node.revision() != expected_node_revision
        || (require_pending && node.lifecycle() != &forge_domain::DagNodeLifecycle::Pending)
    {
        return Err(AgentAssignmentStoreError::NodeConflict);
    }
    Ok(current)
}

fn validate_no_active_effects(
    connection: &Connection,
    workspace_id: WorkspaceId,
    agent_id: AgentInstanceId,
) -> Result<(), AgentAssignmentStoreError> {
    let workspace = workspace_id.into_uuid().into_bytes();
    let agent = agent_id.into_uuid().into_bytes();
    let active_writer: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM writer_leases WHERE workspace_id = ?1 AND agent_id = ?2 AND state = 0)",
        params![workspace.as_slice(), agent.as_slice()],
        |row| row.get(0),
    )?;
    let active_execution: bool = connection.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM execution_provenance AS p
             JOIN executions AS e ON e.execution_id = p.execution_id
             WHERE p.agent_id = ?1 AND e.workspace_id = ?2 AND e.state IN (0, 1)
         )",
        params![agent.as_slice(), workspace.as_slice()],
        |row| row.get(0),
    )?;
    if active_writer || active_execution {
        return Err(AgentAssignmentStoreError::NoActiveEffects);
    }
    Ok(())
}

fn insert_assignment(
    transaction: &Transaction<'_>,
    assignment: &RegisteredAgentAssignment,
) -> Result<(), AgentAssignmentStoreError> {
    ensure_ordinary_origin(assignment)?;
    insert_assignment_row(transaction, assignment)
}

#[allow(
    clippy::too_many_lines,
    reason = "one row insert binds all durable assignment columns"
)]
fn insert_assignment_row(
    transaction: &Transaction<'_>,
    assignment: &RegisteredAgentAssignment,
) -> Result<(), AgentAssignmentStoreError> {
    if assignment.origin() != forge_domain::AgentAssignmentOrigin::CoordinatorOffer {
        return Err(AgentAssignmentStoreError::CorruptRecord(
            "assignment.insert_origin_pair",
        ));
    }
    let assignment_id = assignment.id().into_uuid().into_bytes();
    let workspace_id = assignment.workspace_id().into_uuid().into_bytes();
    let activity_id = assignment.activity_id().into_uuid().into_bytes();
    let goal_id = assignment.goal_id().into_uuid().into_bytes();
    let node_id = assignment.node_id().into_uuid().into_bytes();
    let coordinator_agent_id = assignment.coordinator().agent_id().into_uuid().into_bytes();
    let coordinator_session_id = assignment
        .coordinator()
        .session_id()
        .into_uuid()
        .into_bytes();
    let target_agent_id = assignment.target().agent_id().into_uuid().into_bytes();
    let target_session_id = assignment.target().session_id().into_uuid().into_bytes();
    let (coordinator_kind, coordinator_principal) =
        encode_principal(assignment.coordinator().principal());
    let (target_kind, target_principal) = encode_principal(assignment.target().principal());
    let result = assignment.result();
    let report = result.map(|result| result.report().to_owned());
    let worktree_root = result.and_then(|result| {
        result
            .worktree()
            .map(|receipt| receipt.root_fingerprint().into_bytes().to_vec())
    });
    let worktree_repository = result.and_then(|result| {
        result
            .worktree()
            .map(|receipt| receipt.repository_fingerprint().into_bytes().to_vec())
    });
    let worktree_baseline = result.and_then(|result| {
        result
            .worktree()
            .map(|receipt| receipt.baseline().object_id().as_bytes().to_vec())
    });
    let review = assignment.reviewed_by();
    let reviewed_agent_id =
        review.map(|review| review.agent_id().into_uuid().into_bytes().to_vec());
    let reviewed_session_id =
        review.map(|review| review.session_id().into_uuid().into_bytes().to_vec());
    let reviewed_principal_kind = review.map(|review| encode_principal(review.principal()).0);
    let reviewed_principal_id = review.and_then(|review| encode_principal(review.principal()).1);
    let reviewed_revision = review.map(|review| review.revision().get());
    let state = encode_state(assignment.state());
    let cancellation_requested = encode_bool(assignment.cancellation_requested());
    transaction.execute(
        "INSERT INTO agent_assignments (
            assignment_id, workspace_id, activity_id, goal_id, goal_created_at_ms, goal_revision,
            dag_revision, dag_head_revision, node_id, node_revision,
            coordinator_agent_id, coordinator_session_id, coordinator_principal_kind,
            coordinator_principal_id, coordinator_revision, target_agent_id, target_session_id,
            target_principal_kind, target_principal_id, target_agent_revision, state,
            cancellation_requested, report, worktree_root_fingerprint,
            worktree_repository_fingerprint, worktree_baseline, reviewed_agent_id,
            reviewed_session_id, reviewed_principal_kind, reviewed_principal_id, reviewed_revision,
            created_at_ms, updated_at_ms, revision, credit_budget
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
            ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28,
            ?29, ?30, ?31, ?32, ?33, ?34, ?35
         )",
        params![
            assignment_id.as_slice(),
            workspace_id.as_slice(),
            activity_id.as_slice(),
            goal_id.as_slice(),
            assignment.goal_created_at().get(),
            assignment.goal_revision().get(),
            assignment.dag_revision().get(),
            assignment.dag_head_revision().get(),
            node_id.as_slice(),
            assignment.node_revision().get(),
            coordinator_agent_id.as_slice(),
            coordinator_session_id.as_slice(),
            coordinator_kind,
            coordinator_principal,
            assignment.coordinator().revision().get(),
            target_agent_id.as_slice(),
            target_session_id.as_slice(),
            target_kind,
            target_principal,
            assignment.target().agent_revision().get(),
            state,
            cancellation_requested,
            report,
            worktree_root,
            worktree_repository,
            worktree_baseline,
            reviewed_agent_id,
            reviewed_session_id,
            reviewed_principal_kind,
            reviewed_principal_id,
            reviewed_revision,
            assignment.created_at().get(),
            assignment.updated_at().get(),
            assignment.revision().get(),
            assignment.credit_budget().map(WorkCreditBudget::value),
        ],
    )?;
    Ok(())
}

fn ensure_ordinary_origin(
    assignment: &RegisteredAgentAssignment,
) -> Result<(), AgentAssignmentStoreError> {
    if assignment.origin() != forge_domain::AgentAssignmentOrigin::CoordinatorOffer {
        return Err(AgentAssignmentTransitionError::ContinuationAuthorityRequired.into());
    }
    Ok(())
}

fn update_assignment(
    transaction: &Transaction<'_>,
    current: &RegisteredAgentAssignment,
    updated: &RegisteredAgentAssignment,
) -> Result<(), AgentAssignmentStoreError> {
    if matches!(
        current.origin(),
        forge_domain::AgentAssignmentOrigin::CutContinuation(_)
    ) || matches!(
        updated.origin(),
        forge_domain::AgentAssignmentOrigin::CutContinuation(_)
    ) {
        return Err(AgentAssignmentTransitionError::ContinuationAuthorityRequired.into());
    }
    if current.id() != updated.id() || current.origin() != updated.origin() {
        return Err(AgentAssignmentStoreError::CorruptRecord(
            "assignment.origin_changed_during_lifecycle",
        ));
    }
    let (coordinator_kind, coordinator_principal) =
        encode_principal(updated.coordinator().principal());
    let (target_kind, target_principal) = encode_principal(updated.target().principal());
    let changed = transaction.execute(
        "UPDATE agent_assignments SET state = ?1, cancellation_requested = ?2,
            report = ?3, worktree_root_fingerprint = ?4, worktree_repository_fingerprint = ?5,
            worktree_baseline = ?6, reviewed_agent_id = ?7, reviewed_session_id = ?8,
            reviewed_principal_kind = ?9, reviewed_principal_id = ?10, reviewed_revision = ?11,
            updated_at_ms = ?12, revision = ?13
         WHERE assignment_id = ?14 AND revision = ?15",
        params![
            encode_state(updated.state()),
            encode_bool(updated.cancellation_requested()),
            updated.result().map(AgentAssignmentResult::report),
            updated.result().and_then(|result| result
                .worktree()
                .map(|receipt| receipt.root_fingerprint().into_bytes().to_vec())),
            updated.result().and_then(|result| result
                .worktree()
                .map(|receipt| receipt.repository_fingerprint().into_bytes().to_vec())),
            updated
                .result()
                .and_then(|result| result.worktree().map(|receipt| receipt
                    .baseline()
                    .object_id()
                    .as_bytes()
                    .to_vec())),
            updated
                .reviewed_by()
                .map(|review| review.agent_id().into_uuid().into_bytes().to_vec()),
            updated.reviewed_by().map(|review| review
                .session_id()
                .into_uuid()
                .into_bytes()
                .to_vec()),
            updated
                .reviewed_by()
                .map(|review| encode_principal(review.principal()).0),
            updated
                .reviewed_by()
                .and_then(|review| encode_principal(review.principal()).1),
            updated.reviewed_by().map(|review| review.revision().get()),
            updated.updated_at().get(),
            updated.revision().get(),
            updated.id().into_uuid().as_bytes(),
            current.revision().get(),
        ],
    )?;
    if changed != 1 {
        return Err(AgentAssignmentStoreError::RevisionConflict);
    }
    let _ = (
        coordinator_kind,
        coordinator_principal,
        target_kind,
        target_principal,
    );
    Ok(())
}

fn insert_sources(
    transaction: &Transaction<'_>,
    assignment_id: AgentAssignmentId,
    goal_id: GoalId,
    result: &AgentAssignmentResult,
) -> Result<(), AgentAssignmentStoreError> {
    for (ordinal, source) in result.sources().iter().enumerate() {
        let ordinal =
            i64::try_from(ordinal).map_err(|_| AgentAssignmentStoreError::IntegerOverflow)?;
        let (kind, url, provenance_kind, provenance_id) = match source {
            AgentAssignmentSourceRef::Url(url) => (0_i64, Some(url.as_str()), None, None),
            AgentAssignmentSourceRef::Provenance(evidence) => {
                let (evidence_kind, evidence_id) = encode_evidence(*evidence);
                let linked: bool = transaction.query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM goal_evidence_refs
                         WHERE goal_id = ?1 AND evidence_kind = ?2 AND evidence_id = ?3
                     )",
                    params![
                        goal_id.into_uuid().as_bytes(),
                        evidence_kind,
                        evidence_id.as_slice(),
                    ],
                    |row| row.get(0),
                )?;
                if !linked {
                    return Err(AgentAssignmentStoreError::EvidenceMissing(*evidence));
                }
                let (kind, id) = encode_evidence(*evidence);
                (1_i64, None, Some(kind), Some(id))
            }
        };
        transaction.execute(
            "INSERT INTO agent_assignment_sources (
                assignment_id, ordinal, source_kind, source_url, provenance_kind, provenance_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                assignment_id.into_uuid().as_bytes(),
                ordinal,
                kind,
                url,
                provenance_kind,
                provenance_id,
            ],
        )?;
    }
    Ok(())
}

fn encode_principal(value: AuthenticatedPrincipal) -> (i64, Option<Vec<u8>>) {
    match value {
        AuthenticatedPrincipal::TrustedStdio => (0, None),
        AuthenticatedPrincipal::DirectToken(id) => (1, Some(id.into_uuid().into_bytes().to_vec())),
        AuthenticatedPrincipal::OAuthGrant(id) => (2, Some(id.into_uuid().into_bytes().to_vec())),
    }
}

fn decode_principal(
    kind: i64,
    id: Option<&[u8]>,
) -> Result<AuthenticatedPrincipal, AgentAssignmentStoreError> {
    match (kind, id) {
        (0, None) => Ok(AuthenticatedPrincipal::TrustedStdio),
        (1, Some(id)) => Ok(AuthenticatedPrincipal::DirectToken(
            forge_domain::DirectTokenId::from_uuid(decode_uuid("assignment.principal_id", id)?),
        )),
        (2, Some(id)) => Ok(AuthenticatedPrincipal::OAuthGrant(
            forge_domain::OAuthGrantId::from_uuid(decode_uuid("assignment.principal_id", id)?),
        )),
        _ => Err(AgentAssignmentStoreError::CorruptRecord(
            "assignment.principal",
        )),
    }
}

fn encode_evidence(evidence: GoalEvidenceRef) -> (i64, Vec<u8>) {
    match evidence {
        GoalEvidenceRef::ChangeSet(id) => (0, id.into_uuid().into_bytes().to_vec()),
        GoalEvidenceRef::Execution(id) => (1, id.into_uuid().into_bytes().to_vec()),
        GoalEvidenceRef::Approval(id) => (2, id.into_uuid().into_bytes().to_vec()),
        GoalEvidenceRef::Checkpoint(id) => (3, id.into_uuid().into_bytes().to_vec()),
    }
}

fn decode_evidence(kind: i64, id: &[u8]) -> Result<GoalEvidenceRef, AgentAssignmentStoreError> {
    let id = decode_uuid("assignment.provenance_id", id)?;
    match kind {
        0 => Ok(GoalEvidenceRef::ChangeSet(
            forge_domain::ChangeSetId::from_uuid(id),
        )),
        1 => Ok(GoalEvidenceRef::Execution(
            forge_domain::ExecutionId::from_uuid(id),
        )),
        2 => Ok(GoalEvidenceRef::Approval(
            forge_domain::ApprovalRequestId::from_uuid(id),
        )),
        3 => Ok(GoalEvidenceRef::Checkpoint(
            forge_domain::CheckpointId::from_uuid(id),
        )),
        _ => Err(AgentAssignmentStoreError::CorruptRecord(
            "assignment.provenance_kind",
        )),
    }
}

fn encode_state(state: AgentAssignmentState) -> i64 {
    match state {
        AgentAssignmentState::Offered => 0,
        AgentAssignmentState::Running => 1,
        AgentAssignmentState::Submitted => 2,
        AgentAssignmentState::Accepted => 3,
        AgentAssignmentState::Rejected => 4,
        AgentAssignmentState::Cancelled => 5,
        AgentAssignmentState::Interrupted => 6,
    }
}

fn decode_state(value: i64) -> Result<AgentAssignmentState, AgentAssignmentStoreError> {
    match value {
        0 => Ok(AgentAssignmentState::Offered),
        1 => Ok(AgentAssignmentState::Running),
        2 => Ok(AgentAssignmentState::Submitted),
        3 => Ok(AgentAssignmentState::Accepted),
        4 => Ok(AgentAssignmentState::Rejected),
        5 => Ok(AgentAssignmentState::Cancelled),
        6 => Ok(AgentAssignmentState::Interrupted),
        _ => Err(AgentAssignmentStoreError::CorruptRecord("assignment.state")),
    }
}

fn encode_bool(value: bool) -> i64 {
    i64::from(value)
}

fn decode_bool(field: &'static str, value: i64) -> Result<bool, AgentAssignmentStoreError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(AgentAssignmentStoreError::CorruptRecord(field)),
    }
}

fn decode_credit_budget(
    value: Option<i64>,
) -> Result<Option<WorkCreditBudget>, AgentAssignmentStoreError> {
    value
        .map(WorkCreditBudget::try_from_i64)
        .transpose()
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord("assignment.credit_budget"))
}

fn decode_uuid(field: &'static str, value: &[u8]) -> Result<Uuid, AgentAssignmentStoreError> {
    if value.len() != ID_BYTES {
        return Err(AgentAssignmentStoreError::InvalidFieldLength {
            field,
            actual: value.len(),
            expected: ID_BYTES,
        });
    }
    Uuid::from_slice(value).map_err(|_| AgentAssignmentStoreError::CorruptRecord(field))
}

fn decode_fixed_bytes<const N: usize>(
    field: &'static str,
    value: &[u8],
    expected: usize,
) -> Result<[u8; N], AgentAssignmentStoreError> {
    if value.len() != expected {
        return Err(AgentAssignmentStoreError::InvalidFieldLength {
            field,
            actual: value.len(),
            expected,
        });
    }
    value
        .try_into()
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord(field))
}

fn decode_fingerprint(
    field: &'static str,
    value: &[u8],
) -> Result<forge_domain::WorkspaceRootFingerprint, AgentAssignmentStoreError> {
    Ok(forge_domain::WorkspaceRootFingerprint::from_bytes(
        decode_fixed_bytes(field, value, ID_BYTES)?,
    ))
}

fn decode_timestamp(
    field: &'static str,
    value: i64,
) -> Result<TimestampMillis, AgentAssignmentStoreError> {
    TimestampMillis::new(value).map_err(|_| AgentAssignmentStoreError::CorruptRecord(field))
}

fn decode_agent_revision(value: i64) -> Result<AgentInstanceRevision, AgentAssignmentStoreError> {
    AgentInstanceRevision::new(value)
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord("assignment.agent_revision"))
}

fn decode_activity_coordinator_revision(
    value: i64,
) -> Result<forge_domain::ActivityCoordinatorRevision, AgentAssignmentStoreError> {
    forge_domain::ActivityCoordinatorRevision::new(value)
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord("assignment.coordinator_revision"))
}

fn decode_assignment_revision(
    value: i64,
) -> Result<AgentAssignmentRevision, AgentAssignmentStoreError> {
    AgentAssignmentRevision::new(value)
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord("assignment.revision"))
}

fn decode_goal_revision(value: i64) -> Result<GoalRevision, AgentAssignmentStoreError> {
    GoalRevision::new(value)
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord("assignment.goal_revision"))
}

fn decode_dag_revision(value: i64) -> Result<DagRevisionNumber, AgentAssignmentStoreError> {
    DagRevisionNumber::new(value)
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord("assignment.dag_revision"))
}

fn decode_dag_head_revision(value: i64) -> Result<DagHeadRevision, AgentAssignmentStoreError> {
    DagHeadRevision::new(value)
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord("assignment.dag_head_revision"))
}

fn decode_dag_node_revision(value: i64) -> Result<DagNodeRevision, AgentAssignmentStoreError> {
    DagNodeRevision::new(value)
        .map_err(|_| AgentAssignmentStoreError::CorruptRecord("assignment.node_revision"))
}

#[derive(Debug, Error)]
pub enum AgentAssignmentStoreError {
    #[error(transparent)]
    HomeTransfer(#[from] Box<crate::HomeTransferStoreError>),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Agent(#[from] AgentStoreError),
    #[error(transparent)]
    Coordinator(#[from] CoordinatorStoreError),
    #[error(transparent)]
    Dag(#[from] DagStoreError),
    #[error(transparent)]
    Goal(#[from] GoalStoreError),
    #[error(transparent)]
    Transition(#[from] AgentAssignmentTransitionError),
    #[error(transparent)]
    Result(#[from] AgentAssignmentResultError),
    #[error(transparent)]
    Source(#[from] forge_domain::AgentAssignmentSourceError),
    #[error(transparent)]
    Focus(#[from] forge_domain::AgentFocusError),
    #[error(transparent)]
    EffectFact(#[from] crate::EffectFactOutboxError),
    #[error("evaluation source evidence persistence failed")]
    EvaluationEvidence(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
    #[error(
        "evaluation-bound Workspace {workspace_id} assignment {assignment_id} requires trusted source observation"
    )]
    EvaluationEvidenceObservationRequired {
        workspace_id: WorkspaceId,
        assignment_id: AgentAssignmentId,
    },
    #[error(
        "evaluation assignment mutation {identity:?} may have committed; exact readback is required"
    )]
    EvaluationEvidenceCommitUnconfirmed {
        identity: crate::EvaluationEvidenceMutationIdentity,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
    #[error("Agent assignment {0} was not found")]
    AssignmentNotFound(AgentAssignmentId),
    #[error("Agent assignment identity conflicts with durable state")]
    IdentityConflict,
    #[error(
        "Agent assignment offer is sealed for Activity {activity_id} and Assignment {assignment_id}"
    )]
    OfferAdmissionSealed {
        activity_id: ActivityId,
        assignment_id: AgentAssignmentId,
    },
    #[error("Agent assignment offer-seal identity is invalid")]
    InvalidOfferSealIdentity,
    #[error(
        "Agent assignment offer-seal commit is unconfirmed for Workspace {workspace_id}, Activity {activity_id}, Assignment {assignment_id}: {source}"
    )]
    OfferSealCommitUnconfirmed {
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        assignment_id: AgentAssignmentId,
        #[source]
        source: Box<rusqlite::Error>,
    },
    #[error(
        "Agent assignment offer commit is unconfirmed for Workspace {workspace_id}, Activity {activity_id}, Assignment {assignment_id}: {source}"
    )]
    OfferCommitUnconfirmed {
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        assignment_id: AgentAssignmentId,
        #[source]
        source: Box<rusqlite::Error>,
    },
    #[error("Agent assignment Workspace conflicts")]
    WorkspaceMismatch,
    #[error("Agent assignment Activity conflicts")]
    ActivityMismatch,
    #[error("Agent assignment Coordinator is missing")]
    CoordinatorMissing,
    #[error("Agent assignment Coordinator fence conflicts")]
    CoordinatorFenceConflict,
    #[error("Agent assignment Coordinator and target must be distinct")]
    CoordinatorTargetSameAgent,
    #[error("Agent assignment target conflicts")]
    TargetConflict,
    #[error("Agent assignment target revision conflicts")]
    TargetRevisionConflict,
    #[error("Agent assignment Goal fence conflicts")]
    GoalConflict,
    #[error("Agent assignment DAG fence conflicts")]
    DagConflict,
    #[error("Agent assignment DAG node conflicts")]
    NodeConflict,
    #[error("Agent assignment target has active effects")]
    NoActiveEffects,
    #[error("Workspace has reached the active assignment bound")]
    ActiveLimit,
    #[error("Agent assignment revision conflicts")]
    RevisionConflict,
    #[error("Agent assignment has too many source references")]
    TooManySources,
    #[error("Agent assignment source evidence is not linked to its Goal: {0:?}")]
    EvidenceMissing(GoalEvidenceRef),
    #[error("Agent assignment integer value overflowed")]
    IntegerOverflow,
    #[error("Agent assignment persisted field {field} has {actual} bytes; expected {expected}")]
    InvalidFieldLength {
        field: &'static str,
        actual: usize,
        expected: usize,
    },
    #[error("Agent assignment record is corrupt: {0}")]
    CorruptRecord(&'static str),
    #[error("Agent assignment schema object is damaged: {0}")]
    DamagedSchema(&'static str),
    #[error("Agent assignment schema SQL object {object} is {actual} bytes; maximum is {maximum}")]
    SchemaSqlTooLarge {
        object: &'static str,
        actual: usize,
        maximum: usize,
    },
    #[error("Agent assignment schema metadata exceeded its bound for {object}")]
    SchemaMetadataTooLarge { object: &'static str },
}

#[cfg(test)]
mod tests;
