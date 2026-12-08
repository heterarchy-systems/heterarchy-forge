//! Bounded, transaction-local SQLite source inventory capture for a Home transfer.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::OsStrExt;

use forge_domain::{
    AgentAssignmentState, AgentAttachmentState, AgentInstanceId, AgentSessionId,
    AuthenticatedPrincipal, HomeTransferSourceRequest, RegisteredAgentInstance, TimestampMillis,
    WorkspaceId,
};
use rusqlite::{Connection, Transaction, params_from_iter, types::Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub(crate) use forge_wire::persistence::home_transfer::inventory::{
    HomeTransferSourceInventory, MAX_HOME_SOURCE_AGENTS, MAX_HOME_SOURCE_ENTRIES,
    MAX_HOME_SOURCE_SESSIONS, SourceAgent, SourceApproval, SourceApprovalAttribution,
    SourceApprovalGrant, SourceApprovalState, SourceAssignment, SourceAssignmentOrigin,
    SourceAssignmentState, SourceAttachment, SourceAuthorizationSource, SourceBindingReservation,
    SourceChangeSet, SourceClosureLaunch, SourceClosureProcess, SourceClosureRuntime,
    SourceExecution, SourceExecutionActionClass, SourceExecutionGrantState,
    SourceExecutionPermissions, SourceExecutionState, SourceFocus, SourceNativeClosure,
    SourceProjectCommand, SourceProjectCommandClass, SourceRejectionReason,
    SourceReservationOutcome, SourceTransport, SourceWorkCreditBudget, SourceWriterLease,
    SourceWriterLeaseEntry, SourceWriterLeaseScopeKind, SourceWriterLeaseState,
    current_inventory_version, enforce_entry_bound, source_entry_count, source_principal,
    strictly_sorted_by, validate_known_bindings,
};
#[cfg(test)]
use forge_wire::persistence::home_transfer::inventory::{
    SourcePrincipal, validate_approval_binding_digest,
};

use crate::{
    workspace_agent_assignments, workspace_agent_binding_activation,
    workspace_agent_binding_rejections, workspace_agent_binding_reservations, workspace_agents,
};

const QUERY_PROBE_EXTRA: usize = 1;

fn source_query_limit(maximum_rows: usize) -> Result<i64, HomeTransferSourceInventoryError> {
    let probe = maximum_rows
        .checked_add(QUERY_PROBE_EXTRA)
        .ok_or(HomeTransferSourceInventoryError::Bounds("query limit"))?;
    i64::try_from(probe).map_err(|_| HomeTransferSourceInventoryError::Bounds("query limit"))
}

/// Failure while capturing or validating one complete Home-transfer source.
#[derive(Debug, Error)]
pub enum HomeTransferSourceInventoryError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Agent(#[from] crate::AgentStoreError),
    #[error(transparent)]
    Assignment(#[from] crate::AgentAssignmentStoreError),
    #[error(transparent)]
    BindingReservation(#[from] crate::AgentBindingReservationError),
    #[error(transparent)]
    BindingActivation(#[from] crate::AgentBindingActivationError),
    #[error(transparent)]
    BindingRejection(#[from] crate::AgentBindingRejectionStoreError),
    #[error(transparent)]
    ReservationRetirement(#[from] crate::workspace_home_transfers::HomeTransferStoreError),
    #[error(transparent)]
    WriterLease(#[from] crate::WriterLeaseStoreError),
    #[error(transparent)]
    Execution(#[from] crate::ExecutionStoreError),
    #[error(transparent)]
    Approval(#[from] crate::ApprovalStoreError),
    #[error("Home-transfer source inventory has too many {0}")]
    Bounds(&'static str),
    #[error("Home-transfer source Workspace identity or revision changed")]
    WorkspaceConflict,
    #[error("a known Operations binding is missing or differs from the captured Source Agent")]
    BindingConflict,
    #[error("Home-transfer source row is missing during exact in-transaction readback")]
    SourceRowMissing,
    #[error("Home-transfer source inventory is corrupt: {0}")]
    Corrupt(&'static str),
    #[error("Home-transfer source inventory payload is {actual} bytes; maximum is {maximum}")]
    PayloadTooLarge { actual: usize, maximum: usize },
    #[error("Home-transfer source inventory does not match the supplied request")]
    RequestMismatch,
}

impl From<forge_wire::HomeTransferSourceInventoryCodecError> for HomeTransferSourceInventoryError {
    fn from(value: forge_wire::HomeTransferSourceInventoryCodecError) -> Self {
        match value {
            forge_wire::HomeTransferSourceInventoryCodecError::Bounds(label) => Self::Bounds(label),
            forge_wire::HomeTransferSourceInventoryCodecError::BindingConflict => {
                Self::BindingConflict
            }
            forge_wire::HomeTransferSourceInventoryCodecError::Corrupt(label) => {
                Self::Corrupt(label)
            }
            forge_wire::HomeTransferSourceInventoryCodecError::PayloadTooLarge {
                actual,
                maximum,
            } => Self::PayloadTooLarge { actual, maximum },
            forge_wire::HomeTransferSourceInventoryCodecError::RequestMismatch => {
                Self::RequestMismatch
            }
        }
    }
}

/// Capture all target-session Agent rows and their current Activity-owned
/// work from exactly the caller's SQLite snapshot. Sessions are an Ops
/// attestation, not a claim that Forge can discover Profile membership.
#[allow(
    clippy::too_many_lines,
    reason = "the complete source census and related owner captures share one transaction"
)]
pub(crate) fn capture(
    tx: &Transaction<'_>,
    request: &HomeTransferSourceRequest,
) -> Result<HomeTransferSourceInventory, HomeTransferSourceInventoryError> {
    validate_workspace(tx, request)?;

    let session_ids = request
        .sessions()
        .iter()
        .map(|session| session.into_uuid())
        .collect::<Vec<_>>();
    let agents = load_source_agents(tx, request.scope().workspace_id(), request.sessions())?;
    validate_known_bindings(request, &agents)?;

    let mut affected_activities = agents
        .iter()
        .map(|agent| agent.activity_id)
        .collect::<BTreeSet<_>>();
    let agent_ids = agents
        .iter()
        .map(|agent| agent.agent_id)
        .collect::<BTreeSet<_>>();

    let reservations = load_binding_reservations(tx, request, &mut affected_activities)?;
    validate_affected_activities(tx, request.scope().workspace_id(), &affected_activities)?;
    let assignments = load_assignments(tx, request.scope().workspace_id(), &agent_ids)?;
    let writer_leases = load_writer_leases(tx, request.scope().workspace_id(), &agent_ids)?;
    let approvals = load_approvals(
        tx,
        request.scope().workspace_id(),
        &session_ids,
        &agent_ids,
        &affected_activities,
    )?;
    let ExecutionCapture {
        pending: executions,
        closed_count,
        closed_digest,
        closed_high_water_ms,
    } = load_executions(
        tx,
        request.scope().workspace_id(),
        &session_ids,
        &agent_ids,
        &affected_activities,
        &approvals,
    )?;
    let change_sets: Vec<SourceChangeSet> = Vec::new();

    enforce_entry_bound(source_entry_count(
        agents.len(),
        reservations.len(),
        assignments.len(),
        writer_leases.len(),
        executions.len(),
        &approvals,
        &change_sets,
    )?)?;

    let mut source_high_water_ms = 0_i64;
    for agent in &agents {
        source_high_water_ms = source_high_water_ms.max(agent.updated_at_ms);
    }
    for reservation in &reservations {
        source_high_water_ms = source_high_water_ms
            .max(reservation.requested_at_ms)
            .max(reservation.reserved_at_ms)
            .max(reservation.outcome.observed_at_ms());
    }
    for assignment in &assignments {
        source_high_water_ms = source_high_water_ms.max(assignment.updated_at_ms);
    }
    for lease in &writer_leases {
        source_high_water_ms = source_high_water_ms.max(lease.updated_at_ms);
    }
    for execution in &executions {
        source_high_water_ms = source_high_water_ms.max(execution.updated_at_ms);
        if let SourceNativeClosure::Present { observed_at_ms, .. } = &execution.closure {
            source_high_water_ms = source_high_water_ms.max(*observed_at_ms);
        }
    }
    source_high_water_ms = source_high_water_ms.max(closed_high_water_ms);
    for approval in &approvals {
        source_high_water_ms = source_high_water_ms.max(approval.updated_at_ms);
        if let SourceApprovalGrant::Present {
            consumed_at_ms: Some(consumed_at_ms),
            ..
        } = &approval.grant
        {
            source_high_water_ms = source_high_water_ms.max(*consumed_at_ms);
        }
    }
    for change_set in &change_sets {
        source_high_water_ms = source_high_water_ms.max(change_set.updated_at_ms);
    }

    let inventory = HomeTransferSourceInventory {
        version: current_inventory_version(&assignments),
        request_digest: *request.request_digest().as_bytes(),
        workspace_id: request.scope().workspace_id().into_uuid(),
        workspace_revision: request.scope().workspace_revision().get(),
        session_ids,
        agents,
        reservations,
        assignments,
        writer_leases,
        executions,
        closed_execution_count: closed_count,
        closed_execution_digest: closed_digest,
        closed_execution_high_water_ms: closed_high_water_ms,
        approvals,
        change_sets,
        affected_activity_ids: affected_activities.into_iter().collect(),
        affected_agent_ids: agent_ids.into_iter().collect(),
        source_high_water_ms,
    };
    inventory.validate_shape()?;
    Ok(inventory)
}

fn validate_workspace(
    tx: &Transaction<'_>,
    request: &HomeTransferSourceRequest,
) -> Result<(), HomeTransferSourceInventoryError> {
    let (raw_id, raw_length, revision): (Vec<u8>, i64, i64) = tx.query_row(
        "SELECT substr(workspace_id, 1, 17), length(workspace_id), revision
         FROM workspace WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if raw_length != 16 {
        return Err(HomeTransferSourceInventoryError::Corrupt(
            "workspace identity length",
        ));
    }
    let workspace = decode_uuid(&raw_id, "workspace identity")?;
    if workspace != request.scope().workspace_id().into_uuid()
        || revision != request.scope().workspace_revision().get()
    {
        return Err(HomeTransferSourceInventoryError::WorkspaceConflict);
    }
    Ok(())
}

fn validate_affected_activities(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    activities: &BTreeSet<Uuid>,
) -> Result<(), HomeTransferSourceInventoryError> {
    let activity_ids = activities.iter().copied().collect::<Vec<_>>();
    let mut observed = BTreeSet::new();
    for chunk in activity_ids.chunks(128) {
        let malformed: bool = tx.query_row(
            &format!(
                "SELECT EXISTS(
                     SELECT 1 FROM activities
                      WHERE substr(activity_id, 1, 16) IN ({})
                        AND (length(activity_id) != 16 OR length(workspace_id) != 16)
                 )",
                placeholders(chunk.len()),
            ),
            params_from_iter(chunk.iter().map(|id| Value::Blob(id_bytes(*id)))),
            |row| row.get(0),
        )?;
        if malformed {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "Activity identity length",
            ));
        }
        let mut statement = tx.prepare(&format!(
            "SELECT substr(activity_id, 1, 17), substr(workspace_id, 1, 17)
               FROM activities WHERE activity_id IN ({}) ORDER BY activity_id ASC",
            placeholders(chunk.len()),
        ))?;
        let rows = statement
            .query_map(
                params_from_iter(chunk.iter().map(|id| Value::Blob(id_bytes(*id)))),
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        for (raw_activity_id, raw_workspace_id) in rows {
            let activity_id = decode_uuid(&raw_activity_id, "Activity ID")?;
            let actual_workspace = decode_uuid(&raw_workspace_id, "Activity Workspace ID")?;
            if actual_workspace != workspace_id.into_uuid() {
                return Err(HomeTransferSourceInventoryError::BindingConflict);
            }
            observed.insert(activity_id);
        }
    }
    if &observed != activities {
        return Err(HomeTransferSourceInventoryError::SourceRowMissing);
    }
    Ok(())
}

fn load_source_agents(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    sessions: &[AgentSessionId],
) -> Result<Vec<SourceAgent>, HomeTransferSourceInventoryError> {
    if sessions.is_empty() || sessions.len() > MAX_HOME_SOURCE_SESSIONS {
        return Err(HomeTransferSourceInventoryError::Bounds(
            "session identities",
        ));
    }
    let malformed_session: bool = tx.query_row(
        &format!(
            "SELECT EXISTS(
                 SELECT 1 FROM agent_instances
                  WHERE substr(workspace_id, 1, 16) = ?1
                    AND (length(workspace_id) != 16 OR length(session_id) != 16)
                    AND substr(session_id, 1, 16) IN ({})
             )",
            placeholders(sessions.len())
        ),
        params_from_iter(
            std::iter::once(Value::Blob(id_bytes(workspace_id.into_uuid()))).chain(
                sessions
                    .iter()
                    .map(|session| Value::Blob(id_bytes(session.into_uuid()))),
            ),
        ),
        |row| row.get(0),
    )?;
    if malformed_session {
        return Err(HomeTransferSourceInventoryError::Corrupt(
            "Agent workspace or Session identity length",
        ));
    }

    let mut values = Vec::with_capacity(sessions.len() + 2);
    values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
    values.extend(
        sessions
            .iter()
            .map(|session| Value::Blob(id_bytes(session.into_uuid()))),
    );
    values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_AGENTS)?));
    let sql = format!(
        "SELECT substr(agent_id, 1, 17)
           FROM agent_instances
          WHERE workspace_id = ? AND session_id IN ({})
          ORDER BY agent_id ASC LIMIT ?",
        placeholders(sessions.len())
    );
    let mut statement = tx.prepare(&sql)?;
    let raw_ids = statement
        .query_map(params_from_iter(values), |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if raw_ids.len() > MAX_HOME_SOURCE_AGENTS {
        return Err(HomeTransferSourceInventoryError::Bounds("Agent rows"));
    }

    let mut agents = Vec::with_capacity(raw_ids.len());
    for raw_id in raw_ids {
        let agent_id = AgentInstanceId::from_uuid(decode_uuid(&raw_id, "Agent ID")?);
        let agent = workspace_agents::get_in_transaction(tx, agent_id)?
            .ok_or(HomeTransferSourceInventoryError::SourceRowMissing)?;
        if agent.workspace_id() != workspace_id
            || !agent
                .session_id()
                .is_some_and(|session| sessions.contains(&session))
        {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "Agent census changed inside source transaction",
            ));
        }
        agents.push(source_agent(&agent));
    }
    if !strictly_sorted_by(&agents, |agent| agent.agent_id) {
        return Err(HomeTransferSourceInventoryError::Corrupt("Agent order"));
    }
    Ok(agents)
}

#[allow(
    clippy::too_many_lines,
    reason = "reservation and terminal receipt must be cross-validated in the same snapshot"
)]
fn load_binding_reservations(
    tx: &Transaction<'_>,
    request: &HomeTransferSourceRequest,
    affected_activities: &mut BTreeSet<Uuid>,
) -> Result<Vec<SourceBindingReservation>, HomeTransferSourceInventoryError> {
    let workspace_id = request.scope().workspace_id();
    let sessions = request.sessions();
    let malformed: bool = tx.query_row(
        &format!(
            "SELECT EXISTS(
                 SELECT 1 FROM agent_binding_reservations
                  WHERE substr(workspace_id, 1, 16) = ?1
                    AND (length(workspace_id) != 16 OR length(session_id) != 16)
                    AND substr(session_id, 1, 16) IN ({})
             )",
            placeholders(sessions.len()),
        ),
        params_from_iter(
            std::iter::once(Value::Blob(id_bytes(workspace_id.into_uuid()))).chain(
                sessions
                    .iter()
                    .map(|session| Value::Blob(id_bytes(session.into_uuid()))),
            ),
        ),
        |row| row.get(0),
    )?;
    if malformed {
        return Err(HomeTransferSourceInventoryError::Corrupt(
            "binding reservation identity length",
        ));
    }
    let sql = format!(
        "SELECT substr(request_id, 1, 17)
           FROM agent_binding_reservations
          WHERE workspace_id = ? AND session_id IN ({})
          ORDER BY request_id ASC LIMIT ?",
        placeholders(sessions.len())
    );
    let mut values = Vec::with_capacity(sessions.len() + 2);
    values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
    values.extend(
        sessions
            .iter()
            .map(|session| Value::Blob(id_bytes(session.into_uuid()))),
    );
    values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
    let mut statement = tx.prepare(&sql)?;
    let request_ids = statement
        .query_map(params_from_iter(values), |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if request_ids.len() > MAX_HOME_SOURCE_ENTRIES {
        return Err(HomeTransferSourceInventoryError::Bounds(
            "binding reservations",
        ));
    }

    let mut reservations = Vec::with_capacity(request_ids.len());
    for raw_id in request_ids {
        let request_id = decode_uuid(&raw_id, "binding request ID")?;
        let reservation = workspace_agent_binding_reservations::get(tx, request_id)?
            .ok_or(HomeTransferSourceInventoryError::SourceRowMissing)?;
        let request_row = reservation.request();
        if reservation.workspace_id() != workspace_id
            || !sessions.contains(&request_row.session_id())
        {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "binding reservation selector",
            ));
        }
        let activation = workspace_agent_binding_activation::get(tx, request_id)?;
        let rejection = workspace_agent_binding_rejections::get(tx, request_id)?;
        if activation.is_some() && rejection.is_some() {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "reservation has both activation and rejection receipts",
            ));
        }
        let outcome = if let Some(activation) = activation {
            if activation.reservation() != &reservation {
                return Err(HomeTransferSourceInventoryError::Corrupt(
                    "activation source reservation",
                ));
            }
            SourceReservationOutcome::Activated {
                membership_digest: activation.membership_digest(),
                display_name: activation.display_name().as_str().to_owned(),
                declared_role: activation.declared_role().as_str().to_owned(),
                transport: source_transport(activation.transport()),
                activated_at_ms: activation.activated_at().get(),
            }
        } else if let Some(rejection) = rejection {
            let rejected_request = rejection.request();
            if rejection.workspace_id() != reservation.workspace_id()
                || rejection.activity_id() != request_row.activity_id()
                || rejection.agent_id() != request_row.agent_id()
                || rejection.session_id() != request_row.session_id()
                || rejection.principal() != request_row.principal()
                || rejected_request.migration_id() != reservation.migration_id()
                || rejected_request.destination_id() != reservation.destination_id()
                || rejected_request.expected_freeze_revision() != reservation.freeze_revision()
                || rejected_request.requested_at() != request_row.requested_at()
                || rejected_request.reserved_at() != reservation.reserved_at()
            {
                return Err(HomeTransferSourceInventoryError::Corrupt(
                    "rejection source reservation",
                ));
            }
            SourceReservationOutcome::Rejected {
                request_digest: rejection.request_digest(),
                receipt_digest: rejection.receipt_digest(),
                rejected_at_ms: rejection.rejected_at().get(),
                reason: source_rejection_reason(rejection.reason()),
            }
        } else {
            SourceReservationOutcome::Pending
        };
        if matches!(outcome, SourceReservationOutcome::Pending) {
            affected_activities.insert(request_row.activity_id().into_uuid());
        }

        reservations.push(SourceBindingReservation {
            request_id,
            workspace_id: reservation.workspace_id().into_uuid(),
            activity_id: request_row.activity_id().into_uuid(),
            migration_id: reservation.migration_id(),
            destination_id: reservation.destination_id(),
            freeze_revision: i64::try_from(reservation.freeze_revision())
                .map_err(|_| HomeTransferSourceInventoryError::Corrupt("freeze revision"))?,
            agent_id: request_row.agent_id().into_uuid(),
            session_id: request_row.session_id().into_uuid(),
            principal: source_principal(request_row.principal()),
            requested_at_ms: request_row.requested_at().get(),
            reserved_at_ms: reservation.reserved_at().get(),
            outcome,
        });
    }
    reservations.sort_unstable_by_key(|record| record.request_id);
    Ok(reservations)
}

#[allow(
    clippy::too_many_lines,
    reason = "the bounded assignment census keeps target filtering and typed readback together"
)]
fn load_assignments(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    agents: &BTreeSet<Uuid>,
) -> Result<Vec<SourceAssignment>, HomeTransferSourceInventoryError> {
    if agents.is_empty() {
        return Ok(Vec::new());
    }
    let mut assignment_ids = BTreeSet::new();
    let agent_ids = agents.iter().copied().collect::<Vec<_>>();
    for chunk in agent_ids.chunks(128) {
        let malformed_target: bool = tx.query_row(
            &format!(
                "SELECT EXISTS(
                     SELECT 1 FROM agent_assignments
                      WHERE substr(target_agent_id, 1, 16) IN ({})
                        AND length(target_agent_id) != 16
                 )",
                placeholders(chunk.len()),
            ),
            params_from_iter(chunk.iter().map(|id| Value::Blob(id_bytes(*id)))),
            |row| row.get(0),
        )?;
        let invalid_scope: bool = tx.query_row(
            &format!(
                "SELECT EXISTS(
                     SELECT 1 FROM agent_assignments
                      WHERE target_agent_id IN ({}) AND workspace_id != ?
                 )",
                placeholders(chunk.len()),
            ),
            params_from_iter(chunk.iter().map(|id| Value::Blob(id_bytes(*id))).chain(
                std::iter::once(Value::Blob(id_bytes(workspace_id.into_uuid()))),
            )),
            |row| row.get(0),
        )?;
        let invalid_state: bool = tx.query_row(
            &format!(
                "SELECT EXISTS(
                     SELECT 1 FROM agent_assignments
                      WHERE target_agent_id IN ({}) AND state NOT IN (0, 1, 2, 3, 4, 5, 6)
                 )",
                placeholders(chunk.len()),
            ),
            params_from_iter(chunk.iter().map(|id| Value::Blob(id_bytes(*id)))),
            |row| row.get(0),
        )?;
        if malformed_target || invalid_scope || invalid_state {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "assignment Workspace or state",
            ));
        }
        let sql = format!(
            "SELECT substr(assignment_id, 1, 17)
               FROM agent_assignments
              WHERE workspace_id = ? AND state IN (0, 1, 2)
                AND target_agent_id IN ({})
              ORDER BY assignment_id ASC LIMIT ?",
            placeholders(chunk.len())
        );
        let mut values = Vec::with_capacity(chunk.len() + 2);
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        values.extend(chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
        let mut statement = tx.prepare(&sql)?;
        let raw_ids = statement
            .query_map(params_from_iter(values), |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if raw_ids.len() > MAX_HOME_SOURCE_ENTRIES {
            return Err(HomeTransferSourceInventoryError::Bounds("assignments"));
        }
        for raw_id in raw_ids {
            assignment_ids.insert(decode_uuid(&raw_id, "assignment ID")?);
            enforce_entry_bound(assignment_ids.len())?;
        }
    }

    let mut assignments = Vec::with_capacity(assignment_ids.len());
    for uuid in assignment_ids {
        let id = forge_domain::AgentAssignmentId::from_uuid(uuid);
        let assignment = workspace_agent_assignments::get_in_transaction(tx, id)?
            .ok_or(HomeTransferSourceInventoryError::SourceRowMissing)?;
        let target = assignment.target();
        assignments.push(SourceAssignment {
            assignment_id: assignment.id().into_uuid(),
            origin: source_assignment_origin(assignment.origin()),
            workspace_id: assignment.workspace_id().into_uuid(),
            activity_id: assignment.activity_id().into_uuid(),
            target_agent_id: target.agent_id().into_uuid(),
            target_session_id: target.session_id().into_uuid(),
            target_principal: source_principal(target.principal()),
            target_agent_revision: target.agent_revision().get(),
            coordinator_agent_id: assignment.coordinator().agent_id().into_uuid(),
            coordinator_session_id: assignment.coordinator().session_id().into_uuid(),
            coordinator_principal: source_principal(assignment.coordinator().principal()),
            coordinator_revision: assignment.coordinator().revision().get(),
            state: source_assignment_state(assignment.state()),
            cancellation_requested: assignment.cancellation_requested(),
            revision: assignment.revision().get(),
            created_at_ms: assignment.created_at().get(),
            updated_at_ms: assignment.updated_at().get(),
            credit_budget: assignment.credit_budget().map(source_work_credit_budget),
            result_digest: assignment
                .result()
                .map(assignment_result_digest)
                .transpose()?,
            goal_id: assignment.goal_id().into_uuid(),
            goal_created_at_ms: assignment.goal_created_at().get(),
            goal_revision: assignment.goal_revision().get(),
            dag_revision: assignment.dag_revision().get(),
            dag_head_revision: assignment.dag_head_revision().get(),
            node_id: assignment.node_id().into_uuid(),
            node_revision: assignment.node_revision().get(),
        });
    }
    Ok(assignments)
}

fn load_writer_leases(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    agents: &BTreeSet<Uuid>,
) -> Result<Vec<SourceWriterLease>, HomeTransferSourceInventoryError> {
    if agents.is_empty() {
        return Ok(Vec::new());
    }
    let agent_ids = agents.iter().copied().collect::<Vec<_>>();
    let mut lease_ids = BTreeSet::new();
    for chunk in agent_ids.chunks(128) {
        let malformed_actor: bool = tx.query_row(
            &format!(
                "SELECT EXISTS(
                     SELECT 1 FROM writer_leases
                      WHERE substr(agent_id, 1, 16) IN ({}) AND length(agent_id) != 16
                 )",
                placeholders(chunk.len()),
            ),
            params_from_iter(chunk.iter().map(|id| Value::Blob(id_bytes(*id)))),
            |row| row.get(0),
        )?;
        let sql = format!(
            "SELECT EXISTS(
                     SELECT 1 FROM writer_leases
                      WHERE agent_id IN ({})
                        AND (workspace_id != ? OR state NOT IN (0, 1) OR state IS NULL)
                 )",
            placeholders(chunk.len())
        );
        let mut values = Vec::with_capacity(chunk.len() + 1);
        values.extend(chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        let invalid_state: bool = tx.query_row(&sql, params_from_iter(values), |row| row.get(0))?;
        if malformed_actor || invalid_state {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "Writer Lease state",
            ));
        }

        let sql = format!(
            "SELECT substr(lease_id, 1, 17)
               FROM writer_leases
              WHERE workspace_id = ? AND state = 0 AND agent_id IN ({})
              ORDER BY lease_id ASC LIMIT ?",
            placeholders(chunk.len())
        );
        let mut values = Vec::with_capacity(chunk.len() + 2);
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        values.extend(chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
        let mut statement = tx.prepare(&sql)?;
        let raw_ids = statement
            .query_map(params_from_iter(values), |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if raw_ids.len() > MAX_HOME_SOURCE_ENTRIES {
            return Err(HomeTransferSourceInventoryError::Bounds(
                "active Writer Leases",
            ));
        }
        for raw_id in raw_ids {
            lease_ids.insert(decode_uuid(&raw_id, "Writer Lease ID")?);
            enforce_entry_bound(lease_ids.len())?;
        }
    }

    let mut result = Vec::with_capacity(lease_ids.len());
    for lease_id in lease_ids {
        let lease = crate::workspace_writer_leases::get(
            tx,
            forge_domain::WriterLeaseId::from_uuid(lease_id),
        )?
        .ok_or(HomeTransferSourceInventoryError::SourceRowMissing)?;
        if lease.workspace_id() != workspace_id
            || !agents.contains(&lease.agent_id().into_uuid())
            || lease.state() != forge_domain::WriterLeaseState::Active
        {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "Writer Lease owner or state",
            ));
        }
        result.push(SourceWriterLease {
            lease_id: lease.id().into_uuid(),
            workspace_id: lease.workspace_id().into_uuid(),
            activity_id: lease.activity_id().into_uuid(),
            agent_id: lease.agent_id().into_uuid(),
            state: source_writer_lease_state(lease.state()),
            revision: lease.revision().get(),
            acquired_at_ms: lease.acquired_at().get(),
            updated_at_ms: lease.updated_at().get(),
            lease_until_ms: lease.lease_until().get(),
            entries: lease
                .scope()
                .entries()
                .iter()
                .map(|entry| SourceWriterLeaseEntry {
                    kind: source_writer_lease_scope_kind(entry.kind()),
                    path: entry.path().as_path().as_os_str().as_bytes().to_vec(),
                })
                .collect(),
        });
    }
    Ok(result)
}

struct ExecutionCapture {
    pending: Vec<SourceExecution>,
    closed_count: u64,
    closed_digest: [u8; 32],
    closed_high_water_ms: i64,
}

fn load_executions(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    sessions: &[Uuid],
    agents: &BTreeSet<Uuid>,
    activities: &BTreeSet<Uuid>,
    approvals: &[SourceApproval],
) -> Result<ExecutionCapture, HomeTransferSourceInventoryError> {
    if agents.is_empty() && activities.is_empty() && sessions.is_empty() {
        return Ok(empty_execution_capture());
    }
    let mut execution_ids = BTreeSet::new();
    let mut approval_execution_activities = BTreeMap::new();
    for approval in approvals {
        if activities.contains(&approval.activity_id) {
            continue;
        }
        if approval_execution_activities
            .insert(approval.execution_id, approval.activity_id)
            .is_some_and(|previous| previous != approval.activity_id)
        {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "approval execution scope conflict",
            ));
        }
    }
    if activities.is_empty() {
        collect_actor_execution_ids(tx, workspace_id, sessions, agents, &mut execution_ids)?;
    } else {
        collect_activity_execution_ids(
            tx,
            workspace_id,
            sessions,
            agents,
            activities,
            &mut execution_ids,
        )?;
    }
    if !approval_execution_activities.is_empty() {
        collect_approval_execution_ids(
            tx,
            workspace_id,
            &approval_execution_activities,
            &mut execution_ids,
        )?;
    }

    let mut capture = ExecutionCaptureBuilder::new();
    let scope = ExecutionCaptureScope {
        workspace_id,
        sessions,
        agents,
        activities,
        approval_execution_activities: &approval_execution_activities,
    };
    for execution_id in execution_ids {
        capture_execution_id(tx, execution_id, &scope, &mut capture)?;
    }
    capture
        .pending
        .sort_unstable_by_key(|record| record.execution_id);
    Ok(ExecutionCapture {
        pending: capture.pending,
        closed_count: capture.closed_count,
        closed_digest: capture.closed_hasher.finalize().into(),
        closed_high_water_ms: capture.closed_high_water_ms,
    })
}

fn collect_activity_execution_ids(
    tx: &Connection,
    workspace_id: WorkspaceId,
    sessions: &[Uuid],
    agents: &BTreeSet<Uuid>,
    activities: &BTreeSet<Uuid>,
    execution_ids: &mut BTreeSet<Uuid>,
) -> Result<(), HomeTransferSourceInventoryError> {
    let activity_ids = activities.iter().copied().collect::<Vec<_>>();
    let agent_ids = agents.iter().copied().collect::<Vec<_>>();
    for chunk in activity_ids.chunks(128) {
        let sql = format!(
            "SELECT substr(e.execution_id, 1, 17)
               FROM executions AS e
               LEFT JOIN execution_provenance AS p ON p.execution_id = e.execution_id
              WHERE e.workspace_id = ? AND e.activity_id IN ({})
                AND (p.execution_id IS NULL OR p.agent_id IN ({}) OR p.session_id IN ({}))
              ORDER BY e.execution_id ASC LIMIT ?",
            placeholders(chunk.len()),
            placeholders(agent_ids.len().max(1)),
            placeholders(sessions.len().max(1)),
        );
        let mut values = Vec::with_capacity(chunk.len() + agent_ids.len() + sessions.len() + 3);
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        values.extend(chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        push_id_values(&mut values, &agent_ids);
        push_session_values(&mut values, sessions);
        values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
        collect_execution_ids(tx, &sql, values, execution_ids)?;
    }
    Ok(())
}

fn collect_actor_execution_ids(
    tx: &Connection,
    workspace_id: WorkspaceId,
    sessions: &[Uuid],
    agents: &BTreeSet<Uuid>,
    execution_ids: &mut BTreeSet<Uuid>,
) -> Result<(), HomeTransferSourceInventoryError> {
    for agent_chunk in agents.iter().copied().collect::<Vec<_>>().chunks(128) {
        let sql = format!(
            "SELECT substr(e.execution_id, 1, 17)
               FROM executions AS e
               JOIN execution_provenance AS p ON p.execution_id = e.execution_id
              WHERE e.workspace_id = ? AND p.agent_id IN ({})
              ORDER BY e.execution_id ASC LIMIT ?",
            placeholders(agent_chunk.len()),
        );
        let mut values = Vec::with_capacity(agent_chunk.len() + 2);
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        values.extend(agent_chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
        collect_execution_ids(tx, &sql, values, execution_ids)?;
    }
    for session_chunk in sessions.chunks(128) {
        let sql = format!(
            "SELECT substr(e.execution_id, 1, 17)
               FROM executions AS e
               JOIN execution_provenance AS p ON p.execution_id = e.execution_id
              WHERE e.workspace_id = ? AND p.session_id IN ({})
              ORDER BY e.execution_id ASC LIMIT ?",
            placeholders(session_chunk.len()),
        );
        let mut values = Vec::with_capacity(session_chunk.len() + 2);
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        values.extend(session_chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
        collect_execution_ids(tx, &sql, values, execution_ids)?;
    }
    Ok(())
}

fn collect_approval_execution_ids(
    tx: &Connection,
    workspace_id: WorkspaceId,
    approval_execution_activities: &BTreeMap<Uuid, Uuid>,
    execution_ids: &mut BTreeSet<Uuid>,
) -> Result<(), HomeTransferSourceInventoryError> {
    let approval_execution_ids = approval_execution_activities
        .keys()
        .copied()
        .collect::<Vec<_>>();
    for chunk in approval_execution_ids.chunks(128) {
        let sql = format!(
            "SELECT substr(execution_id, 1, 17)
               FROM executions
              WHERE workspace_id = ? AND execution_id IN ({})
              ORDER BY execution_id ASC LIMIT ?",
            placeholders(chunk.len())
        );
        let mut values = Vec::with_capacity(chunk.len() + 2);
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        values.extend(chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
        collect_execution_ids(tx, &sql, values, execution_ids)?;
    }
    Ok(())
}

fn push_id_values(values: &mut Vec<Value>, ids: &[Uuid]) {
    if ids.is_empty() {
        values.push(Value::Blob(id_bytes(Uuid::nil())));
    } else {
        values.extend(ids.iter().map(|id| Value::Blob(id_bytes(*id))));
    }
}

fn push_session_values(values: &mut Vec<Value>, sessions: &[Uuid]) {
    if sessions.is_empty() {
        values.push(Value::Blob(id_bytes(Uuid::nil())));
    } else {
        values.extend(sessions.iter().map(|id| Value::Blob(id_bytes(*id))));
    }
}

fn collect_execution_ids(
    tx: &Connection,
    sql: &str,
    values: Vec<Value>,
    execution_ids: &mut BTreeSet<Uuid>,
) -> Result<(), HomeTransferSourceInventoryError> {
    let mut statement = tx.prepare(sql)?;
    let mut rows = statement.query(params_from_iter(values))?;
    let mut query_count = 0_usize;
    while let Some(row) = rows.next()? {
        query_count = query_count
            .checked_add(1)
            .ok_or(HomeTransferSourceInventoryError::Bounds("execution scan"))?;
        if query_count > MAX_HOME_SOURCE_ENTRIES {
            return Err(HomeTransferSourceInventoryError::Bounds("execution scan"));
        }
        let raw_id = row.get::<_, Vec<u8>>(0)?;
        let id = decode_uuid(&raw_id, "execution ID")?;
        record_bounded_execution_id(execution_ids, id)?;
    }
    Ok(())
}

fn record_bounded_execution_id(
    execution_ids: &mut BTreeSet<Uuid>,
    id: Uuid,
) -> Result<(), HomeTransferSourceInventoryError> {
    execution_ids.insert(id);
    Ok(enforce_entry_bound(execution_ids.len())?)
}

struct ExecutionCaptureBuilder {
    pending: Vec<SourceExecution>,
    closed_count: u64,
    closed_high_water_ms: i64,
    closed_hasher: Sha256,
}

impl ExecutionCaptureBuilder {
    fn new() -> Self {
        let mut closed_hasher = Sha256::new();
        closed_hasher.update(b"forge.home-transfer.closed-execution-history.v1\0");
        Self {
            pending: Vec::new(),
            closed_count: 0,
            closed_high_water_ms: 0,
            closed_hasher,
        }
    }
}

struct ExecutionCaptureScope<'a> {
    workspace_id: WorkspaceId,
    sessions: &'a [Uuid],
    agents: &'a BTreeSet<Uuid>,
    activities: &'a BTreeSet<Uuid>,
    approval_execution_activities: &'a BTreeMap<Uuid, Uuid>,
}

#[allow(
    clippy::too_many_lines,
    reason = "one execution snapshot is classified and captured with its closure evidence"
)]
fn capture_execution_id(
    tx: &Transaction<'_>,
    execution_uuid: Uuid,
    scope: &ExecutionCaptureScope<'_>,
    capture: &mut ExecutionCaptureBuilder,
) -> Result<(), HomeTransferSourceInventoryError> {
    let execution_id = forge_domain::ExecutionId::from_uuid(execution_uuid);
    let snapshot =
        crate::workspace_executions::native_closure::snapshot_in_transaction(tx, execution_id)?
            .ok_or(HomeTransferSourceInventoryError::SourceRowMissing)?;
    let record = snapshot.record();
    if record.workspace_id() != scope.workspace_id {
        return Err(HomeTransferSourceInventoryError::Corrupt(
            "execution Workspace",
        ));
    }
    let provenance = record.provenance();
    let attributed_agent_id = provenance.map(|value| value.agent_id().into_uuid());
    let attributed_session_id = provenance
        .and_then(forge_domain::ExecutionAgentProvenance::session_id)
        .map(AgentSessionId::into_uuid);
    let activity_is_affected = scope.activities.contains(&record.activity_id().into_uuid());
    let approval_activity = scope
        .approval_execution_activities
        .get(&record.id().into_uuid())
        .copied();
    if approval_activity.is_some_and(|activity| activity != record.activity_id().into_uuid()) {
        return Err(HomeTransferSourceInventoryError::Corrupt(
            "approval-linked execution Activity",
        ));
    }
    let actor_is_affected = attributed_agent_id.is_some_and(|id| scope.agents.contains(&id))
        || attributed_session_id.is_some_and(|id| scope.sessions.contains(&id));
    if !actor_is_affected && !activity_is_affected && approval_activity.is_none() {
        return Err(HomeTransferSourceInventoryError::Corrupt(
            "execution attribution selector",
        ));
    }
    if approval_activity.is_some() && provenance.is_some() && !actor_is_affected {
        return Err(HomeTransferSourceInventoryError::Corrupt(
            "approval and execution actor attribution conflict",
        ));
    }
    if provenance.is_some() && activity_is_affected && !actor_is_affected {
        return Ok(());
    }

    let native_closure = snapshot.closure();
    let is_terminal_closed = matches!(
        record.state(),
        forge_domain::ExecutionState::Completed
            | forge_domain::ExecutionState::Failed
            | forge_domain::ExecutionState::TimedOut
            | forge_domain::ExecutionState::Cancelled
    ) && native_closure.is_some();
    if is_terminal_closed {
        let fact = native_closure.ok_or(HomeTransferSourceInventoryError::Corrupt(
            "validated terminal closure disappeared",
        ))?;
        update_closed_execution_digest(&mut capture.closed_hasher, record, fact)?;
        capture.closed_count =
            capture
                .closed_count
                .checked_add(1)
                .ok_or(HomeTransferSourceInventoryError::Bounds(
                    "closed execution evidence",
                ))?;
        capture.closed_high_water_ms = capture
            .closed_high_water_ms
            .max(record.timestamps().updated_at().get())
            .max(fact.observed_at().get());
        return Ok(());
    }
    let closure = match native_closure {
        Some(fact) => {
            let cursor = fact.output_cursor();
            SourceNativeClosure::Present {
                before_revision: fact.before_revision().get(),
                after_revision: fact.after_revision().get(),
                observed_at_ms: fact.observed_at().get(),
                final_output_sequence: cursor.after_sequence(),
                launch: source_closure_launch(fact.launch()),
                runtime: source_closure_runtime(fact.runtime()),
                process: source_closure_process(fact.process()),
            }
        }
        None => SourceNativeClosure::Absent,
    };
    let timestamps = record.timestamps();
    let attribution = provenance.map(forge_domain::ExecutionAgentProvenance::attribution);
    capture.pending.push(SourceExecution {
        execution_id: record.id().into_uuid(),
        workspace_id: record.workspace_id().into_uuid(),
        activity_id: record.activity_id().into_uuid(),
        state: source_execution_state(record.state()),
        revision: record.revision().get(),
        request_digest: *record.request_digest().as_bytes(),
        created_at_ms: timestamps.created_at().get(),
        updated_at_ms: timestamps.updated_at().get(),
        agent_id: attributed_agent_id,
        session_id: attributed_session_id,
        agent_revision: provenance.map(|value| value.agent_revision().get()),
        principal: provenance.map(|value| source_principal(value.principal())),
        goal_id: attribution.map(|value| value.goal_id().into_uuid()),
        goal_revision: attribution.map(|value| value.expected_goal_revision().get()),
        dag_revision: provenance.map(|value| value.attribution().dag_revision().get()),
        node_id: attribution.map(|value| value.node_id().into_uuid()),
        node_revision: attribution.map(|value| value.expected_node_revision().get()),
        command_id: provenance.map(|value| value.command_id().as_str().to_owned()),
        project_command: provenance
            .and_then(forge_domain::ExecutionAgentProvenance::project_command)
            .map(source_project_command),
        closure,
    });
    if capture.pending.len() > MAX_HOME_SOURCE_ENTRIES {
        return Err(HomeTransferSourceInventoryError::Bounds("executions"));
    }
    Ok(())
}

fn empty_execution_capture() -> ExecutionCapture {
    let mut hasher = Sha256::new();
    hasher.update(b"forge.home-transfer.closed-execution-history.v1\0");
    ExecutionCapture {
        pending: Vec::new(),
        closed_count: 0,
        closed_digest: hasher.finalize().into(),
        closed_high_water_ms: 0,
    }
}

fn update_closed_execution_digest(
    hasher: &mut Sha256,
    record: &forge_domain::RegisteredExecution,
    closure: forge_domain::ExecutionNativeClosureFact,
) -> Result<(), HomeTransferSourceInventoryError> {
    hasher.update(record.id().into_uuid().as_bytes());
    hasher.update(record.workspace_id().into_uuid().as_bytes());
    hasher.update(record.activity_id().into_uuid().as_bytes());
    hasher.update(record.revision().get().to_be_bytes());
    hasher.update(record.request_digest().as_bytes());
    let timestamps = record.timestamps();
    hasher.update(timestamps.created_at().get().to_be_bytes());
    hasher.update(timestamps.updated_at().get().to_be_bytes());
    hasher.update([match record.state() {
        forge_domain::ExecutionState::Starting => 0,
        forge_domain::ExecutionState::Running => 1,
        forge_domain::ExecutionState::Completed => 2,
        forge_domain::ExecutionState::Failed => 3,
        forge_domain::ExecutionState::TimedOut => 4,
        forge_domain::ExecutionState::Cancelled => 5,
        forge_domain::ExecutionState::Interrupted => 6,
    }]);
    let provenance = record.provenance();
    match provenance {
        Some(value) => {
            hasher.update([1]);
            hasher.update(value.agent_id().into_uuid().as_bytes());
            hasher.update(value.agent_revision().get().to_be_bytes());
            if let Some(session_id) = value.session_id() {
                hasher.update([1]);
                hasher.update(session_id.into_uuid().as_bytes());
            } else {
                hasher.update([0]);
            }
            match value.principal() {
                AuthenticatedPrincipal::TrustedStdio => {
                    hasher.update([0]);
                }
                AuthenticatedPrincipal::DirectToken(id) => {
                    hasher.update([1]);
                    hasher.update(id.into_uuid().as_bytes());
                }
                AuthenticatedPrincipal::OAuthGrant(id) => {
                    hasher.update([2]);
                    hasher.update(id.into_uuid().as_bytes());
                }
            }
            let attribution = value.attribution();
            hasher.update(attribution.goal_id().into_uuid().as_bytes());
            hasher.update(attribution.expected_goal_revision().get().to_be_bytes());
            hasher.update(attribution.dag_revision().get().to_be_bytes());
            hasher.update(attribution.node_id().into_uuid().as_bytes());
            hasher.update(attribution.expected_node_revision().get().to_be_bytes());
            let command_id = value.command_id().as_str().as_bytes();
            let command_length = stable_length(command_id.len(), "execution command ID")?;
            hasher.update(command_length.to_be_bytes());
            hasher.update(command_id);
            if let Some(project_command) = value.project_command() {
                hasher.update([1]);
                hasher.update([match project_command.class() {
                    forge_domain::ProjectCommandClass::Verify => 0,
                    forge_domain::ProjectCommandClass::GeneratedPackage => 1,
                }]);
                hasher.update(project_command.catalog_fingerprint().hash().as_bytes());
            } else {
                hasher.update([0]);
            }
        }
        None => {
            hasher.update([0]);
        }
    }
    hasher.update(closure.before_revision().get().to_be_bytes());
    hasher.update(closure.after_revision().get().to_be_bytes());
    hasher.update(closure.observed_at().get().to_be_bytes());
    hasher.update(closure.output_cursor().after_sequence().to_be_bytes());
    hasher.update([
        match closure.launch() {
            forge_domain::NativeClosureLaunch::Baseline => 0,
            forge_domain::NativeClosureLaunch::RustCi => 1,
            forge_domain::NativeClosureLaunch::GeneratedPackage => 2,
        },
        match closure.runtime() {
            forge_domain::NativeClosureRuntime::NotApplicable => 0,
            forge_domain::NativeClosureRuntime::Cleaned => 1,
        },
        match closure.process() {
            forge_domain::NativeClosureProcess::NoChildSpawned => 0,
            forge_domain::NativeClosureProcess::ProcessGroupReaped => 1,
        },
    ]);
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "approval selection and provenance/grant preimages are checked as one source census"
)]
fn load_approvals(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    sessions: &[Uuid],
    agents: &BTreeSet<Uuid>,
    activities: &BTreeSet<Uuid>,
) -> Result<Vec<SourceApproval>, HomeTransferSourceInventoryError> {
    let mut approval_ids = BTreeSet::new();
    let agent_ids = agents.iter().copied().collect::<Vec<_>>();
    let activity_ids = activities.iter().copied().collect::<Vec<_>>();
    let relevant_states = "(a.state IN (0, 1, 3) OR EXISTS(
        SELECT 1 FROM execution_grants AS g
         WHERE g.approval_id = a.approval_id AND g.state = 0
    ))";

    for activity_chunk in activity_ids.chunks(128) {
        let sql = format!(
            "SELECT substr(a.approval_id, 1, 17)
               FROM approval_requests AS a
               LEFT JOIN approval_agent_provenance AS p ON p.approval_id = a.approval_id
              WHERE a.workspace_id = ? AND {relevant_states}
                AND a.activity_id IN ({})
                AND (p.approval_id IS NULL OR p.agent_id IN ({}) OR p.session_id IN ({}))
              ORDER BY a.approval_id ASC LIMIT ?",
            placeholders(activity_chunk.len()),
            placeholders(agent_ids.len().max(1)),
            placeholders(sessions.len().max(1)),
        );
        let mut values =
            Vec::with_capacity(activity_chunk.len() + agent_ids.len() + sessions.len() + 3);
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        values.extend(activity_chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        if agent_ids.is_empty() {
            values.push(Value::Blob(id_bytes(Uuid::nil())));
        } else {
            values.extend(agent_ids.iter().map(|id| Value::Blob(id_bytes(*id))));
        }
        if sessions.is_empty() {
            values.push(Value::Blob(id_bytes(Uuid::nil())));
        } else {
            values.extend(sessions.iter().map(|id| Value::Blob(id_bytes(*id))));
        }
        values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
        add_approval_ids(tx, &sql, values, &mut approval_ids)?;
    }

    for agent_chunk in agent_ids.chunks(128) {
        let sql = format!(
            "SELECT substr(a.approval_id, 1, 17)
               FROM approval_requests AS a
              WHERE a.workspace_id = ? AND {relevant_states}
                AND a.approval_id IN (
                    SELECT approval_id FROM approval_agent_provenance
                     WHERE agent_id IN ({})
                )
              ORDER BY a.approval_id ASC LIMIT ?",
            placeholders(agent_chunk.len()),
        );
        let mut values = Vec::with_capacity(agent_chunk.len() + 2);
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        values.extend(agent_chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
        add_approval_ids(tx, &sql, values, &mut approval_ids)?;
    }
    for session_chunk in sessions.chunks(128) {
        let sql = format!(
            "SELECT substr(a.approval_id, 1, 17)
               FROM approval_requests AS a
              WHERE a.workspace_id = ? AND {relevant_states}
                AND a.approval_id IN (
                    SELECT approval_id FROM approval_agent_provenance
                     WHERE session_id IN ({})
                )
              ORDER BY a.approval_id ASC LIMIT ?",
            placeholders(session_chunk.len()),
        );
        let mut values = Vec::with_capacity(session_chunk.len() + 2);
        values.push(Value::Blob(id_bytes(workspace_id.into_uuid())));
        values.extend(session_chunk.iter().map(|id| Value::Blob(id_bytes(*id))));
        values.push(Value::Integer(source_query_limit(MAX_HOME_SOURCE_ENTRIES)?));
        add_approval_ids(tx, &sql, values, &mut approval_ids)?;
    }

    let mut records = Vec::with_capacity(approval_ids.len());
    for approval_id in approval_ids {
        let id = forge_domain::ApprovalRequestId::from_uuid(approval_id);
        let (approval, execution, grant) =
            crate::workspace_approvals::get_approval_with_execution_and_grant_in_transaction(
                tx, id,
            )?
            .ok_or(HomeTransferSourceInventoryError::SourceRowMissing)?;
        if approval.request().workspace_id() != workspace_id {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "approval Workspace",
            ));
        }
        if execution.as_ref().is_some_and(|execution| {
            execution.id() != approval.request().execution_id()
                || execution.workspace_id() != workspace_id
                || execution.activity_id() != approval.request().activity_id()
        }) {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "approval execution scope",
            ));
        }
        let activity_is_affected =
            activities.contains(&approval.request().activity_id().into_uuid());
        let provenance =
            crate::workspace_approvals::agent_provenance::get_in_transaction(tx, &approval)?;
        let attribution = if let Some(provenance) = provenance {
            let agent_id = provenance.agent_id().into_uuid();
            let session_id = provenance.session_id().map(AgentSessionId::into_uuid);
            let related =
                agents.contains(&agent_id) || session_id.is_some_and(|id| sessions.contains(&id));
            if !related && activity_is_affected {
                continue;
            }
            if !related {
                return Err(HomeTransferSourceInventoryError::Corrupt(
                    "approval attribution selector",
                ));
            }
            let node = provenance.attribution();
            SourceApprovalAttribution::Known {
                agent_id,
                session_id,
                agent_revision: provenance.agent_revision().get(),
                principal: source_principal(provenance.principal()),
                goal_id: node.goal_id().into_uuid(),
                goal_revision: node.expected_goal_revision().get(),
                dag_revision: node.dag_revision().get(),
                node_id: node.node_id().into_uuid(),
                node_revision: node.expected_node_revision().get(),
                command_id: provenance.command_id().as_str().to_owned(),
                project_command: provenance.project_command().map(source_project_command),
            }
        } else if activity_is_affected {
            SourceApprovalAttribution::LegacyUnknown
        } else {
            return Err(HomeTransferSourceInventoryError::Corrupt(
                "approval lacks attribution outside affected Activity",
            ));
        };
        let decided_at_ms = approval.decided_at().map(TimestampMillis::get);
        let authorization_request = approval.request();
        let requested_permissions = authorization_request.requested().get();
        records.push(SourceApproval {
            approval_id: approval.id().into_uuid(),
            workspace_id: approval.request().workspace_id().into_uuid(),
            activity_id: approval.request().activity_id().into_uuid(),
            execution_id: approval.request().execution_id().into_uuid(),
            request_digest: *authorization_request.request_digest().as_bytes(),
            action: source_execution_action_class(authorization_request.action()),
            requested_permissions: source_execution_permissions(requested_permissions),
            policy_revision: approval.policy_revision().get(),
            state: source_approval_state(approval.state()),
            revision: approval.revision().get(),
            created_at_ms: approval.created_at().get(),
            updated_at_ms: decided_at_ms.unwrap_or_else(|| approval.created_at().get()),
            expires_at_ms: approval.expires_at().get(),
            agent_binding_digest: approval
                .agent_binding()
                .map(|value| value.as_bytes().to_vec()),
            attribution,
            grant: grant
                .as_ref()
                .map_or(SourceApprovalGrant::Absent, source_approval_grant),
        });
    }
    records.sort_unstable_by_key(|record| record.approval_id);
    Ok(records)
}

fn add_approval_ids(
    tx: &Connection,
    sql: &str,
    values: Vec<Value>,
    approval_ids: &mut BTreeSet<Uuid>,
) -> Result<(), HomeTransferSourceInventoryError> {
    let mut statement = tx.prepare(sql)?;
    let raw_ids = statement
        .query_map(params_from_iter(values), |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if raw_ids.len() > MAX_HOME_SOURCE_ENTRIES {
        return Err(HomeTransferSourceInventoryError::Bounds("approvals"));
    }
    for raw_id in raw_ids {
        approval_ids.insert(decode_uuid(&raw_id, "approval ID")?);
        enforce_entry_bound(approval_ids.len())?;
    }
    Ok(())
}

fn source_agent(agent: &RegisteredAgentInstance) -> SourceAgent {
    let focus = agent.focus();
    let goal = focus.goal();
    let node = focus.node();
    SourceAgent {
        agent_id: agent.id().into_uuid(),
        workspace_id: agent.workspace_id().into_uuid(),
        activity_id: agent.activity_id().into_uuid(),
        session_id: agent.session_id().map(AgentSessionId::into_uuid),
        principal: source_principal(agent.principal()),
        display_name: agent.display_name().as_str().to_owned(),
        declared_role: agent.declared_role().as_str().to_owned(),
        transport: source_transport(agent.transport_kind()),
        attachment: source_attachment(agent.attachment_state()),
        revision: agent.revision().get(),
        created_at_ms: agent.created_at().get(),
        updated_at_ms: agent.updated_at().get(),
        focus: SourceFocus {
            goal_id: goal.map(|value| value.goal_id().into_uuid()),
            goal_revision: goal.map(|value| value.expected_revision().get()),
            dag_revision: focus
                .dag_revision()
                .map(forge_domain::DagRevisionNumber::get),
            node_id: node.map(|value| value.node_id().into_uuid()),
            node_revision: node.map(|value| value.expected_revision().get()),
        },
    }
}

fn source_transport(value: forge_domain::AgentTransportKind) -> SourceTransport {
    match value {
        forge_domain::AgentTransportKind::Retired => SourceTransport::Retired,
        forge_domain::AgentTransportKind::Stdio => SourceTransport::Stdio,
        forge_domain::AgentTransportKind::StreamableHttp => SourceTransport::StreamableHttp,
        forge_domain::AgentTransportKind::Other => SourceTransport::Other,
    }
}

fn source_attachment(value: AgentAttachmentState) -> SourceAttachment {
    match value {
        AgentAttachmentState::Attached => SourceAttachment::Attached,
        AgentAttachmentState::Detached => SourceAttachment::Detached,
    }
}

fn source_rejection_reason(
    value: forge_domain::AgentBindingRejectionReason,
) -> SourceRejectionReason {
    match value {
        forge_domain::AgentBindingRejectionReason::PrincipalTransportMismatch => {
            SourceRejectionReason::PrincipalTransportMismatch
        }
    }
}

fn source_assignment_state(value: AgentAssignmentState) -> SourceAssignmentState {
    match value {
        AgentAssignmentState::Offered => SourceAssignmentState::Offered,
        AgentAssignmentState::Running => SourceAssignmentState::Running,
        AgentAssignmentState::Submitted => SourceAssignmentState::Submitted,
        AgentAssignmentState::Accepted => SourceAssignmentState::Accepted,
        AgentAssignmentState::Rejected => SourceAssignmentState::Rejected,
        AgentAssignmentState::Cancelled => SourceAssignmentState::Cancelled,
        AgentAssignmentState::Interrupted => SourceAssignmentState::Interrupted,
    }
}

fn source_assignment_origin(value: forge_domain::AgentAssignmentOrigin) -> SourceAssignmentOrigin {
    match value {
        forge_domain::AgentAssignmentOrigin::CoordinatorOffer => {
            SourceAssignmentOrigin::CoordinatorOffer
        }
        forge_domain::AgentAssignmentOrigin::CutContinuation(origin) => {
            SourceAssignmentOrigin::CutContinuation {
                cut_id: origin.cut_id(),
                transfer_id: origin.transfer_id(),
                predecessor_id: origin.predecessor_id().into_uuid(),
            }
        }
        forge_domain::AgentAssignmentOrigin::HomeHandoff(origin) => {
            SourceAssignmentOrigin::HomeHandoff {
                preparation_id: origin.preparation_id(),
                handoff_id: origin.handoff_id(),
                predecessor_id: origin.predecessor_id().into_uuid(),
                root_assignment_id: origin.root_assignment_id().into_uuid(),
            }
        }
    }
}

fn source_work_credit_budget(value: forge_domain::WorkCreditBudget) -> SourceWorkCreditBudget {
    match value {
        forge_domain::WorkCreditBudget::One => SourceWorkCreditBudget::One,
        forge_domain::WorkCreditBudget::Three => SourceWorkCreditBudget::Three,
        forge_domain::WorkCreditBudget::Five => SourceWorkCreditBudget::Five,
    }
}

fn assignment_result_digest(
    result: &forge_domain::AgentAssignmentResult,
) -> Result<[u8; 32], HomeTransferSourceInventoryError> {
    let mut hasher = Sha256::new();
    hasher.update(b"forge.home-transfer.assignment-result.v1\0");
    hasher.update(stable_length(result.report().len(), "assignment report")?.to_be_bytes());
    hasher.update(result.report().as_bytes());
    hasher.update(stable_length(result.sources().len(), "assignment source count")?.to_be_bytes());
    for source in result.sources() {
        match source {
            forge_domain::AgentAssignmentSourceRef::Url(url) => {
                hasher.update([0]);
                hasher.update(
                    stable_length(url.as_str().len(), "assignment source URL")?.to_be_bytes(),
                );
                hasher.update(url.as_str().as_bytes());
            }
            forge_domain::AgentAssignmentSourceRef::Provenance(evidence) => {
                hasher.update([1]);
                match evidence {
                    forge_domain::GoalEvidenceRef::ChangeSet(id) => {
                        hasher.update([0]);
                        hasher.update(id.into_uuid().as_bytes());
                    }
                    forge_domain::GoalEvidenceRef::Execution(id) => {
                        hasher.update([1]);
                        hasher.update(id.into_uuid().as_bytes());
                    }
                    forge_domain::GoalEvidenceRef::Approval(id) => {
                        hasher.update([2]);
                        hasher.update(id.into_uuid().as_bytes());
                    }
                    forge_domain::GoalEvidenceRef::Checkpoint(id) => {
                        hasher.update([3]);
                        hasher.update(id.into_uuid().as_bytes());
                    }
                }
            }
        }
    }
    if let Some(worktree) = result.worktree() {
        hasher.update([1]);
        hasher.update(worktree.root_fingerprint().as_bytes());
        hasher.update(worktree.repository_fingerprint().as_bytes());
        hasher.update(worktree.baseline().object_id().as_bytes());
    } else {
        hasher.update([0]);
    }
    Ok(hasher.finalize().into())
}

fn stable_length(
    value: usize,
    field: &'static str,
) -> Result<u64, HomeTransferSourceInventoryError> {
    u64::try_from(value).map_err(|_| HomeTransferSourceInventoryError::Bounds(field))
}

fn source_writer_lease_state(value: forge_domain::WriterLeaseState) -> SourceWriterLeaseState {
    match value {
        forge_domain::WriterLeaseState::Active => SourceWriterLeaseState::Active,
        forge_domain::WriterLeaseState::Released => SourceWriterLeaseState::Released,
    }
}

fn source_writer_lease_scope_kind(
    value: forge_domain::WriterLeaseScopeKind,
) -> SourceWriterLeaseScopeKind {
    match value {
        forge_domain::WriterLeaseScopeKind::ExactPath => SourceWriterLeaseScopeKind::ExactPath,
        forge_domain::WriterLeaseScopeKind::DirectorySubtree => {
            SourceWriterLeaseScopeKind::DirectorySubtree
        }
    }
}

fn source_execution_state(value: forge_domain::ExecutionState) -> SourceExecutionState {
    match value {
        forge_domain::ExecutionState::Starting => SourceExecutionState::Starting,
        forge_domain::ExecutionState::Running => SourceExecutionState::Running,
        forge_domain::ExecutionState::Completed => SourceExecutionState::Completed,
        forge_domain::ExecutionState::Failed => SourceExecutionState::Failed,
        forge_domain::ExecutionState::TimedOut => SourceExecutionState::TimedOut,
        forge_domain::ExecutionState::Cancelled => SourceExecutionState::Cancelled,
        forge_domain::ExecutionState::Interrupted => SourceExecutionState::Interrupted,
    }
}

fn source_closure_launch(value: forge_domain::NativeClosureLaunch) -> SourceClosureLaunch {
    match value {
        forge_domain::NativeClosureLaunch::Baseline => SourceClosureLaunch::Baseline,
        forge_domain::NativeClosureLaunch::RustCi => SourceClosureLaunch::RustCi,
        forge_domain::NativeClosureLaunch::GeneratedPackage => {
            SourceClosureLaunch::GeneratedPackage
        }
    }
}

fn source_closure_runtime(value: forge_domain::NativeClosureRuntime) -> SourceClosureRuntime {
    match value {
        forge_domain::NativeClosureRuntime::NotApplicable => SourceClosureRuntime::NotApplicable,
        forge_domain::NativeClosureRuntime::Cleaned => SourceClosureRuntime::Cleaned,
    }
}

fn source_closure_process(value: forge_domain::NativeClosureProcess) -> SourceClosureProcess {
    match value {
        forge_domain::NativeClosureProcess::NoChildSpawned => SourceClosureProcess::NoChildSpawned,
        forge_domain::NativeClosureProcess::ProcessGroupReaped => {
            SourceClosureProcess::ProcessGroupReaped
        }
    }
}

fn source_project_command(value: forge_domain::ProjectCommandEvidence) -> SourceProjectCommand {
    SourceProjectCommand {
        class: match value.class() {
            forge_domain::ProjectCommandClass::Verify => SourceProjectCommandClass::Verify,
            forge_domain::ProjectCommandClass::GeneratedPackage => {
                SourceProjectCommandClass::GeneratedPackage
            }
        },
        catalog_fingerprint: *value.catalog_fingerprint().hash().as_bytes(),
    }
}

fn source_execution_action_class(
    value: forge_domain::ExecutionActionClass,
) -> SourceExecutionActionClass {
    match value {
        forge_domain::ExecutionActionClass::DirectStructured => {
            SourceExecutionActionClass::DirectStructured
        }
        forge_domain::ExecutionActionClass::DiscoveredProjectCommand => {
            SourceExecutionActionClass::DiscoveredProjectCommand
        }
        forge_domain::ExecutionActionClass::ShellEscape => SourceExecutionActionClass::ShellEscape,
        forge_domain::ExecutionActionClass::AnalyzedShell => {
            SourceExecutionActionClass::AnalyzedShell
        }
        forge_domain::ExecutionActionClass::GeneratedProjectCommand => {
            SourceExecutionActionClass::GeneratedProjectCommand
        }
    }
}

fn source_execution_permissions(
    value: forge_domain::ExecutionPermissions,
) -> SourceExecutionPermissions {
    SourceExecutionPermissions {
        workspace_read: value.workspace_read(),
        workspace_write: value.workspace_write(),
        network: value.network(),
    }
}

fn source_authorization_source(
    value: forge_domain::AuthorizationSource,
) -> SourceAuthorizationSource {
    match value {
        forge_domain::AuthorizationSource::ExplicitGrant => {
            SourceAuthorizationSource::ExplicitGrant
        }
        forge_domain::AuthorizationSource::AutoApprovalScope => {
            SourceAuthorizationSource::AutoApprovalScope
        }
        forge_domain::AuthorizationSource::LegacyPlan06 => SourceAuthorizationSource::LegacyPlan06,
    }
}

fn source_approval_grant(grant: &forge_domain::ExecutionGrant) -> SourceApprovalGrant {
    let request = grant.request();
    SourceApprovalGrant::Present {
        grant_id: grant.id().into_uuid(),
        state: match grant.state() {
            forge_domain::ExecutionGrantState::Active => SourceExecutionGrantState::Active,
            forge_domain::ExecutionGrantState::Consumed => SourceExecutionGrantState::Consumed,
            forge_domain::ExecutionGrantState::Expired => SourceExecutionGrantState::Expired,
            forge_domain::ExecutionGrantState::Revoked => SourceExecutionGrantState::Revoked,
        },
        revision: grant.revision().get(),
        expires_at_ms: grant.expires_at().get(),
        consumed_at_ms: grant.consumed_at().map(TimestampMillis::get),
        request_digest: *request.request_digest().as_bytes(),
        action: source_execution_action_class(request.action()),
        effective_permissions: source_execution_permissions(grant.effective().get()),
        policy_revision: grant.policy_revision().get(),
        source: source_authorization_source(grant.source()),
    }
}

fn source_approval_state(value: forge_domain::ApprovalRequestState) -> SourceApprovalState {
    match value {
        forge_domain::ApprovalRequestState::Pending => SourceApprovalState::Pending,
        forge_domain::ApprovalRequestState::Approved => SourceApprovalState::Approved,
        forge_domain::ApprovalRequestState::AutoApproved => SourceApprovalState::AutoApproved,
        forge_domain::ApprovalRequestState::Rejected => SourceApprovalState::Rejected,
        forge_domain::ApprovalRequestState::Denied => SourceApprovalState::Denied,
        forge_domain::ApprovalRequestState::Cancelled => SourceApprovalState::Cancelled,
        forge_domain::ApprovalRequestState::Expired => SourceApprovalState::Expired,
        forge_domain::ApprovalRequestState::Superseded => SourceApprovalState::Superseded,
    }
}

fn placeholders(count: usize) -> String {
    vec!["?"; count].join(",")
}

fn id_bytes(id: Uuid) -> Vec<u8> {
    id.as_bytes().to_vec()
}

fn decode_uuid(
    bytes: &[u8],
    field: &'static str,
) -> Result<Uuid, HomeTransferSourceInventoryError> {
    if bytes.len() != 16 {
        return Err(HomeTransferSourceInventoryError::Corrupt(field));
    }
    let id =
        Uuid::from_slice(bytes).map_err(|_| HomeTransferSourceInventoryError::Corrupt(field))?;
    if id.is_nil() {
        return Err(HomeTransferSourceInventoryError::Corrupt(field));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        error::Error,
        fs,
        path::{Path, PathBuf},
    };

    use forge_domain::{
        AcquireWriterLease, ActivityId, AgentDeclaredRole, AgentDisplayName, AgentEventId,
        AgentInstanceId, AgentSessionId, AgentTransportKind, AuthenticatedPrincipal,
        CreateActivity, EstablishWorkspace, ForgeBackendId, HomeTransferSourceBinding,
        HomeTransferSourceRequest, HomeTransferSourceScope, HomeTransferSourceSubject,
        HomeTransferSourceWitness, LocationId, RegisteredAgentInstance, TimestampMillis,
        WorkspaceId, WorkspaceRelativePath, WorkspaceRoot, WriterLeaseDurationMillis,
        WriterLeaseId, WriterLeaseScope, WriterLeaseScopeEntry, WriterLeaseScopeKind,
    };
    use rusqlite::{Connection, TransactionBehavior};
    use uuid::Uuid;

    use crate::{
        AgentBindingReservationRequest, AgentOperationsFreezeRequest, WorkspaceStore,
        workspace_agents,
    };

    use super::SourceReservationOutcome;

    struct TemporaryWorkspaceRoot(PathBuf);

    impl TemporaryWorkspaceRoot {
        fn new() -> Result<Self, Box<dyn Error>> {
            let path = std::env::temp_dir()
                .join(format!("forge-home-transfer-inventory-{}", Uuid::now_v7()));
            fs::create_dir_all(&path)?;
            Ok(Self(path))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TemporaryWorkspaceRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn timestamp(value: i64) -> Result<TimestampMillis, Box<dyn Error>> {
        Ok(TimestampMillis::new(value)?)
    }

    fn id(seed: u128) -> Uuid {
        Uuid::from_u128(seed)
    }

    fn uuid_for_index(index: usize) -> Result<Uuid, Box<dyn Error>> {
        let value = u128::try_from(index)?
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("fixture UUID index overflow"))?;
        Ok(Uuid::from_u128(value))
    }

    fn store_with_activity() -> Result<
        (
            TemporaryWorkspaceRoot,
            forge_workspace::WorkspaceStateLayout,
            WorkspaceStore,
            forge_domain::RegisteredActivity,
        ),
        Box<dyn Error>,
    > {
        let root = TemporaryWorkspaceRoot::new()?;
        let layout = forge_workspace::WorkspaceStateLayout::initialize(root.path())?;
        let workspace_id = WorkspaceId::from_uuid(id(Uuid::now_v7().as_u128()));
        let command = EstablishWorkspace::new(
            workspace_id,
            LocationId::from_uuid(id(Uuid::now_v7().as_u128())),
            WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
            layout.root_fingerprint()?,
            timestamp(1)?,
        );
        let mut store = WorkspaceStore::open(&layout, &command)?;
        let workspace = store.workspace()?;
        let activity = store.create_activity(&CreateActivity::new(
            ActivityId::from_uuid(id(Uuid::now_v7().as_u128())),
            workspace.id(),
            workspace.revision(),
            timestamp(2)?,
        ))?;
        Ok((root, layout, store, activity))
    }

    fn source_request(
        store: &WorkspaceStore,
        destination_id: Uuid,
        sessions: Vec<AgentSessionId>,
        bindings: Vec<HomeTransferSourceBinding>,
        seed: u128,
    ) -> Result<HomeTransferSourceRequest, Box<dyn Error>> {
        let workspace = store.workspace()?;
        let witness = HomeTransferSourceWitness::new(id(seed), [0xA1; 32], [0xB2; 32])?;
        let scope = HomeTransferSourceScope::new(
            workspace.id(),
            workspace.revision(),
            ForgeBackendId::from_uuid(id(seed + 2)),
            destination_id,
        )?;
        let subject = HomeTransferSourceSubject::new(
            id(seed + 3),
            1,
            id(seed + 4),
            id(seed + 5),
            id(seed + 6),
            id(seed + 7),
            1,
            1,
        )?;
        Ok(HomeTransferSourceRequest::new(
            witness, scope, subject, sessions, bindings,
        )?)
    }

    fn source_agent(
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        agent_id: AgentInstanceId,
        session_id: AgentSessionId,
        observed_at: TimestampMillis,
    ) -> Result<RegisteredAgentInstance, Box<dyn Error>> {
        Ok(RegisteredAgentInstance::create_bound(
            agent_id,
            workspace_id,
            activity_id,
            session_id,
            AgentDisplayName::new("inventory fixture".to_owned())?,
            AgentDeclaredRole::new("worker".to_owned())?,
            AgentTransportKind::Stdio,
            AuthenticatedPrincipal::TrustedStdio,
            observed_at,
        ))
    }

    struct LiveSourceFixture {
        layout: forge_workspace::WorkspaceStateLayout,
        store: WorkspaceStore,
        workspace_id: WorkspaceId,
        activity: forge_domain::RegisteredActivity,
        agent: RegisteredAgentInstance,
        session_id: AgentSessionId,
        goal_node: forge_domain::GoalNodeAttribution,
        runtime_id: forge_domain::RuntimeInstanceId,
        _root: TemporaryWorkspaceRoot,
    }

    #[allow(
        clippy::too_many_lines,
        reason = "builds one canonical Store with an Agent, coordinator, Goal, DAG, and focus"
    )]
    fn live_source_fixture() -> Result<LiveSourceFixture, Box<dyn Error>> {
        let (root, layout, mut store, _unleased_activity) = store_with_activity()?;
        let workspace = store.workspace()?;
        let workspace_id = workspace.id();
        let runtime_id = forge_domain::RuntimeInstanceId::from_uuid(Uuid::now_v7());
        let activity = store.bootstrap_activity(&forge_domain::BootstrapActivity::new(
            ActivityId::from_uuid(Uuid::now_v7()),
            workspace_id,
            workspace.revision(),
            runtime_id,
            timestamp(1_000)?,
            timestamp(2)?,
        ))?;
        let session_id = AgentSessionId::from_uuid(Uuid::now_v7());
        let agent = source_agent(
            workspace_id,
            activity.id(),
            AgentInstanceId::from_uuid(Uuid::now_v7()),
            session_id,
            timestamp(3)?,
        )?;
        let seed_connection = Connection::open(layout.database_path())?;
        seed_connection.pragma_update(None, "foreign_keys", true)?;
        crate::legacy_agent_seed::seed_agent(
            &seed_connection,
            &agent,
            Some(AgentEventId::from_uuid(Uuid::now_v7())),
        )?;
        drop(seed_connection);

        let coordinator_binding = store.claim_activity_coordinator(
            forge_domain::ClaimActivityCoordinator::new(
                workspace_id,
                activity.id(),
                agent.id(),
                agent.principal(),
                timestamp(4)?,
                session_id,
            ),
            timestamp(99)?,
        )?;
        let coordinator = forge_domain::ActivityCoordinatorActor::new(
            workspace_id,
            activity.id(),
            agent.id(),
            coordinator_binding.revision(),
            agent.principal(),
            session_id,
        );
        let goal = forge_domain::RegisteredGoal::create(
            forge_domain::GoalId::from_uuid(Uuid::now_v7()),
            workspace_id,
            activity.id(),
            forge_domain::GoalContract::new(
                forge_domain::GoalObjective::new("Capture pending source work".to_owned())?,
                vec![forge_domain::GoalStatement::new(
                    "Durable source scope stays visible".to_owned(),
                )?],
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )?,
            timestamp(5)?,
        );
        let _stored_goal = store.insert_goal(coordinator, &goal, timestamp(99)?)?;
        let definition = forge_domain::DagNodeDefinition::new(
            forge_domain::DagNodeId::from_uuid(Uuid::now_v7()),
            forge_domain::DagNodeOrdinal::new(0)?,
            forge_domain::DagNodeTitle::new("Record intent".to_owned())?,
            forge_domain::DagNodeObjective::new("Keep the source scope exact".to_owned())?,
            vec![forge_domain::DagAcceptanceCriterion::new(
                "The durable intent is captured".to_owned(),
            )?],
        )?;
        let dag = forge_domain::DagRevision::new(
            forge_domain::DagRevisionId::from_uuid(Uuid::now_v7()),
            goal.id(),
            goal.revision(),
            forge_domain::DagRevisionNumber::INITIAL,
            None,
            vec![definition.clone()],
            Vec::new(),
            timestamp(6)?,
        )?;
        let pending_node = forge_domain::RegisteredDagNode::create(
            goal.id(),
            dag.number(),
            definition,
            timestamp(6)?,
        );
        let _stored_dag =
            store.insert_dag_revision(&dag, std::slice::from_ref(&pending_node), &[], None)?;
        let active_node = store.start_dag_node(crate::DagNodeTransition::new(
            crate::DagTransitionScope::new(
                workspace_id,
                activity.id(),
                goal.id(),
                goal.revision(),
                dag.number(),
            ),
            pending_node.id(),
            pending_node.revision(),
            timestamp(7)?,
        ))?;
        let goal_node = forge_domain::GoalNodeAttribution::new(
            goal.id(),
            goal.revision(),
            dag.number(),
            active_node.id(),
            active_node.revision(),
        );
        let focus = forge_domain::AgentFocus::new(
            Some(forge_domain::GoalAttribution::new(
                goal.id(),
                goal.revision(),
            )),
            Some(dag.number()),
            Some(forge_domain::AgentFocusNode::new(
                active_node.id(),
                active_node.revision(),
            )),
        )?;
        let current_agent = store
            .get_agent(agent.id())?
            .ok_or("source fixture Agent missing before focus")?;
        let agent = store.set_agent_focus(
            coordinator,
            &forge_domain::SetAgentFocus::new(
                agent.id(),
                activity.id(),
                current_agent.revision(),
                focus,
                timestamp(8)?,
            ),
            timestamp(99)?,
        )?;
        Ok(LiveSourceFixture {
            layout,
            store,
            workspace_id,
            activity,
            agent,
            session_id,
            goal_node,
            runtime_id,
            _root: root,
        })
    }

    fn add_unrelated_agent(
        fixture: &mut LiveSourceFixture,
    ) -> Result<RegisteredAgentInstance, Box<dyn Error>> {
        let session_id = AgentSessionId::from_uuid(Uuid::now_v7());
        let agent = source_agent(
            fixture.workspace_id,
            fixture.activity.id(),
            AgentInstanceId::from_uuid(Uuid::now_v7()),
            session_id,
            timestamp(9)?,
        )?;
        let seed_connection = Connection::open(fixture.layout.database_path())?;
        seed_connection.pragma_update(None, "foreign_keys", true)?;
        crate::legacy_agent_seed::seed_agent(
            &seed_connection,
            &agent,
            Some(AgentEventId::from_uuid(Uuid::now_v7())),
        )?;
        drop(seed_connection);
        let current = fixture
            .store
            .get_agent(agent.id())?
            .ok_or("unrelated fixture Agent missing")?;
        let goal = fixture.goal_node;
        let focus = forge_domain::AgentFocus::new(
            Some(forge_domain::GoalAttribution::new(
                goal.goal_id(),
                goal.expected_goal_revision(),
            )),
            Some(goal.dag_revision()),
            Some(forge_domain::AgentFocusNode::new(
                goal.node_id(),
                goal.expected_node_revision(),
            )),
        )?;
        let coordinator = fixture
            .store
            .get_activity_coordinator(fixture.activity.id())?
            .ok_or("source fixture Coordinator missing")?;
        let coordinator_agent = fixture
            .store
            .get_agent(coordinator.agent_id())?
            .ok_or("source fixture Coordinator Agent missing")?;
        let actor = forge_domain::ActivityCoordinatorActor::new(
            fixture.workspace_id,
            fixture.activity.id(),
            coordinator.agent_id(),
            coordinator.revision(),
            coordinator_agent.principal(),
            coordinator_agent
                .session_id()
                .ok_or("source fixture Coordinator Session missing")?,
        );
        Ok(fixture.store.set_agent_focus(
            actor,
            &forge_domain::SetAgentFocus::new(
                agent.id(),
                fixture.activity.id(),
                current.revision(),
                focus,
                timestamp(10)?,
            ),
            timestamp(99)?,
        )?)
    }

    fn execution_provenance(
        fixture: &LiveSourceFixture,
        agent: &RegisteredAgentInstance,
        execution_id: forge_domain::ExecutionId,
        command_id: &str,
    ) -> Result<forge_domain::ExecutionAgentProvenance, Box<dyn Error>> {
        let session_id = agent
            .session_id()
            .ok_or("execution fixture Agent has no Session")?;
        Ok(forge_domain::ExecutionAgentProvenance::new(
            execution_id,
            agent.id(),
            agent.revision(),
            agent.principal(),
            fixture.goal_node,
            forge_domain::ExecutionCommandId::new(command_id.to_owned())?,
            session_id,
        ))
    }

    fn begin_execution_record(
        fixture: &mut LiveSourceFixture,
        execution_id: forge_domain::ExecutionId,
        digest: [u8; 32],
        observed_at: i64,
        provenance: Option<forge_domain::ExecutionAgentProvenance>,
    ) -> Result<(), Box<dyn Error>> {
        let request = forge_domain::ExecutionRequest::new(
            forge_domain::ExecutionAttribution::new(
                execution_id,
                fixture.workspace_id,
                fixture.activity.id(),
            ),
            forge_domain::ExecutionKind::Structured {
                program: forge_domain::ExecutionProgram::new(PathBuf::from("/usr/bin/true"))?,
                arguments: Vec::new(),
            },
            None,
            forge_domain::ExecutionLimits::new(
                forge_domain::ExecutionTimeoutMillis::new(1_000)?,
                forge_domain::ExecutionOutputLimit::new(32)?,
            ),
            forge_domain::ExecutionPermissions::new(true, false, false),
        )?;
        let digest = forge_domain::ExecutionRequestDigest::from_bytes(digest);
        let mut begin =
            forge_domain::BeginExecution::from_request(&request, digest, timestamp(observed_at)?)
                .with_runtime_owner(fixture.runtime_id);
        if let Some(provenance) = provenance {
            begin = begin.with_provenance(provenance)?;
        }
        let _begin = fixture.store.begin_execution(&begin)?;
        Ok(())
    }

    fn pending_agent_approval(
        fixture: &LiveSourceFixture,
        execution_id: forge_domain::ExecutionId,
        execution_digest: [u8; 32],
        approval_id: Uuid,
        observed_at: i64,
        provenance: &forge_domain::ExecutionAgentProvenance,
    ) -> Result<forge_domain::RegisteredApprovalRequest, Box<dyn Error>> {
        let request = forge_domain::ExecutionAuthorizationRequest::new(
            execution_id,
            fixture.workspace_id,
            fixture.activity.id(),
            forge_domain::ExecutionRequestDigest::from_bytes(execution_digest),
            forge_domain::ExecutionActionClass::AnalyzedShell,
            forge_domain::RequestedExecutionPermissions::new(
                forge_domain::ExecutionPermissions::new(true, false, false),
            ),
        );
        Ok(forge_domain::RegisteredApprovalRequest::pending(
            forge_domain::ApprovalRequestId::from_uuid(approval_id),
            request,
            forge_domain::PolicyRevision::INITIAL,
            timestamp(observed_at)?,
            timestamp(observed_at + 100)?,
        )?
        .with_agent_binding(forge_domain::ApprovalAgentBindingDigest::from_provenance(
            provenance,
        )))
    }

    fn source_request_for_live_fixture(
        fixture: &LiveSourceFixture,
        seed: u128,
    ) -> Result<HomeTransferSourceRequest, Box<dyn Error>> {
        source_request(
            &fixture.store,
            Uuid::now_v7(),
            vec![fixture.session_id],
            vec![HomeTransferSourceBinding::new(
                fixture.activity.id(),
                fixture.agent.id(),
                fixture.session_id,
                fixture.agent.principal(),
            )?],
            seed,
        )
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one source snapshot covers cross-Activity, detached, lease, and declared-binding completeness"
    )]
    fn captures_same_session_agents_across_activities_including_detached_extra_and_lease()
    -> Result<(), Box<dyn Error>> {
        let (_root, layout, mut store, first_activity) = store_with_activity()?;
        let workspace = store.workspace()?;
        let second_activity = store.create_activity(&CreateActivity::new(
            ActivityId::from_uuid(id(Uuid::now_v7().as_u128())),
            workspace.id(),
            workspace.revision(),
            timestamp(3)?,
        ))?;
        let session_id = AgentSessionId::from_uuid(id(Uuid::now_v7().as_u128()));
        let first_agent = source_agent(
            workspace.id(),
            first_activity.id(),
            AgentInstanceId::from_uuid(id(Uuid::now_v7().as_u128())),
            session_id,
            timestamp(4)?,
        )?;
        let extra_detached_agent = source_agent(
            workspace.id(),
            second_activity.id(),
            AgentInstanceId::from_uuid(id(Uuid::now_v7().as_u128())),
            session_id,
            timestamp(4)?,
        )?;
        let mut seed_connection = Connection::open(layout.database_path())?;
        seed_connection.pragma_update(None, "foreign_keys", true)?;
        crate::legacy_agent_seed::seed_agent(
            &seed_connection,
            &first_agent,
            Some(AgentEventId::from_uuid(id(Uuid::now_v7().as_u128()))),
        )?;
        crate::legacy_agent_seed::seed_agent(
            &seed_connection,
            &extra_detached_agent,
            Some(AgentEventId::from_uuid(id(Uuid::now_v7().as_u128()))),
        )?;
        let transaction =
            seed_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current =
            workspace_agents::get_in_transaction(&transaction, extra_detached_agent.id())?
                .ok_or("detached fixture Agent missing")?;
        let _detached =
            workspace_agents::detach_in_transaction(&transaction, &current, timestamp(5)?)?;
        transaction.commit()?;
        drop(seed_connection);

        let path = WorkspaceRelativePath::new(PathBuf::from("src/lib.rs"))?;
        let scope = WriterLeaseScope::new(vec![WriterLeaseScopeEntry::new(
            WriterLeaseScopeKind::ExactPath,
            path,
        )])?;
        store.acquire_writer_lease(&AcquireWriterLease::new(
            WriterLeaseId::from_uuid(id(Uuid::now_v7().as_u128())),
            workspace.id(),
            first_activity.id(),
            first_agent.id(),
            scope,
            WriterLeaseDurationMillis::MIN,
            timestamp(6)?,
            session_id,
            AuthenticatedPrincipal::TrustedStdio,
        )?)?;

        let request = source_request(
            &store,
            id(Uuid::now_v7().as_u128()),
            vec![session_id],
            vec![HomeTransferSourceBinding::new(
                first_agent.activity_id(),
                first_agent.id(),
                session_id,
                first_agent.principal(),
            )?],
            Uuid::now_v7().as_u128(),
        )?;
        let mut source_connection = Connection::open(layout.database_path())?;
        source_connection.pragma_update(None, "foreign_keys", true)?;
        let transaction =
            source_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inventory = super::capture(&transaction, &request)?;
        inventory.validate_for_request(&request)?;

        assert_eq!(inventory.agents.len(), 2);
        assert_eq!(inventory.affected_agent_ids.len(), 2);
        assert_eq!(inventory.affected_activity_ids.len(), 2);
        assert!(inventory.agents.iter().any(|agent| {
            agent.agent_id == extra_detached_agent.id().into_uuid()
                && agent.attachment == super::SourceAttachment::Detached
        }));
        assert_eq!(inventory.writer_leases.len(), 1);
        assert_eq!(
            inventory.writer_leases[0].agent_id,
            first_agent.id().into_uuid()
        );

        let mut missing_declared_binding = inventory.clone();
        missing_declared_binding
            .agents
            .retain(|agent| agent.agent_id != first_agent.id().into_uuid());
        missing_declared_binding.writer_leases.clear();
        missing_declared_binding.affected_agent_ids = vec![extra_detached_agent.id().into_uuid()];
        missing_declared_binding.affected_activity_ids = vec![second_activity.id().into_uuid()];
        missing_declared_binding.source_high_water_ms = missing_declared_binding
            .agents
            .iter()
            .map(|agent| agent.updated_at_ms)
            .max()
            .unwrap_or(0);
        assert!(matches!(
            missing_declared_binding.validate_for_request(&request),
            Err(forge_wire::HomeTransferSourceInventoryCodecError::BindingConflict)
        ));
        transaction.rollback()?;
        Ok(())
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one real Prepared retirement proves current projection and preserved original fences"
    )]
    fn captures_current_reservation_retirement_without_rewriting_prepared_source()
    -> Result<(), Box<dyn Error>> {
        let (_root, layout, mut store, activity) = store_with_activity()?;
        let freeze = store.freeze_agent_operations(&AgentOperationsFreezeRequest::new(
            id(Uuid::now_v7().as_u128()),
            id(Uuid::now_v7().as_u128()),
            timestamp(3)?,
        )?)?;
        let session_id = AgentSessionId::from_uuid(id(Uuid::now_v7().as_u128()));
        let reservation_request = AgentBindingReservationRequest::new(
            id(Uuid::now_v7().as_u128()),
            activity.id(),
            AgentInstanceId::from_uuid(id(Uuid::now_v7().as_u128())),
            session_id,
            AuthenticatedPrincipal::TrustedStdio,
            timestamp(4)?,
        )?;
        let _reservation =
            store.reserve_agent_binding(&freeze, &reservation_request, timestamp(5)?)?;
        let delegation = store.delegate_agent_operations(&freeze, [0x4A; 32], timestamp(6)?)?;
        let request = source_request(
            &store,
            delegation.destination_id(),
            vec![session_id],
            Vec::new(),
            Uuid::now_v7().as_u128(),
        )?;
        let mut source_connection = Connection::open(layout.database_path())?;
        source_connection.pragma_update(None, "foreign_keys", true)?;
        let transaction =
            source_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inventory = super::capture(&transaction, &request)?;
        inventory.validate_for_request(&request)?;

        assert_eq!(inventory.version, 2);
        assert!(inventory.agents.is_empty());
        assert_eq!(inventory.reservations.len(), 1);
        assert!(matches!(
            &inventory.reservations[0].outcome,
            SourceReservationOutcome::Pending
        ));
        assert_eq!(
            inventory.affected_activity_ids,
            &[activity.id().into_uuid()]
        );
        let mut inflated_high_water = inventory.clone();
        inflated_high_water.source_high_water_ms += 1;
        assert!(matches!(
            inflated_high_water.validate_for_request(&request),
            Err(forge_wire::HomeTransferSourceInventoryCodecError::Corrupt(
                _
            ))
        ));
        transaction.rollback()?;
        Ok(())
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one source snapshot verifies current, legacy, and unrelated approval/execution attribution"
    )]
    fn captures_real_execution_and_known_or_legacy_approval_rows_only_for_target_actor()
    -> Result<(), Box<dyn Error>> {
        let mut fixture = live_source_fixture()?;

        let known_execution_id = forge_domain::ExecutionId::from_uuid(Uuid::now_v7());
        let known_digest = [0x41; 32];
        let known_provenance =
            execution_provenance(&fixture, &fixture.agent, known_execution_id, "make:ci")?;
        begin_execution_record(
            &mut fixture,
            known_execution_id,
            known_digest,
            12,
            Some(known_provenance.clone()),
        )?;
        let known_approval_id = Uuid::now_v7();
        let known_approval = pending_agent_approval(
            &fixture,
            known_execution_id,
            known_digest,
            known_approval_id,
            13,
            &known_provenance,
        )?;
        let _stored_approval = fixture
            .store
            .insert_pending_approval_for_goal_with_provenance(
                &known_approval,
                None,
                Some(&known_provenance),
            )?;

        let legacy_execution_id = forge_domain::ExecutionId::from_uuid(Uuid::now_v7());
        let legacy_digest = [0x42; 32];
        let legacy_preimage =
            execution_provenance(&fixture, &fixture.agent, legacy_execution_id, "make:test")?;
        begin_execution_record(&mut fixture, legacy_execution_id, legacy_digest, 14, None)?;
        let legacy_approval_id = Uuid::now_v7();
        let legacy_approval = pending_agent_approval(
            &fixture,
            legacy_execution_id,
            legacy_digest,
            legacy_approval_id,
            15,
            &legacy_preimage,
        )?;
        let _legacy_approval = fixture.store.insert_pending_approval(&legacy_approval)?;

        let unrelated_agent = add_unrelated_agent(&mut fixture)?;
        let unrelated_execution_id = forge_domain::ExecutionId::from_uuid(Uuid::now_v7());
        let unrelated_digest = [0x43; 32];
        let unrelated_provenance = execution_provenance(
            &fixture,
            &unrelated_agent,
            unrelated_execution_id,
            "make:other",
        )?;
        begin_execution_record(
            &mut fixture,
            unrelated_execution_id,
            unrelated_digest,
            16,
            Some(unrelated_provenance.clone()),
        )?;
        let unrelated_approval_id = Uuid::now_v7();
        let unrelated_approval = pending_agent_approval(
            &fixture,
            unrelated_execution_id,
            unrelated_digest,
            unrelated_approval_id,
            17,
            &unrelated_provenance,
        )?;
        let _stored_approval = fixture
            .store
            .insert_pending_approval_for_goal_with_provenance(
                &unrelated_approval,
                None,
                Some(&unrelated_provenance),
            )?;

        let request = source_request_for_live_fixture(&fixture, Uuid::now_v7().as_u128())?;
        let mut source_connection = Connection::open(fixture.layout.database_path())?;
        source_connection.pragma_update(None, "foreign_keys", true)?;
        let transaction =
            source_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inventory = super::capture(&transaction, &request)?;
        inventory.validate_for_request(&request)?;

        assert_eq!(inventory.executions.len(), 2);
        let execution_ids = inventory
            .executions
            .iter()
            .map(|entry| entry.execution_id)
            .collect::<BTreeSet<_>>();
        assert!(execution_ids.contains(&known_execution_id.into_uuid()));
        assert!(execution_ids.contains(&legacy_execution_id.into_uuid()));
        assert!(!execution_ids.contains(&unrelated_execution_id.into_uuid()));
        let known_execution = inventory
            .executions
            .iter()
            .find(|entry| entry.execution_id == known_execution_id.into_uuid())
            .ok_or("Known execution missing from source capture")?;
        assert_eq!(known_execution.revision, 1);
        assert_eq!(
            known_execution.agent_id,
            Some(fixture.agent.id().into_uuid())
        );
        assert_eq!(
            known_execution.session_id,
            Some(fixture.session_id.into_uuid())
        );
        assert_eq!(
            known_execution.goal_id,
            Some(fixture.goal_node.goal_id().into_uuid())
        );
        assert_eq!(
            known_execution.node_id,
            Some(fixture.goal_node.node_id().into_uuid())
        );
        let legacy_execution = inventory
            .executions
            .iter()
            .find(|entry| entry.execution_id == legacy_execution_id.into_uuid())
            .ok_or("legacy execution missing from source capture")?;
        assert_eq!(legacy_execution.revision, 1);
        assert_eq!(
            legacy_execution.activity_id,
            fixture.activity.id().into_uuid()
        );
        assert_eq!(legacy_execution.agent_id, None);
        assert!(inventory.executions.iter().all(|entry| {
            entry.state == super::SourceExecutionState::Starting
                && matches!(&entry.closure, super::SourceNativeClosure::Absent)
        }));

        assert_eq!(inventory.approvals.len(), 2);
        let known_record = inventory
            .approvals
            .iter()
            .find(|entry| entry.approval_id == known_approval_id)
            .ok_or("Known approval missing from source capture")?;
        assert!(matches!(
            &known_record.attribution,
            super::SourceApprovalAttribution::Known { .. }
        ));
        assert_eq!(known_record.execution_id, known_execution_id.into_uuid());
        assert_eq!(known_record.state, super::SourceApprovalState::Pending);
        assert_eq!(known_record.revision, 1);
        if let super::SourceApprovalAttribution::Known {
            agent_id,
            session_id,
            goal_revision,
            command_id,
            ..
        } = &known_record.attribution
        {
            assert_eq!(*agent_id, fixture.agent.id().into_uuid());
            assert_eq!(*session_id, Some(fixture.session_id.into_uuid()));
            assert_eq!(
                *goal_revision,
                fixture.goal_node.expected_goal_revision().get()
            );
            assert_eq!(command_id, "make:ci");
        }
        assert_eq!(
            known_record.agent_binding_digest.as_ref().map(Vec::len),
            Some(32)
        );
        let legacy_record = inventory
            .approvals
            .iter()
            .find(|entry| entry.approval_id == legacy_approval_id)
            .ok_or("legacy digest-only Approval missing from source capture")?;
        assert!(matches!(
            &legacy_record.attribution,
            super::SourceApprovalAttribution::LegacyUnknown
        ));
        assert_eq!(legacy_record.execution_id, legacy_execution_id.into_uuid());
        assert_eq!(legacy_record.activity_id, fixture.activity.id().into_uuid());
        assert_eq!(legacy_record.state, super::SourceApprovalState::Pending);
        assert_eq!(legacy_record.revision, 1);
        assert_eq!(
            legacy_record.agent_binding_digest.as_ref().map(Vec::len),
            Some(32)
        );
        assert!(
            !inventory
                .approvals
                .iter()
                .any(|entry| entry.approval_id == unrelated_approval_id)
        );
        transaction.rollback()?;
        Ok(())
    }

    fn source_approval_with_valid_binding_digest() -> Result<super::SourceApproval, Box<dyn Error>>
    {
        let execution_id = forge_domain::ExecutionId::from_uuid(id(0xE001));
        let agent_id = AgentInstanceId::from_uuid(id(0xE002));
        let session_id = AgentSessionId::from_uuid(id(0xE003));
        let goal_id = forge_domain::GoalId::from_uuid(id(0xE004));
        let node_id = forge_domain::DagNodeId::from_uuid(id(0xE005));
        let provenance = forge_domain::ExecutionAgentProvenance::new(
            execution_id,
            agent_id,
            forge_domain::AgentInstanceRevision::INITIAL,
            AuthenticatedPrincipal::TrustedStdio,
            forge_domain::GoalNodeAttribution::new(
                goal_id,
                forge_domain::GoalRevision::INITIAL,
                forge_domain::DagRevisionNumber::INITIAL,
                node_id,
                forge_domain::DagNodeRevision::INITIAL,
            ),
            forge_domain::ExecutionCommandId::new("make:ci".to_owned())?,
            session_id,
        );
        let binding_digest =
            forge_domain::ApprovalAgentBindingDigest::from_provenance(&provenance).as_bytes();
        Ok(super::SourceApproval {
            approval_id: id(0xE006),
            workspace_id: id(0xE007),
            activity_id: id(0xE008),
            execution_id: execution_id.into_uuid(),
            request_digest: [0xE9; 32],
            action: super::SourceExecutionActionClass::AnalyzedShell,
            requested_permissions: super::SourceExecutionPermissions {
                workspace_read: true,
                workspace_write: false,
                network: false,
            },
            policy_revision: 1,
            state: super::SourceApprovalState::Pending,
            revision: 1,
            created_at_ms: 1,
            updated_at_ms: 1,
            expires_at_ms: 2,
            agent_binding_digest: Some(binding_digest.to_vec()),
            attribution: super::SourceApprovalAttribution::Known {
                agent_id: agent_id.into_uuid(),
                session_id: Some(session_id.into_uuid()),
                agent_revision: 1,
                principal: super::SourcePrincipal::TrustedStdio,
                goal_id: goal_id.into_uuid(),
                goal_revision: 1,
                dag_revision: 1,
                node_id: node_id.into_uuid(),
                node_revision: 1,
                command_id: "make:ci".to_owned(),
                project_command: None,
            },
            grant: super::SourceApprovalGrant::Absent,
        })
    }

    #[test]
    fn known_approval_preimage_rejects_changed_command_goal_revision_and_digest()
    -> Result<(), Box<dyn Error>> {
        let valid = source_approval_with_valid_binding_digest()?;
        assert!(super::validate_approval_binding_digest(&valid).is_ok());

        let mut changed_command = valid.clone();
        if let super::SourceApprovalAttribution::Known { command_id, .. } =
            &mut changed_command.attribution
        {
            command_id.push_str(":changed");
        }
        assert!(super::validate_approval_binding_digest(&changed_command).is_err());

        let mut changed_goal_revision = valid.clone();
        if let super::SourceApprovalAttribution::Known { goal_revision, .. } =
            &mut changed_goal_revision.attribution
        {
            *goal_revision = 2;
        }
        assert!(super::validate_approval_binding_digest(&changed_goal_revision).is_err());

        let mut changed_digest = valid;
        if let Some(digest) = &mut changed_digest.agent_binding_digest {
            digest[0] ^= 1;
        }
        assert!(super::validate_approval_binding_digest(&changed_digest).is_err());
        Ok(())
    }

    #[test]
    fn execution_scan_budget_deduplicates_and_rejects_a_1025th_distinct_id()
    -> Result<(), Box<dyn Error>> {
        let mut execution_ids = BTreeSet::new();
        for index in 0..super::MAX_HOME_SOURCE_ENTRIES {
            let id = uuid_for_index(index)?;
            assert!(super::record_bounded_execution_id(&mut execution_ids, id).is_ok());
        }
        let duplicate = uuid_for_index(0)?;
        assert!(super::record_bounded_execution_id(&mut execution_ids, duplicate).is_ok());
        let overflow = uuid_for_index(super::MAX_HOME_SOURCE_ENTRIES)?;
        assert!(matches!(
            super::record_bounded_execution_id(&mut execution_ids, overflow),
            Err(super::HomeTransferSourceInventoryError::Bounds(_))
        ));
        Ok(())
    }
}
