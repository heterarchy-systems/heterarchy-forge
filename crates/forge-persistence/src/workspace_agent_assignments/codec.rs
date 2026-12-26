use super::{
    AgentAssignmentCoordinator, AgentAssignmentId, AgentAssignmentResult, AgentAssignmentSourceRef,
    AgentAssignmentSourceUrl, AgentAssignmentStoreError, AgentAssignmentSummary,
    AgentAssignmentTarget, AgentAssignmentWorktreeReceipt, AgentInstanceId, AgentSessionId,
    Connection, DagNodeId, GIT_OBJECT_BYTES, GoalId, MAX_AGENT_ASSIGNMENT_SOURCES,
    RegisteredAgentAssignment, Row, SOURCES_QUERY, WorkspaceId,
    decode_activity_coordinator_revision, decode_agent_revision, decode_assignment_revision,
    decode_bool, decode_credit_budget, decode_dag_head_revision, decode_dag_node_revision,
    decode_dag_revision, decode_evidence, decode_fingerprint, decode_fixed_bytes,
    decode_goal_revision, decode_principal, decode_state, decode_timestamp, decode_uuid, params,
};

#[derive(Debug)]
pub(super) struct RawAssignment {
    pub(super) assignment_id: Vec<u8>,
    pub(super) workspace_id: Vec<u8>,
    pub(super) activity_id: Vec<u8>,
    pub(super) goal_id: Vec<u8>,
    pub(super) goal_created_at_ms: i64,
    pub(super) goal_revision: i64,
    pub(super) dag_revision: i64,
    pub(super) dag_head_revision: i64,
    pub(super) node_id: Vec<u8>,
    pub(super) node_revision: i64,
    pub(super) coordinator_agent_id: Vec<u8>,
    pub(super) coordinator_session_id: Vec<u8>,
    pub(super) coordinator_principal_kind: i64,
    pub(super) coordinator_principal_id: Option<Vec<u8>>,
    pub(super) coordinator_revision: i64,
    pub(super) target_agent_id: Vec<u8>,
    pub(super) target_session_id: Vec<u8>,
    pub(super) target_principal_kind: i64,
    pub(super) target_principal_id: Option<Vec<u8>>,
    pub(super) target_agent_revision: i64,
    pub(super) state: i64,
    pub(super) cancellation_requested: i64,
    pub(super) report: Option<String>,
    pub(super) worktree_root_fingerprint: Option<Vec<u8>>,
    pub(super) worktree_repository_fingerprint: Option<Vec<u8>>,
    pub(super) worktree_baseline: Option<Vec<u8>>,
    pub(super) reviewed_agent_id: Option<Vec<u8>>,
    pub(super) reviewed_session_id: Option<Vec<u8>>,
    pub(super) reviewed_principal_kind: Option<i64>,
    pub(super) reviewed_principal_id: Option<Vec<u8>>,
    pub(super) reviewed_revision: Option<i64>,
    pub(super) created_at_ms: i64,
    pub(super) updated_at_ms: i64,
    pub(super) revision: i64,
    pub(super) credit_budget: Option<i64>,
}

pub(super) fn decode_summary(
    row: &Row<'_>,
    expected_workspace_id: WorkspaceId,
) -> Result<AgentAssignmentSummary, AgentAssignmentStoreError> {
    let assignment_id = AgentAssignmentId::from_uuid(decode_uuid(
        "assignment.assignment_id",
        &row.get::<_, Vec<u8>>(0)?,
    )?);
    let workspace_id = WorkspaceId::from_uuid(decode_uuid(
        "assignment.workspace_id",
        &row.get::<_, Vec<u8>>(1)?,
    )?);
    if workspace_id != expected_workspace_id {
        return Err(AgentAssignmentStoreError::WorkspaceMismatch);
    }
    let activity_id = forge_domain::ActivityId::from_uuid(decode_uuid(
        "assignment.activity_id",
        &row.get::<_, Vec<u8>>(2)?,
    )?);
    let goal_id = GoalId::from_uuid(decode_uuid(
        "assignment.goal_id",
        &row.get::<_, Vec<u8>>(3)?,
    )?);
    let source_count = u8::try_from(row.get::<_, i64>(14)?)
        .map_err(|_| AgentAssignmentStoreError::TooManySources)?;
    let origin = forge_domain::AgentAssignmentOrigin::CoordinatorOffer;
    Ok(AgentAssignmentSummary::new_for_persistence(
        assignment_id,
        workspace_id,
        activity_id,
        goal_id,
        decode_goal_revision(row.get(4)?)?,
        decode_dag_revision(row.get(5)?)?,
        decode_dag_head_revision(row.get(6)?)?,
        DagNodeId::from_uuid(decode_uuid(
            "assignment.node_id",
            &row.get::<_, Vec<u8>>(7)?,
        )?),
        decode_dag_node_revision(row.get(8)?)?,
        AgentInstanceId::from_uuid(decode_uuid(
            "assignment.target_agent_id",
            &row.get::<_, Vec<u8>>(9)?,
        )?),
        AgentSessionId::from_uuid(decode_uuid(
            "assignment.target_session_id",
            &row.get::<_, Vec<u8>>(10)?,
        )?),
        decode_state(row.get(11)?)?,
        decode_bool("assignment.cancellation_requested", row.get(12)?)?,
        decode_bool("assignment.has_result", row.get(13)?)?,
        source_count,
        decode_timestamp("assignment.created_at_ms", row.get(15)?)?,
        decode_timestamp("assignment.updated_at_ms", row.get(16)?)?,
        decode_assignment_revision(row.get(17)?)?,
        origin,
    ))
}

pub(super) fn decode_raw(row: &Row<'_>) -> rusqlite::Result<RawAssignment> {
    Ok(RawAssignment {
        assignment_id: row.get(0)?,
        workspace_id: row.get(1)?,
        activity_id: row.get(2)?,
        goal_id: row.get(3)?,
        goal_created_at_ms: row.get(4)?,
        goal_revision: row.get(5)?,
        dag_revision: row.get(6)?,
        dag_head_revision: row.get(7)?,
        node_id: row.get(8)?,
        node_revision: row.get(9)?,
        coordinator_agent_id: row.get(10)?,
        coordinator_session_id: row.get(11)?,
        coordinator_principal_kind: row.get(12)?,
        coordinator_principal_id: row.get(13)?,
        coordinator_revision: row.get(14)?,
        target_agent_id: row.get(15)?,
        target_session_id: row.get(16)?,
        target_principal_kind: row.get(17)?,
        target_principal_id: row.get(18)?,
        target_agent_revision: row.get(19)?,
        state: row.get(20)?,
        cancellation_requested: row.get(21)?,
        report: row.get(22)?,
        worktree_root_fingerprint: row.get(23)?,
        worktree_repository_fingerprint: row.get(24)?,
        worktree_baseline: row.get(25)?,
        reviewed_agent_id: row.get(26)?,
        reviewed_session_id: row.get(27)?,
        reviewed_principal_kind: row.get(28)?,
        reviewed_principal_id: row.get(29)?,
        reviewed_revision: row.get(30)?,
        created_at_ms: row.get(31)?,
        updated_at_ms: row.get(32)?,
        revision: row.get(33)?,
        credit_budget: row.get(34)?,
    })
}

pub(super) fn decode_assignment(
    connection: &Connection,
    raw: RawAssignment,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    decode_assignment_with_sources(connection, raw, None)
}

pub(super) fn decode_assignment_with_sources(
    connection: &Connection,
    raw: RawAssignment,
    preloaded_sources: Option<Vec<AgentAssignmentSourceRef>>,
) -> Result<RegisteredAgentAssignment, AgentAssignmentStoreError> {
    let assignment_id =
        AgentAssignmentId::from_uuid(decode_uuid("assignment.assignment_id", &raw.assignment_id)?);
    let workspace_id =
        WorkspaceId::from_uuid(decode_uuid("assignment.workspace_id", &raw.workspace_id)?);
    let activity_id = forge_domain::ActivityId::from_uuid(decode_uuid(
        "assignment.activity_id",
        &raw.activity_id,
    )?);
    let goal_id = GoalId::from_uuid(decode_uuid("assignment.goal_id", &raw.goal_id)?);
    let coordinator = decode_assignment_coordinator(&raw)?;
    let target = decode_assignment_target(&raw)?;
    let reviewed_by = decode_assignment_review(&raw)?;
    let state = decode_state(raw.state)?;
    let result = decode_assignment_result(
        connection,
        assignment_id,
        raw.report,
        raw.worktree_root_fingerprint,
        raw.worktree_repository_fingerprint,
        raw.worktree_baseline,
        preloaded_sources,
    )?;
    let origin = forge_domain::AgentAssignmentOrigin::CoordinatorOffer;
    RegisteredAgentAssignment::from_parts(
        assignment_id,
        workspace_id,
        activity_id,
        goal_id,
        decode_timestamp("assignment.goal_created_at_ms", raw.goal_created_at_ms)?,
        decode_goal_revision(raw.goal_revision)?,
        decode_dag_revision(raw.dag_revision)?,
        decode_dag_head_revision(raw.dag_head_revision)?,
        DagNodeId::from_uuid(decode_uuid("assignment.node_id", &raw.node_id)?),
        decode_dag_node_revision(raw.node_revision)?,
        coordinator,
        target,
        state,
        decode_bool(
            "assignment.cancellation_requested",
            raw.cancellation_requested,
        )?,
        decode_credit_budget(raw.credit_budget)?,
        result,
        reviewed_by,
        decode_timestamp("assignment.created_at_ms", raw.created_at_ms)?,
        decode_timestamp("assignment.updated_at_ms", raw.updated_at_ms)?,
        decode_assignment_revision(raw.revision)?,
        origin,
    )
    .map_err(AgentAssignmentStoreError::Transition)
}

pub(super) fn decode_assignment_coordinator(
    raw: &RawAssignment,
) -> Result<AgentAssignmentCoordinator, AgentAssignmentStoreError> {
    Ok(AgentAssignmentCoordinator::new(
        AgentInstanceId::from_uuid(decode_uuid(
            "assignment.coordinator_agent_id",
            &raw.coordinator_agent_id,
        )?),
        AgentSessionId::from_uuid(decode_uuid(
            "assignment.coordinator_session_id",
            &raw.coordinator_session_id,
        )?),
        decode_principal(
            raw.coordinator_principal_kind,
            raw.coordinator_principal_id.as_deref(),
        )?,
        decode_activity_coordinator_revision(raw.coordinator_revision)?,
    ))
}

pub(super) fn decode_assignment_target(
    raw: &RawAssignment,
) -> Result<AgentAssignmentTarget, AgentAssignmentStoreError> {
    Ok(AgentAssignmentTarget::new(
        AgentInstanceId::from_uuid(decode_uuid(
            "assignment.target_agent_id",
            &raw.target_agent_id,
        )?),
        AgentSessionId::from_uuid(decode_uuid(
            "assignment.target_session_id",
            &raw.target_session_id,
        )?),
        decode_principal(
            raw.target_principal_kind,
            raw.target_principal_id.as_deref(),
        )?,
        decode_agent_revision(raw.target_agent_revision)?,
    ))
}

pub(super) fn decode_assignment_review(
    raw: &RawAssignment,
) -> Result<Option<AgentAssignmentCoordinator>, AgentAssignmentStoreError> {
    match (
        raw.reviewed_agent_id.as_deref(),
        raw.reviewed_session_id.as_deref(),
        raw.reviewed_principal_kind,
        raw.reviewed_principal_id.as_deref(),
        raw.reviewed_revision,
    ) {
        (None, None, None, None, None) => Ok(None),
        (Some(agent), Some(session), Some(kind), principal, Some(revision)) => {
            Ok(Some(AgentAssignmentCoordinator::new(
                AgentInstanceId::from_uuid(decode_uuid("assignment.reviewed_agent_id", agent)?),
                AgentSessionId::from_uuid(decode_uuid("assignment.reviewed_session_id", session)?),
                decode_principal(kind, principal)?,
                decode_activity_coordinator_revision(revision)?,
            )))
        }
        _ => Err(AgentAssignmentStoreError::CorruptRecord(
            "assignment.reviewed_by",
        )),
    }
}

pub(super) fn decode_assignment_result(
    connection: &Connection,
    assignment_id: AgentAssignmentId,
    report: Option<String>,
    worktree_root_fingerprint: Option<Vec<u8>>,
    worktree_repository_fingerprint: Option<Vec<u8>>,
    worktree_baseline: Option<Vec<u8>>,
    preloaded_sources: Option<Vec<AgentAssignmentSourceRef>>,
) -> Result<Option<AgentAssignmentResult>, AgentAssignmentStoreError> {
    let Some(report) = report else {
        if worktree_root_fingerprint.is_some()
            || worktree_repository_fingerprint.is_some()
            || worktree_baseline.is_some()
        {
            return Err(AgentAssignmentStoreError::CorruptRecord(
                "assignment.worktree",
            ));
        }
        return Ok(None);
    };
    let sources = match preloaded_sources {
        Some(sources) => sources,
        None => load_sources(connection, assignment_id)?,
    };
    let worktree = decode_worktree(
        worktree_root_fingerprint,
        worktree_repository_fingerprint,
        worktree_baseline,
    )?;
    Ok(Some(AgentAssignmentResult::new(report, sources, worktree)?))
}

pub(super) fn load_sources(
    connection: &Connection,
    assignment_id: AgentAssignmentId,
) -> Result<Vec<AgentAssignmentSourceRef>, AgentAssignmentStoreError> {
    let mut statement = connection.prepare(SOURCES_QUERY)?;
    let mut rows = statement.query(params![assignment_id.into_uuid().as_bytes()])?;
    let mut sources = Vec::new();
    while let Some(row) = rows.next()? {
        if sources.len() >= MAX_AGENT_ASSIGNMENT_SOURCES {
            return Err(AgentAssignmentStoreError::TooManySources);
        }
        sources.push(decode_source_row(row, 1)?);
    }
    Ok(sources)
}

pub(super) fn decode_source_row(
    row: &Row<'_>,
    kind_offset: usize,
) -> Result<AgentAssignmentSourceRef, AgentAssignmentStoreError> {
    let kind: i64 = row.get(kind_offset)?;
    let source_url: Option<String> = row.get(kind_offset + 1)?;
    let provenance_kind: Option<i64> = row.get(kind_offset + 2)?;
    let provenance_id: Option<Vec<u8>> = row.get(kind_offset + 3)?;
    match kind {
        0 => Ok(AgentAssignmentSourceRef::Url(
            AgentAssignmentSourceUrl::new(source_url.ok_or(
                AgentAssignmentStoreError::CorruptRecord("assignment.source_url"),
            )?)?,
        )),
        1 => Ok(AgentAssignmentSourceRef::Provenance(decode_evidence(
            provenance_kind.ok_or(AgentAssignmentStoreError::CorruptRecord(
                "assignment.source_kind",
            ))?,
            provenance_id
                .as_deref()
                .ok_or(AgentAssignmentStoreError::CorruptRecord(
                    "assignment.provenance_id",
                ))?,
        )?)),
        _ => Err(AgentAssignmentStoreError::CorruptRecord(
            "assignment.source_kind",
        )),
    }
}

pub(super) fn decode_worktree(
    root: Option<Vec<u8>>,
    repository: Option<Vec<u8>>,
    baseline: Option<Vec<u8>>,
) -> Result<Option<AgentAssignmentWorktreeReceipt>, AgentAssignmentStoreError> {
    match (root, repository, baseline) {
        (None, None, None) => Ok(None),
        (Some(root), Some(repository), Some(baseline)) => {
            Ok(Some(AgentAssignmentWorktreeReceipt::new(
                decode_fingerprint("assignment.worktree_root_fingerprint", &root)?,
                decode_fingerprint("assignment.worktree_repository_fingerprint", &repository)?,
                forge_domain::GitCommitId::from_sha1_bytes(decode_fixed_bytes(
                    "assignment.worktree_baseline",
                    &baseline,
                    GIT_OBJECT_BYTES,
                )?),
            )))
        }
        _ => Err(AgentAssignmentStoreError::CorruptRecord(
            "assignment.worktree",
        )),
    }
}
