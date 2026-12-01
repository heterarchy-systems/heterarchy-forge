//! Bounded source-owned work inventory for a trusted Operations roster.
//!
//! Every read observes one `SQLite` snapshot. This is deliberately an observation,
//! not a durable cut, admission fence, transfer grant, or completed handoff.
//! The future custody transaction must call the in-transaction reader and collect
//! unsettled effects before installing fences; it must not persist an old preview.
//! Team node witnesses filter work held by this roster. Unclaimed queue items
//! and work held by other Team members are not assigned a fictitious roster owner.
//! An empty result does not mean an empty Team queue or a completed transfer.
//! Entries retain each Agent/node relationship; shared focus is not exclusive
//! ownership. Focus and assignment merge only for the same Agent and node.

use std::collections::{BTreeMap, HashMap, HashSet};

use forge_domain::{
    ActivityId, AgentAssignmentId, AgentAssignmentRevision, AgentAssignmentState, AgentFocus,
    AgentInstanceId, AgentInstanceRevision, DagHeadRevision, DagNodeId, DagNodeRevision,
    DagNodeStatus, DagRevisionNumber, GoalId, GoalRevision, MAX_WORK_CUT_BINDINGS,
    RegisteredAgentInstance, TimestampMillis, WorkCutBinding, WorkCutNodeScope, WorkCutRequest,
    WorkCutRequestDigest, WorkCutScope,
};
use rusqlite::{Connection, Row, Transaction, params_from_iter, types::Value};
use thiserror::Error;
use uuid::Uuid;

use crate::{workspace_agent_assignments, workspace_agent_migration, workspace_agents};

const MAX_WORK_INVENTORY_ENTRIES: usize = 256;

#[derive(Debug, Error)]
pub enum WorkInventoryError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Agent(#[from] Box<crate::AgentStoreError>),
    #[error(transparent)]
    Assignment(#[from] Box<crate::AgentAssignmentStoreError>),
    #[error(transparent)]
    Migration(#[from] Box<crate::AgentOperationsMigrationError>),
    #[error("work inventory authority conflict: {0}")]
    Conflict(&'static str),
    #[error("work inventory corrupt source: {0}")]
    Corrupt(&'static str),
    #[error("work inventory exceeds its complete-result bound")]
    Bounds,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkInventoryAgent {
    pub(crate) binding: WorkCutBinding,
    pub(crate) revision: AgentInstanceRevision,
    pub(crate) focus: AgentFocus,
}
impl WorkInventoryAgent {
    pub const fn binding(self) -> WorkCutBinding {
        self.binding
    }
    pub const fn revision(self) -> AgentInstanceRevision {
        self.revision
    }
    pub const fn focus(self) -> AgentFocus {
        self.focus
    }
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkInventoryAssignment {
    pub(crate) assignment_id: AgentAssignmentId,
    pub(crate) revision: AgentAssignmentRevision,
    pub(crate) state: AgentAssignmentState,
    pub(crate) cancellation_requested: bool,
}
impl WorkInventoryAssignment {
    pub const fn assignment_id(self) -> AgentAssignmentId {
        self.assignment_id
    }
    pub const fn revision(self) -> AgentAssignmentRevision {
        self.revision
    }
    pub const fn state(self) -> AgentAssignmentState {
        self.state
    }
    #[must_use]
    pub const fn cancellation_requested(self) -> bool {
        self.cancellation_requested
    }
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkInventoryNode {
    pub(crate) agent_id: AgentInstanceId,
    pub(crate) scope: WorkCutNodeScope,
    pub(crate) goal_revision: GoalRevision,
    pub(crate) head_dag_revision: DagRevisionNumber,
    pub(crate) head_revision: DagHeadRevision,
    pub(crate) node_revision: DagNodeRevision,
    pub(crate) node_state: DagNodeStatus,
    pub(crate) direct_focus: bool,
    pub(crate) assignment: Option<WorkInventoryAssignment>,
}
impl WorkInventoryNode {
    pub const fn agent_id(self) -> AgentInstanceId {
        self.agent_id
    }
    pub const fn scope(self) -> WorkCutNodeScope {
        self.scope
    }
    pub const fn goal_revision(self) -> GoalRevision {
        self.goal_revision
    }
    pub const fn head_dag_revision(self) -> DagRevisionNumber {
        self.head_dag_revision
    }
    pub const fn head_revision(self) -> DagHeadRevision {
        self.head_revision
    }
    pub const fn node_revision(self) -> DagNodeRevision {
        self.node_revision
    }
    pub const fn node_state(self) -> DagNodeStatus {
        self.node_state
    }
    #[must_use]
    pub const fn direct_focus(self) -> bool {
        self.direct_focus
    }
    #[must_use]
    pub const fn assignment(self) -> Option<WorkInventoryAssignment> {
        self.assignment
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkCutInventory {
    pub(crate) request_digest: WorkCutRequestDigest,
    pub(crate) agents: Vec<WorkInventoryAgent>,
    pub(crate) nodes: Vec<WorkInventoryNode>,
}
impl WorkCutInventory {
    pub const fn request_digest(&self) -> WorkCutRequestDigest {
        self.request_digest
    }
    pub fn agents(&self) -> &[WorkInventoryAgent] {
        &self.agents
    }
    pub fn nodes(&self) -> &[WorkInventoryNode] {
        &self.nodes
    }
}

type NodeEntries = BTreeMap<(WorkCutNodeScope, AgentInstanceId), WorkInventoryNode>;

pub(crate) fn observe(
    connection: &Connection,
    request: &WorkCutRequest,
) -> Result<WorkCutInventory, WorkInventoryError> {
    let transaction = connection.unchecked_transaction()?;
    let result = observe_in_transaction(&transaction, request)?;
    transaction.commit()?;
    Ok(result)
}

/// Use inside the eventual custody write transaction, never from an old preview.
pub(crate) fn observe_in_transaction(
    tx: &Transaction<'_>,
    request: &WorkCutRequest,
) -> Result<WorkCutInventory, WorkInventoryError> {
    validate_source(tx, request)?;
    let agents = load_agents(tx, request)?;
    let mut node_keys = Vec::new();
    if let WorkCutScope::Team { nodes, .. } = request.scope() {
        node_keys.extend(nodes.iter().map(|expected| {
            (
                expected.goal_id(),
                expected.dag_revision(),
                expected.node_id(),
            )
        }));
    }
    for agent in &agents {
        if let (Some(goal), Some(dag), Some(node)) = (
            agent.focus.goal(),
            agent.focus.dag_revision(),
            agent.focus.node(),
        ) {
            node_keys.push((goal.goal_id(), dag, node.node_id()));
        }
    }
    let mut preloaded_nodes = load_nodes_batch(tx, request, &node_keys)?;
    validate_team_nodes(request, &preloaded_nodes)?;
    ensure_active_targets(tx, request)?;
    let mut nodes = BTreeMap::new();
    collect_focus_batch(request, &agents, &preloaded_nodes, &mut nodes)?;
    collect_assignments_batch(tx, request, &agents, &mut preloaded_nodes, &mut nodes)?;
    Ok(WorkCutInventory {
        request_digest: request.request_digest(),
        agents,
        nodes: nodes.into_values().collect(),
    })
}

fn validate_source(
    tx: &Transaction<'_>,
    request: &WorkCutRequest,
) -> Result<(), WorkInventoryError> {
    let (workspace, revision): (Vec<u8>, i64) = tx.query_row(
        "SELECT substr(workspace_id,1,17),revision FROM workspace WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if id(&workspace)? != request.workspace_id().into_uuid()
        || revision != request.workspace_revision().get()
    {
        return Err(WorkInventoryError::Conflict(
            "workspace identity or revision",
        ));
    }
    let delegation = workspace_agent_migration::delegation(tx)
        .map_err(|error| WorkInventoryError::Migration(Box::new(error)))?
        .ok_or(WorkInventoryError::Conflict("workspace is not delegated"))?;
    if delegation.workspace_id() != request.workspace_id()
        || delegation.destination_id() != request.destination_id()
    {
        return Err(WorkInventoryError::Conflict("Operations destination"));
    }
    Ok(())
}

fn load_agents(
    tx: &Transaction<'_>,
    request: &WorkCutRequest,
) -> Result<Vec<WorkInventoryAgent>, WorkInventoryError> {
    // Only placeholders are composed. All identities are bound values. The
    // domain bounds Sessions to128, and the query probes one past the Agent cap.
    let slots = vec!["?"; request.sessions().len()].join(",");
    let sql = format!(
        "SELECT substr(agent_id,1,17) FROM agent_instances WHERE workspace_id=? AND attachment_state=0 AND session_id IN ({slots}) ORDER BY agent_id LIMIT 257"
    );
    let values = std::iter::once(Value::Blob(
        request.workspace_id().into_uuid().as_bytes().to_vec(),
    ))
    .chain(
        request
            .sessions()
            .iter()
            .map(|s| Value::Blob(s.session_id().into_uuid().as_bytes().to_vec())),
    );
    let mut statement = tx.prepare(&sql)?;
    let ids = statement
        .query_map(params_from_iter(values), |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if ids.len() > MAX_WORK_CUT_BINDINGS {
        return Err(WorkInventoryError::Bounds);
    }
    if ids.len() != request.bindings().len() {
        return Err(WorkInventoryError::Conflict(
            "source binding roster differs",
        ));
    }
    let agent_ids: Vec<AgentInstanceId> = ids
        .into_iter()
        .map(|raw| Ok(AgentInstanceId::from_uuid(id(&raw)?)))
        .collect::<Result<Vec<_>, WorkInventoryError>>()?;
    let mut agents_by_id = workspace_agents::get_by_ids_in_transaction(tx, &agent_ids)
        .map_err(|error| WorkInventoryError::Agent(Box::new(error)))?;
    agent_ids
        .into_iter()
        .zip(request.bindings())
        .map(|(agent_id, expected)| {
            let agent = agents_by_id
                .remove(&agent_id)
                .ok_or(WorkInventoryError::Corrupt("source Agent disappeared"))?;
            checked_agent(&agent, *expected)
        })
        .collect()
}

fn checked_agent(
    agent: &RegisteredAgentInstance,
    expected: WorkCutBinding,
) -> Result<WorkInventoryAgent, WorkInventoryError> {
    if agent.id() != expected.agent_id()
        || agent.activity_id() != expected.activity_id()
        || agent.session_id() != Some(expected.session_id())
        || agent.principal() != expected.principal()
    {
        return Err(WorkInventoryError::Conflict("source binding identity"));
    }
    Ok(WorkInventoryAgent {
        binding: expected,
        revision: agent.revision(),
        focus: agent.focus(),
    })
}

fn validate_team_nodes(
    request: &WorkCutRequest,
    preloaded: &NodeCache,
) -> Result<(), WorkInventoryError> {
    if let WorkCutScope::Team { nodes, .. } = request.scope() {
        for expected in nodes {
            let actual = resolve_loaded_node(
                preloaded,
                Some(expected.activity_id()),
                expected.goal_id(),
                expected.dag_revision(),
                expected.node_id(),
            )?;
            if actual.scope != *expected {
                return Err(WorkInventoryError::Conflict("Team node generation"));
            }
        }
    }
    Ok(())
}

/// A retired binding is not evidence that its active assignment ended.
/// Test both Session references so a mismatched actor/target cannot disappear.
fn ensure_active_targets(
    tx: &Transaction<'_>,
    request: &WorkCutRequest,
) -> Result<(), WorkInventoryError> {
    let slots = vec!["?"; request.sessions().len()].join(",");
    let predicate = format!(
        "a.workspace_id=? AND a.state IN(0,1,2) AND (a.target_session_id IN ({slots}) OR g.session_id IN ({slots})) AND (g.agent_id IS NULL OR g.attachment_state!=0 OR g.session_id IS NOT a.target_session_id)"
    );
    let mut values = vec![Value::Blob(
        request.workspace_id().into_uuid().as_bytes().to_vec(),
    )];
    for _ in 0..2 {
        values.extend(
            request
                .sessions()
                .iter()
                .map(|s| Value::Blob(s.session_id().into_uuid().as_bytes().to_vec())),
        );
    }
    let source = "FROM agent_assignments a LEFT JOIN agent_instances g ON g.agent_id=a.target_agent_id AND g.workspace_id=a.workspace_id";
    let found = match request.scope() {
        WorkCutScope::Workspace => tx.query_row(
            &format!("SELECT EXISTS(SELECT 1 {source} WHERE {predicate})"),
            params_from_iter(&values),
            |r| r.get::<_, bool>(0),
        )?,
        WorkCutScope::Team { nodes, .. } => {
            let mut unresolved = false;
            for chunk in nodes.chunks(64) {
                let values_sql = vec!["(?,?,?,?,?)"; chunk.len()].join(",");
                let query = format!(
                    "WITH target_nodes(activity_id, goal_id, goal_created_at_ms, dag_revision, node_id) AS (VALUES {values_sql})
                     SELECT EXISTS(
                         SELECT 1 {source}
                         JOIN target_nodes t
                           ON a.activity_id = t.activity_id
                          AND a.goal_id = t.goal_id
                          AND a.goal_created_at_ms = t.goal_created_at_ms
                          AND a.dag_revision = t.dag_revision
                          AND a.node_id = t.node_id
                         WHERE {predicate}
                     )"
                );
                let mut chunk_values = Vec::with_capacity(chunk.len() * 5);
                for node in chunk {
                    chunk_values.push(Value::Blob(
                        node.activity_id().into_uuid().as_bytes().to_vec(),
                    ));
                    chunk_values.push(Value::Blob(node.goal_id().into_uuid().as_bytes().to_vec()));
                    chunk_values.push(Value::Integer(node.goal_created_at().get()));
                    chunk_values.push(Value::Integer(node.dag_revision().get()));
                    chunk_values.push(Value::Blob(node.node_id().into_uuid().as_bytes().to_vec()));
                }
                if tx.query_row(
                    &query,
                    params_from_iter(chunk_values.iter().chain(values.iter())),
                    |r| r.get::<_, bool>(0),
                )? {
                    unresolved = true;
                    break;
                }
            }
            unresolved
        }
    };
    if found {
        return Err(WorkInventoryError::Conflict(
            "active assignment lacks attached source target",
        ));
    }
    Ok(())
}

fn collect_focus_batch(
    request: &WorkCutRequest,
    agents: &[WorkInventoryAgent],
    preloaded: &NodeCache,
    output: &mut NodeEntries,
) -> Result<(), WorkInventoryError> {
    for &agent in agents {
        let Some(goal) = agent.focus.goal() else {
            continue;
        };
        let (Some(dag), Some(node)) = (agent.focus.dag_revision(), agent.focus.node()) else {
            let relevant = match request.scope() {
                WorkCutScope::Workspace => true,
                WorkCutScope::Team { nodes, .. } => {
                    nodes.iter().any(|n| n.goal_id() == goal.goal_id())
                }
            };
            if relevant {
                return Err(WorkInventoryError::Conflict(
                    "Goal-only focus needs disposition",
                ));
            }
            continue;
        };
        let observed = resolve_loaded_node(preloaded, None, goal.goal_id(), dag, node.node_id())?;
        if selected(request, observed.scope) {
            insert_node(
                output,
                observed.for_actor(agent.binding.agent_id(), true, None),
            )?;
        }
    }
    Ok(())
}

fn collect_assignments_batch(
    tx: &Transaction<'_>,
    request: &WorkCutRequest,
    agents: &[WorkInventoryAgent],
    preloaded: &mut NodeCache,
    output: &mut NodeEntries,
) -> Result<(), WorkInventoryError> {
    if agents.is_empty() {
        return Ok(());
    }
    let agent_ids: Vec<AgentInstanceId> = agents
        .iter()
        .map(|agent| agent.binding.agent_id())
        .collect();
    let mut ids_by_agent: HashMap<AgentInstanceId, Vec<AgentAssignmentId>> =
        HashMap::with_capacity(agents.len());
    let mut all_assignment_ids = Vec::new();
    for chunk in agent_ids.chunks(crate::SQLITE_IN_CLAUSE_CHUNK) {
        let slots = crate::sql_placeholders(chunk.len());
        let sql = format!(
            "SELECT substr(target_agent_id,1,17), substr(assignment_id,1,17)
             FROM agent_assignments
             WHERE workspace_id=?1 AND state IN(0,1,2) AND target_agent_id IN ({slots})
             ORDER BY target_agent_id, assignment_id"
        );
        let mut values = Vec::with_capacity(1 + chunk.len());
        values.push(Value::Blob(
            request.workspace_id().into_uuid().as_bytes().to_vec(),
        ));
        values.extend(
            chunk
                .iter()
                .map(|agent_id| Value::Blob(agent_id.into_uuid().as_bytes().to_vec())),
        );
        let mut statement = tx.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (raw_agent, raw_assignment) = row?;
            let target_agent_id = AgentInstanceId::from_uuid(id(&raw_agent)?);
            let assignment_id = AgentAssignmentId::from_uuid(id(&raw_assignment)?);
            let entries = ids_by_agent.entry(target_agent_id).or_default();
            if entries.len() >= MAX_WORK_INVENTORY_ENTRIES {
                return Err(WorkInventoryError::Bounds);
            }
            entries.push(assignment_id);
            all_assignment_ids.push(assignment_id);
        }
    }
    if all_assignment_ids.is_empty() {
        return Ok(());
    }
    let assignments_by_id =
        workspace_agent_assignments::get_by_ids_in_transaction(tx, &all_assignment_ids)
            .map_err(|error| WorkInventoryError::Assignment(Box::new(error)))?;

    let mut missing_node_keys = Vec::new();
    let mut validated_assignments = Vec::with_capacity(all_assignment_ids.len());
    for &agent in agents {
        let Some(ids) = ids_by_agent.get(&agent.binding.agent_id()) else {
            continue;
        };
        for &assignment_id in ids {
            let a = assignments_by_id
                .get(&assignment_id)
                .ok_or(WorkInventoryError::Corrupt("source assignment disappeared"))?;
            if a.activity_id() != agent.binding.activity_id()
                || a.target().session_id() != agent.binding.session_id()
                || a.target().principal() != agent.binding.principal()
            {
                return Err(WorkInventoryError::Conflict("assignment target"));
            }
            let key = (a.goal_id(), a.dag_revision(), a.node_id());
            if !preloaded.contains_key(&key) {
                missing_node_keys.push(key);
            }
            validated_assignments.push((agent.binding.agent_id(), a));
        }
    }
    if !missing_node_keys.is_empty() {
        preloaded.extend(load_nodes_batch(tx, request, &missing_node_keys)?);
    }
    for (agent_id, a) in validated_assignments {
        let observed = resolve_loaded_node(
            preloaded,
            Some(a.activity_id()),
            a.goal_id(),
            a.dag_revision(),
            a.node_id(),
        )?;
        if observed.scope.goal_created_at() != a.goal_created_at() {
            return Err(WorkInventoryError::Conflict("assignment Goal generation"));
        }
        if selected(request, observed.scope) {
            let assignment = WorkInventoryAssignment {
                assignment_id: a.id(),
                revision: a.revision(),
                state: a.state(),
                cancellation_requested: a.cancellation_requested(),
            };
            insert_node(
                output,
                observed.for_actor(agent_id, false, Some(assignment)),
            )?;
        }
    }
    Ok(())
}

fn selected(request: &WorkCutRequest, scope: WorkCutNodeScope) -> bool {
    match request.scope() {
        WorkCutScope::Workspace => true,
        WorkCutScope::Team { nodes, .. } => nodes.binary_search(&scope).is_ok(),
    }
}

fn insert_node(
    output: &mut NodeEntries,
    value: WorkInventoryNode,
) -> Result<(), WorkInventoryError> {
    let key = (value.scope, value.agent_id);
    if let Some(existing) = output.get_mut(&key) {
        if existing.assignment.is_some()
            && value.assignment.is_some()
            && existing.assignment != value.assignment
        {
            return Err(WorkInventoryError::Conflict(
                "node has multiple active assignments",
            ));
        }
        existing.direct_focus |= value.direct_focus;
        existing.assignment = existing.assignment.or(value.assignment);
    } else {
        if output.len() == MAX_WORK_INVENTORY_ENTRIES {
            return Err(WorkInventoryError::Bounds);
        }
        output.insert(key, value);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct NodeDetails {
    scope: WorkCutNodeScope,
    goal_revision: GoalRevision,
    head_dag_revision: DagRevisionNumber,
    head_revision: DagHeadRevision,
    node_revision: DagNodeRevision,
    node_state: DagNodeStatus,
}
impl NodeDetails {
    fn for_actor(
        self,
        agent_id: AgentInstanceId,
        direct_focus: bool,
        assignment: Option<WorkInventoryAssignment>,
    ) -> WorkInventoryNode {
        WorkInventoryNode {
            agent_id,
            scope: self.scope,
            goal_revision: self.goal_revision,
            head_dag_revision: self.head_dag_revision,
            head_revision: self.head_revision,
            node_revision: self.node_revision,
            node_state: self.node_state,
            direct_focus,
            assignment,
        }
    }
}

struct RawNode {
    workspace: Vec<u8>,
    activity: Vec<u8>,
    created: i64,
    goal_revision: i64,
    base: i64,
    head_dag: i64,
    head_revision: i64,
    node_revision: i64,
    lifecycle: i64,
}

type NodeCache = HashMap<(GoalId, DagRevisionNumber, DagNodeId), NodeDetails>;

fn resolve_loaded_node(
    cache: &NodeCache,
    expected_activity: Option<ActivityId>,
    goal: GoalId,
    dag: DagRevisionNumber,
    node: DagNodeId,
) -> Result<NodeDetails, WorkInventoryError> {
    let observed = cache
        .get(&(goal, dag, node))
        .copied()
        .ok_or(WorkInventoryError::Conflict("work node missing"))?;
    if expected_activity.is_some_and(|expected| expected != observed.scope.activity_id()) {
        return Err(WorkInventoryError::Conflict("work node Activity"));
    }
    Ok(observed)
}

fn load_nodes_batch(
    tx: &Transaction<'_>,
    request: &WorkCutRequest,
    keys: &[(GoalId, DagRevisionNumber, DagNodeId)],
) -> Result<NodeCache, WorkInventoryError> {
    if keys.is_empty() {
        return Ok(HashMap::new());
    }
    let mut seen = HashSet::with_capacity(keys.len());
    let unique_keys: Vec<(GoalId, DagRevisionNumber, DagNodeId)> = keys
        .iter()
        .copied()
        .filter(|key| seen.insert(*key))
        .collect();
    let mut loaded = HashMap::with_capacity(unique_keys.len());
    for chunk in unique_keys.chunks(64) {
        let values_sql = vec!["(?,?,?)"; chunk.len()].join(",");
        let sql = format!(
            "WITH requested(goal_id, dag_revision, node_id) AS (VALUES {values_sql})
             SELECT r.goal_id, r.dag_revision, n.node_id,
                    substr(g.workspace_id,1,17), substr(g.activity_id,1,17),
                    g.created_at_ms, g.revision, r.base_goal_revision,
                    h.dag_revision, h.head_revision, n.node_revision, n.lifecycle_state
             FROM requested req
             JOIN goals g ON g.goal_id = req.goal_id
             JOIN goal_dag_revisions r ON r.goal_id = g.goal_id AND r.dag_revision = req.dag_revision
             JOIN goal_dag_nodes n ON n.goal_id = r.goal_id AND n.dag_revision = r.dag_revision AND n.node_id = req.node_id
             JOIN goal_dag_heads h ON h.goal_id = g.goal_id"
        );
        let mut values = Vec::with_capacity(chunk.len() * 3);
        for &(goal, dag, node) in chunk {
            values.push(Value::Blob(goal.into_uuid().as_bytes().to_vec()));
            values.push(Value::Integer(dag.get()));
            values.push(Value::Blob(node.into_uuid().as_bytes().to_vec()));
        }
        let mut statement = tx.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                decode_raw_node(row, 3)?,
            ))
        })?;
        for row in rows {
            let (raw_goal, raw_dag, raw_node_id, raw) = row?;
            let goal = GoalId::from_uuid(id(&raw_goal)?);
            let dag = DagRevisionNumber::new(raw_dag)
                .map_err(|_| WorkInventoryError::Corrupt("DAG revision"))?;
            let node = DagNodeId::from_uuid(id(&raw_node_id)?);
            let details = decode_node_details(request, goal, dag, node, &raw)?;
            loaded.insert((goal, dag, node), details);
        }
    }
    Ok(loaded)
}

fn decode_raw_node(row: &Row<'_>, offset: usize) -> rusqlite::Result<RawNode> {
    Ok(RawNode {
        workspace: row.get(offset)?,
        activity: row.get(offset + 1)?,
        created: row.get(offset + 2)?,
        goal_revision: row.get(offset + 3)?,
        base: row.get(offset + 4)?,
        head_dag: row.get(offset + 5)?,
        head_revision: row.get(offset + 6)?,
        node_revision: row.get(offset + 7)?,
        lifecycle: row.get(offset + 8)?,
    })
}

fn decode_node_details(
    request: &WorkCutRequest,
    goal: GoalId,
    dag: DagRevisionNumber,
    node: DagNodeId,
    raw: &RawNode,
) -> Result<NodeDetails, WorkInventoryError> {
    let activity = ActivityId::from_uuid(id(&raw.activity)?);
    if id(&raw.workspace)? != request.workspace_id().into_uuid() {
        return Err(WorkInventoryError::Conflict("work node Activity"));
    }
    let scope = WorkCutNodeScope::new(
        activity,
        goal,
        TimestampMillis::new(raw.created)
            .map_err(|_| WorkInventoryError::Corrupt("Goal creation"))?,
        GoalRevision::new(raw.base).map_err(|_| WorkInventoryError::Corrupt("DAG base"))?,
        dag,
        node,
    )
    .map_err(|_| WorkInventoryError::Corrupt("work node scope"))?;
    let status = match raw.lifecycle {
        0 => DagNodeStatus::Pending,
        1 => DagNodeStatus::Active,
        2 => DagNodeStatus::Blocked,
        3 => DagNodeStatus::Completed,
        4 => DagNodeStatus::Failed,
        5 => DagNodeStatus::Skipped,
        6 => DagNodeStatus::Cancelled,
        _ => return Err(WorkInventoryError::Corrupt("node lifecycle")),
    };
    Ok(NodeDetails {
        scope,
        goal_revision: GoalRevision::new(raw.goal_revision)
            .map_err(|_| WorkInventoryError::Corrupt("Goal revision"))?,
        head_dag_revision: DagRevisionNumber::new(raw.head_dag)
            .map_err(|_| WorkInventoryError::Corrupt("head DAG"))?,
        head_revision: DagHeadRevision::new(raw.head_revision)
            .map_err(|_| WorkInventoryError::Corrupt("head revision"))?,
        node_revision: DagNodeRevision::new(raw.node_revision)
            .map_err(|_| WorkInventoryError::Corrupt("node revision"))?,
        node_state: status,
    })
}

fn id(raw: &[u8]) -> Result<Uuid, WorkInventoryError> {
    let value = Uuid::from_slice(raw).map_err(|_| WorkInventoryError::Corrupt("UUID"))?;
    if value.is_nil() {
        return Err(WorkInventoryError::Corrupt("nil UUID"));
    }
    Ok(value)
}
