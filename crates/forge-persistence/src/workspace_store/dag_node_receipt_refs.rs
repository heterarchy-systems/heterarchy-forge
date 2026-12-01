//! Bounded readback of completion receipt references for the current DAG nodes.

use std::collections::HashMap;

use forge_domain::{
    ActivityId, DagNodeId, DagNodeLifecycle, DagNodeRevision, DagRevisionNumber, ExecutionId,
    GoalId, GoalRevision, MAX_DAG_NODES, RegisteredDagNode, TimestampMillis, WorkspaceId,
    WorkspaceRevision,
};
use rusqlite::{params_from_iter, types::Value};
use uuid::Uuid;

use super::{
    WorkspaceStore, WorkspaceStoreError, decode_activity, decode_workspace, query_activity_row,
    query_workspace_row, validate_activity_workspace,
};
use crate::workspace_dag_node_receipts::DagNodeCompletionReceiptState;
use crate::{workspace_dags, workspace_goals};

const CURRENT_NODE_RECEIPT_STATE_PENDING: i64 = 0;
const CURRENT_NODE_RECEIPT_STATE_SEALED: i64 = 1;

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurrentDagNodeReceiptRefScope {
    pub workspace_id: WorkspaceId,
    pub workspace_revision: WorkspaceRevision,
    pub activity_id: ActivityId,
    pub goal_id: GoalId,
    pub expected_goal_created_at: TimestampMillis,
    pub expected_goal_revision: GoalRevision,
    pub expected_dag_revision: DagRevisionNumber,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagNodeCompletionReceiptRefIdentity {
    request_id: Uuid,
    state: DagNodeCompletionReceiptState,
    expected_node_revision: DagNodeRevision,
    completed_node_revision: Option<DagNodeRevision>,
    execution_id: Option<ExecutionId>,
    provider_snapshot_id: Option<Uuid>,
}

impl DagNodeCompletionReceiptRefIdentity {
    pub const fn request_id(self) -> Uuid {
        self.request_id
    }

    pub const fn state(self) -> DagNodeCompletionReceiptState {
        self.state
    }

    pub const fn expected_node_revision(self) -> DagNodeRevision {
        self.expected_node_revision
    }

    pub const fn completed_node_revision(self) -> Option<DagNodeRevision> {
        self.completed_node_revision
    }

    pub const fn execution_id(self) -> Option<ExecutionId> {
        self.execution_id
    }

    pub const fn provider_snapshot_id(self) -> Option<Uuid> {
        self.provider_snapshot_id
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCompletionReceiptRef {
    node_id: DagNodeId,
    node_revision: DagNodeRevision,
    receipt: Option<DagNodeCompletionReceiptRefIdentity>,
}

impl DagNodeCompletionReceiptRef {
    pub const fn node_id(&self) -> DagNodeId {
        self.node_id
    }

    pub const fn node_revision(&self) -> DagNodeRevision {
        self.node_revision
    }

    pub const fn receipt(&self) -> Option<DagNodeCompletionReceiptRefIdentity> {
        self.receipt
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentDagNodeReceiptRefsSnapshot {
    scope: CurrentDagNodeReceiptRefScope,
    nodes: Vec<DagNodeCompletionReceiptRef>,
}

impl CurrentDagNodeReceiptRefsSnapshot {
    pub const fn scope(&self) -> CurrentDagNodeReceiptRefScope {
        self.scope
    }

    pub fn nodes(&self) -> &[DagNodeCompletionReceiptRef] {
        &self.nodes
    }
}

impl WorkspaceStore {
    /// Read current-node receipt references from the same SQLite snapshot that
    /// validates Workspace, Activity, Goal lifetime, Goal revision, and DAG head.
    pub fn dag_node_completion_receipt_refs_list_current(
        &self,
        scope: CurrentDagNodeReceiptRefScope,
    ) -> Result<CurrentDagNodeReceiptRefsSnapshot, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self.connection.unchecked_transaction()?;
        let result = (|| {
            let raw_workspace = query_workspace_row(&transaction)?
                .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)?;
            let workspace = decode_workspace(raw_workspace)?;
            if workspace.id() != scope.workspace_id
                || workspace.revision() != scope.workspace_revision
            {
                return Err(crate::DagStoreError::GoalConflict.into());
            }

            let goal = workspace_goals::get_goal(&transaction, scope.goal_id)?
                .ok_or(crate::DagStoreError::GoalMissing)?;
            if goal.workspace_id() != scope.workspace_id
                || goal.activity_id() != scope.activity_id
                || goal.timestamps().created_at() != scope.expected_goal_created_at
                || goal.revision() != scope.expected_goal_revision
            {
                return Err(crate::DagStoreError::GoalConflict.into());
            }

            let raw_activity = query_activity_row(&transaction, scope.activity_id)?
                .ok_or(WorkspaceStoreError::ActivityNotFound(scope.activity_id))?;
            let activity = decode_activity(&raw_activity)?;
            validate_activity_workspace(&activity, scope.workspace_id)?;

            let current_dag =
                workspace_dags::get_current_in_transaction(&transaction, scope.goal_id)?
                    .ok_or(crate::DagStoreError::HeadConflict)?;
            if current_dag.revision().number() != scope.expected_dag_revision {
                return Err(crate::DagStoreError::HeadConflict.into());
            }

            let nodes = query_current_node_receipt_refs(&transaction, scope, current_dag.nodes())?;
            Ok(CurrentDagNodeReceiptRefsSnapshot { scope, nodes })
        })();
        transaction.commit()?;
        self.ensure_live_binding()?;
        result
    }
}

#[derive(Clone, Copy)]
struct CurrentNodeReceiptSelector {
    node_id: DagNodeId,
    node_created_at: TimestampMillis,
    node_revision: DagNodeRevision,
    expected_receipt_node_revision: i64,
    receipt_state: i64,
}

#[allow(clippy::too_many_lines)]
fn query_current_node_receipt_refs(
    connection: &rusqlite::Connection,
    scope: CurrentDagNodeReceiptRefScope,
    nodes: &[RegisteredDagNode],
) -> Result<Vec<DagNodeCompletionReceiptRef>, WorkspaceStoreError> {
    if nodes.len() > MAX_DAG_NODES {
        return Err(WorkspaceStoreError::CorruptRecord {
            field: "dag_node_receipt_refs.node_count",
            detail: "current DAG node count exceeds its domain bound".to_owned(),
        });
    }

    let mut selectors = Vec::with_capacity(nodes.len());
    let mut unique_node_ids = std::collections::HashSet::with_capacity(nodes.len());
    for node in nodes {
        if !unique_node_ids.insert(node.id()) {
            return Err(WorkspaceStoreError::CorruptRecord {
                field: "dag_node_receipt_refs.node_id",
                detail: "current DAG repeats a node identity".to_owned(),
            });
        }
        let (receipt_state, expected_receipt_node_revision) = match node.lifecycle() {
            DagNodeLifecycle::Active => (CURRENT_NODE_RECEIPT_STATE_PENDING, node.revision().get()),
            DagNodeLifecycle::Completed => (
                CURRENT_NODE_RECEIPT_STATE_SEALED,
                node.revision().get().checked_sub(1).ok_or_else(|| {
                    WorkspaceStoreError::CorruptRecord {
                        field: "dag_node_receipt_refs.node_revision",
                        detail: "completed DAG node has no predecessor revision".to_owned(),
                    }
                })?,
            ),
            DagNodeLifecycle::Pending
            | DagNodeLifecycle::Blocked(_)
            | DagNodeLifecycle::Failed(_)
            | DagNodeLifecycle::Skipped(_)
            | DagNodeLifecycle::Cancelled => (-1, -1),
        };
        selectors.push(CurrentNodeReceiptSelector {
            node_id: node.id(),
            node_created_at: node.created_at(),
            node_revision: node.revision(),
            expected_receipt_node_revision,
            receipt_state,
        });
    }

    if selectors.is_empty() {
        return Ok(Vec::new());
    }

    let values_sql = selectors
        .iter()
        .enumerate()
        .map(|(index, _)| {
            let first = 8 + index * 4;
            format!("(?{first}, ?{}, ?{}, ?{})", first + 1, first + 2, first + 3)
        })
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "WITH current_nodes(node_id, node_revision, expected_node_revision, receipt_state) AS (VALUES {values_sql})
         SELECT receipt.request_id, current_nodes.node_id, current_nodes.node_revision,
                current_nodes.expected_node_revision, receipt.state,
                receipt.completed_node_revision, receipt.execution_id,
                receipt.provider_snapshot_id
           FROM current_nodes
           JOIN dag_node_completion_receipts AS receipt
             INDEXED BY dag_node_completion_receipts_scope_idx
             ON receipt.workspace_id = ?1
            AND receipt.activity_id = ?3
            AND receipt.goal_id = ?4
            AND receipt.goal_created_at_ms = ?5
            AND receipt.dag_revision = ?7
            AND receipt.node_id = current_nodes.node_id
            AND receipt.expected_node_revision = current_nodes.expected_node_revision
          WHERE receipt.workspace_revision = ?2
            AND receipt.goal_revision = ?6
            AND ((current_nodes.receipt_state = 0
                  AND receipt.state = 0
                  AND receipt.completed_node_revision IS NULL)
              OR (current_nodes.receipt_state = 1
                  AND receipt.state = 1
                  AND receipt.completed_node_revision = current_nodes.node_revision))
          ORDER BY current_nodes.node_id"
    );

    let mut parameters = vec![
        Value::Blob(scope.workspace_id.into_uuid().as_bytes().to_vec()),
        Value::Integer(scope.workspace_revision.get()),
        Value::Blob(scope.activity_id.into_uuid().as_bytes().to_vec()),
        Value::Blob(scope.goal_id.into_uuid().as_bytes().to_vec()),
        Value::Integer(scope.expected_goal_created_at.get()),
        Value::Integer(scope.expected_goal_revision.get()),
        Value::Integer(scope.expected_dag_revision.get()),
    ];
    for selector in &selectors {
        parameters.push(Value::Blob(
            selector.node_id.into_uuid().as_bytes().to_vec(),
        ));
        parameters.push(Value::Integer(selector.node_revision.get()));
        parameters.push(Value::Integer(selector.expected_receipt_node_revision));
        parameters.push(Value::Integer(selector.receipt_state));
    }

    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params_from_iter(parameters.iter()), |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, Option<i64>>(5)?,
            row.get::<_, Option<Vec<u8>>>(6)?,
            row.get::<_, Option<Vec<u8>>>(7)?,
        ))
    })?;
    let mut known_by_node = HashMap::with_capacity(selectors.len());
    for row in rows {
        let (
            request_id,
            node_id,
            node_revision,
            expected_node_revision,
            state,
            completed_node_revision,
            execution_id,
            provider_snapshot_id,
        ) = row?;
        let node_id = DagNodeId::from_uuid(decode_receipt_uuid(&node_id, "node_id")?);
        let request_id = decode_receipt_uuid(&request_id, "request_id")?;
        let node_revision = decode_dag_node_revision(node_revision, "node_revision")?;
        let expected_node_revision =
            decode_dag_node_revision(expected_node_revision, "expected_node_revision")?;
        let state = match state {
            CURRENT_NODE_RECEIPT_STATE_PENDING => DagNodeCompletionReceiptState::Pending,
            CURRENT_NODE_RECEIPT_STATE_SEALED => DagNodeCompletionReceiptState::Sealed,
            _ => return Err(corrupt_receipt_ref("state")),
        };
        let completed_node_revision = completed_node_revision
            .map(|value| decode_dag_node_revision(value, "completed_node_revision"))
            .transpose()?;
        let execution_id = execution_id
            .map(|value| decode_receipt_uuid(&value, "execution_id"))
            .transpose()?
            .map(ExecutionId::from_uuid);
        let provider_snapshot_id = provider_snapshot_id
            .map(|value| decode_receipt_uuid(&value, "provider_snapshot_id"))
            .transpose()?;
        if (state == DagNodeCompletionReceiptState::Pending
            && (expected_node_revision != node_revision || completed_node_revision.is_some()))
            || (state == DagNodeCompletionReceiptState::Sealed
                && completed_node_revision != Some(node_revision))
        {
            return Err(corrupt_receipt_ref("node_generation"));
        }
        let receipt = DagNodeCompletionReceiptRefIdentity {
            request_id,
            state,
            expected_node_revision,
            completed_node_revision,
            execution_id,
            provider_snapshot_id,
        };
        if known_by_node
            .insert(
                node_id,
                DagNodeCompletionReceiptRef {
                    node_id,
                    node_revision,
                    receipt: Some(receipt),
                },
            )
            .is_some()
        {
            return Err(corrupt_receipt_ref("duplicate_current_node_generation"));
        }
    }

    let pending_selectors: Vec<(DagNodeId, TimestampMillis, DagNodeRevision)> = selectors
        .iter()
        .filter(|selector| {
            !known_by_node.contains_key(&selector.node_id)
                && selector.receipt_state == CURRENT_NODE_RECEIPT_STATE_PENDING
        })
        .map(|selector| {
            (
                selector.node_id,
                selector.node_created_at,
                selector.node_revision,
            )
        })
        .collect();
    let mut candidates_by_node = if pending_selectors.is_empty() {
        HashMap::new()
    } else {
        crate::workspace_dag_node_candidates::get_latest_for_nodes(
            connection,
            scope.workspace_id,
            scope.workspace_revision,
            scope.activity_id,
            scope.goal_id,
            scope.expected_goal_created_at,
            scope.expected_goal_revision,
            scope.expected_dag_revision,
            &pending_selectors,
        )
        .map_err(crate::DagStoreError::from)?
    };
    let candidate_ids_needing_binding: Vec<Uuid> = candidates_by_node
        .values()
        .filter(|candidate| candidate.gate_execution_id().is_none())
        .map(crate::workspace_dag_node_candidates::DagNodeCandidateRecord::candidate_request_id)
        .collect();
    let bindings_by_candidate = if candidate_ids_needing_binding.is_empty() {
        HashMap::new()
    } else {
        crate::workspace_dag_node_candidates::get_latest_verification_bindings_for_candidates(
            connection,
            &candidate_ids_needing_binding,
        )
        .map_err(crate::DagStoreError::from)?
    };

    let mut output = Vec::with_capacity(selectors.len());
    for selector in selectors {
        if let Some(known) = known_by_node.remove(&selector.node_id) {
            output.push(known);
            continue;
        }
        let receipt = if selector.receipt_state == CURRENT_NODE_RECEIPT_STATE_PENDING {
            match candidates_by_node.remove(&selector.node_id) {
                Some(candidate) => {
                    let latest_execution_id = candidate.gate_execution_id().or_else(|| {
                        bindings_by_candidate
                            .get(&candidate.candidate_request_id())
                            .map(crate::workspace_dag_node_candidates::DagNodeCandidateVerificationBinding::execution_id)
                    });
                    Some(DagNodeCompletionReceiptRefIdentity {
                        request_id: candidate.candidate_request_id(),
                        state: DagNodeCompletionReceiptState::Pending,
                        expected_node_revision: selector.node_revision,
                        completed_node_revision: None,
                        execution_id: latest_execution_id,
                        provider_snapshot_id: candidate.provider_snapshot_id(),
                    })
                }
                None => None,
            }
        } else {
            None
        };
        output.push(DagNodeCompletionReceiptRef {
            node_id: selector.node_id,
            node_revision: selector.node_revision,
            receipt,
        });
    }
    Ok(output)
}

fn decode_receipt_uuid(bytes: &[u8], field: &'static str) -> Result<Uuid, WorkspaceStoreError> {
    Uuid::from_slice(bytes)
        .ok()
        .filter(|value| !value.is_nil())
        .ok_or_else(|| corrupt_receipt_ref(field))
}

fn decode_dag_node_revision(
    value: i64,
    field: &'static str,
) -> Result<DagNodeRevision, WorkspaceStoreError> {
    DagNodeRevision::new(value).map_err(|_| corrupt_receipt_ref(field))
}

fn corrupt_receipt_ref(field: &'static str) -> WorkspaceStoreError {
    WorkspaceStoreError::CorruptRecord {
        field: "dag_node_completion_receipt_ref",
        detail: format!("invalid persisted {field}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace_dag_node_receipts::{
        DagNodeCompletionHandoff, DagNodeCompletionReceiptWrite, begin_in_transaction,
        create_schema, seal_in_transaction,
    };
    use forge_domain::{
        DagAcceptanceCriterion, DagNodeDefinition, DagNodeObjective, DagNodeOrdinal, DagNodeTitle,
    };
    use rusqlite::Connection;
    use std::error::Error;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn current_refs_distinguish_absent_legacy_and_reused_goal_generations()
    -> Result<(), Box<dyn Error>> {
        let mut connection = Connection::open_in_memory()?;
        create_schema(&connection)?;
        crate::workspace_dag_node_candidates::create_schema(&connection)?;
        let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(0xA101));
        let workspace_revision = WorkspaceRevision::new(1)?;
        let activity_id = ActivityId::from_uuid(Uuid::from_u128(0xA102));
        let goal_id = GoalId::from_uuid(Uuid::from_u128(0xA103));
        let goal_revision = GoalRevision::new(1)?;
        let dag_revision = DagRevisionNumber::new(1)?;
        let old_goal_created_at = TimestampMillis::new(10)?;
        let current_goal_created_at = TimestampMillis::new(20)?;
        let completed_node_id = DagNodeId::from_uuid(Uuid::from_u128(0xA104));
        let active_node_id = DagNodeId::from_uuid(Uuid::from_u128(0xA105));
        let current_node_revision = DagNodeRevision::new(2)?;
        let previous_node_revision = DagNodeRevision::new(1)?;
        let completed_node = test_node(
            goal_id,
            dag_revision,
            completed_node_id,
            DagNodeOrdinal::new(0)?,
            DagNodeLifecycle::Completed,
            current_node_revision,
        )?;
        let active_node = test_node(
            goal_id,
            dag_revision,
            active_node_id,
            DagNodeOrdinal::new(1)?,
            DagNodeLifecycle::Active,
            current_node_revision,
        )?;
        let scope = CurrentDagNodeReceiptRefScope {
            workspace_id,
            workspace_revision,
            activity_id,
            goal_id,
            expected_goal_created_at: current_goal_created_at,
            expected_goal_revision: goal_revision,
            expected_dag_revision: dag_revision,
        };

        let reused_request_id = Uuid::from_u128(0xA106);
        record_receipt(
            &mut connection,
            workspace_id,
            workspace_revision,
            activity_id,
            goal_id,
            old_goal_created_at,
            goal_revision,
            dag_revision,
            completed_node_id,
            previous_node_revision,
            reused_request_id,
            Some(current_node_revision),
        )?;

        let absent = query_current_node_receipt_refs(
            &connection,
            scope,
            &[completed_node.clone(), active_node.clone()],
        )?;
        assert_eq!(absent.len(), 2);
        assert!(absent.iter().all(|node| node.receipt().is_none()));

        let current_sealed_request_id = Uuid::from_u128(0xA107);
        record_receipt(
            &mut connection,
            workspace_id,
            workspace_revision,
            activity_id,
            goal_id,
            current_goal_created_at,
            goal_revision,
            dag_revision,
            completed_node_id,
            previous_node_revision,
            current_sealed_request_id,
            Some(current_node_revision),
        )?;
        let current_pending_request_id = Uuid::from_u128(0xA108);
        record_receipt(
            &mut connection,
            workspace_id,
            workspace_revision,
            activity_id,
            goal_id,
            current_goal_created_at,
            goal_revision,
            dag_revision,
            active_node_id,
            current_node_revision,
            current_pending_request_id,
            None,
        )?;

        let current =
            query_current_node_receipt_refs(&connection, scope, &[completed_node, active_node])?;
        assert_eq!(current.len(), 2);
        let sealed = current[0]
            .receipt()
            .ok_or("current sealed receipt reference is absent")?;
        assert_eq!(sealed.request_id(), current_sealed_request_id);
        assert_eq!(sealed.state(), DagNodeCompletionReceiptState::Sealed);
        assert_eq!(sealed.expected_node_revision(), previous_node_revision);
        assert_eq!(
            sealed.completed_node_revision(),
            Some(current_node_revision)
        );
        let pending = current[1]
            .receipt()
            .ok_or("current pending receipt reference is absent")?;
        assert_eq!(pending.request_id(), current_pending_request_id);
        assert_eq!(pending.state(), DagNodeCompletionReceiptState::Pending);
        assert_eq!(pending.expected_node_revision(), current_node_revision);
        assert_eq!(pending.completed_node_revision(), None);
        assert_ne!(sealed.request_id(), reused_request_id);
        Ok(())
    }

    fn test_node(
        goal_id: GoalId,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
        ordinal: DagNodeOrdinal,
        lifecycle: DagNodeLifecycle,
        revision: DagNodeRevision,
    ) -> Result<RegisteredDagNode, Box<dyn Error>> {
        let definition = DagNodeDefinition::new(
            node_id,
            ordinal,
            DagNodeTitle::new("Receipt reference node".to_owned())?,
            DagNodeObjective::new("Read one current receipt reference".to_owned())?,
            vec![DagAcceptanceCriterion::new(
                "Current generation".to_owned(),
            )?],
        )?;
        Ok(RegisteredDagNode::from_parts(
            goal_id,
            dag_revision,
            definition,
            lifecycle,
            TimestampMillis::new(1)?,
            TimestampMillis::new(2)?,
            revision,
        )?)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_receipt(
        connection: &mut Connection,
        workspace_id: WorkspaceId,
        workspace_revision: WorkspaceRevision,
        activity_id: ActivityId,
        goal_id: GoalId,
        goal_created_at: TimestampMillis,
        goal_revision: GoalRevision,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
        expected_node_revision: DagNodeRevision,
        request_id: Uuid,
        completed_node_revision: Option<DagNodeRevision>,
    ) -> Result<(), Box<dyn Error>> {
        let observed_at = TimestampMillis::new(goal_created_at.get() + 1)?;
        let write = DagNodeCompletionReceiptWrite::new(
            request_id,
            [u8::try_from(request_id.as_u128() & 0xff)?; 32],
            goal_created_at,
            workspace_revision,
            None,
            None,
            "a".repeat(40),
            "b".repeat(64),
            0,
            observed_at,
        )?;
        let transaction = connection.transaction()?;
        let _pending = begin_in_transaction(
            &transaction,
            workspace_id,
            activity_id,
            goal_id,
            goal_created_at,
            goal_revision,
            dag_revision,
            node_id,
            expected_node_revision,
            &write,
        )?;
        if let Some(completed_node_revision) = completed_node_revision {
            let handoff = DagNodeCompletionHandoff::new(
                "a".repeat(40),
                "b".repeat(64),
                0,
                "c".repeat(40),
                "d".repeat(64),
                0,
                observed_at,
            )?;
            let _sealed = seal_in_transaction(
                &transaction,
                workspace_id,
                activity_id,
                goal_id,
                goal_created_at,
                goal_revision,
                dag_revision,
                node_id,
                expected_node_revision,
                completed_node_revision,
                &write,
                &handoff,
            )?;
        }
        transaction.commit()?;
        Ok(())
    }
}
