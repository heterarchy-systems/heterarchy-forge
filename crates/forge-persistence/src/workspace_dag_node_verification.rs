//! Immutable persistence for opt-in DAG-node verification declarations.
//!
//! A declaration is keyed by its exact Goal lifetime and immutable DAG-node
//! generation. Its command ID is provenance only; execution still resolves the
//! ID through the current server-owned project-command catalog.

use std::collections::HashMap;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use forge_domain::{
    DagNodeId, DagNodeVerificationDeclaration, DagRevisionNumber, ExecutionCommandId,
    FileContentHash, GoalId, ProjectCommandCatalogFingerprint, RegisteredDagNode, TimestampMillis,
    WorkspaceRelativePath,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::workspace_dags::DagStoreError;

const MAX_STORED_PATH_ROWS: usize = forge_domain::MAX_DAG_NODE_VERIFICATION_PATHS * 2;

/// Persist one declaration beside the exact immutable DAG-node generation.
/// `None` is intentionally a no-op for legacy nodes.
pub(crate) fn insert_for_node(
    transaction: &Transaction<'_>,
    goal_created_at: TimestampMillis,
    node: &RegisteredDagNode,
) -> Result<(), DagStoreError> {
    let Some(declaration) = node.definition().verification() else {
        return Ok(());
    };
    if declaration.version() != DagNodeVerificationDeclaration::VERSION {
        return Err(DagStoreError::CorruptRecord(
            "dag.node_verification.version",
        ));
    }
    validate_goal_lifetime(transaction, node.goal_id(), goal_created_at)?;
    validate_node_generation(transaction, node)?;

    transaction.execute(
        "INSERT INTO goal_dag_node_verification_declarations (
            goal_id, goal_created_at_ms, dag_revision, node_id, node_created_at_ms,
            declaration_version, command_id, catalog_fingerprint
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            node.goal_id().into_uuid().as_bytes(),
            goal_created_at.get(),
            node.dag_revision().get(),
            node.id().into_uuid().as_bytes(),
            node.created_at().get(),
            i64::from(declaration.version()),
            declaration.command_id().as_str(),
            declaration.catalog_fingerprint().hash().as_bytes(),
        ],
    )?;
    insert_paths(
        transaction,
        goal_created_at,
        node,
        0,
        declaration.read_paths(),
    )?;
    insert_paths(
        transaction,
        goal_created_at,
        node,
        1,
        declaration.write_paths(),
    )?;
    Ok(())
}

/// Batch-load all declarations bound to exact Goal lifetimes and DAG-node
/// generations in one DAG revision.
pub(crate) fn load_for_revision(
    connection: &Connection,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    dag_revision: DagRevisionNumber,
    node_generations: &HashMap<DagNodeId, TimestampMillis>,
) -> Result<HashMap<DagNodeId, DagNodeVerificationDeclaration>, DagStoreError> {
    if node_generations.is_empty() {
        return Ok(HashMap::new());
    }
    let mut decl_stmt = connection.prepare(
        "SELECT node_id, node_created_at_ms, declaration_version, command_id, catalog_fingerprint
         FROM goal_dag_node_verification_declarations
         WHERE goal_id = ?1 AND goal_created_at_ms = ?2 AND dag_revision = ?3
         ORDER BY node_id",
    )?;
    let decl_rows = decl_stmt.query_map(
        params![
            goal_id.into_uuid().as_bytes(),
            goal_created_at.get(),
            dag_revision.get(),
        ],
        |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        },
    )?;
    let mut raw_declarations = HashMap::new();
    for row in decl_rows {
        let (raw_node_id, node_created_at_ms, version, command_id, fingerprint) = row?;
        let node_id = DagNodeId::from_uuid(super::decode_uuid("dag.node_id", &raw_node_id)?);
        let Some(expected_created_at) = node_generations.get(&node_id) else {
            continue;
        };
        if node_created_at_ms != expected_created_at.get() {
            continue;
        }
        raw_declarations.insert(
            node_id,
            parse_declaration_header(version, command_id, &fingerprint)?,
        );
    }
    if raw_declarations.is_empty() {
        return Ok(HashMap::new());
    }
    validate_goal_lifetime(connection, goal_id, goal_created_at)?;

    let mut path_stmt = connection.prepare(
        "SELECT node_id, node_created_at_ms, access_kind, ordinal, path
         FROM goal_dag_node_verification_paths
         WHERE goal_id = ?1 AND goal_created_at_ms = ?2 AND dag_revision = ?3
         ORDER BY node_id, access_kind, ordinal",
    )?;
    let path_rows = path_stmt.query_map(
        params![
            goal_id.into_uuid().as_bytes(),
            goal_created_at.get(),
            dag_revision.get(),
        ],
        |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        },
    )?;
    let mut paths_by_node: HashMap<DagNodeId, NodePathAccumulator> =
        HashMap::with_capacity(raw_declarations.len());
    for row in path_rows {
        let (raw_node_id, node_created_at_ms, access_kind, ordinal, raw_path) = row?;
        let node_id = DagNodeId::from_uuid(super::decode_uuid("dag.node_id", &raw_node_id)?);
        let Some(expected_created_at) = node_generations.get(&node_id) else {
            continue;
        };
        if node_created_at_ms != expected_created_at.get() {
            continue;
        }
        if !raw_declarations.contains_key(&node_id) {
            return Err(DagStoreError::CorruptRecord(
                "dag.node_verification.declaration",
            ));
        }
        paths_by_node
            .entry(node_id)
            .or_default()
            .push(access_kind, ordinal, raw_path)?;
    }

    let mut result = HashMap::with_capacity(raw_declarations.len());
    for (node_id, (command_id, fingerprint)) in raw_declarations {
        let acc = paths_by_node.remove(&node_id).unwrap_or_default();
        result.insert(node_id, acc.build(command_id, fingerprint)?);
    }
    Ok(result)
}

/// Read only the declaration bound to this exact Goal lifetime and node
/// generation. A different Goal creation, DAG revision, or node creation time
/// cannot inherit it.
#[cfg(test)]
pub(crate) fn get_for_node(
    connection: &Connection,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    node_created_at: TimestampMillis,
) -> Result<Option<DagNodeVerificationDeclaration>, DagStoreError> {
    let row: Option<(i64, String, Vec<u8>)> = connection
        .query_row(
            "SELECT declaration_version, command_id, catalog_fingerprint
             FROM goal_dag_node_verification_declarations
             WHERE goal_id = ?1 AND goal_created_at_ms = ?2 AND dag_revision = ?3
               AND node_id = ?4 AND node_created_at_ms = ?5",
            params![
                goal_id.into_uuid().as_bytes(),
                goal_created_at.get(),
                dag_revision.get(),
                node_id.into_uuid().as_bytes(),
                node_created_at.get(),
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((version, command_id, fingerprint)) = row else {
        return Ok(None);
    };
    validate_current_lifetime_and_generation(
        connection,
        goal_id,
        goal_created_at,
        dag_revision,
        node_id,
        node_created_at,
    )?;
    let (command_id, fingerprint) = parse_declaration_header(version, command_id, &fingerprint)?;
    let mut statement = connection.prepare(
        "SELECT access_kind, ordinal, path
         FROM goal_dag_node_verification_paths
         WHERE goal_id = ?1 AND goal_created_at_ms = ?2 AND dag_revision = ?3
           AND node_id = ?4 AND node_created_at_ms = ?5
         ORDER BY access_kind, ordinal",
    )?;
    let rows = statement.query_map(
        params![
            goal_id.into_uuid().as_bytes(),
            goal_created_at.get(),
            dag_revision.get(),
            node_id.into_uuid().as_bytes(),
            node_created_at.get(),
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        },
    )?;
    let mut acc = NodePathAccumulator::default();
    for row in rows {
        let (access_kind, ordinal, raw_path) = row?;
        acc.push(access_kind, ordinal, raw_path)?;
    }
    acc.build(command_id, fingerprint).map(Some)
}

fn parse_declaration_header(
    version: i64,
    command_id: String,
    fingerprint: &[u8],
) -> Result<(ExecutionCommandId, [u8; FileContentHash::BYTE_LEN]), DagStoreError> {
    let version = u8::try_from(version)
        .map_err(|_| DagStoreError::CorruptRecord("dag.node_verification.version"))?;
    if version != DagNodeVerificationDeclaration::VERSION {
        return Err(DagStoreError::CorruptRecord(
            "dag.node_verification.version",
        ));
    }
    let command_id = ExecutionCommandId::new(command_id)
        .map_err(|_| DagStoreError::CorruptRecord("dag.node_verification.command_id"))?;
    let fingerprint: [u8; FileContentHash::BYTE_LEN] = fingerprint
        .try_into()
        .map_err(|_| DagStoreError::CorruptRecord("dag.node_verification.fingerprint"))?;
    Ok((command_id, fingerprint))
}

#[derive(Default)]
struct NodePathAccumulator {
    read_paths: Vec<WorkspaceRelativePath>,
    write_paths: Vec<WorkspaceRelativePath>,
    expected_read_ordinal: i64,
    expected_write_ordinal: i64,
    row_count: usize,
}

impl NodePathAccumulator {
    fn push(
        &mut self,
        access_kind: i64,
        ordinal: i64,
        raw_path: Vec<u8>,
    ) -> Result<(), DagStoreError> {
        self.row_count += 1;
        if self.row_count > MAX_STORED_PATH_ROWS {
            return Err(DagStoreError::CorruptRecord(
                "dag.node_verification.path_count",
            ));
        }
        let (paths, expected_ordinal, err_field) = match access_kind {
            0 => (
                &mut self.read_paths,
                &mut self.expected_read_ordinal,
                "dag.node_verification.read_ordinal",
            ),
            1 => (
                &mut self.write_paths,
                &mut self.expected_write_ordinal,
                "dag.node_verification.write_ordinal",
            ),
            _ => {
                return Err(DagStoreError::CorruptRecord(
                    "dag.node_verification.access_kind",
                ));
            }
        };
        if ordinal != *expected_ordinal {
            return Err(DagStoreError::CorruptRecord(err_field));
        }
        *expected_ordinal += 1;
        let path =
            WorkspaceRelativePath::new(PathBuf::from(std::ffi::OsString::from_vec(raw_path)))
                .map_err(|_| DagStoreError::CorruptRecord("dag.node_verification.path"))?;
        paths.push(path);
        Ok(())
    }

    fn build(
        self,
        command_id: ExecutionCommandId,
        fingerprint: [u8; FileContentHash::BYTE_LEN],
    ) -> Result<DagNodeVerificationDeclaration, DagStoreError> {
        let declaration = DagNodeVerificationDeclaration::new(
            self.read_paths.clone(),
            self.write_paths.clone(),
            command_id,
            ProjectCommandCatalogFingerprint::from_hash(FileContentHash::from_bytes(fingerprint)),
        )
        .map_err(|_| DagStoreError::CorruptRecord("dag.node_verification.declaration"))?;
        if declaration.read_paths() != self.read_paths
            || declaration.write_paths() != self.write_paths
        {
            return Err(DagStoreError::CorruptRecord(
                "dag.node_verification.path_order",
            ));
        }
        Ok(declaration)
    }
}

fn insert_paths(
    transaction: &Transaction<'_>,
    goal_created_at: TimestampMillis,
    node: &RegisteredDagNode,
    access_kind: i64,
    paths: &[WorkspaceRelativePath],
) -> Result<(), DagStoreError> {
    for (ordinal, path) in paths.iter().enumerate() {
        let ordinal = i64::try_from(ordinal)
            .map_err(|_| DagStoreError::CorruptRecord("dag.node_verification.path_ordinal"))?;
        transaction.execute(
            "INSERT INTO goal_dag_node_verification_paths (
                goal_id, goal_created_at_ms, dag_revision, node_id, node_created_at_ms,
                access_kind, ordinal, path
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                node.goal_id().into_uuid().as_bytes(),
                goal_created_at.get(),
                node.dag_revision().get(),
                node.id().into_uuid().as_bytes(),
                node.created_at().get(),
                access_kind,
                ordinal,
                path.as_path().as_os_str().as_bytes(),
            ],
        )?;
    }
    Ok(())
}

fn validate_goal_lifetime(
    connection: &Connection,
    goal_id: GoalId,
    expected: TimestampMillis,
) -> Result<(), DagStoreError> {
    if current_goal_created_at(connection, goal_id)? != expected {
        return Err(DagStoreError::GoalConflict);
    }
    Ok(())
}

fn current_goal_created_at(
    connection: &Connection,
    goal_id: GoalId,
) -> Result<TimestampMillis, DagStoreError> {
    let raw: Option<i64> = connection
        .query_row(
            "SELECT created_at_ms FROM goals WHERE goal_id = ?1",
            params![goal_id.into_uuid().as_bytes()],
            |row| row.get(0),
        )
        .optional()?;
    TimestampMillis::new(raw.ok_or(DagStoreError::GoalMissing)?)
        .map_err(|_| DagStoreError::CorruptRecord("dag.node_verification.goal_created_at"))
}

fn validate_node_generation(
    connection: &Connection,
    node: &RegisteredDagNode,
) -> Result<(), DagStoreError> {
    let raw: Option<i64> = connection
        .query_row(
            "SELECT created_at_ms FROM goal_dag_nodes
             WHERE goal_id = ?1 AND dag_revision = ?2 AND node_id = ?3",
            params![
                node.goal_id().into_uuid().as_bytes(),
                node.dag_revision().get(),
                node.id().into_uuid().as_bytes(),
            ],
            |row| row.get(0),
        )
        .optional()?;
    if raw != Some(node.created_at().get()) {
        return Err(DagStoreError::NodeConflict);
    }
    Ok(())
}

#[cfg(test)]
fn validate_current_lifetime_and_generation(
    connection: &Connection,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    node_created_at: TimestampMillis,
) -> Result<(), DagStoreError> {
    validate_goal_lifetime(connection, goal_id, goal_created_at)?;
    let raw: Option<i64> = connection
        .query_row(
            "SELECT created_at_ms FROM goal_dag_nodes
             WHERE goal_id = ?1 AND dag_revision = ?2 AND node_id = ?3",
            params![
                goal_id.into_uuid().as_bytes(),
                dag_revision.get(),
                node_id.into_uuid().as_bytes(),
            ],
            |row| row.get(0),
        )
        .optional()?;
    if raw != Some(node_created_at.get()) {
        return Err(DagStoreError::CorruptRecord(
            "dag.node_verification.node_created_at",
        ));
    }
    Ok(())
}
