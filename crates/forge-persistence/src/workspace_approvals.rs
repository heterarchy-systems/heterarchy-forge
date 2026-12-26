use crate::schema_sql::normalize_sql;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use thiserror::Error;

pub(crate) mod agent_provenance;

pub(crate) const EXPECTED_WORKSPACE_POLICY_TABLE_SQL: &str = "CREATE TABLE workspace_policy (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), workspace_id BLOB NOT NULL UNIQUE REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), direct_structured_rule INTEGER NOT NULL CHECK(direct_structured_rule IN (0, 1, 2)), discovered_command_rule INTEGER NOT NULL CHECK(discovered_command_rule IN (0, 1, 2)), shell_escape_rule INTEGER NOT NULL CHECK(shell_escape_rule IN (0, 1, 2)), workspace_read_rule INTEGER NOT NULL CHECK(workspace_read_rule IN (0, 1, 2)), workspace_write_rule INTEGER NOT NULL CHECK(workspace_write_rule IN (0, 1, 2)), network_rule INTEGER NOT NULL CHECK(network_rule IN (0, 1, 2)), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0), revision INTEGER NOT NULL CHECK(revision >= 1))";
pub(crate) const EXPECTED_APPROVAL_REQUESTS_TABLE_SQL: &str = "CREATE TABLE approval_requests (approval_id BLOB PRIMARY KEY NOT NULL CHECK(length(approval_id) = 16), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), activity_id BLOB NOT NULL REFERENCES activities(activity_id) CHECK(length(activity_id) = 16), execution_id BLOB NOT NULL CHECK(length(execution_id) = 16), request_digest BLOB NOT NULL CHECK(length(request_digest) = 32), agent_binding_digest BLOB CHECK(agent_binding_digest IS NULL OR length(agent_binding_digest) = 32), action_class INTEGER NOT NULL CHECK(action_class IN (0, 1, 2, 3, 4)), workspace_read INTEGER NOT NULL CHECK(workspace_read IN (0, 1)), workspace_write INTEGER NOT NULL CHECK(workspace_write IN (0, 1)), network INTEGER NOT NULL CHECK(network IN (0, 1)), policy_revision INTEGER NOT NULL CHECK(policy_revision >= 1), state INTEGER NOT NULL CHECK(state IN (0, 1, 2, 3, 4, 5, 6, 7)), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms > created_at_ms), decided_at_ms INTEGER CHECK(decided_at_ms IS NULL OR decided_at_ms >= created_at_ms), revision INTEGER NOT NULL CHECK(revision >= 1), CHECK((action_class IN (1, 3, 4) AND agent_binding_digest IS NOT NULL) OR (action_class IN (0, 2) AND agent_binding_digest IS NULL)), CHECK((state = 0 AND decided_at_ms IS NULL) OR (state IN (1, 2, 3, 4, 5, 6, 7) AND decided_at_ms IS NOT NULL)))";
pub(crate) const EXPECTED_APPROVAL_PENDING_INDEX_SQL: &str = "CREATE INDEX approval_requests_pending_idx ON approval_requests(workspace_id, state, expires_at_ms, approval_id)";
pub(crate) const EXPECTED_APPROVAL_EXECUTION_INDEX_SQL: &str = "CREATE UNIQUE INDEX approval_requests_execution_idx ON approval_requests(workspace_id, activity_id, execution_id)";
pub(crate) const EXPECTED_AUTO_SCOPES_TABLE_SQL: &str = "CREATE TABLE auto_approval_scopes (scope_id BLOB PRIMARY KEY NOT NULL CHECK(length(scope_id) = 16), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), activity_id BLOB REFERENCES activities(activity_id) CHECK(activity_id IS NULL OR length(activity_id) = 16), action_class INTEGER NOT NULL CHECK(action_class IN (0, 1, 2, 3, 4)), workspace_read INTEGER NOT NULL CHECK(workspace_read IN (0, 1)), workspace_write INTEGER NOT NULL CHECK(workspace_write IN (0, 1)), network INTEGER NOT NULL CHECK(network IN (0, 1)), policy_revision INTEGER NOT NULL CHECK(policy_revision >= 1), expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms >= 0), max_uses INTEGER CHECK(max_uses IS NULL OR max_uses BETWEEN 1 AND 1000), used_count INTEGER NOT NULL CHECK(used_count BETWEEN 0 AND 4294967295 AND (max_uses IS NULL OR used_count <= max_uses)), state INTEGER NOT NULL CHECK(state IN (0, 1, 2)), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= created_at_ms), revision INTEGER NOT NULL CHECK(revision >= 1))";
/// Historical finite-count schema, retained only for checked upgrades.
pub(crate) const V55_AUTO_SCOPES_TABLE_SQL: &str = "CREATE TABLE auto_approval_scopes (scope_id BLOB PRIMARY KEY NOT NULL CHECK(length(scope_id) = 16), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), activity_id BLOB REFERENCES activities(activity_id) CHECK(activity_id IS NULL OR length(activity_id) = 16), action_class INTEGER NOT NULL CHECK(action_class IN (0, 1, 2, 3, 4)), workspace_read INTEGER NOT NULL CHECK(workspace_read IN (0, 1)), workspace_write INTEGER NOT NULL CHECK(workspace_write IN (0, 1)), network INTEGER NOT NULL CHECK(network IN (0, 1)), policy_revision INTEGER NOT NULL CHECK(policy_revision >= 1), expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms >= 0), max_uses INTEGER NOT NULL CHECK(max_uses BETWEEN 1 AND 1000), used_count INTEGER NOT NULL CHECK(used_count BETWEEN 0 AND max_uses), state INTEGER NOT NULL CHECK(state IN (0, 1, 2)), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= created_at_ms), revision INTEGER NOT NULL CHECK(revision >= 1))";
pub(crate) const EXPECTED_AUTO_SCOPES_ACTIVE_INDEX_SQL: &str = "CREATE INDEX auto_approval_scopes_active_idx ON auto_approval_scopes(workspace_id, state, expires_at_ms, scope_id)";
pub(crate) const EXPECTED_EXECUTION_GRANTS_TABLE_SQL: &str = "CREATE TABLE execution_grants (grant_id BLOB PRIMARY KEY NOT NULL CHECK(length(grant_id) = 16), approval_id BLOB NOT NULL UNIQUE REFERENCES approval_requests(approval_id) CHECK(length(approval_id) = 16), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), activity_id BLOB NOT NULL REFERENCES activities(activity_id) CHECK(length(activity_id) = 16), execution_id BLOB NOT NULL UNIQUE CHECK(length(execution_id) = 16), request_digest BLOB NOT NULL CHECK(length(request_digest) = 32), action_class INTEGER NOT NULL CHECK(action_class IN (0, 1, 2, 3, 4)), workspace_read INTEGER NOT NULL CHECK(workspace_read IN (0, 1)), workspace_write INTEGER NOT NULL CHECK(workspace_write IN (0, 1)), network INTEGER NOT NULL CHECK(network IN (0, 1)), effective_workspace_read INTEGER NOT NULL CHECK(effective_workspace_read IN (0, 1)), effective_workspace_write INTEGER NOT NULL CHECK(effective_workspace_write IN (0, 1)), effective_network INTEGER NOT NULL CHECK(effective_network IN (0, 1)), policy_revision INTEGER NOT NULL CHECK(policy_revision >= 1), source INTEGER NOT NULL CHECK(source IN (0, 1)), auto_scope_id BLOB REFERENCES auto_approval_scopes(scope_id) CHECK(auto_scope_id IS NULL OR length(auto_scope_id) = 16), state INTEGER NOT NULL CHECK(state IN (0, 1, 2, 3)), expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms >= 0), consumed_at_ms INTEGER CHECK(consumed_at_ms IS NULL OR consumed_at_ms >= 0), revision INTEGER NOT NULL CHECK(revision >= 1), CHECK((source = 0 AND auto_scope_id IS NULL) OR (source = 1 AND auto_scope_id IS NOT NULL)), CHECK((state = 1 AND consumed_at_ms IS NOT NULL) OR (state IN (0, 2, 3) AND consumed_at_ms IS NULL)), CHECK(workspace_read = effective_workspace_read AND workspace_write = effective_workspace_write AND network = effective_network))";
pub(crate) const EXPECTED_EXECUTION_GRANTS_STATE_INDEX_SQL: &str = "CREATE INDEX execution_grants_state_idx ON execution_grants(workspace_id, state, expires_at_ms, grant_id)";

pub(crate) fn create_schema(connection: &Connection) -> Result<(), ApprovalStoreError> {
    for sql in [
        EXPECTED_WORKSPACE_POLICY_TABLE_SQL,
        EXPECTED_APPROVAL_REQUESTS_TABLE_SQL,
        EXPECTED_APPROVAL_PENDING_INDEX_SQL,
        EXPECTED_APPROVAL_EXECUTION_INDEX_SQL,
        EXPECTED_AUTO_SCOPES_TABLE_SQL,
        EXPECTED_AUTO_SCOPES_ACTIVE_INDEX_SQL,
        EXPECTED_EXECUTION_GRANTS_TABLE_SQL,
        EXPECTED_EXECUTION_GRANTS_STATE_INDEX_SQL,
    ] {
        connection.execute_batch(sql)?;
    }
    Ok(())
}

/// Only the Workspace migration owner may call this within its checked v55
/// transaction with foreign keys disabled before BEGIN. No finite row, grant,
/// scope identity, revision, expiry or permission is broadened by the copy.
pub(crate) fn migrate_unlimited_scope_schema(
    transaction: &Transaction<'_>,
) -> Result<(), ApprovalStoreError> {
    validate_schema_v55(transaction)?;
    let create = EXPECTED_AUTO_SCOPES_TABLE_SQL.replacen(
        "CREATE TABLE auto_approval_scopes",
        "CREATE TABLE auto_approval_scopes_v56",
        1,
    );
    transaction.execute_batch(&create)?;
    transaction.execute(
        "INSERT INTO auto_approval_scopes_v56 (
            scope_id, workspace_id, activity_id, action_class,
            workspace_read, workspace_write, network, policy_revision,
            expires_at_ms, max_uses, used_count, state,
            created_at_ms, updated_at_ms, revision
         ) SELECT scope_id, workspace_id, activity_id, action_class,
            workspace_read, workspace_write, network, policy_revision,
            expires_at_ms, max_uses, used_count, state,
            created_at_ms, updated_at_ms, revision FROM auto_approval_scopes",
        [],
    )?;
    transaction.execute_batch(
        "DROP TABLE auto_approval_scopes;
         ALTER TABLE auto_approval_scopes_v56 RENAME TO auto_approval_scopes;",
    )?;
    transaction.execute_batch(EXPECTED_AUTO_SCOPES_ACTIVE_INDEX_SQL)?;
    validate_schema(transaction)
}

pub(crate) fn validate_schema_v55(connection: &Connection) -> Result<(), ApprovalStoreError> {
    validate_schema_with_expected(
        connection,
        EXPECTED_APPROVAL_REQUESTS_TABLE_SQL,
        V55_AUTO_SCOPES_TABLE_SQL,
        EXPECTED_EXECUTION_GRANTS_TABLE_SQL,
    )
}

pub(crate) fn schema_objects() -> [(&'static str, &'static str); 8] {
    [
        ("table", "workspace_policy"),
        ("table", "approval_requests"),
        ("index", "approval_requests_pending_idx"),
        ("index", "approval_requests_execution_idx"),
        ("table", "auto_approval_scopes"),
        ("index", "auto_approval_scopes_active_idx"),
        ("table", "execution_grants"),
        ("index", "execution_grants_state_idx"),
    ]
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), ApprovalStoreError> {
    validate_schema_with_expected(
        connection,
        EXPECTED_APPROVAL_REQUESTS_TABLE_SQL,
        EXPECTED_AUTO_SCOPES_TABLE_SQL,
        EXPECTED_EXECUTION_GRANTS_TABLE_SQL,
    )
}

fn validate_schema_with_expected(
    connection: &Connection,
    approval_requests_table: &str,
    auto_scopes_table: &str,
    execution_grants_table: &str,
) -> Result<(), ApprovalStoreError> {
    for (kind, name, expected) in [
        (
            "table",
            "workspace_policy",
            EXPECTED_WORKSPACE_POLICY_TABLE_SQL,
        ),
        ("table", "approval_requests", approval_requests_table),
        (
            "index",
            "approval_requests_pending_idx",
            EXPECTED_APPROVAL_PENDING_INDEX_SQL,
        ),
        (
            "index",
            "approval_requests_execution_idx",
            EXPECTED_APPROVAL_EXECUTION_INDEX_SQL,
        ),
        ("table", "auto_approval_scopes", auto_scopes_table),
        (
            "index",
            "auto_approval_scopes_active_idx",
            EXPECTED_AUTO_SCOPES_ACTIVE_INDEX_SQL,
        ),
        ("table", "execution_grants", execution_grants_table),
        (
            "index",
            "execution_grants_state_idx",
            EXPECTED_EXECUTION_GRANTS_STATE_INDEX_SQL,
        ),
    ] {
        validate_schema_sql(connection, kind, name, expected)?;
    }
    validate_index_columns(
        connection,
        "approval_requests_pending_idx",
        &["workspace_id", "state", "expires_at_ms", "approval_id"],
    )?;
    validate_index_columns(
        connection,
        "approval_requests_execution_idx",
        &["workspace_id", "activity_id", "execution_id"],
    )?;
    validate_index_columns(
        connection,
        "auto_approval_scopes_active_idx",
        &["workspace_id", "state", "expires_at_ms", "scope_id"],
    )?;
    validate_index_columns(
        connection,
        "execution_grants_state_idx",
        &["workspace_id", "state", "expires_at_ms", "grant_id"],
    )?;
    validate_foreign_keys(connection, "workspace_policy", 1)?;
    validate_foreign_keys(connection, "approval_requests", 2)?;
    validate_foreign_keys(connection, "auto_approval_scopes", 2)?;
    validate_foreign_keys(connection, "execution_grants", 4)
}

fn validate_schema_sql(
    connection: &Connection,
    object_type: &'static str,
    name: &'static str,
    expected: &str,
) -> Result<(), ApprovalStoreError> {
    let sql: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
            params![object_type, name],
            |row| row.get(0),
        )
        .optional()?;
    let sql = sql.ok_or(ApprovalStoreError::CorruptRecord(name))?;
    let actual = normalize_sql(&normalize_rebuilt_approval_identifiers(&sql, name));
    let expected = normalize_sql(expected);
    if actual == expected {
        Ok(())
    } else {
        Err(ApprovalStoreError::CorruptRecord(name))
    }
}

/// `SQLite`'s `ALTER TABLE ... RENAME TO` quotes the exact renamed table names
/// in the retained DDL, including their internal foreign-key references.
/// Accept only those three closed identifiers after the v29 table rebuild;
/// no expression, constraint, or caller-provided identifier is normalized.
fn normalize_rebuilt_approval_identifiers(value: &str, name: &'static str) -> String {
    if !matches!(
        name,
        "approval_requests" | "auto_approval_scopes" | "execution_grants"
    ) {
        return value.to_owned();
    }
    value
        .replace("\"approval_requests\"", "approval_requests")
        .replace("\"auto_approval_scopes\"", "auto_approval_scopes")
        .replace("\"execution_grants\"", "execution_grants")
}

fn validate_index_columns(
    connection: &Connection,
    index: &'static str,
    expected: &[&str],
) -> Result<(), ApprovalStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA index_info({index})"))?;
    let actual = statement
        .query_map([], |row| row.get::<_, String>(2))?
        .collect::<Result<Vec<_>, _>>()?;
    if actual
        .iter()
        .map(String::as_str)
        .eq(expected.iter().copied())
    {
        Ok(())
    } else {
        Err(ApprovalStoreError::CorruptRecord(index))
    }
}

fn validate_foreign_keys(
    connection: &Connection,
    table: &'static str,
    expected: usize,
) -> Result<(), ApprovalStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA foreign_key_list({table})"))?;
    if statement.query_map([], |_| Ok(()))?.count() == expected {
        Ok(())
    } else {
        Err(ApprovalStoreError::CorruptRecord(table))
    }
}

#[derive(Debug, Error)]
pub enum ApprovalStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("corrupt approval field {0}")]
    CorruptRecord(&'static str),
}

/// Test-only historical fixture construction. A v56 database cannot be made
/// into a valid v55 fixture by changing `user_version` alone: the unlimited-
/// scope rebuild must be undone at the table level.
#[cfg(test)]
pub(crate) fn rebuild_v55_auto_scopes_fixture(
    connection: &Connection,
) -> Result<(), rusqlite::Error> {
    let definition: String = connection.query_row(
        "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'auto_approval_scopes'",
        [],
        |row| row.get(0),
    )?;
    if definition.contains("max_uses INTEGER NOT NULL") {
        return Ok(());
    }
    let foreign_keys: bool =
        connection.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
    connection.pragma_update(None, "foreign_keys", false)?;
    let result = (|| -> Result<(), rusqlite::Error> {
        let transaction = connection.unchecked_transaction()?;
        let triggers = {
            let mut statement = transaction.prepare(
                "SELECT sql FROM sqlite_schema WHERE type = 'trigger'
                 AND tbl_name = 'auto_approval_scopes' ORDER BY name",
            )?;
            statement
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        let create = V55_AUTO_SCOPES_TABLE_SQL.replacen(
            "CREATE TABLE auto_approval_scopes",
            "CREATE TABLE auto_approval_scopes_v55_fixture",
            1,
        );
        transaction.execute_batch(&create)?;
        transaction.execute(
            "INSERT INTO auto_approval_scopes_v55_fixture
             SELECT * FROM auto_approval_scopes",
            [],
        )?;
        transaction.execute_batch(
            "DROP TABLE auto_approval_scopes;
             ALTER TABLE auto_approval_scopes_v55_fixture RENAME TO auto_approval_scopes;",
        )?;
        transaction.execute_batch(EXPECTED_AUTO_SCOPES_ACTIVE_INDEX_SQL)?;
        for sql in triggers {
            transaction.execute_batch(&sql)?;
        }
        transaction.commit()
    })();
    let restore = connection.pragma_update(None, "foreign_keys", foreign_keys);
    result.and(restore)
}
