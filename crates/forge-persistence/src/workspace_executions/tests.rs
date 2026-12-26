use super::*;
use crate::schema_sql::normalize_sql;
use rusqlite::TransactionBehavior;

fn fixture() -> Result<(Connection, WorkspaceId, ActivityId), Box<dyn std::error::Error>> {
    let connection = Connection::open_in_memory()?;
    connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE workspace(workspace_id BLOB UNIQUE);
         CREATE TABLE activities(
            activity_id BLOB PRIMARY KEY,
            workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id),
            state INTEGER NOT NULL
         );",
    )?;
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(1));
    let activity_id = ActivityId::from_uuid(Uuid::from_u128(2));
    connection.execute(
        "INSERT INTO workspace(workspace_id) VALUES (?1)",
        params![workspace_id.into_uuid().as_bytes()],
    )?;
    connection.execute(
        "INSERT INTO activities(activity_id, workspace_id, state) VALUES (?1, ?2, 1)",
        params![
            activity_id.into_uuid().as_bytes(),
            workspace_id.into_uuid().as_bytes()
        ],
    )?;
    create_schema(&connection)?;
    crate::workspace_verification::create_schema(&connection)?;
    crate::workspace_goal_deletion::create_schema(&connection)?;
    crate::workspace_semantic_events::create_schema(&connection)?;
    Ok((connection, workspace_id, activity_id))
}

#[test]
fn schema_constants_match_created_sql_and_shape() -> Result<(), Box<dyn std::error::Error>> {
    let (connection, _, _) = fixture()?;
    for (kind, name, expected) in [
        ("table", "executions", EXPECTED_EXECUTIONS_TABLE_SQL),
        (
            "index",
            "executions_activity_created_idx",
            EXPECTED_EXECUTIONS_ACTIVITY_INDEX_SQL,
        ),
        (
            "index",
            "executions_state_updated_idx",
            EXPECTED_EXECUTIONS_STATE_INDEX_SQL,
        ),
        (
            "table",
            "execution_provenance",
            EXPECTED_EXECUTION_PROVENANCE_TABLE_SQL,
        ),
        (
            "table",
            "execution_output_events",
            EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL,
        ),
    ] {
        let actual: String = connection.query_row(
            "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
            params![kind, name],
            |row| row.get(0),
        )?;
        assert_eq!(normalize_sql(&actual), normalize_sql(expected), "{name}");
    }
    validate_schema(&connection)?;
    Ok(())
}

/// A stored running Execution, as an older Forge left it.
fn stored_execution(
    connection: &Connection,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
) -> rusqlite::Result<ExecutionId> {
    let id = ExecutionId::from_uuid(Uuid::from_u128(70));
    connection.execute(
        "INSERT INTO executions(
                execution_id, workspace_id, activity_id, state, mode, request_digest,
                timeout_ms, output_limit, workspace_read, workspace_write, network,
                created_at_ms, updated_at_ms, revision
             ) VALUES (?1, ?2, ?3, 1, 0, zeroblob(32), 1000, 16, 1, 0, 0, 1, 1, 1)",
        params![
            id.into_uuid().as_bytes(),
            workspace_id.into_uuid().as_bytes(),
            activity_id.into_uuid().as_bytes(),
        ],
    )?;
    Ok(id)
}

fn install_v30_output_schema(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute("DROP TABLE execution_output_events", [])?;
    connection.execute_batch(EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL_V30)
}

#[test]
fn v30_relaxed_gap_schema_is_rejected_by_current_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let (connection, _, _) = fixture()?;
    install_v30_output_schema(&connection)?;

    validate_schema_v30(&connection)?;
    assert!(matches!(
        validate_schema(&connection),
        Err(ExecutionStoreError::CorruptRecord(
            "execution_output_events"
        ))
    ));
    Ok(())
}

#[test]
fn v30_output_events_migrate_to_exact_current_schema() -> Result<(), Box<dyn std::error::Error>> {
    let (mut connection, workspace_id, activity_id) = fixture()?;
    let execution_id = stored_execution(&connection, workspace_id, activity_id)?;
    install_v30_output_schema(&connection)?;
    connection.execute(
        "INSERT INTO execution_output_events (
            execution_id, sequence, event_kind, stream, bytes,
            first_missing, last_missing, omitted_bytes, omitted_chunks, gap_cause
         ) VALUES (?1, 1, 0, 0, ?2, NULL, NULL, NULL, NULL, NULL),
                  (?1, 2, 1, NULL, NULL, 1, 1, 5, 1, 1)",
        params![execution_id.into_uuid().as_bytes(), b"chunk".as_slice()],
    )?;
    validate_schema_v30(&connection)?;

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    migrate_output_events_to_v31(&transaction)?;
    transaction.commit()?;

    validate_schema(&connection)?;
    let actual_sql: String = connection.query_row(
        "SELECT sql FROM sqlite_schema
         WHERE type = 'table' AND name = 'execution_output_events'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        normalize_sql(&actual_sql),
        normalize_sql(EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL)
    );
    let row_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM execution_output_events WHERE execution_id = ?1",
        params![execution_id.into_uuid().as_bytes()],
        |row| row.get(0),
    )?;
    assert_eq!(row_count, 2);
    let legacy_table: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_schema
             WHERE type = 'table' AND name = 'execution_output_events_v30'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    assert!(legacy_table.is_none());
    let foreign_key_target: String = connection.query_row(
        "PRAGMA foreign_key_list(execution_output_events)",
        [],
        |row| row.get(2),
    )?;
    assert_eq!(foreign_key_target, "executions");
    Ok(())
}

#[test]
fn malformed_v30_output_gap_rolls_back_the_table_rebuild() -> Result<(), Box<dyn std::error::Error>>
{
    let (mut connection, workspace_id, activity_id) = fixture()?;
    let execution_id = stored_execution(&connection, workspace_id, activity_id)?;
    install_v30_output_schema(&connection)?;
    connection.execute(
        "INSERT INTO execution_output_events (
            execution_id, sequence, event_kind, stream, bytes,
            first_missing, last_missing, omitted_bytes, omitted_chunks, gap_cause
         ) VALUES (?1, 1, 0, 0, ?2, NULL, NULL, NULL, NULL, NULL),
                  (?1, 3, 1, NULL, NULL, 1, 1, 5, 2, 1)",
        params![execution_id.into_uuid().as_bytes(), b"chunk".as_slice()],
    )?;

    let result = {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = migrate_output_events_to_v31(&transaction);
        if result.is_err() {
            transaction.rollback()?;
        }
        result
    };
    assert!(result.is_err());

    validate_schema_v30(&connection)?;
    let legacy_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM execution_output_events WHERE execution_id = ?1",
        params![execution_id.into_uuid().as_bytes()],
        |row| row.get(0),
    )?;
    assert_eq!(legacy_count, 2);
    let rebuilt_table: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_schema
             WHERE type = 'table' AND name = 'execution_output_events_v30'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    assert!(rebuilt_table.is_none());
    Ok(())
}
