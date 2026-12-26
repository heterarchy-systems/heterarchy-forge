//! Schema of the retired per-Workspace queue-capacity preference.
//!
//! Opening a Workspace database validates the exact object set, so the table
//! stays although nothing reads or writes it.

use crate::schema_sql::schema_sql_matches;

use rusqlite::Connection;
use thiserror::Error;

pub(crate) const WORKSPACE_QUEUE_SETTINGS_TABLE_SQL: &str = "CREATE TABLE workspace_queue_settings (workspace_id BLOB PRIMARY KEY NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), capacity_slots INTEGER NOT NULL CHECK(capacity_slots IN (32, 64, 128, 256)), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= created_at_ms), revision INTEGER NOT NULL CHECK(revision >= 1))";

const EXPECTED_COLUMNS: [(&str, &str, i64, i64); 5] = [
    ("workspace_id", "BLOB", 1, 1),
    ("capacity_slots", "INTEGER", 1, 0),
    ("created_at_ms", "INTEGER", 1, 0),
    ("updated_at_ms", "INTEGER", 1, 0),
    ("revision", "INTEGER", 1, 0),
];
const MAX_SCHEMA_SQL_BYTES: usize = 16 * 1024;
const MAX_SCHEMA_METADATA_ROWS: usize = 32;

pub(crate) const fn schema_objects() -> [(&'static str, &'static str); 1] {
    [("table", "workspace_queue_settings")]
}

pub(crate) fn create_schema(
    connection: &Connection,
) -> Result<(), WorkspaceQueueSettingsStoreError> {
    connection.execute_batch(WORKSPACE_QUEUE_SETTINGS_TABLE_SQL)?;
    Ok(())
}

pub(crate) fn validate_schema(
    connection: &Connection,
) -> Result<(), WorkspaceQueueSettingsStoreError> {
    let sql_length: Option<i64> = connection.query_row(
        "SELECT length(CAST(sql AS BLOB))
         FROM sqlite_schema WHERE type = 'table' AND name = 'workspace_queue_settings'",
        [],
        |row| row.get(0),
    )?;
    let Some(sql_length) = sql_length else {
        return Err(WorkspaceQueueSettingsStoreError::DamagedSchema(
            "workspace_queue_settings table is missing",
        ));
    };
    if sql_length < 0 {
        return Err(WorkspaceQueueSettingsStoreError::DamagedSchema(
            "workspace_queue_settings SQL length is negative",
        ));
    }
    let sql_length = usize::try_from(sql_length).unwrap_or(usize::MAX);
    if sql_length > MAX_SCHEMA_SQL_BYTES {
        return Err(WorkspaceQueueSettingsStoreError::SchemaSqlTooLarge {
            actual: sql_length,
            maximum: MAX_SCHEMA_SQL_BYTES,
        });
    }
    let actual: String = connection.query_row(
        "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'workspace_queue_settings'",
        [],
        |row| row.get(0),
    )?;
    if !schema_sql_matches(&actual, WORKSPACE_QUEUE_SETTINGS_TABLE_SQL) {
        return Err(WorkspaceQueueSettingsStoreError::DamagedSchema(
            "workspace_queue_settings table SQL definition does not match the expected policy",
        ));
    }

    let mut statement = connection.prepare("PRAGMA table_info(workspace_queue_settings)")?;
    let mut rows = statement.query([])?;
    let mut columns = Vec::new();
    while let Some(row) = rows.next()? {
        if columns.len() >= MAX_SCHEMA_METADATA_ROWS {
            return Err(WorkspaceQueueSettingsStoreError::SchemaMetadataTooLarge);
        }
        columns.push((
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(5)?,
        ));
    }
    let columns_match = columns.len() == EXPECTED_COLUMNS.len()
        && columns.iter().zip(EXPECTED_COLUMNS).all(
            |((name, data_type, not_null, primary_key), expected)| {
                name == expected.0
                    && data_type == expected.1
                    && *not_null == expected.2
                    && *primary_key == expected.3
            },
        );
    if !columns_match {
        return Err(WorkspaceQueueSettingsStoreError::DamagedSchema(
            "workspace_queue_settings table columns do not match the expected policy",
        ));
    }

    let mut statement = connection.prepare("PRAGMA foreign_key_list(workspace_queue_settings)")?;
    let mut rows = statement.query([])?;
    let mut foreign_keys = Vec::new();
    while let Some(row) = rows.next()? {
        if foreign_keys.len() >= MAX_SCHEMA_METADATA_ROWS {
            return Err(WorkspaceQueueSettingsStoreError::SchemaMetadataTooLarge);
        }
        foreign_keys.push((
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?,
        ));
    }
    let valid_foreign_keys = foreign_keys.len() == 1
        && foreign_keys.iter().any(|actual| {
            actual.0 == "workspace"
                && actual.1 == "workspace_id"
                && actual.2 == "workspace_id"
                && actual.3 == "NO ACTION"
                && actual.4 == "NO ACTION"
                && actual.5 == "NONE"
        });
    if !valid_foreign_keys {
        return Err(WorkspaceQueueSettingsStoreError::DamagedSchema(
            "workspace_queue_settings foreign-key shape is invalid",
        ));
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum WorkspaceQueueSettingsStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("workspace queue-settings schema object is damaged: {0}")]
    DamagedSchema(&'static str),
    #[error("workspace queue-settings schema metadata exceeded its bound")]
    SchemaMetadataTooLarge,
    #[error("workspace queue-settings schema SQL is {actual} bytes; maximum is {maximum}")]
    SchemaSqlTooLarge { actual: usize, maximum: usize },
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use forge_domain::{
        EstablishWorkspace, LocationId, TimestampMillis, WorkspaceId, WorkspaceRoot,
    };
    use forge_workspace::WorkspaceStateLayout;

    use rusqlite::Connection;
    use uuid::Uuid;

    use super::*;
    use crate::workspace_store::WorkspaceStore;

    fn unique_root(label: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("forge-workspace-queue-{label}-{unique}"));
        fs::create_dir_all(&root)?;
        Ok(root)
    }

    fn timestamp(value: i64) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
        Ok(TimestampMillis::new(value)?)
    }

    fn open_store(
        label: &str,
        seed: u128,
    ) -> Result<(PathBuf, WorkspaceStateLayout, WorkspaceStore), Box<dyn std::error::Error>> {
        let root = unique_root(label)?;
        let layout = WorkspaceStateLayout::initialize(&root)?;
        let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(seed));
        let location_id = LocationId::from_uuid(Uuid::from_u128(seed + 1));
        let command = EstablishWorkspace::new(
            workspace_id,
            location_id,
            WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
            layout.root_fingerprint()?,
            timestamp(1)?,
        );
        let store = WorkspaceStore::open(&layout, &command)?;
        Ok((root, layout, store))
    }

    fn drop_recovery_and_stop_fixture_tables(
        connection: &Connection,
    ) -> Result<(), Box<dyn std::error::Error>> {
        crate::evaluation_schema_fixture::remove_empty_evaluation_schema(connection)?;
        connection.execute_batch(
            "DROP TRIGGER IF EXISTS agent_binding_activations_block_rejection;
             DROP TRIGGER IF EXISTS agent_binding_rejections_block_activation;
             DROP TABLE IF EXISTS agent_binding_rejections;
             DROP TABLE IF EXISTS recovery_run_executions;
             DROP TABLE IF EXISTS recovery_run_activities;
             DROP TABLE IF EXISTS recovery_runs;
             DROP TABLE IF EXISTS execution_native_closures;",
        )?;
        Ok(())
    }

    #[test]
    fn v32_migration_adds_empty_workspace_settings() -> Result<(), Box<dyn std::error::Error>> {
        let (root, layout, store) = open_store("migration-v32", 0x1600)?;
        drop(store);
        let database = layout.database_path();
        let connection = Connection::open(&database)?;
        connection.pragma_update(None, "journal_mode", "DELETE")?;
        for (kind, name) in crate::workspace_effect_fact_outbox::schema_objects()
            .into_iter()
            .chain(crate::workspace_semantic_events::schema_objects())
            .chain(crate::workspace_admission_envelopes::schema_objects())
            .chain(crate::workspace_goal_mutations::schema_objects())
            .chain(crate::workspace_goal_creation_watermarks::schema_objects())
            .rev()
        {
            connection.execute_batch(&format!("DROP {kind} IF EXISTS {name}"))?;
        }
        for (kind, name) in crate::workspace_agent_departure_reconciliation::schema_objects()
            .into_iter()
            .rev()
        {
            connection.execute_batch(&format!("DROP {kind} IF EXISTS {name}"))?;
        }
        for (kind, name) in crate::workspace_agent_binding_activation::schema_objects()
            .into_iter()
            .rev()
        {
            connection.execute_batch(&format!("DROP {kind} IF EXISTS {name}"))?;
        }
        for (kind, name) in crate::workspace_agent_delegation::schema_objects()
            .into_iter()
            .rev()
        {
            connection.execute_batch(&format!("DROP {kind} IF EXISTS {name}"))?;
        }
        connection.execute_batch("DROP TABLE IF EXISTS agent_binding_reservations")?;
        for (kind, name) in crate::workspace_agent_migration::schema_objects()
            .into_iter()
            .rev()
        {
            connection.execute_batch(&format!("DROP {kind} IF EXISTS {name}"))?;
        }
        drop_recovery_and_stop_fixture_tables(&connection)?;
        connection.execute_batch(
            "DROP TABLE workspace_queue_settings;
            DROP TRIGGER agent_assignment_offer_seals_no_delete;
            DROP TRIGGER agent_assignment_offer_seals_no_update;
            DROP TABLE agent_assignment_offer_seals;
            DROP TABLE agent_assignment_sources;
            DROP TABLE agent_assignments;
            DROP TABLE goal_deletion_cleanup_journal;",
        )?;
        crate::workspace_approvals::rebuild_v55_auto_scopes_fixture(&connection)?;
        let legacy_fingerprint = layout.root_binding()?.legacy_fingerprint().into_bytes();
        connection.execute_batch("DROP TABLE IF EXISTS workspace_root_binding;")?;
        let updated = connection.execute(
            "UPDATE workspace SET root_fingerprint = ?1 WHERE singleton = 1",
            rusqlite::params![legacy_fingerprint.as_slice()],
        )?;
        assert_eq!(updated, 1);
        connection.pragma_update(None, "user_version", 32_i64)?;
        drop(connection);
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = database.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar = PathBuf::from(sidecar);
            if sidecar.exists() {
                fs::remove_file(sidecar)?;
            }
        }
        let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
        let migrated = WorkspaceStore::open_existing(&existing)?;
        assert_eq!(
            migrated.health()?.schema_version(),
            crate::workspace_store::CURRENT_SCHEMA_VERSION
        );
        drop(migrated);
        let rows: i64 = Connection::open(&database)?.query_row(
            "SELECT COUNT(*) FROM workspace_queue_settings",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(rows, 0);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn schema_validation_checks_foreign_key_and_columns() -> Result<(), Box<dyn std::error::Error>>
    {
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(
            "CREATE TABLE workspace (workspace_id BLOB PRIMARY KEY);
             CREATE TABLE workspace_queue_settings (
                 workspace_id BLOB PRIMARY KEY NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16),
                 capacity_slots INTEGER NOT NULL CHECK(capacity_slots IN (32, 64, 128, 256)),
                 created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
                 updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= created_at_ms),
                 revision INTEGER NOT NULL CHECK(revision >= 1)
             );",
        )?;
        validate_schema(&connection)?;
        connection.execute_batch(
            "DROP TABLE workspace_queue_settings;
             CREATE TABLE workspace_queue_settings (
                 workspace_id BLOB PRIMARY KEY NOT NULL,
                 capacity_slots INTEGER NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 revision INTEGER NOT NULL
             );",
        )?;
        assert!(matches!(
            validate_schema(&connection),
            Err(WorkspaceQueueSettingsStoreError::DamagedSchema(_))
        ));
        Ok(())
    }
}
