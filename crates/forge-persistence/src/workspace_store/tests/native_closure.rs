//! Native closure schema migration must never invent historical process proof.

use super::*;

#[test]
fn native_closure_v58_migration_is_empty_and_read_only_does_not_upgrade()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, store, activity_id) = store_with_activity("native-closure-v58")?;
    let execution_id =
        insert_running_execution(&store.connection, store.workspace()?.id(), activity_id)?;
    let before = store
        .get_execution(execution_id)?
        .ok_or("execution missing")?;
    drop(store);
    let connection = Connection::open(layout.database_path())?;
    remove_recovery_runs_schema(&connection)?;
    connection.execute_batch("DROP TABLE execution_native_closures")?;
    downgrade_root_binding_to_legacy(&connection, &layout)?;
    connection.pragma_update(None, "user_version", 58)?;
    drop(connection);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let paths = [
        layout.database_path(),
        super::super::sidecar_path(&layout.database_path(), "-wal"),
        super::super::sidecar_path(&layout.database_path(), "-shm"),
    ];
    let read_bytes = || -> Result<Vec<Option<Vec<u8>>>, std::io::Error> {
        paths
            .iter()
            .map(|path| match fs::read(path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            })
            .collect()
    };
    let bytes_before = read_bytes()?;
    let inspected = WorkspaceStore::inspect_existing_read_only(&existing)?;
    assert_eq!(inspected.id(), before.workspace_id());
    assert_eq!(read_bytes()?, bytes_before);
    let connection = Connection::open(layout.database_path())?;
    assert_eq!(super::super::schema_version(&connection)?, 58);
    assert_eq!(
        connection.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'execution_native_closures'",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        0
    );
    drop(connection);
    let store = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(store.health()?.schema_version(), CURRENT_SCHEMA_VERSION);
    assert_eq!(store.get_execution(execution_id)?, Some(before));
    assert_eq!(
        store.connection.query_row(
            "SELECT COUNT(*) FROM execution_native_closures",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        0
    );
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}
