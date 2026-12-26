//! Recovery history migration must never invent a legacy classification.

use super::*;

#[test]
fn immutable_empty_recovery_history_reopens_and_corruption_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, _layout, mut store, _) = store_with_activity("recovery-history-corrupt")?;
    let binding = store.journal_binding()?;
    let request = crate::RecoveryRunRequest::new(
        (
            Uuid::now_v7(),
            binding.workspace_id(),
            RuntimeInstanceId::from_uuid(Uuid::now_v7()),
        ),
        [0x61; 32],
        binding.recovery_history_digest(),
        forge_domain::RecoveryLeaseDurationMillis::new(5_000)?,
        (timestamp(10)?, timestamp(10)?),
        ActivityListLimit::DEFAULT,
    )?;
    let operation = store.run_recovery_request(&binding, &request)?;
    let crate::RecoveryRunOperation::Recorded { receipt, .. } = operation else {
        return Err("new run was not recorded".into());
    };
    assert!(matches!(
        crate::workspace_recovery_runs::get_for_request(
            &store.connection,
            WorkspaceId::from_uuid(Uuid::now_v7()),
            request.request_id,
            request.request_digest,
            request.binding_digest
        ),
        Err(crate::RecoveryRunStoreError::Conflict)
    ));
    drop(store);
    let layout = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("state missing")?;
    let reopened = WorkspaceStore::open_existing(&layout)?;
    let binding = reopened.journal_binding()?;
    let readback = |store: &WorkspaceStore| {
        crate::workspace_recovery_runs::get_for_request(
            &store.connection,
            binding.workspace_id(),
            request.request_id,
            request.request_digest,
            binding.recovery_history_digest(),
        )
    };
    assert_eq!(readback(&reopened)?, Some(receipt));
    reopened.connection.execute(
        "UPDATE recovery_runs SET receipt_digest=zeroblob(32) WHERE request_id=?1",
        params![request.request_id.as_bytes()],
    )?;
    assert!(readback(&reopened).is_err());
    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn recovery_history_v60_migration_is_empty_and_readonly_preserves_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, store, _) = store_with_activity("recovery-history-v60")?;
    let original_lease = store.get_recovery_maintenance_lease()?;
    drop(store);
    let connection = Connection::open(layout.database_path())?;
    remove_recovery_runs_schema(&connection)?;
    downgrade_root_binding_to_legacy(&connection, &layout)?;
    connection.pragma_update(None, "user_version", 60)?;
    drop(connection);
    let paths = [
        layout.database_path(),
        super::super::sidecar_path(&layout.database_path(), "-wal"),
        super::super::sidecar_path(&layout.database_path(), "-shm"),
    ];
    let bytes = || -> Result<Vec<Option<Vec<u8>>>, std::io::Error> {
        paths
            .iter()
            .map(|path| match fs::read(path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            })
            .collect()
    };
    let before = bytes()?;
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("state missing")?;
    let inspected = WorkspaceStore::inspect_existing_read_only(&existing)?;
    assert_eq!(inspected.id(), original_lease.workspace_id());
    assert_eq!(bytes()?, before);
    let migrated = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(migrated.health()?.schema_version(), CURRENT_SCHEMA_VERSION);
    assert_eq!(migrated.get_recovery_maintenance_lease()?, original_lease);
    assert_eq!(
        migrated
            .connection
            .query_row("SELECT COUNT(*) FROM recovery_runs", [], |row| row
                .get::<_, i64>(0))?,
        0
    );
    drop(migrated);
    fs::remove_dir_all(root)?;
    Ok(())
}

/// The digest was computed by the binary that still recorded Executions. A
/// stored receipt reads back only while the digest stays the same.
#[test]
fn a_receipt_stored_by_an_older_binary_keeps_its_digest() -> Result<(), Box<dyn std::error::Error>>
{
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(2));
    let owner_id = RuntimeInstanceId::from_uuid(Uuid::from_u128(3));
    let request = crate::RecoveryRunRequest::new(
        (Uuid::from_u128(1), workspace_id, owner_id),
        [0x61; 32],
        [0x62; 32],
        forge_domain::RecoveryLeaseDurationMillis::new(30_000)?,
        (timestamp(10)?, timestamp(10)?),
        ActivityListLimit::DEFAULT,
    )?;
    let lease = |owner, until, revision| -> Result<_, Box<dyn std::error::Error>> {
        Ok(forge_domain::RecoveryMaintenanceLease::from_parts(
            workspace_id,
            owner,
            until,
            forge_domain::RecoveryLeaseEpoch::new(1)?,
            timestamp(10)?,
            forge_domain::RecoveryLeaseRevision::new(revision)?,
        )?)
    };
    let receipt = crate::RecoveryRunReceipt::new(
        request,
        lease(Some(owner_id), Some(timestamp(30_010)?), 2)?,
        lease(None, None, 3)?,
        Vec::new(),
    )?;
    assert_eq!(
        receipt.receipt_digest(),
        &[
            204, 14, 152, 150, 33, 197, 79, 150, 130, 193, 210, 74, 214, 45, 100, 76, 181, 5, 243,
            84, 103, 201, 181, 59, 72, 220, 236, 130, 145, 92, 185, 95
        ]
    );
    Ok(())
}
