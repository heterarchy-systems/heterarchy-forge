//! Durable DAG run terminal settlement outbox producer (`fact_kind = 6`).
//!
//! Entries are persisted atomically in the single transactional
//! `effect_fact_outbox_entries` SQLite table with a checksummed typed payload
//! BLOB (eliminating legacy `.fact` sidecar files).

use forge_domain::WorkspaceId;
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::workspace_effect_fact_outbox::codec::{decode_payload, encode_payload};
use crate::workspace_effect_fact_outbox::{
    EffectFact, EffectFactOutboxError, decode_sequence, decode_uuid, source_delegation,
};

pub(crate) mod sql;

pub use forge_wire::{
    DAG_RUN_SETTLED_KIND, DagRunSettledEffectFact, DagRunSettledEffectFactParts,
    DagRunSettledOutboxEntry, MAX_DAG_RUN_SETTLED_QUERY_LIMIT,
};

fn dag_run_outbox_entry_from_row(
    sequence: i64,
    migration_id: Uuid,
    destination_id: Uuid,
    workspace_id: WorkspaceId,
    fact: DagRunSettledEffectFact,
) -> Result<DagRunSettledOutboxEntry, EffectFactOutboxError> {
    Ok(DagRunSettledOutboxEntry::from_persisted_parts(
        decode_sequence(sequence)?,
        migration_id,
        destination_id,
        workspace_id,
        fact,
    )?)
}

/// Atomically enqueue one `DAG_RUN_SETTLED_KIND = 6` outbox fact inside an active caller transaction.
///
/// Returns `Ok(None)` when the workspace has no sealed Agent-operations delegation.
/// Replaying the exact same `(settlement_id, dag_run_id)` payload is idempotent and returns
/// `Ok(Some(existing))`; mutated replays fail closed with [`EffectFactOutboxError::ReplayConflict`].
pub fn enqueue_dag_run_settled(
    connection: &Connection,
    fact: &DagRunSettledEffectFact,
) -> Result<Option<DagRunSettledOutboxEntry>, EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let Some(delegation) = source_delegation(connection, fact.workspace_id())? else {
        return Ok(None);
    };

    if let Some(existing) = lookup_dag_run_settled_by_entity(
        connection,
        fact,
        delegation.migration_id(),
        delegation.destination_id(),
        delegation.workspace_id(),
    )? {
        return Ok(Some(existing));
    }

    {
        let mut stmt = connection.prepare(sql::SELECT_SETTLED_ENTRIES.as_str())?;
        let mut rows = stmt.query(params![
            fact.workspace_id().into_uuid().as_bytes(),
            DAG_RUN_SETTLED_KIND
        ])?;
        while let Some(row) = rows.next()? {
            let raw_migration: Vec<u8> = row.get(1)?;
            let raw_destination: Vec<u8> = row.get(2)?;
            let raw_entity: Vec<u8> = row.get(3)?;
            let payload: Vec<u8> = row.get(4)?;
            let _migration_id = decode_uuid(&raw_migration, "effect_fact.migration_id")?;
            let _destination_id = decode_uuid(&raw_destination, "effect_fact.destination_id")?;
            let entity_id = decode_uuid(&raw_entity, "effect_fact.entity_id")?;
            let (EffectFact::DagRunSettled(existing), None) = decode_payload(
                &payload,
                DAG_RUN_SETTLED_KIND,
                fact.workspace_id(),
                entity_id,
            )?
            else {
                return Err(EffectFactOutboxError::CorruptRecord(
                    "effect_fact.fact_kind",
                ));
            };
            if existing.dag_run_id() == fact.dag_run_id() {
                return Err(EffectFactOutboxError::ReplayConflict);
            }
        }
    }

    let wrapped = EffectFact::DagRunSettled(Box::new(*fact));
    let payload = encode_payload(&wrapped, None)?;
    connection.execute(
        sql::INSERT_OUTBOX_ENTRY.as_str(),
        params![
            delegation.migration_id().as_bytes(),
            delegation.destination_id().as_bytes(),
            delegation.workspace_id().into_uuid().as_bytes(),
            DAG_RUN_SETTLED_KIND,
            fact.settlement_id().as_bytes(),
            payload.as_slice(),
        ],
    )?;
    let sequence = connection.last_insert_rowid();

    dag_run_outbox_entry_from_row(
        sequence,
        delegation.migration_id(),
        delegation.destination_id(),
        fact.workspace_id(),
        *fact,
    )
    .map(Some)
}

fn lookup_dag_run_settled_by_entity(
    connection: &Connection,
    fact: &DagRunSettledEffectFact,
    expected_migration_id: Uuid,
    expected_destination_id: Uuid,
    expected_workspace_id: WorkspaceId,
) -> Result<Option<DagRunSettledOutboxEntry>, EffectFactOutboxError> {
    let Some((seq, raw_migration, raw_destination, raw_workspace, payload)) = connection
        .query_row(
            sql::SELECT_SETTLED_BY_ENTITY.as_str(),
            params![DAG_RUN_SETTLED_KIND, fact.settlement_id().as_bytes()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    let migration_id = decode_uuid(&raw_migration, "effect_fact.migration_id")?;
    let destination_id = decode_uuid(&raw_destination, "effect_fact.destination_id")?;
    let workspace_id =
        WorkspaceId::from_uuid(decode_uuid(&raw_workspace, "effect_fact.workspace_id")?);
    let (EffectFact::DagRunSettled(existing), None) = decode_payload(
        &payload,
        DAG_RUN_SETTLED_KIND,
        workspace_id,
        fact.settlement_id(),
    )?
    else {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.fact_kind",
        ));
    };
    if workspace_id == expected_workspace_id
        && migration_id == expected_migration_id
        && destination_id == expected_destination_id
        && existing.as_ref() == fact
    {
        return dag_run_outbox_entry_from_row(
            seq,
            migration_id,
            destination_id,
            fact.workspace_id(),
            *existing,
        )
        .map(Some);
    }
    Err(EffectFactOutboxError::ReplayConflict)
}

/// Query one bounded page of `DAG_RUN_SETTLED_KIND = 6` outbox entries for `workspace_id`
/// strictly after `after` (with `limit` validated in `1..=MAX_DAG_RUN_SETTLED_QUERY_LIMIT`),
/// verifying every stored payload checksum.
pub fn query_dag_run_settled(
    connection: &Connection,
    workspace_id: WorkspaceId,
    after: u64,
    limit: u32,
) -> Result<Vec<DagRunSettledOutboxEntry>, EffectFactOutboxError> {
    if limit == 0 || limit > MAX_DAG_RUN_SETTLED_QUERY_LIMIT {
        return Err(EffectFactOutboxError::InvalidLimit { limit });
    }
    let after = i64::try_from(after).map_err(|_| EffectFactOutboxError::InvalidCursor)?;
    let mut stmt = connection.prepare(sql::SELECT_SETTLED_PAGE.as_str())?;
    let mut rows = stmt.query(params![
        workspace_id.into_uuid().as_bytes(),
        DAG_RUN_SETTLED_KIND,
        after,
        i64::from(limit),
    ])?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next()? {
        let sequence: i64 = row.get(0)?;
        let raw_migration: Vec<u8> = row.get(1)?;
        let raw_destination: Vec<u8> = row.get(2)?;
        let raw_entity: Vec<u8> = row.get(3)?;
        let payload: Vec<u8> = row.get(4)?;
        let migration_id = decode_uuid(&raw_migration, "effect_fact.migration_id")?;
        let destination_id = decode_uuid(&raw_destination, "effect_fact.destination_id")?;
        let entity_id = decode_uuid(&raw_entity, "effect_fact.entity_id")?;
        let (EffectFact::DagRunSettled(fact), None) =
            decode_payload(&payload, DAG_RUN_SETTLED_KIND, workspace_id, entity_id)?
        else {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.fact_kind",
            ));
        };
        entries.push(dag_run_outbox_entry_from_row(
            sequence,
            migration_id,
            destination_id,
            workspace_id,
            *fact,
        )?);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::path::PathBuf;

    use forge_domain::{
        ActivityId, AgentInstanceId, AgentSessionId, BootstrapActivity, DagRunId,
        EstablishWorkspace, LocationId, RuntimeInstanceId, TimestampMillis, WorkspaceId,
        WorkspaceRevision, WorkspaceRoot,
    };
    use forge_workspace::WorkspaceStateLayout;
    use uuid::Uuid;

    use super::*;
    use crate::{
        AgentOperationsFreezeRequest, DAG_SETTLED_KIND, EffectFact, EffectFactOutboxError,
        WorkspaceStore, WorkspaceStoreError,
    };

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    struct Fixture {
        root: PathBuf,
        layout: WorkspaceStateLayout,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn id(seed: u128) -> Uuid {
        Uuid::from_u128(seed)
    }

    fn ts(ms: i64) -> Result<TimestampMillis, Box<dyn Error>> {
        Ok(TimestampMillis::new(ms)?)
    }

    fn fixture(label: &str) -> TestResult<Fixture> {
        let root =
            std::env::temp_dir().join(format!("forge-dag-run-settled-{label}-{}", Uuid::now_v7()));
        fs::create_dir_all(&root)?;
        let layout = WorkspaceStateLayout::initialize(&root)?;
        let workspace_id = WorkspaceId::from_uuid(id(0xE100));
        let activity_id = ActivityId::from_uuid(id(0xE101));
        let command = EstablishWorkspace::new(
            workspace_id,
            LocationId::from_uuid(id(0xE102)),
            WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
            layout.root_fingerprint()?,
            ts(1)?,
        );
        let mut store = WorkspaceStore::open(&layout, &command)?;
        store.bootstrap_activity(&BootstrapActivity::new(
            activity_id,
            workspace_id,
            WorkspaceRevision::INITIAL,
            RuntimeInstanceId::from_uuid(id(0xE103)),
            ts(100)?,
            ts(2)?,
        ))?;
        drop(store);
        Ok(Fixture {
            root,
            layout,
            workspace_id,
            activity_id,
        })
    }

    fn reopen(fixture: &Fixture) -> TestResult<WorkspaceStore> {
        let existing = WorkspaceStateLayout::inspect_existing(fixture.layout.workspace_root())?
            .ok_or("workspace state layout missing")?;
        Ok(WorkspaceStore::open_existing(&existing)?)
    }

    #[test]
    fn dag_run_settled_kind_six_is_transactional_single_table_with_no_sidecars() -> TestResult {
        assert_eq!(DAG_SETTLED_KIND, 5);
        assert_eq!(DAG_RUN_SETTLED_KIND, 6);

        let fixture = fixture("roundtrip")?;
        let mut store = reopen(&fixture)?;
        let fact = DagRunSettledEffectFact::from_parts(DagRunSettledEffectFactParts {
            settlement_id: id(0xE200),
            workspace_id: fixture.workspace_id,
            activity_id: Some(fixture.activity_id),
            dag_run_id: DagRunId::from_uuid(id(0xE201)),
            settled_file_count: 4,
            settled_tree_digest: [0x11; 32],
            converged_diff_digest: [0x22; 32],
            coordinator_agent_id: AgentInstanceId::from_uuid(id(0xE202)),
            coordinator_session_id: Some(AgentSessionId::from_uuid(id(0xE203))),
            settled_at: ts(30)?,
        })?;

        // Non-delegated workspace is a clean no-op.
        assert!(store.append_dag_run_settled_effect_fact(&fact)?.is_none());
        assert!(store.dag_run_settled_effect_facts(0, 16)?.is_empty());

        let freeze = store.freeze_agent_operations(&AgentOperationsFreezeRequest::new(
            id(0xE210),
            id(0xE211),
            ts(4)?,
        )?)?;
        let delegation = store.delegate_agent_operations(&freeze, [0x71; 32], ts(20)?)?;

        let first = store
            .append_dag_run_settled_effect_fact(&fact)?
            .ok_or("expected enqueued DAG run settled outbox entry")?;
        let replay = store
            .append_dag_run_settled_effect_fact(&fact)?
            .ok_or("expected idempotent replay entry")?;
        assert_eq!(first, replay);
        assert_eq!(first.migration_id(), delegation.migration_id());
        assert_eq!(first.destination_id(), delegation.destination_id());
        assert_eq!(first.fact(), &fact);

        // Zero legacy `.fact` sidecar directories created on disk!
        assert!(
            !fixture
                .layout
                .state_root()
                .join("dag-run-settled-outbox")
                .exists()
        );
        assert!(
            !fixture
                .layout
                .state_root()
                .join("dag-settled-outbox")
                .exists()
        );

        // Readback page returns exact fact on both specialized and unified streams.
        let entries = store.dag_run_settled_effect_facts(0, 16)?;
        assert_eq!(entries, vec![first]);
        let unified = store.effect_fact_outbox(0, 16)?;
        assert_eq!(unified.len(), 1);
        assert_eq!(unified[0].sequence(), first.sequence());
        assert_eq!(
            unified[0].fact(),
            &EffectFact::DagRunSettled(Box::new(fact))
        );

        // Mutated replay fails closed with ReplayConflict.
        let conflicting = DagRunSettledEffectFact::from_parts(DagRunSettledEffectFactParts {
            settlement_id: id(0xE200),
            workspace_id: fixture.workspace_id,
            activity_id: Some(fixture.activity_id),
            dag_run_id: DagRunId::from_uuid(id(0xE201)),
            settled_file_count: 9,
            settled_tree_digest: [0x55; 32],
            converged_diff_digest: [0x66; 32],
            coordinator_agent_id: AgentInstanceId::from_uuid(id(0xE202)),
            coordinator_session_id: Some(AgentSessionId::from_uuid(id(0xE203))),
            settled_at: ts(30)?,
        })?;
        assert!(matches!(
            store.append_dag_run_settled_effect_fact(&conflicting),
            Err(WorkspaceStoreError::EffectFactOutbox(
                EffectFactOutboxError::ReplayConflict
            ))
        ));
        Ok(())
    }

    #[test]
    fn query_dag_run_settled_rejects_invalid_limits() -> TestResult {
        let fixture = fixture("limits")?;
        let store = reopen(&fixture)?;
        assert!(matches!(
            store.dag_run_settled_effect_facts(0, 0),
            Err(WorkspaceStoreError::EffectFactOutbox(
                EffectFactOutboxError::InvalidLimit { limit: 0 }
            ))
        ));
        assert!(matches!(
            store.dag_run_settled_effect_facts(0, MAX_DAG_RUN_SETTLED_QUERY_LIMIT + 1),
            Err(WorkspaceStoreError::EffectFactOutbox(
                EffectFactOutboxError::InvalidLimit { limit }
            )) if limit == MAX_DAG_RUN_SETTLED_QUERY_LIMIT + 1
        ));
        Ok(())
    }
}
