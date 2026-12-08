//! Durable `dag.settle` terminal effect fact (`fact_kind = 5`).
//!
//! Entries are persisted transactionally in the single `effect_fact_outbox_entries`
//! SQLite table with a checksummed typed payload BLOB (no `.fact` sidecar files).

use forge_domain::WorkspaceId;
use rusqlite::{Connection, OptionalExtension, params};

use super::codec::{decode_payload, encode_payload};
use super::{DAG_SETTLED_KIND, EffectFact, EffectFactOutboxError, decode_uuid, source_delegation};
use crate::dag_run_settled::sql;

pub use forge_wire::{DagSettledEffectFact, DagSettledEffectFactParts};

pub(crate) fn append_dag_settled(
    connection: &Connection,
    fact: &DagSettledEffectFact,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let Some(delegation) = source_delegation(connection, fact.workspace_id())? else {
        return Ok(());
    };

    if let Some((_seq, raw_migration, raw_destination, raw_workspace, payload)) = connection
        .query_row(
            sql::SELECT_SETTLED_BY_ENTITY.as_str(),
            params![DAG_SETTLED_KIND, fact.settlement_id().as_bytes()],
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
    {
        let migration_id = decode_uuid(&raw_migration, "effect_fact.migration_id")?;
        let destination_id = decode_uuid(&raw_destination, "effect_fact.destination_id")?;
        let workspace_id =
            WorkspaceId::from_uuid(decode_uuid(&raw_workspace, "effect_fact.workspace_id")?);
        let (EffectFact::DagSettled(existing), None) = decode_payload(
            &payload,
            DAG_SETTLED_KIND,
            workspace_id,
            fact.settlement_id(),
        )?
        else {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.fact_kind",
            ));
        };
        return if workspace_id == delegation.workspace_id()
            && migration_id == delegation.migration_id()
            && destination_id == delegation.destination_id()
            && existing.as_ref() == fact
        {
            Ok(())
        } else {
            Err(EffectFactOutboxError::ReplayConflict)
        };
    }

    {
        let mut stmt = connection.prepare(sql::SELECT_SETTLED_ENTRIES.as_str())?;
        let mut rows = stmt.query(params![
            fact.workspace_id().into_uuid().as_bytes(),
            DAG_SETTLED_KIND
        ])?;
        while let Some(row) = rows.next()? {
            let raw_migration: Vec<u8> = row.get(1)?;
            let raw_destination: Vec<u8> = row.get(2)?;
            let raw_entity: Vec<u8> = row.get(3)?;
            let payload: Vec<u8> = row.get(4)?;
            let _migration_id = decode_uuid(&raw_migration, "effect_fact.migration_id")?;
            let _destination_id = decode_uuid(&raw_destination, "effect_fact.destination_id")?;
            let entity_id = decode_uuid(&raw_entity, "effect_fact.entity_id")?;
            let (EffectFact::DagSettled(existing), None) =
                decode_payload(&payload, DAG_SETTLED_KIND, fact.workspace_id(), entity_id)?
            else {
                return Err(EffectFactOutboxError::CorruptRecord(
                    "effect_fact.fact_kind",
                ));
            };
            if existing.goal_id() == fact.goal_id()
                && existing.dag_revision() == fact.dag_revision()
            {
                return Err(EffectFactOutboxError::ReplayConflict);
            }
        }
    }

    let wrapped = EffectFact::DagSettled(Box::new(*fact));
    let payload = encode_payload(&wrapped, None)?;
    connection.execute(
        sql::INSERT_OUTBOX_ENTRY.as_str(),
        params![
            delegation.migration_id().as_bytes(),
            delegation.destination_id().as_bytes(),
            delegation.workspace_id().into_uuid().as_bytes(),
            DAG_SETTLED_KIND,
            fact.settlement_id().as_bytes(),
            payload.as_slice(),
        ],
    )?;
    Ok(())
}
