//! Durable `dag.settle` terminal effect fact (`fact_kind = 5`).
//!
//! Entries are persisted transactionally in the single `effect_fact_outbox_entries`
//! SQLite table with a checksummed typed payload BLOB (no `.fact` sidecar files).

use forge_domain::{
    ActivityId, AgentInstanceId, AgentSessionId, DagRevisionNumber, GoalId, GoalRevision,
    TimestampMillis, WorkspaceId,
};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use super::codec::{decode_payload, encode_payload};
use super::{
    DAG_SETTLED_KIND, DIGEST_BYTES, EffectFact, EffectFactOutboxError, decode_uuid,
    source_delegation,
};
use crate::swarm_settled::sql;

/// Parameters constructing one [`DagSettledEffectFact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagSettledEffectFactParts {
    pub settlement_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub activity_id: ActivityId,
    pub goal_id: GoalId,
    pub goal_revision: GoalRevision,
    pub dag_revision: DagRevisionNumber,
    pub settled_file_count: u64,
    pub settled_tree_digest: [u8; DIGEST_BYTES],
    pub coordinator_agent_id: AgentInstanceId,
    pub coordinator_session_id: Option<AgentSessionId>,
    pub settled_at: TimestampMillis,
}

/// Immutable terminal settlement fact emitted when `dag.settle` reaches `Applied`.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DagSettledEffectFact {
    settlement_id: Uuid,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    settled_file_count: u64,
    settled_tree_digest: [u8; DIGEST_BYTES],
    coordinator_agent_id: AgentInstanceId,
    coordinator_session_id: Option<AgentSessionId>,
    settled_at: TimestampMillis,
}

impl DagSettledEffectFact {
    /// Construct and validate a terminal `DagSettled` outbox fact.
    ///
    /// # Errors
    /// Rejects nil identifiers, all-zero tree digests, or file counts exceeding `i64::MAX`.
    pub fn from_parts(parts: DagSettledEffectFactParts) -> Result<Self, EffectFactOutboxError> {
        if parts.settlement_id.is_nil() {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.settlement_id",
            ));
        }
        if parts.workspace_id.into_uuid().is_nil() {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.workspace_id",
            ));
        }
        if parts.activity_id.into_uuid().is_nil() {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.activity_id",
            ));
        }
        if parts.goal_id.into_uuid().is_nil() {
            return Err(EffectFactOutboxError::CorruptRecord("effect_fact.goal_id"));
        }
        if parts.coordinator_agent_id.into_uuid().is_nil() {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.coordinator_agent_id",
            ));
        }
        if parts
            .coordinator_session_id
            .is_some_and(|id| id.into_uuid().is_nil())
        {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.coordinator_session_id",
            ));
        }
        if parts.settled_tree_digest == [0_u8; DIGEST_BYTES] {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.settled_tree_digest",
            ));
        }
        if i64::try_from(parts.settled_file_count).is_err() {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.settled_file_count",
            ));
        }
        Ok(Self {
            settlement_id: parts.settlement_id,
            workspace_id: parts.workspace_id,
            activity_id: parts.activity_id,
            goal_id: parts.goal_id,
            goal_revision: parts.goal_revision,
            dag_revision: parts.dag_revision,
            settled_file_count: parts.settled_file_count,
            settled_tree_digest: parts.settled_tree_digest,
            coordinator_agent_id: parts.coordinator_agent_id,
            coordinator_session_id: parts.coordinator_session_id,
            settled_at: parts.settled_at,
        })
    }

    #[must_use]
    pub const fn settlement_id(self) -> Uuid {
        self.settlement_id
    }

    #[must_use]
    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    #[must_use]
    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }

    #[must_use]
    pub const fn goal_id(self) -> GoalId {
        self.goal_id
    }

    #[must_use]
    pub const fn goal_revision(self) -> GoalRevision {
        self.goal_revision
    }

    #[must_use]
    pub const fn dag_revision(self) -> DagRevisionNumber {
        self.dag_revision
    }

    #[must_use]
    pub const fn settled_file_count(self) -> u64 {
        self.settled_file_count
    }

    #[must_use]
    pub const fn settled_tree_digest(self) -> [u8; DIGEST_BYTES] {
        self.settled_tree_digest
    }

    #[must_use]
    pub const fn coordinator_agent_id(self) -> AgentInstanceId {
        self.coordinator_agent_id
    }

    #[must_use]
    pub const fn coordinator_session_id(self) -> Option<AgentSessionId> {
        self.coordinator_session_id
    }

    #[must_use]
    pub const fn settled_at(self) -> TimestampMillis {
        self.settled_at
    }
}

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
