//! Durable `StandaloneSwarm` terminal settlement outbox producer (`fact_kind = 6`).
//!
//! Entries are persisted atomically in the single transactional
//! `effect_fact_outbox_entries` SQLite table with a checksummed typed payload
//! BLOB (eliminating legacy `.fact` sidecar files).

use forge_domain::{
    ActivityId, AgentInstanceId, AgentSessionId, SwarmRunId, TimestampMillis, WorkspaceId,
};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::workspace_effect_fact_outbox::codec::{decode_payload, encode_payload};
use crate::workspace_effect_fact_outbox::{
    DIGEST_BYTES, EffectFact, EffectFactOutboxError, MAX_PAGE_SIZE, decode_sequence, decode_uuid,
    source_delegation,
};

pub(crate) mod sql;

/// Effect-fact kind tag for `StandaloneSwarm` terminal settlements inside `effect_fact_outbox_entries`.
pub const SWARM_SETTLED_KIND: i64 = 6;

/// Maximum page size accepted by [`query_swarm_settled`], matching the unified effect-fact outbox bound.
pub const MAX_SWARM_SETTLED_QUERY_LIMIT: u32 = MAX_PAGE_SIZE;

/// Parameters constructing one [`SwarmSettledEffectFact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwarmSettledEffectFactParts {
    pub settlement_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub activity_id: Option<ActivityId>,
    pub swarm_run_id: SwarmRunId,
    pub settled_file_count: u64,
    pub settled_tree_digest: [u8; DIGEST_BYTES],
    pub converged_diff_digest: [u8; DIGEST_BYTES],
    pub coordinator_agent_id: AgentInstanceId,
    pub coordinator_session_id: Option<AgentSessionId>,
    pub settled_at: TimestampMillis,
}

/// Immutable terminal settlement fact emitted when a `StandaloneSwarm` run settles to `<workspace_root>`.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SwarmSettledEffectFact {
    settlement_id: Uuid,
    workspace_id: WorkspaceId,
    activity_id: Option<ActivityId>,
    swarm_run_id: SwarmRunId,
    settled_file_count: u64,
    settled_tree_digest: [u8; DIGEST_BYTES],
    converged_diff_digest: [u8; DIGEST_BYTES],
    coordinator_agent_id: AgentInstanceId,
    coordinator_session_id: Option<AgentSessionId>,
    settled_at: TimestampMillis,
}

impl SwarmSettledEffectFact {
    /// Construct and validate a terminal `SwarmSettled` outbox fact.
    ///
    /// # Errors
    /// Rejects nil identifiers, all-zero digests, or file counts exceeding `i64::MAX`.
    pub fn from_parts(parts: SwarmSettledEffectFactParts) -> Result<Self, EffectFactOutboxError> {
        if parts.settlement_id.is_nil() {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.swarm_settlement_id",
            ));
        }
        if parts.workspace_id.into_uuid().is_nil() {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.workspace_id",
            ));
        }
        if parts.activity_id.is_some_and(|id| id.into_uuid().is_nil()) {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.activity_id",
            ));
        }
        if parts.swarm_run_id.into_uuid().is_nil() {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.swarm_run_id",
            ));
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
        if parts.converged_diff_digest == [0_u8; DIGEST_BYTES] {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.converged_diff_digest",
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
            swarm_run_id: parts.swarm_run_id,
            settled_file_count: parts.settled_file_count,
            settled_tree_digest: parts.settled_tree_digest,
            converged_diff_digest: parts.converged_diff_digest,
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
    pub const fn activity_id(self) -> Option<ActivityId> {
        self.activity_id
    }

    #[must_use]
    pub const fn swarm_run_id(self) -> SwarmRunId {
        self.swarm_run_id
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
    pub const fn converged_diff_digest(self) -> [u8; DIGEST_BYTES] {
        self.converged_diff_digest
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

/// Sequenced outbox record returned when enqueuing or querying `SWARM_SETTLED_KIND = 6` entries.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwarmSettledOutboxEntry {
    sequence: u64,
    migration_id: Uuid,
    destination_id: Uuid,
    workspace_id: WorkspaceId,
    fact: SwarmSettledEffectFact,
}

impl SwarmSettledOutboxEntry {
    fn from_row(
        sequence: i64,
        migration_id: Uuid,
        destination_id: Uuid,
        workspace_id: WorkspaceId,
        fact: SwarmSettledEffectFact,
    ) -> Result<Self, EffectFactOutboxError> {
        Ok(Self {
            sequence: decode_sequence(sequence)?,
            migration_id,
            destination_id,
            workspace_id,
            fact,
        })
    }

    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    pub const fn migration_id(self) -> Uuid {
        self.migration_id
    }

    pub const fn destination_id(self) -> Uuid {
        self.destination_id
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn fact(&self) -> &SwarmSettledEffectFact {
        &self.fact
    }
}

/// Atomically enqueue one `SWARM_SETTLED_KIND = 6` outbox fact inside an active caller transaction.
///
/// Returns `Ok(None)` when the workspace has no sealed Agent-operations delegation.
/// Replaying the exact same `(settlement_id, swarm_run_id)` payload is idempotent and returns
/// `Ok(Some(existing))`; mutated replays fail closed with [`EffectFactOutboxError::ReplayConflict`].
pub fn enqueue_swarm_settled(
    connection: &Connection,
    fact: &SwarmSettledEffectFact,
) -> Result<Option<SwarmSettledOutboxEntry>, EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let Some(delegation) = source_delegation(connection, fact.workspace_id())? else {
        return Ok(None);
    };

    if let Some(existing) = lookup_swarm_settled_by_entity(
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
            SWARM_SETTLED_KIND
        ])?;
        while let Some(row) = rows.next()? {
            let raw_migration: Vec<u8> = row.get(1)?;
            let raw_destination: Vec<u8> = row.get(2)?;
            let raw_entity: Vec<u8> = row.get(3)?;
            let payload: Vec<u8> = row.get(4)?;
            let _migration_id = decode_uuid(&raw_migration, "effect_fact.migration_id")?;
            let _destination_id = decode_uuid(&raw_destination, "effect_fact.destination_id")?;
            let entity_id = decode_uuid(&raw_entity, "effect_fact.entity_id")?;
            let (EffectFact::SwarmSettled(existing), None) =
                decode_payload(&payload, SWARM_SETTLED_KIND, fact.workspace_id(), entity_id)?
            else {
                return Err(EffectFactOutboxError::CorruptRecord(
                    "effect_fact.fact_kind",
                ));
            };
            if existing.swarm_run_id() == fact.swarm_run_id() {
                return Err(EffectFactOutboxError::ReplayConflict);
            }
        }
    }

    let wrapped = EffectFact::SwarmSettled(Box::new(*fact));
    let payload = encode_payload(&wrapped, None)?;
    connection.execute(
        sql::INSERT_OUTBOX_ENTRY.as_str(),
        params![
            delegation.migration_id().as_bytes(),
            delegation.destination_id().as_bytes(),
            delegation.workspace_id().into_uuid().as_bytes(),
            SWARM_SETTLED_KIND,
            fact.settlement_id().as_bytes(),
            payload.as_slice(),
        ],
    )?;
    let sequence = connection.last_insert_rowid();

    SwarmSettledOutboxEntry::from_row(
        sequence,
        delegation.migration_id(),
        delegation.destination_id(),
        fact.workspace_id(),
        *fact,
    )
    .map(Some)
}

fn lookup_swarm_settled_by_entity(
    connection: &Connection,
    fact: &SwarmSettledEffectFact,
    expected_migration_id: Uuid,
    expected_destination_id: Uuid,
    expected_workspace_id: WorkspaceId,
) -> Result<Option<SwarmSettledOutboxEntry>, EffectFactOutboxError> {
    let Some((seq, raw_migration, raw_destination, raw_workspace, payload)) = connection
        .query_row(
            sql::SELECT_SETTLED_BY_ENTITY.as_str(),
            params![SWARM_SETTLED_KIND, fact.settlement_id().as_bytes()],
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
    let (EffectFact::SwarmSettled(existing), None) = decode_payload(
        &payload,
        SWARM_SETTLED_KIND,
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
        return SwarmSettledOutboxEntry::from_row(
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

/// Query one bounded page of `SWARM_SETTLED_KIND = 6` outbox entries for `workspace_id`
/// strictly after `after` (with `limit` validated in `1..=MAX_SWARM_SETTLED_QUERY_LIMIT`),
/// verifying every stored payload checksum.
pub fn query_swarm_settled(
    connection: &Connection,
    workspace_id: WorkspaceId,
    after: u64,
    limit: u32,
) -> Result<Vec<SwarmSettledOutboxEntry>, EffectFactOutboxError> {
    if limit == 0 || limit > MAX_SWARM_SETTLED_QUERY_LIMIT {
        return Err(EffectFactOutboxError::InvalidLimit { limit });
    }
    let after = i64::try_from(after).map_err(|_| EffectFactOutboxError::InvalidCursor)?;
    let mut stmt = connection.prepare(sql::SELECT_SETTLED_PAGE.as_str())?;
    let mut rows = stmt.query(params![
        workspace_id.into_uuid().as_bytes(),
        SWARM_SETTLED_KIND,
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
        let (EffectFact::SwarmSettled(fact), None) =
            decode_payload(&payload, SWARM_SETTLED_KIND, workspace_id, entity_id)?
        else {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.fact_kind",
            ));
        };
        entries.push(SwarmSettledOutboxEntry::from_row(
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
        ActivityId, AgentInstanceId, AgentSessionId, BootstrapActivity, EstablishWorkspace,
        LocationId, RuntimeInstanceId, SwarmRunId, TimestampMillis, WorkspaceId, WorkspaceRevision,
        WorkspaceRoot,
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
            std::env::temp_dir().join(format!("forge-swarm-settled-{label}-{}", Uuid::now_v7()));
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
    fn swarm_settled_kind_six_is_transactional_single_table_with_no_sidecars() -> TestResult {
        assert_eq!(DAG_SETTLED_KIND, 5);
        assert_eq!(SWARM_SETTLED_KIND, 6);

        let fixture = fixture("roundtrip")?;
        let mut store = reopen(&fixture)?;
        let fact = SwarmSettledEffectFact::from_parts(SwarmSettledEffectFactParts {
            settlement_id: id(0xE200),
            workspace_id: fixture.workspace_id,
            activity_id: Some(fixture.activity_id),
            swarm_run_id: SwarmRunId::from_uuid(id(0xE201)),
            settled_file_count: 4,
            settled_tree_digest: [0x11; 32],
            converged_diff_digest: [0x22; 32],
            coordinator_agent_id: AgentInstanceId::from_uuid(id(0xE202)),
            coordinator_session_id: Some(AgentSessionId::from_uuid(id(0xE203))),
            settled_at: ts(30)?,
        })?;

        // Non-delegated workspace is a clean no-op.
        assert!(store.append_swarm_settled_effect_fact(&fact)?.is_none());
        assert!(store.swarm_settled_effect_facts(0, 16)?.is_empty());

        let freeze = store.freeze_agent_operations(&AgentOperationsFreezeRequest::new(
            id(0xE210),
            id(0xE211),
            ts(4)?,
        )?)?;
        let delegation = store.delegate_agent_operations(&freeze, [0x71; 32], ts(20)?)?;

        let first = store
            .append_swarm_settled_effect_fact(&fact)?
            .ok_or("expected enqueued swarm settled outbox entry")?;
        let replay = store
            .append_swarm_settled_effect_fact(&fact)?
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
                .join("swarm-settled-outbox")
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
        let entries = store.swarm_settled_effect_facts(0, 16)?;
        assert_eq!(entries, vec![first]);
        let unified = store.effect_fact_outbox(0, 16)?;
        assert_eq!(unified.len(), 1);
        assert_eq!(unified[0].sequence(), first.sequence());
        assert_eq!(unified[0].fact(), &EffectFact::SwarmSettled(Box::new(fact)));

        // Mutated replay fails closed with ReplayConflict.
        let conflicting = SwarmSettledEffectFact::from_parts(SwarmSettledEffectFactParts {
            settlement_id: id(0xE200),
            workspace_id: fixture.workspace_id,
            activity_id: Some(fixture.activity_id),
            swarm_run_id: SwarmRunId::from_uuid(id(0xE201)),
            settled_file_count: 9,
            settled_tree_digest: [0x55; 32],
            converged_diff_digest: [0x66; 32],
            coordinator_agent_id: AgentInstanceId::from_uuid(id(0xE202)),
            coordinator_session_id: Some(AgentSessionId::from_uuid(id(0xE203))),
            settled_at: ts(30)?,
        })?;
        assert!(matches!(
            store.append_swarm_settled_effect_fact(&conflicting),
            Err(WorkspaceStoreError::EffectFactOutbox(
                EffectFactOutboxError::ReplayConflict
            ))
        ));
        Ok(())
    }

    #[test]
    fn query_swarm_settled_rejects_invalid_limits() -> TestResult {
        let fixture = fixture("limits")?;
        let store = reopen(&fixture)?;
        assert!(matches!(
            store.swarm_settled_effect_facts(0, 0),
            Err(WorkspaceStoreError::EffectFactOutbox(
                EffectFactOutboxError::InvalidLimit { limit: 0 }
            ))
        ));
        assert!(matches!(
            store.swarm_settled_effect_facts(0, MAX_SWARM_SETTLED_QUERY_LIMIT + 1),
            Err(WorkspaceStoreError::EffectFactOutbox(
                EffectFactOutboxError::InvalidLimit { limit }
            )) if limit == MAX_SWARM_SETTLED_QUERY_LIMIT + 1
        ));
        Ok(())
    }
}
