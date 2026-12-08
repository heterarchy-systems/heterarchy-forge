//! Pure Agent operations migration freeze and bounded export DTOs.

use forge_domain::{
    ActivityCoordinatorBinding, ActivityId, AgentEvent, AgentEventId, AgentInstanceId,
    AgentPresenceRevision, AgentSessionId, InboxReceiptRevision, RegisteredAgentInstance,
    TimestampMillis, WorkspaceId,
};
use thiserror::Error;
use uuid::Uuid;

/// Maximum number of records returned in one export page.
pub const AGENT_OPERATIONS_EXPORT_PAGE_ROWS: usize = 64;

/// Pure validation failure when constructing migration freeze DTOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AgentOperationsFreezeValidationError {
    #[error("Agent operations migration identity is nil")]
    InvalidMigrationId,
    #[error("Agent operations migration destination identity is nil")]
    InvalidDestinationId,
    #[error("Agent operations migration journal is corrupt: {0}")]
    CorruptRecord(&'static str),
    #[error("Agent operations migration state is invalid: {0}")]
    InvalidState(i64),
    #[error("Agent operations migration revision is invalid: {0}")]
    InvalidRevision(i64),
}

/// Pure validation failure when constructing presence or inbox observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AgentOperationsRowValidationError {
    #[error("persisted Agent record is corrupt: {0}")]
    CorruptRecord(&'static str),
    #[error("Agent presence identity conflicts with Workspace scope")]
    PresenceIdentityConflict,
}

/// Pure validation failure when constructing a bounded export page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AgentOperationsExportValidationError {
    #[error("export record belongs to Workspace {actual}, expected {expected}")]
    WorkspaceMismatch {
        expected: WorkspaceId,
        actual: WorkspaceId,
    },
    #[error("invalid Agent operations export page: {0}")]
    InvalidPage(&'static str),
}

/// Durable state of one Workspace migration prerequisite.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentOperationsFreezeState {
    Frozen,
    Released,
}

impl AgentOperationsFreezeState {
    #[doc(hidden)]
    pub const fn encode_tag(self) -> i64 {
        match self {
            Self::Frozen => 0,
            Self::Released => 1,
        }
    }

    #[doc(hidden)]
    pub fn decode_tag(value: i64) -> Result<Self, AgentOperationsFreezeValidationError> {
        match value {
            0 => Ok(Self::Frozen),
            1 => Ok(Self::Released),
            other => Err(AgentOperationsFreezeValidationError::InvalidState(other)),
        }
    }
}

/// Checked request to freeze one Workspace for one destination migration.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentOperationsFreezeRequest {
    migration_id: Uuid,
    destination_id: Uuid,
    observed_at: TimestampMillis,
}

impl AgentOperationsFreezeRequest {
    /// Build a checked freeze request. Nil identities are never valid durable
    /// migration authority.
    pub fn new(
        migration_id: Uuid,
        destination_id: Uuid,
        observed_at: TimestampMillis,
    ) -> Result<Self, AgentOperationsFreezeValidationError> {
        if migration_id.is_nil() {
            return Err(AgentOperationsFreezeValidationError::InvalidMigrationId);
        }
        if destination_id.is_nil() {
            return Err(AgentOperationsFreezeValidationError::InvalidDestinationId);
        }
        Ok(Self {
            migration_id,
            destination_id,
            observed_at,
        })
    }

    pub const fn migration_id(self) -> Uuid {
        self.migration_id
    }

    pub const fn destination_id(self) -> Uuid {
        self.destination_id
    }

    pub const fn observed_at(self) -> TimestampMillis {
        self.observed_at
    }
}

/// Durable readback for one freeze/release journal row.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOperationsFreeze {
    migration_id: Uuid,
    destination_id: Uuid,
    workspace_id: WorkspaceId,
    revision: u64,
    state: AgentOperationsFreezeState,
    created_at: TimestampMillis,
    updated_at: TimestampMillis,
}

impl AgentOperationsFreeze {
    /// Rehydrate one immutable freeze observation from a checked transport or
    /// persistence representation.
    pub fn from_parts(
        migration_id: Uuid,
        destination_id: Uuid,
        workspace_id: WorkspaceId,
        revision: i64,
        state: AgentOperationsFreezeState,
        created_at_ms: i64,
        updated_at_ms: i64,
    ) -> Result<Self, AgentOperationsFreezeValidationError> {
        let created_at = TimestampMillis::new(created_at_ms)
            .map_err(|_| AgentOperationsFreezeValidationError::CorruptRecord("created_at_ms"))?;
        let updated_at = TimestampMillis::new(updated_at_ms)
            .map_err(|_| AgentOperationsFreezeValidationError::CorruptRecord("updated_at_ms"))?;
        let revision = u64::try_from(revision)
            .map_err(|_| AgentOperationsFreezeValidationError::InvalidRevision(revision))?;
        Self::from_checked_parts(
            migration_id,
            destination_id,
            workspace_id,
            revision,
            state,
            created_at,
            updated_at,
        )
    }

    /// Rehydrate from values that have already crossed the domain validation
    /// boundary.
    pub fn from_checked_parts(
        migration_id: Uuid,
        destination_id: Uuid,
        workspace_id: WorkspaceId,
        revision: u64,
        state: AgentOperationsFreezeState,
        created_at: TimestampMillis,
        updated_at: TimestampMillis,
    ) -> Result<Self, AgentOperationsFreezeValidationError> {
        if migration_id.is_nil() {
            return Err(AgentOperationsFreezeValidationError::InvalidMigrationId);
        }
        if destination_id.is_nil() {
            return Err(AgentOperationsFreezeValidationError::InvalidDestinationId);
        }
        validate_freeze_projection(revision, state, created_at, updated_at)?;
        Ok(Self {
            migration_id,
            destination_id,
            workspace_id,
            revision,
            state,
            created_at,
            updated_at,
        })
    }

    pub const fn migration_id(&self) -> Uuid {
        self.migration_id
    }

    pub const fn destination_id(&self) -> Uuid {
        self.destination_id
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub const fn state(&self) -> AgentOperationsFreezeState {
        self.state
    }

    pub const fn created_at(&self) -> TimestampMillis {
        self.created_at
    }

    pub const fn updated_at(&self) -> TimestampMillis {
        self.updated_at
    }
}

fn validate_freeze_projection(
    revision: u64,
    state: AgentOperationsFreezeState,
    created_at: TimestampMillis,
    updated_at: TimestampMillis,
) -> Result<(), AgentOperationsFreezeValidationError> {
    let expected_revision = match state {
        AgentOperationsFreezeState::Frozen => 1,
        AgentOperationsFreezeState::Released => 2,
    };
    if revision != expected_revision {
        return Err(AgentOperationsFreezeValidationError::InvalidRevision(
            i64::try_from(revision).unwrap_or(i64::MAX),
        ));
    }
    if updated_at.get() < created_at.get() {
        return Err(AgentOperationsFreezeValidationError::CorruptRecord(
            "updated_at_ms",
        ));
    }
    Ok(())
}

/// Stable table/key cursor for one frozen source export.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentOperationsExportCursor {
    Participants(Option<AgentInstanceId>),
    Presence(Option<AgentInstanceId>),
    Events(Option<AgentEventId>),
    Inbox(Option<AgentOperationsInboxKey>),
    Coordinators(Option<ActivityId>),
}

impl Default for AgentOperationsExportCursor {
    fn default() -> Self {
        Self::Participants(None)
    }
}

/// Exact composite BLOB key for one durable inbox receipt.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AgentOperationsInboxKey {
    agent: AgentInstanceId,
    session: AgentSessionId,
    event: AgentEventId,
}

impl AgentOperationsInboxKey {
    pub const fn new(
        recipient_agent_id: AgentInstanceId,
        recipient_session_id: AgentSessionId,
        event_id: AgentEventId,
    ) -> Self {
        Self {
            agent: recipient_agent_id,
            session: recipient_session_id,
            event: event_id,
        }
    }

    pub const fn recipient_agent_id(self) -> AgentInstanceId {
        self.agent
    }

    pub const fn recipient_session_id(self) -> AgentSessionId {
        self.session
    }

    pub const fn event_id(self) -> AgentEventId {
        self.event
    }
}

/// Typed persisted presence row retained by the source export.
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresenceRow {
    agent_id: AgentInstanceId,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    session_id: AgentSessionId,
    last_seen: TimestampMillis,
    revision: AgentPresenceRevision,
}

/// Alias matching `forge-persistence` public naming.
pub type AgentOperationsPresenceRow = PresenceRow;

impl PresenceRow {
    /// Rehydrate one presence observation after checking its source scope and
    /// raw persisted numeric fields.
    pub fn from_parts(
        expected_workspace_id: WorkspaceId,
        agent_id: AgentInstanceId,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        session_id: AgentSessionId,
        last_seen_ms: i64,
        revision: i64,
    ) -> Result<Self, AgentOperationsRowValidationError> {
        let last_seen = TimestampMillis::new(last_seen_ms).map_err(|_| {
            AgentOperationsRowValidationError::CorruptRecord(
                "agent_presence.last_authenticated_at_ms",
            )
        })?;
        let revision = AgentPresenceRevision::new(revision).map_err(|_| {
            AgentOperationsRowValidationError::CorruptRecord("agent_presence.presence_revision")
        })?;
        Self::from_checked_parts(
            expected_workspace_id,
            agent_id,
            workspace_id,
            activity_id,
            session_id,
            last_seen,
            revision,
        )
    }

    /// Rehydrate from values that have already crossed the domain validation
    /// boundary.
    pub fn from_checked_parts(
        expected_workspace_id: WorkspaceId,
        agent_id: AgentInstanceId,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        session_id: AgentSessionId,
        last_seen: TimestampMillis,
        revision: AgentPresenceRevision,
    ) -> Result<Self, AgentOperationsRowValidationError> {
        if workspace_id != expected_workspace_id {
            return Err(AgentOperationsRowValidationError::PresenceIdentityConflict);
        }
        Ok(Self {
            agent_id,
            workspace_id,
            activity_id,
            session_id,
            last_seen,
            revision,
        })
    }

    #[doc(hidden)]
    pub const fn from_persisted_parts(
        agent_id: AgentInstanceId,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        session_id: AgentSessionId,
        last_seen: TimestampMillis,
        revision: AgentPresenceRevision,
    ) -> Self {
        Self {
            agent_id,
            workspace_id,
            activity_id,
            session_id,
            last_seen,
            revision,
        }
    }

    pub const fn agent_id(&self) -> AgentInstanceId {
        self.agent_id
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(&self) -> ActivityId {
        self.activity_id
    }

    pub const fn session_id(&self) -> AgentSessionId {
        self.session_id
    }

    pub const fn last_seen(&self) -> TimestampMillis {
        self.last_seen
    }

    pub const fn revision(&self) -> AgentPresenceRevision {
        self.revision
    }
}

/// Typed persisted inbox receipt retaining acknowledged and unacknowledged
/// history alike.
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboxReceipt {
    key: AgentOperationsInboxKey,
    revision: InboxReceiptRevision,
    acknowledged_at: Option<TimestampMillis>,
}

/// Alias matching `forge-persistence` public naming.
pub type AgentOperationsInboxReceipt = InboxReceipt;

impl InboxReceipt {
    /// Rehydrate one immutable inbox observation from raw persisted values.
    pub fn from_parts(
        key: AgentOperationsInboxKey,
        revision: i64,
        acknowledged_at_ms: Option<i64>,
    ) -> Result<Self, AgentOperationsRowValidationError> {
        let revision = InboxReceiptRevision::new(revision).map_err(|_| {
            AgentOperationsRowValidationError::CorruptRecord("agent_inbox.receipt_revision")
        })?;
        let acknowledged_at = acknowledged_at_ms
            .map(|value| {
                TimestampMillis::new(value).map_err(|_| {
                    AgentOperationsRowValidationError::CorruptRecord(
                        "agent_inbox.acknowledged_at_ms",
                    )
                })
            })
            .transpose()?;
        Ok(Self::from_checked_parts(key, revision, acknowledged_at))
    }

    /// Rehydrate from values that have already crossed the domain validation
    /// boundary.
    pub const fn from_checked_parts(
        key: AgentOperationsInboxKey,
        revision: InboxReceiptRevision,
        acknowledged_at: Option<TimestampMillis>,
    ) -> Self {
        Self {
            key,
            revision,
            acknowledged_at,
        }
    }

    pub const fn key(&self) -> AgentOperationsInboxKey {
        self.key
    }

    pub const fn revision(&self) -> InboxReceiptRevision {
        self.revision
    }

    pub const fn acknowledged_at(&self) -> Option<TimestampMillis> {
        self.acknowledged_at
    }
}

/// A borrowed record view. Homogeneous page vectors retain their original
/// allocation instead of padding every small row to the largest event size.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentOperationsExportRecord<'a> {
    Participant(&'a RegisteredAgentInstance),
    Presence(&'a PresenceRow),
    Event(&'a AgentEvent),
    Inbox(&'a InboxReceipt),
    Coordinator(&'a ActivityCoordinatorBinding),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ExportRecords {
    Participants(Vec<RegisteredAgentInstance>),
    Presence(Vec<PresenceRow>),
    Events(Vec<AgentEvent>),
    Inbox(Vec<InboxReceipt>),
    Coordinators(Vec<ActivityCoordinatorBinding>),
}

enum RecordsIter<'a> {
    Participants(std::slice::Iter<'a, RegisteredAgentInstance>),
    Presence(std::slice::Iter<'a, PresenceRow>),
    Events(std::slice::Iter<'a, AgentEvent>),
    Inbox(std::slice::Iter<'a, InboxReceipt>),
    Coordinators(std::slice::Iter<'a, ActivityCoordinatorBinding>),
}

impl<'a> Iterator for RecordsIter<'a> {
    type Item = AgentOperationsExportRecord<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Participants(v) => v.next().map(AgentOperationsExportRecord::Participant),
            Self::Presence(v) => v.next().map(AgentOperationsExportRecord::Presence),
            Self::Events(v) => v.next().map(AgentOperationsExportRecord::Event),
            Self::Inbox(v) => v.next().map(AgentOperationsExportRecord::Inbox),
            Self::Coordinators(v) => v.next().map(AgentOperationsExportRecord::Coordinator),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = ExactSizeIterator::len(self);
        (n, Some(n))
    }
}

impl ExactSizeIterator for RecordsIter<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Participants(v) => v.len(),
            Self::Presence(v) => v.len(),
            Self::Events(v) => v.len(),
            Self::Inbox(v) => v.len(),
            Self::Coordinators(v) => v.len(),
        }
    }
}

/// One bounded source page and its exact continuation cursor.
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentOperationsExportPage {
    workspace_id: WorkspaceId,
    destination_id: Uuid,
    migration_id: Uuid,
    freeze_revision: u64,
    requested_cursor: AgentOperationsExportCursor,
    next_cursor: Option<AgentOperationsExportCursor>,
    records: ExportRecords,
}

impl AgentOperationsExportPage {
    const fn new(
        workspace_id: WorkspaceId,
        destination_id: Uuid,
        migration_id: Uuid,
        freeze_revision: u64,
        requested_cursor: AgentOperationsExportCursor,
        next_cursor: Option<AgentOperationsExportCursor>,
        records: ExportRecords,
    ) -> Self {
        Self {
            workspace_id,
            destination_id,
            migration_id,
            freeze_revision,
            requested_cursor,
            next_cursor,
            records,
        }
    }

    /// Rehydrate a bounded participant page from a checked transport or
    /// persistence observation.
    pub fn from_participants(
        workspace_id: WorkspaceId,
        destination_id: Uuid,
        migration_id: Uuid,
        freeze_revision: u64,
        requested_cursor: AgentOperationsExportCursor,
        next_cursor: Option<AgentOperationsExportCursor>,
        records: Vec<RegisteredAgentInstance>,
    ) -> Result<Self, AgentOperationsExportValidationError> {
        let AgentOperationsExportCursor::Participants(after) = requested_cursor else {
            return Err(AgentOperationsExportValidationError::InvalidPage(
                "cursor family",
            ));
        };
        validate_page_header(workspace_id, destination_id, migration_id, freeze_revision)?;
        validate_scoped_rows(
            workspace_id,
            &records,
            after,
            RegisteredAgentInstance::id,
            RegisteredAgentInstance::workspace_id,
        )?;
        validate_continuation(
            ExportFamily::Participants,
            records.len(),
            records.last().map(RegisteredAgentInstance::id),
            next_cursor,
            |cursor| match cursor {
                AgentOperationsExportCursor::Participants(value) => value,
                _ => None,
            },
        )?;
        Ok(Self::new(
            workspace_id,
            destination_id,
            migration_id,
            freeze_revision,
            requested_cursor,
            next_cursor,
            ExportRecords::Participants(records),
        ))
    }

    /// Rehydrate a bounded presence page from a checked transport or
    /// persistence observation.
    pub fn from_presence(
        workspace_id: WorkspaceId,
        destination_id: Uuid,
        migration_id: Uuid,
        freeze_revision: u64,
        requested_cursor: AgentOperationsExportCursor,
        next_cursor: Option<AgentOperationsExportCursor>,
        records: Vec<PresenceRow>,
    ) -> Result<Self, AgentOperationsExportValidationError> {
        let AgentOperationsExportCursor::Presence(after) = requested_cursor else {
            return Err(AgentOperationsExportValidationError::InvalidPage(
                "cursor family",
            ));
        };
        validate_page_header(workspace_id, destination_id, migration_id, freeze_revision)?;
        validate_scoped_rows(
            workspace_id,
            &records,
            after,
            PresenceRow::agent_id,
            PresenceRow::workspace_id,
        )?;
        validate_continuation(
            ExportFamily::Presence,
            records.len(),
            records.last().map(PresenceRow::agent_id),
            next_cursor,
            |cursor| match cursor {
                AgentOperationsExportCursor::Presence(value) => value,
                _ => None,
            },
        )?;
        Ok(Self::new(
            workspace_id,
            destination_id,
            migration_id,
            freeze_revision,
            requested_cursor,
            next_cursor,
            ExportRecords::Presence(records),
        ))
    }

    /// Rehydrate a bounded immutable-event page from a checked transport or
    /// persistence observation.
    pub fn from_events(
        workspace_id: WorkspaceId,
        destination_id: Uuid,
        migration_id: Uuid,
        freeze_revision: u64,
        requested_cursor: AgentOperationsExportCursor,
        next_cursor: Option<AgentOperationsExportCursor>,
        records: Vec<AgentEvent>,
    ) -> Result<Self, AgentOperationsExportValidationError> {
        let AgentOperationsExportCursor::Events(after) = requested_cursor else {
            return Err(AgentOperationsExportValidationError::InvalidPage(
                "cursor family",
            ));
        };
        validate_page_header(workspace_id, destination_id, migration_id, freeze_revision)?;
        validate_scoped_rows(
            workspace_id,
            &records,
            after,
            AgentEvent::id,
            AgentEvent::workspace_id,
        )?;
        validate_continuation(
            ExportFamily::Events,
            records.len(),
            records.last().map(AgentEvent::id),
            next_cursor,
            |cursor| match cursor {
                AgentOperationsExportCursor::Events(value) => value,
                _ => None,
            },
        )?;
        Ok(Self::new(
            workspace_id,
            destination_id,
            migration_id,
            freeze_revision,
            requested_cursor,
            next_cursor,
            ExportRecords::Events(records),
        ))
    }

    /// Rehydrate a bounded inbox page from a checked transport or persistence
    /// observation.
    pub fn from_inbox(
        workspace_id: WorkspaceId,
        destination_id: Uuid,
        migration_id: Uuid,
        freeze_revision: u64,
        requested_cursor: AgentOperationsExportCursor,
        next_cursor: Option<AgentOperationsExportCursor>,
        records: Vec<InboxReceipt>,
    ) -> Result<Self, AgentOperationsExportValidationError> {
        let AgentOperationsExportCursor::Inbox(after) = requested_cursor else {
            return Err(AgentOperationsExportValidationError::InvalidPage(
                "cursor family",
            ));
        };
        validate_page_header(workspace_id, destination_id, migration_id, freeze_revision)?;
        validate_rows(&records, after, InboxReceipt::key)?;
        validate_continuation(
            ExportFamily::Inbox,
            records.len(),
            records.last().map(InboxReceipt::key),
            next_cursor,
            |cursor| match cursor {
                AgentOperationsExportCursor::Inbox(value) => value,
                _ => None,
            },
        )?;
        Ok(Self::new(
            workspace_id,
            destination_id,
            migration_id,
            freeze_revision,
            requested_cursor,
            next_cursor,
            ExportRecords::Inbox(records),
        ))
    }

    /// Rehydrate a bounded Coordinator-binding page from a checked transport
    /// or persistence observation.
    pub fn from_coordinators(
        workspace_id: WorkspaceId,
        destination_id: Uuid,
        migration_id: Uuid,
        freeze_revision: u64,
        requested_cursor: AgentOperationsExportCursor,
        next_cursor: Option<AgentOperationsExportCursor>,
        records: Vec<ActivityCoordinatorBinding>,
    ) -> Result<Self, AgentOperationsExportValidationError> {
        let AgentOperationsExportCursor::Coordinators(after) = requested_cursor else {
            return Err(AgentOperationsExportValidationError::InvalidPage(
                "cursor family",
            ));
        };
        validate_page_header(workspace_id, destination_id, migration_id, freeze_revision)?;
        validate_scoped_rows(
            workspace_id,
            &records,
            after,
            |row| row.activity_id(),
            |row| row.workspace_id(),
        )?;
        validate_continuation(
            ExportFamily::Coordinators,
            records.len(),
            records.last().map(|row| row.activity_id()),
            next_cursor,
            |cursor| match cursor {
                AgentOperationsExportCursor::Coordinators(value) => value,
                _ => None,
            },
        )?;
        Ok(Self::new(
            workspace_id,
            destination_id,
            migration_id,
            freeze_revision,
            requested_cursor,
            next_cursor,
            ExportRecords::Coordinators(records),
        ))
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn destination_id(&self) -> Uuid {
        self.destination_id
    }

    pub const fn migration_id(&self) -> Uuid {
        self.migration_id
    }

    pub const fn freeze_revision(&self) -> u64 {
        self.freeze_revision
    }

    pub const fn requested_cursor(&self) -> AgentOperationsExportCursor {
        self.requested_cursor
    }

    pub fn next_cursor(&self) -> Option<AgentOperationsExportCursor> {
        self.next_cursor
    }

    pub fn records(&self) -> impl ExactSizeIterator<Item = AgentOperationsExportRecord<'_>> {
        match &self.records {
            ExportRecords::Participants(v) => RecordsIter::Participants(v.iter()),
            ExportRecords::Presence(v) => RecordsIter::Presence(v.iter()),
            ExportRecords::Events(v) => RecordsIter::Events(v.iter()),
            ExportRecords::Inbox(v) => RecordsIter::Inbox(v.iter()),
            ExportRecords::Coordinators(v) => RecordsIter::Coordinators(v.iter()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportFamily {
    Participants,
    Presence,
    Events,
    Inbox,
    Coordinators,
}

impl ExportFamily {
    const fn next(self) -> Option<Self> {
        match self {
            Self::Participants => Some(Self::Presence),
            Self::Presence => Some(Self::Events),
            Self::Events => Some(Self::Inbox),
            Self::Inbox => Some(Self::Coordinators),
            Self::Coordinators => None,
        }
    }
}

const fn cursor_family(cursor: AgentOperationsExportCursor) -> ExportFamily {
    match cursor {
        AgentOperationsExportCursor::Participants(_) => ExportFamily::Participants,
        AgentOperationsExportCursor::Presence(_) => ExportFamily::Presence,
        AgentOperationsExportCursor::Events(_) => ExportFamily::Events,
        AgentOperationsExportCursor::Inbox(_) => ExportFamily::Inbox,
        AgentOperationsExportCursor::Coordinators(_) => ExportFamily::Coordinators,
    }
}

const fn initial_cursor(cursor: AgentOperationsExportCursor) -> bool {
    matches!(
        cursor,
        AgentOperationsExportCursor::Participants(None)
            | AgentOperationsExportCursor::Presence(None)
            | AgentOperationsExportCursor::Events(None)
            | AgentOperationsExportCursor::Inbox(None)
            | AgentOperationsExportCursor::Coordinators(None)
    )
}

fn validate_page_header(
    _workspace_id: WorkspaceId,
    destination_id: Uuid,
    migration_id: Uuid,
    freeze_revision: u64,
) -> Result<(), AgentOperationsExportValidationError> {
    if migration_id.is_nil() {
        return Err(AgentOperationsExportValidationError::InvalidPage(
            "migration id",
        ));
    }
    if destination_id.is_nil() {
        return Err(AgentOperationsExportValidationError::InvalidPage(
            "destination id",
        ));
    }
    if freeze_revision != 1 {
        return Err(AgentOperationsExportValidationError::InvalidPage(
            "freeze revision",
        ));
    }
    Ok(())
}

fn validate_rows<T, K>(
    records: &[T],
    after: Option<K>,
    key: impl Fn(&T) -> K,
) -> Result<(), AgentOperationsExportValidationError>
where
    K: Copy + Ord,
{
    if records.len() > AGENT_OPERATIONS_EXPORT_PAGE_ROWS {
        return Err(AgentOperationsExportValidationError::InvalidPage("row cap"));
    }
    let mut previous = after;
    for row in records {
        let current = key(row);
        if previous.is_some_and(|previous| current <= previous) {
            return Err(AgentOperationsExportValidationError::InvalidPage(
                "cursor/order",
            ));
        }
        previous = Some(current);
    }
    Ok(())
}

fn validate_scoped_rows<T, K>(
    workspace_id: WorkspaceId,
    records: &[T],
    after: Option<K>,
    key: impl Fn(&T) -> K,
    row_workspace: impl Fn(&T) -> WorkspaceId,
) -> Result<(), AgentOperationsExportValidationError>
where
    K: Copy + Ord,
{
    validate_rows(records, after, key)?;
    for row in records {
        let actual = row_workspace(row);
        if actual != workspace_id {
            return Err(AgentOperationsExportValidationError::WorkspaceMismatch {
                expected: workspace_id,
                actual,
            });
        }
    }
    Ok(())
}

fn validate_continuation<K>(
    family: ExportFamily,
    record_count: usize,
    last_key: Option<K>,
    next_cursor: Option<AgentOperationsExportCursor>,
    same_family_key: impl Fn(AgentOperationsExportCursor) -> Option<K>,
) -> Result<(), AgentOperationsExportValidationError>
where
    K: Copy + Eq,
{
    let expected_next = family.next();
    match next_cursor {
        None => {
            if expected_next.is_none() {
                Ok(())
            } else {
                Err(AgentOperationsExportValidationError::InvalidPage(
                    "continuation",
                ))
            }
        }
        Some(cursor) if cursor_family(cursor) == family => {
            if record_count == AGENT_OPERATIONS_EXPORT_PAGE_ROWS
                && last_key.is_some()
                && same_family_key(cursor) == last_key
            {
                Ok(())
            } else {
                Err(AgentOperationsExportValidationError::InvalidPage(
                    "continuation",
                ))
            }
        }
        Some(cursor) if expected_next == Some(cursor_family(cursor)) && initial_cursor(cursor) => {
            if record_count <= AGENT_OPERATIONS_EXPORT_PAGE_ROWS {
                Ok(())
            } else {
                Err(AgentOperationsExportValidationError::InvalidPage(
                    "continuation",
                ))
            }
        }
        _ => Err(AgentOperationsExportValidationError::InvalidPage(
            "continuation",
        )),
    }
}
