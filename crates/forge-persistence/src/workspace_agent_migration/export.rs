//! Bounded, typed read pages for a frozen Workspace Agent source.
//!
//! The export is deliberately a source-side observation only.  It does not
//! compute a digest, activate a destination, or change the frozen journal.
//! Every page is read from one `SQLite` snapshot whose header is bound to the
//! exact frozen migration row.

use forge_domain::{AgentEvent, RegisteredAgentInstance, WorkspaceId};
use rusqlite::Connection;
use thiserror::Error;
use uuid::Uuid;

use crate::{AgentEventStoreError, AgentStoreError, CoordinatorStoreError};

use super::{
    AgentOperationsFreezeState, AgentOperationsMigrationError, load_freeze, validate_schema,
};

/// Maximum number of records returned in one export page.
const PAGE_ROWS_U32: u32 = 64;
pub(crate) const PAGE_ROWS: usize = PAGE_ROWS_U32 as usize;
const QUERY_ROWS: u32 = PAGE_ROWS_U32 + 1;

pub use forge_wire::persistence::{
    AgentOperationsExportCursor, AgentOperationsExportPage, AgentOperationsExportRecord,
    AgentOperationsInboxKey, InboxReceipt, PresenceRow,
};

impl From<forge_wire::AgentOperationsExportValidationError> for AgentOperationsExportError {
    fn from(value: forge_wire::AgentOperationsExportValidationError) -> Self {
        match value {
            forge_wire::AgentOperationsExportValidationError::WorkspaceMismatch {
                expected,
                actual,
            } => Self::WorkspaceMismatch { expected, actual },
            forge_wire::AgentOperationsExportValidationError::InvalidPage(reason) => {
                Self::InvalidPage(reason)
            }
        }
    }
}

/// Failure while reading one frozen source page.
#[derive(Debug, Error)]
pub enum AgentOperationsExportError {
    #[error(transparent)]
    Migration(#[from] AgentOperationsMigrationError),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Agents(#[from] AgentStoreError),
    #[error(transparent)]
    Events(#[from] AgentEventStoreError),
    #[error(transparent)]
    Coordinators(#[from] CoordinatorStoreError),
    #[error("Agent operations migration {0} is released and cannot be exported")]
    Released(Uuid),
    #[error("export record belongs to Workspace {actual}, expected {expected}")]
    WorkspaceMismatch {
        expected: WorkspaceId,
        actual: WorkspaceId,
    },
    #[error("invalid Agent operations export page: {0}")]
    InvalidPage(&'static str),
}

/// Read one bounded typed page from the exact frozen source snapshot.
pub(crate) fn export(
    connection: &Connection,
    migration_id: Uuid,
    requested_cursor: AgentOperationsExportCursor,
) -> Result<AgentOperationsExportPage, AgentOperationsExportError> {
    if migration_id.is_nil() {
        return Err(AgentOperationsMigrationError::InvalidMigrationId.into());
    }

    let transaction = connection.unchecked_transaction()?;
    validate_schema(&transaction)?;
    crate::workspace_agents::validate_schema(&transaction)?;
    crate::workspace_agent_events::validate_schema(&transaction)?;
    crate::workspace_coordinators::validate_schema(&transaction)?;

    let freeze = load_freeze(&transaction, migration_id)?.ok_or(
        AgentOperationsMigrationError::MigrationMissing(migration_id),
    )?;
    if freeze.state() != AgentOperationsFreezeState::Frozen {
        return Err(AgentOperationsExportError::Released(migration_id));
    }

    let page = page_records(&transaction, &freeze, requested_cursor)?;
    transaction.commit()?;
    Ok(page)
}

#[allow(
    clippy::too_many_lines,
    reason = "One dispatch arm per export table family keeps cursor progression reviewable."
)]
fn page_records(
    connection: &Connection,
    freeze: &super::AgentOperationsFreeze,
    cursor: AgentOperationsExportCursor,
) -> Result<AgentOperationsExportPage, AgentOperationsExportError> {
    let workspace_id = freeze.workspace_id();
    let destination_id = freeze.destination_id();
    let migration_id = freeze.migration_id();
    let freeze_revision = freeze.revision();
    match cursor {
        AgentOperationsExportCursor::Participants(after) => {
            let rows = crate::workspace_agents::export_participants(
                connection,
                workspace_id,
                after,
                QUERY_ROWS,
            )?;
            let (rows, next) = split_rows(
                rows,
                RegisteredAgentInstance::id,
                |key| AgentOperationsExportCursor::Participants(Some(key)),
                Some(AgentOperationsExportCursor::Presence(None)),
            );
            Ok(AgentOperationsExportPage::from_participants(
                workspace_id,
                destination_id,
                migration_id,
                freeze_revision,
                cursor,
                next,
                rows,
            )?)
        }
        AgentOperationsExportCursor::Presence(after) => {
            let rows = crate::workspace_agent_events::export_presence(
                connection,
                workspace_id,
                after,
                QUERY_ROWS,
            )?;
            let (rows, next) = split_rows(
                rows,
                PresenceRow::agent_id,
                |key| AgentOperationsExportCursor::Presence(Some(key)),
                Some(AgentOperationsExportCursor::Events(None)),
            );
            Ok(AgentOperationsExportPage::from_presence(
                workspace_id,
                destination_id,
                migration_id,
                freeze_revision,
                cursor,
                next,
                rows,
            )?)
        }
        AgentOperationsExportCursor::Events(after) => {
            let rows = crate::workspace_agent_events::export_events(
                connection,
                workspace_id,
                after,
                QUERY_ROWS,
            )?;
            let (rows, next) = split_rows(
                rows,
                AgentEvent::id,
                |key| AgentOperationsExportCursor::Events(Some(key)),
                Some(AgentOperationsExportCursor::Inbox(None)),
            );
            Ok(AgentOperationsExportPage::from_events(
                workspace_id,
                destination_id,
                migration_id,
                freeze_revision,
                cursor,
                next,
                rows,
            )?)
        }
        AgentOperationsExportCursor::Inbox(after) => {
            let rows = crate::workspace_agent_events::export_inbox(
                connection,
                workspace_id,
                after,
                QUERY_ROWS,
            )?;
            let (rows, next) = split_rows(
                rows,
                InboxReceipt::key,
                |key| AgentOperationsExportCursor::Inbox(Some(key)),
                Some(AgentOperationsExportCursor::Coordinators(None)),
            );
            Ok(AgentOperationsExportPage::from_inbox(
                workspace_id,
                destination_id,
                migration_id,
                freeze_revision,
                cursor,
                next,
                rows,
            )?)
        }
        AgentOperationsExportCursor::Coordinators(after) => {
            let rows = crate::workspace_coordinators::export_coordinators(
                connection,
                workspace_id,
                after,
                QUERY_ROWS,
            )?;
            let (rows, next) = split_rows(
                rows,
                |row| row.activity_id(),
                |key| AgentOperationsExportCursor::Coordinators(Some(key)),
                None,
            );
            Ok(AgentOperationsExportPage::from_coordinators(
                workspace_id,
                destination_id,
                migration_id,
                freeze_revision,
                cursor,
                next,
                rows,
            )?)
        }
    }
}

fn split_rows<T, K, F>(
    mut rows: Vec<T>,
    key: F,
    same_table: impl FnOnce(K) -> AgentOperationsExportCursor,
    next_table: Option<AgentOperationsExportCursor>,
) -> (Vec<T>, Option<AgentOperationsExportCursor>)
where
    K: Copy,
    F: Fn(&T) -> K,
{
    if rows.len() > PAGE_ROWS {
        rows.truncate(PAGE_ROWS);
        match rows.last().map(key) {
            Some(last) => (rows, Some(same_table(last))),
            None => (rows, next_table),
        }
    } else {
        (rows, next_table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_domain::{
        ActivityCoordinatorBinding, ActivityId, AgentEventId, AgentInstanceId,
        AgentPresenceRevision, AgentSessionId, InboxReceiptRevision, TimestampMillis,
    };
    use forge_domain::{
        ActivityCoordinatorRevision, AgentDeclaredRole, AgentDisplayName, AgentEventKind,
        AgentMembershipRevision, AgentTransportKind, CoordinationSnapshot, CoordinatorSnapshot,
    };

    fn workspace(value: u128) -> WorkspaceId {
        WorkspaceId::from_uuid(Uuid::from_u128(value))
    }

    fn activity(value: u128) -> ActivityId {
        ActivityId::from_uuid(Uuid::from_u128(value))
    }

    fn agent(value: u128) -> AgentInstanceId {
        AgentInstanceId::from_uuid(Uuid::from_u128(value))
    }

    fn session(value: u128) -> AgentSessionId {
        AgentSessionId::from_uuid(Uuid::from_u128(value))
    }

    fn event(value: u128) -> AgentEventId {
        AgentEventId::from_uuid(Uuid::from_u128(value))
    }

    fn timestamp(value: i64) -> TimestampMillis {
        match TimestampMillis::new(value) {
            Ok(value) => value,
            Err(_) => unreachable!("test timestamp is non-negative"),
        }
    }

    fn participant(value: u128, workspace_id: WorkspaceId) -> RegisteredAgentInstance {
        let Ok(display_name) = AgentDisplayName::new(format!("Agent {value}")) else {
            unreachable!("test display name is bounded")
        };
        let Ok(declared_role) = AgentDeclaredRole::new("planner".to_owned()) else {
            unreachable!("test role is bounded")
        };
        RegisteredAgentInstance::create(
            agent(value),
            workspace_id,
            activity(0xA0),
            display_name,
            declared_role,
            AgentTransportKind::Retired,
            timestamp(1),
        )
    }

    #[test]
    fn full_page_continues_after_the_last_exact_key() {
        let rows = (1..=65)
            .map(|value| AgentInstanceId::from_uuid(Uuid::from_u128(value)))
            .collect::<Vec<_>>();
        let (page, next) = split_rows(
            rows,
            |row| *row,
            |key| AgentOperationsExportCursor::Participants(Some(key)),
            Some(AgentOperationsExportCursor::Presence(None)),
        );
        assert_eq!(page.len(), PAGE_ROWS);
        assert_eq!(
            next,
            Some(AgentOperationsExportCursor::Participants(Some(
                AgentInstanceId::from_uuid(Uuid::from_u128(64))
            )))
        );
    }

    #[test]
    fn empty_table_advances_to_the_next_table() {
        let rows: Vec<AgentInstanceId> = Vec::new();
        let (page, next) = split_rows(
            rows,
            |row| *row,
            |key| AgentOperationsExportCursor::Participants(Some(key)),
            Some(AgentOperationsExportCursor::Presence(None)),
        );
        assert!(page.is_empty());
        assert_eq!(next, Some(AgentOperationsExportCursor::Presence(None)));
    }

    #[test]
    fn valid_source_shaped_pages_round_trip_through_closed_constructors()
    -> Result<(), Box<dyn std::error::Error>> {
        let workspace_id = workspace(1);
        let destination_id = Uuid::from_u128(2);
        let migration_id = Uuid::from_u128(3);
        let activity_id = activity(4);
        let agent_id = agent(5);
        let session_id = session(6);

        let participant = participant(5, workspace_id);
        let participants = AgentOperationsExportPage::from_participants(
            workspace_id,
            destination_id,
            migration_id,
            1,
            AgentOperationsExportCursor::Participants(None),
            Some(AgentOperationsExportCursor::Presence(None)),
            vec![participant],
        )?;
        assert_eq!(participants.records().len(), 1);
        assert!(matches!(
            participants.records().next(),
            Some(AgentOperationsExportRecord::Participant(value))
                if value.id() == agent_id
        ));

        let presence = PresenceRow::from_parts(
            workspace_id,
            agent_id,
            workspace_id,
            activity_id,
            session_id,
            2,
            AgentPresenceRevision::INITIAL.get(),
        )?;
        let presence_page = AgentOperationsExportPage::from_presence(
            workspace_id,
            destination_id,
            migration_id,
            1,
            AgentOperationsExportCursor::Presence(None),
            Some(AgentOperationsExportCursor::Events(None)),
            vec![presence],
        )?;
        assert_eq!(presence_page.records().len(), 1);

        let participation_event = AgentEvent::new(
            event(7),
            workspace_id,
            activity_id,
            AgentMembershipRevision::INITIAL,
            AgentEventKind::Joined,
            None,
            None,
            CoordinationSnapshot::empty(),
            CoordinationSnapshot::empty(),
            CoordinatorSnapshot::unbound(),
            CoordinatorSnapshot::unbound(),
            timestamp(3),
        );
        let events = AgentOperationsExportPage::from_events(
            workspace_id,
            destination_id,
            migration_id,
            1,
            AgentOperationsExportCursor::Events(None),
            Some(AgentOperationsExportCursor::Inbox(None)),
            vec![participation_event.clone()],
        )?;
        assert_eq!(events.records().len(), 1);

        let receipt = InboxReceipt::from_parts(
            AgentOperationsInboxKey::new(agent_id, session_id, participation_event.id()),
            InboxReceiptRevision::INITIAL.get(),
            None,
        )?;
        let inbox = AgentOperationsExportPage::from_inbox(
            workspace_id,
            destination_id,
            migration_id,
            1,
            AgentOperationsExportCursor::Inbox(None),
            Some(AgentOperationsExportCursor::Coordinators(None)),
            vec![receipt],
        )?;
        assert_eq!(inbox.records().len(), 1);

        let coordinator = ActivityCoordinatorBinding::new(
            workspace_id,
            activity_id,
            agent_id,
            ActivityCoordinatorRevision::INITIAL,
            timestamp(4),
        );
        let coordinators = AgentOperationsExportPage::from_coordinators(
            workspace_id,
            destination_id,
            migration_id,
            1,
            AgentOperationsExportCursor::Coordinators(None),
            None,
            vec![coordinator],
        )?;
        assert_eq!(coordinators.records().len(), 1);
        Ok(())
    }

    #[test]
    fn hostile_row_observations_are_rejected_before_page_construction() {
        let workspace_id = workspace(1);
        let key = AgentOperationsInboxKey::new(agent(1), session(2), event(3));
        assert!(matches!(
            InboxReceipt::from_parts(key, 0, None),
            Err(
                forge_wire::AgentOperationsRowValidationError::CorruptRecord(
                    "agent_inbox.receipt_revision"
                )
            )
        ));
        assert!(matches!(
            PresenceRow::from_parts(
                workspace_id,
                agent(1),
                workspace_id,
                activity(2),
                session(3),
                -1,
                1,
            ),
            Err(
                forge_wire::AgentOperationsRowValidationError::CorruptRecord(
                    "agent_presence.last_authenticated_at_ms"
                )
            )
        ));
        assert!(matches!(
            PresenceRow::from_parts(
                workspace_id,
                agent(1),
                workspace(99),
                activity(2),
                session(3),
                1,
                1,
            ),
            Err(forge_wire::AgentOperationsRowValidationError::PresenceIdentityConflict)
        ));
    }

    #[test]
    fn hostile_page_size_is_rejected_before_import() {
        let workspace_id = workspace(1);
        let destination_id = Uuid::from_u128(2);
        let migration_id = Uuid::from_u128(3);
        let oversized = (1..=65)
            .map(|value| participant(value, workspace_id))
            .collect::<Vec<_>>();
        assert!(matches!(
            AgentOperationsExportPage::from_participants(
                workspace_id,
                destination_id,
                migration_id,
                1,
                AgentOperationsExportCursor::Participants(None),
                Some(AgentOperationsExportCursor::Participants(Some(agent(64)))),
                oversized,
            ),
            Err(forge_wire::AgentOperationsExportValidationError::InvalidPage("row cap"))
        ));
    }

    #[test]
    fn hostile_page_scope_and_order_are_rejected_before_import() {
        let workspace_id = workspace(1);
        let destination_id = Uuid::from_u128(2);
        let migration_id = Uuid::from_u128(3);
        let out_of_order = vec![participant(2, workspace_id), participant(1, workspace_id)];
        assert!(matches!(
            AgentOperationsExportPage::from_participants(
                workspace_id,
                destination_id,
                migration_id,
                1,
                AgentOperationsExportCursor::Participants(None),
                Some(AgentOperationsExportCursor::Presence(None)),
                out_of_order,
            ),
            Err(forge_wire::AgentOperationsExportValidationError::InvalidPage("cursor/order"))
        ));

        let foreign = vec![participant(1, workspace(99))];
        assert!(matches!(
            AgentOperationsExportPage::from_participants(
                workspace_id,
                destination_id,
                migration_id,
                1,
                AgentOperationsExportCursor::Participants(None),
                Some(AgentOperationsExportCursor::Presence(None)),
                foreign,
            ),
            Err(forge_wire::AgentOperationsExportValidationError::WorkspaceMismatch { .. })
        ));
    }

    #[test]
    fn hostile_page_continuation_and_cursor_family_are_rejected() {
        let workspace_id = workspace(1);
        let destination_id = Uuid::from_u128(2);
        let migration_id = Uuid::from_u128(3);
        let invalid_continuation = vec![participant(1, workspace_id)];
        assert!(matches!(
            AgentOperationsExportPage::from_participants(
                workspace_id,
                destination_id,
                migration_id,
                1,
                AgentOperationsExportCursor::Participants(None),
                Some(AgentOperationsExportCursor::Participants(Some(agent(1)))),
                invalid_continuation,
            ),
            Err(forge_wire::AgentOperationsExportValidationError::InvalidPage("continuation"))
        ));

        assert!(matches!(
            AgentOperationsExportPage::from_presence(
                workspace_id,
                destination_id,
                migration_id,
                1,
                AgentOperationsExportCursor::Participants(None),
                Some(AgentOperationsExportCursor::Events(None)),
                Vec::new(),
            ),
            Err(forge_wire::AgentOperationsExportValidationError::InvalidPage("cursor family"))
        ));
    }
}
