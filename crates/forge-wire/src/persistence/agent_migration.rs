//! Pure Agent operations migration freeze DTOs.

use forge_domain::{TimestampMillis, WorkspaceId};
use thiserror::Error;
use uuid::Uuid;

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
