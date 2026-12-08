//! Pure Workspace-scoped request DTOs for Agent operations migration and effect-fact outbox reads.

use forge_domain::TimestampMillis;
use uuid::Uuid;

use crate::persistence::AgentOperationsExportCursor;

use super::scope::ResolvedWorkspaceScope;

/// Create or exactly replay one source freeze for a destination migration.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOperationsFreezeRequest {
    pub scope: ResolvedWorkspaceScope,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
    pub observed_at: TimestampMillis,
}

/// Read one exact source freeze row.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOperationsFreezeReadRequest {
    pub scope: ResolvedWorkspaceScope,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
}

/// Read one bounded page from the frozen source.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOperationsExportRequest {
    pub scope: ResolvedWorkspaceScope,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
    pub cursor: AgentOperationsExportCursor,
}

/// Release one source freeze with exact revision and timestamp fencing.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOperationsFreezeReleaseRequest {
    pub scope: ResolvedWorkspaceScope,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
    pub expected_revision: u64,
    pub observed_at: TimestampMillis,
}

/// Read a bounded page of immutable Forge-owned effect facts after delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectFactOutboxReadRequest {
    pub scope: ResolvedWorkspaceScope,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
    pub after: u64,
    pub limit: u32,
}
