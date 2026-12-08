//! Pure workspace scope, activity attribution, and sandbox marker constants.

use forge_domain::{
    ActivityId, RuntimeInstanceId, TimestampMillis, WorkspaceId, WorkspaceRevision,
};

use crate::locator::WorkspaceLocator;

/// Maximum number of catalog entries emitted by one control request.
pub const MAX_WORKSPACE_CATALOG_ENTRIES: usize = 256;

/// Environment marker injected into Rust CI sandbox child processes.
pub const RUST_CI_SANDBOX_MARKER_ENV: &str = "HETERARCHY_FORGE_RUST_CI_SANDBOX";

/// Versioned value for [`RUST_CI_SANDBOX_MARKER_ENV`].
pub const RUST_CI_SANDBOX_MARKER_VALUE: &str = "v1";

/// A durable Workspace authority identity bound to a fresh relative locator.
///
/// This is a scope token, not an effect capability. Filesystem/process/
/// network effects must still perform their own capability checks.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWorkspaceScope {
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
    locator: WorkspaceLocator,
}

impl ResolvedWorkspaceScope {
    /// Rebuild a previously committed scope observation for a fresh control
    /// request. This value remains correlation data, not an effect capability;
    /// every control operation re-resolves and revalidates it.
    pub const fn from_observation(
        workspace_id: WorkspaceId,
        workspace_revision: WorkspaceRevision,
        locator: WorkspaceLocator,
    ) -> Self {
        Self {
            workspace_id,
            workspace_revision,
            locator,
        }
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn workspace_revision(&self) -> WorkspaceRevision {
        self.workspace_revision
    }

    pub const fn revision(&self) -> WorkspaceRevision {
        self.workspace_revision()
    }

    pub const fn locator(&self) -> &WorkspaceLocator {
        &self.locator
    }
}

/// Live Activity attribution required for one file request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileActivityScope {
    pub activity_id: ActivityId,
    pub runtime_instance_id: RuntimeInstanceId,
    pub observed_at: TimestampMillis,
}
