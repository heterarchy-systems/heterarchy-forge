use forge_domain::{
    LocationId, LocationListLimit, LocationRevision, LocationState, RegisteredLocation,
    RegisteredWorkspace, TimestampMillis,
};
use forge_persistence::{GlobalRegistry, WorkspaceStore, WorkspaceStoreError};
use forge_wire::ResolvedWorkspaceScope;
use forge_workspace::{
    LocationRepositoryError, LocationService, LocationServiceError, WorkspaceLocator,
    WorkspaceStateLayout,
};

use crate::error::{ControlError, ControlErrorCode};

/// Request to register one root path as a Location. Only the canonical form
/// of the selected path is stored.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterLocationRequest {
    pub id: LocationId,
    pub name: String,
    pub selected_path: std::path::PathBuf,
    pub observed_at: TimestampMillis,
}

/// Synchronous application service and sole owner of the Global Registry.
/// Workspace stores are opened for one operation and never retained.
#[derive(Debug)]
pub struct ForgeControl {
    pub(crate) locations: LocationService<GlobalRegistry>,
}

impl ForgeControl {
    pub const fn new(registry: GlobalRegistry) -> Self {
        Self {
            locations: LocationService::new(registry),
        }
    }

    /// List the bounded registered Locations.
    pub fn location_list(&self) -> Result<Vec<RegisteredLocation>, ControlError> {
        self.locations
            .list_locations(LocationListLimit::DEFAULT)
            .map_err(map_location_error)
    }

    /// Register one root path as a Location. Duplicate roots and duplicate
    /// identities are separate typed conflicts.
    pub fn register_location(
        &mut self,
        request: RegisterLocationRequest,
    ) -> Result<RegisteredLocation, ControlError> {
        self.locations
            .register_selected_path(
                request.id,
                request.name,
                &request.selected_path,
                request.observed_at,
            )
            .map_err(map_register_location_error)
    }

    /// Resolve a durable Workspace locator against the current Location
    /// revision, confined root, `SQLite` identity and root fingerprint.
    /// An unknown or disabled Location and a folder without Forge state are
    /// `WorkspaceNotRegistered`; a stale Location revision stays a conflict.
    pub fn resolve_workspace(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: &WorkspaceLocator,
    ) -> Result<ResolvedWorkspaceScope, ControlError> {
        let location = self
            .locations
            .get_location(location_id)
            .map_err(map_location_error)?;
        if location.is_none_or(|location| {
            location.revision() == expected_revision && location.state() == LocationState::Disabled
        }) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceNotRegistered));
        }
        match self.inspect_resolved_workspace(location_id, expected_revision, locator) {
            Ok((scope, _)) => Ok(scope),
            Err(error) if error.code() == ControlErrorCode::WorkspaceNotInitialized => {
                Err(ControlError::new(ControlErrorCode::WorkspaceNotRegistered))
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn inspect_resolved_workspace(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: &WorkspaceLocator,
    ) -> Result<(ResolvedWorkspaceScope, RegisteredWorkspace), ControlError> {
        if locator.location_id() != location_id || locator.expected_revision() != expected_revision
        {
            return Err(ControlError::new(
                ControlErrorCode::LocationRevisionConflict,
            ));
        }
        let candidate = self
            .locations
            .resolve_locator_current(locator)
            .map_err(map_location_error)?;
        let layout = WorkspaceStateLayout::inspect_existing(candidate.absolute_root())
            .map_err(map_state_layout_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::WorkspaceNotInitialized))?;
        let fingerprint = layout.root_fingerprint().map_err(map_state_layout_error)?;
        let workspace = WorkspaceStore::inspect_existing_identity_live_read_only(&layout)
            .map_err(map_store_error)?;
        if workspace.location_id() != location_id {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceIdentityConflict,
            ));
        }
        if workspace.root().as_path() != candidate.absolute_root()
            || workspace.root_fingerprint() != fingerprint
        {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok((
            ResolvedWorkspaceScope::from_observation(
                workspace.id(),
                workspace.revision(),
                locator.clone(),
            ),
            workspace,
        ))
    }
}

pub(crate) fn map_location_error(error: LocationServiceError) -> ControlError {
    if matches!(
        &error,
        LocationServiceError::Repository(LocationRepositoryError::CommittedUnconfirmed { .. })
    ) {
        return ControlError::committed();
    }
    let code = match &error {
        LocationServiceError::Repository(LocationRepositoryError::NotFound(_)) => {
            ControlErrorCode::LocationNotFound
        }
        LocationServiceError::Repository(LocationRepositoryError::RevisionConflict { .. }) => {
            ControlErrorCode::LocationRevisionConflict
        }
        LocationServiceError::Discovery(_) => ControlErrorCode::LocationUnavailable,
        LocationServiceError::WorkspaceKey(_)
        | LocationServiceError::WorkspaceLocator(_)
        | LocationServiceError::InvalidName(_)
        | LocationServiceError::InvalidRoot(_)
        | LocationServiceError::InspectSelectedPath { .. }
        | LocationServiceError::SelectedPathIsNotDirectory(_)
        | LocationServiceError::CanonicalizeSelectedPath { .. }
        | LocationServiceError::Repository(_) => ControlErrorCode::InvalidInput,
    };
    ControlError::with_source(code, error)
}

fn map_register_location_error(error: LocationServiceError) -> ControlError {
    let code = match &error {
        LocationServiceError::Repository(LocationRepositoryError::AlreadyRegistered { .. }) => {
            ControlErrorCode::WorkspaceRootConflict
        }
        LocationServiceError::Repository(LocationRepositoryError::IdentityConflict(_)) => {
            ControlErrorCode::WorkspaceIdentityConflict
        }
        _ => return map_location_error(error),
    };
    ControlError::with_source(code, error)
}

pub(crate) fn map_state_layout_error(error: forge_workspace::StateLayoutError) -> ControlError {
    use forge_workspace::StateLayoutError;
    let code = match &error {
        StateLayoutError::WorkspaceFingerprintRootIsSymlink(_)
        | StateLayoutError::WorkspaceFingerprintRootNotDirectory(_)
        | StateLayoutError::WorkspaceFingerprintRootMoved { .. }
        | StateLayoutError::WorkspaceIsNotDirectory(_)
        | StateLayoutError::StateRootIsNotDirectory(_)
        | StateLayoutError::StatePathIsSymlink(_)
        | StateLayoutError::StateSubpathIsNotDirectory(_)
        | StateLayoutError::StateSubpathMissing(_) => ControlErrorCode::WorkspaceRootConflict,
        _ => ControlErrorCode::WorkspaceStateUnavailable,
    };
    ControlError::with_source(code, error)
}

pub(crate) fn map_store_error(error: WorkspaceStoreError) -> ControlError {
    let code = match &error {
        WorkspaceStoreError::UnsupportedSchemaVersion { actual, newest, .. } if actual > newest => {
            ControlErrorCode::WorkspaceSchemaTooNew
        }
        WorkspaceStoreError::UnsupportedSchemaVersion { .. } => {
            ControlErrorCode::WorkspaceSchemaOutdated
        }
        WorkspaceStoreError::DatabaseSidecarPairMismatch { .. }
        | WorkspaceStoreError::MissingDatabase(_)
        | WorkspaceStoreError::FreshDatabase
        | WorkspaceStoreError::UnownedDatabase
        | WorkspaceStoreError::DamagedSchema { .. }
        | WorkspaceStoreError::DatabaseOwnershipMismatch { .. } => {
            ControlErrorCode::WorkspaceStateUnavailable
        }
        WorkspaceStoreError::WorkspaceRootBindingConflict { .. }
        | WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. }
        | WorkspaceStoreError::WorkspaceRootFingerprintChanged { .. }
        | WorkspaceStoreError::LayoutRootMismatch { .. }
        | WorkspaceStoreError::LayoutFingerprintMismatch { .. }
        | WorkspaceStoreError::WorkspaceRootSymlink(_)
        | WorkspaceStoreError::WorkspaceRootNotDirectory(_)
        | WorkspaceStoreError::WorkspaceRootCanonicalPathChanged { .. } => {
            ControlErrorCode::WorkspaceRootConflict
        }
        WorkspaceStoreError::LocationBindingConflict { .. } => {
            ControlErrorCode::WorkspaceIdentityConflict
        }
        _ => ControlErrorCode::PersistenceFailure,
    };
    ControlError::with_source(code, error)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod integration_tests;
