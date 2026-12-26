use forge_workspace::{ConfinedFilesystemError, DiffArtifactStoreError};

use crate::error::{ControlError, ControlErrorCode, ControlErrorDetails};

pub(crate) fn map_diff_artifact_error(error: DiffArtifactStoreError) -> ControlError {
    let code = match &error {
        DiffArtifactStoreError::Scope(source) => match source {
            ConfinedFilesystemError::WorkspaceUnavailable
            | ConfinedFilesystemError::PathChanged
            | ConfinedFilesystemError::CommittedPathChanged => {
                ControlErrorCode::WorkspaceRootConflict
            }
            ConfinedFilesystemError::FileTooLarge { .. } | ConfinedFilesystemError::LockBusy => {
                ControlErrorCode::FileCapacityExceeded
            }
            _ => ControlErrorCode::PersistenceFailure,
        },
        DiffArtifactStoreError::DirectoryPathChanged => ControlErrorCode::WorkspaceRootConflict,
        DiffArtifactStoreError::CompressedTooLarge { .. }
        | DiffArtifactStoreError::RenderedTooLarge { .. } => ControlErrorCode::FileCapacityExceeded,
        DiffArtifactStoreError::Missing
        | DiffArtifactStoreError::CorruptPayload
        | DiffArtifactStoreError::SizeOverflow
        | DiffArtifactStoreError::InvalidInventoryName
        | DiffArtifactStoreError::Syscall { .. }
        | DiffArtifactStoreError::Io { .. } => ControlErrorCode::PersistenceFailure,
    };
    ControlError::with_source(code, error)
}

pub(crate) fn map_filesystem_error(error: ConfinedFilesystemError) -> ControlError {
    let code = match &error {
        ConfinedFilesystemError::ProtectedPath
        | ConfinedFilesystemError::InvalidPath
        | ConfinedFilesystemError::TooManyComponents
        | ConfinedFilesystemError::SymlinkRejected
        | ConfinedFilesystemError::NonDirectoryAncestor
        | ConfinedFilesystemError::NonRegularLeaf
        | ConfinedFilesystemError::HardlinkRejected => ControlErrorCode::FilePathDenied,
        ConfinedFilesystemError::InvalidPathKind { .. } => ControlErrorCode::InvalidPathKind,
        ConfinedFilesystemError::NotFound => ControlErrorCode::FileNotFound,
        ConfinedFilesystemError::StaleWrite
        | ConfinedFilesystemError::PathChanged
        | ConfinedFilesystemError::CommittedPathChanged
        | ConfinedFilesystemError::CommittedObservationFailed
        | ConfinedFilesystemError::PostStateMismatch => ControlErrorCode::FileConflict,
        ConfinedFilesystemError::FileTooLarge { .. }
        | ConfinedFilesystemError::StateRemovalTooLarge { .. }
        | ConfinedFilesystemError::StateRemovalTooDeep { .. }
        | ConfinedFilesystemError::LockBusy => ControlErrorCode::FileCapacityExceeded,
        ConfinedFilesystemError::WorkspaceUnavailable
        | ConfinedFilesystemError::WorkspaceRootTooDeep => ControlErrorCode::WorkspaceRootConflict,
        ConfinedFilesystemError::Syscall { .. } | ConfinedFilesystemError::StdIo { .. } => {
            ControlErrorCode::PersistenceFailure
        }
    };
    let details = match &error {
        ConfinedFilesystemError::InvalidPathKind { expected, actual } => {
            ControlErrorDetails::PathKind {
                expected: *expected,
                actual: *actual,
            }
        }
        _ => ControlErrorDetails::None,
    };
    ControlError::with_source(code, error).with_details(details)
}

#[cfg(test)]
pub(crate) mod source_write_test_support;

#[cfg(test)]
mod tests {
    mod binding_activation;
    mod binding_reservation;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use forge_domain::{
        ActivityId, BootstrapActivity, EstablishWorkspace, LocationId, LocationRevision,
        RuntimeInstanceId, TimestampMillis, WorkspaceId, WorkspaceRevision, WorkspaceRoot,
    };
    use forge_persistence::{GlobalRegistry, WorkspaceStore};
    use forge_workspace::{LocationService, WorkspaceLocator, WorkspaceStateLayout};
    use uuid::Uuid;

    use super::*;
    use crate::service::{ForgeControl, ResolvedWorkspaceScope};

    struct Fixture {
        root: PathBuf,
        control: ForgeControl,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        write_authority: forge_domain::SourceWriteAuthority,
    }

    fn id(value: u128) -> Uuid {
        Uuid::from_u128(value)
    }

    fn timestamp(value: i64) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
        Ok(TimestampMillis::new(value)?)
    }

    fn timestamp_now() -> Result<TimestampMillis, Box<dyn std::error::Error>> {
        let millis = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        Ok(TimestampMillis::new(millis)?)
    }

    fn fixture(label: &str) -> Result<Fixture, Box<dyn std::error::Error>> {
        let unique = Uuid::now_v7();
        let root = std::env::temp_dir().join(format!("forge-control-file-{label}-{unique}"));
        let location_root = root.join("location");
        fixture_at(root, &location_root)
    }

    fn fixture_at(
        root: PathBuf,
        location_root: &Path,
    ) -> Result<Fixture, Box<dyn std::error::Error>> {
        let workspace_root = location_root.join("workspace");
        fs::create_dir_all(&workspace_root)?;
        let registry = GlobalRegistry::open(root.join("registry.sqlite3"))?;
        let mut locations = LocationService::new(registry);
        let location_id = LocationId::from_uuid(id(0xC100));
        locations.register_selected_path(location_id, "Location", location_root, timestamp(1)?)?;
        let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
        let workspace_id = WorkspaceId::from_uuid(id(0xC101));
        let activity_id = ActivityId::from_uuid(id(0xC102));
        let runtime_id = RuntimeInstanceId::from_uuid(id(0xC103));
        let lease_until = TimestampMillis::new(
            timestamp_now()?
                .get()
                .checked_add(60_000)
                .ok_or("Activity lease deadline overflow")?,
        )?;
        let mut store = WorkspaceStore::open(
            &layout,
            EstablishWorkspace::new(
                workspace_id,
                location_id,
                WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
                layout.root_fingerprint()?,
                timestamp(2)?,
            ),
        )?;
        store.bootstrap_activity(&BootstrapActivity::new(
            activity_id,
            workspace_id,
            WorkspaceRevision::INITIAL,
            runtime_id,
            lease_until,
            timestamp(3)?,
        ))?;
        drop(store);
        let control = ForgeControl::from_location_service_for_test(
            locations,
            root.join("agent-sessions.sqlite3"),
        );
        let locator = WorkspaceLocator::new(
            location_id,
            LocationRevision::INITIAL,
            Path::new("workspace"),
        )?;
        let scope = control.resolve_workspace(location_id, LocationRevision::INITIAL, &locator)?;
        let observed_at = timestamp(10)?;
        let write_authority = source_write_test_support::seed_source_write_authority(
            &control,
            &scope,
            &source_write_test_support::SourceWriteTestRequest::new(
                activity_id,
                observed_at,
                0xC109,
                &["src/lib.rs"],
            ),
        )?;
        Ok(Fixture {
            root,
            control,
            scope,
            activity_id,
            write_authority,
        })
    }

    fn workspace_root(fixture: &Fixture) -> PathBuf {
        fixture.root.join("location/workspace")
    }
}
