use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use forge_domain::{
    LocationId, LocationName, LocationNameError, LocationRevision, LocationRoot, LocationRootError,
    RegisterLocation, RegisteredLocation, SetLocationState, TimestampMillis,
};
use forge_wire::WorkspaceLocator;
use thiserror::Error;

use crate::discovery::{resolve_locator_candidate, scan_location};
use crate::{WorkspaceCandidate, WorkspaceDiscoveryError};

/// Application-facing repository contract implemented by the durable registry adapter.
pub trait LocationRepository {
    fn register_location(
        &mut self,
        command: &RegisterLocation,
    ) -> Result<RegisteredLocation, LocationRepositoryError>;

    /// List at most [`forge_domain::MAX_LISTED_LOCATIONS`] Locations by name.
    fn list_locations(&self) -> Result<Vec<RegisteredLocation>, LocationRepositoryError>;

    fn get_location(
        &self,
        id: LocationId,
    ) -> Result<Option<RegisteredLocation>, LocationRepositoryError>;

    fn set_location_state(
        &mut self,
        command: &SetLocationState,
    ) -> Result<RegisteredLocation, LocationRepositoryError>;
}

#[derive(Debug, Error)]
pub enum LocationRepositoryError {
    #[error("Location root is already registered as {existing_id}")]
    AlreadyRegistered { existing_id: LocationId },
    #[error("Location identity already exists: {0}")]
    IdentityConflict(LocationId),
    #[error("Location was not found: {0}")]
    NotFound(LocationId),
    #[error("Location revision conflict for {id}: expected {expected}, actual {actual}")]
    RevisionConflict {
        id: LocationId,
        expected: LocationRevision,
        actual: LocationRevision,
    },
    #[error("Location revision overflow for {id} at {current}")]
    RevisionOverflow {
        id: LocationId,
        current: LocationRevision,
    },
    #[error("Location commit for {id} requires durable readback")]
    CommittedUnconfirmed {
        id: LocationId,
        expected_revision: LocationRevision,
        desired_state: forge_domain::LocationState,
        #[source]
        source: Box<dyn Error + Send + Sync>,
    },
    #[error("Location repository operation {operation} failed")]
    Backend {
        operation: &'static str,
        #[source]
        source: Box<dyn Error + Send + Sync>,
    },
}

/// Owner-approved Location registration and Workspace discovery application service.
#[derive(Debug)]
pub struct LocationService<R> {
    repository: R,
}

impl<R> LocationService<R>
where
    R: LocationRepository,
{
    pub const fn new(repository: R) -> Self {
        Self { repository }
    }

    pub fn register_selected_path(
        &mut self,
        id: LocationId,
        name: impl Into<String>,
        selected_path: impl AsRef<Path>,
        observed_at: TimestampMillis,
    ) -> Result<RegisteredLocation, LocationServiceError> {
        let selected_path = selected_path.as_ref();
        let metadata = fs::metadata(selected_path).map_err(|source| {
            LocationServiceError::InspectSelectedPath {
                path: selected_path.to_path_buf(),
                source,
            }
        })?;
        if !metadata.is_dir() {
            return Err(LocationServiceError::SelectedPathIsNotDirectory(
                selected_path.to_path_buf(),
            ));
        }

        let canonical_path = fs::canonicalize(selected_path).map_err(|source| {
            LocationServiceError::CanonicalizeSelectedPath {
                path: selected_path.to_path_buf(),
                source,
            }
        })?;
        let command = RegisterLocation::new(
            id,
            LocationName::new(name)?,
            LocationRoot::from_canonical(canonical_path)?,
            observed_at,
        );
        self.repository
            .register_location(&command)
            .map_err(LocationServiceError::Repository)
    }

    pub fn list_locations(&self) -> Result<Vec<RegisteredLocation>, LocationServiceError> {
        self.repository
            .list_locations()
            .map_err(LocationServiceError::Repository)
    }

    pub fn get_location(
        &self,
        id: LocationId,
    ) -> Result<Option<RegisteredLocation>, LocationServiceError> {
        self.repository
            .get_location(id)
            .map_err(LocationServiceError::Repository)
    }

    pub fn get_current_location(
        &self,
        id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<RegisteredLocation, LocationServiceError> {
        let location = self
            .get_location(id)?
            .ok_or(LocationServiceError::Repository(
                LocationRepositoryError::NotFound(id),
            ))?;
        if location.revision() != expected_revision {
            return Err(LocationServiceError::Repository(
                LocationRepositoryError::RevisionConflict {
                    id,
                    expected: expected_revision,
                    actual: location.revision(),
                },
            ));
        }
        Ok(location)
    }

    /// List the Location root and its direct children at one revision.
    pub fn discover_current(
        &self,
        id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<Vec<WorkspaceCandidate>, LocationServiceError> {
        Ok(scan_location(
            &self.get_current_location(id, expected_revision)?,
        )?)
    }

    /// Resolve a locator only if the Location scan offers it, so ignored
    /// directories and Locations over the candidate limit are refused.
    pub fn resolve_discovered_candidate(
        &self,
        locator: &WorkspaceLocator,
    ) -> Result<WorkspaceCandidate, LocationServiceError> {
        self.discover_current(locator.location_id(), locator.expected_revision())?
            .into_iter()
            .find(|candidate| candidate.relative_root() == locator.relative_root())
            .ok_or_else(|| candidate_not_found(locator))
    }

    /// Resolve a previously encoded locator against the current Location
    /// revision and exact bounded filesystem path.
    ///
    /// The locator is correlation data only: durable Workspace identity and
    /// fingerprint validation belong to the caller opening that Workspace.
    pub fn resolve_locator_current(
        &self,
        locator: &WorkspaceLocator,
    ) -> Result<WorkspaceCandidate, LocationServiceError> {
        let location =
            self.get_current_location(locator.location_id(), locator.expected_revision())?;
        resolve_locator_candidate(&location, locator)?.ok_or_else(|| candidate_not_found(locator))
    }

    pub fn set_location_state(
        &mut self,
        command: &SetLocationState,
    ) -> Result<RegisteredLocation, LocationServiceError> {
        self.repository
            .set_location_state(command)
            .map_err(LocationServiceError::Repository)
    }
}

fn candidate_not_found(locator: &WorkspaceLocator) -> LocationServiceError {
    LocationServiceError::CandidateNotFound {
        location_id: locator.location_id(),
        relative_root: locator.relative_root().to_path_buf(),
    }
}

#[derive(Debug, Error)]
pub enum LocationServiceError {
    #[error("failed to inspect selected Location path {path}")]
    InspectSelectedPath {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("selected Location path is not a directory: {0}")]
    SelectedPathIsNotDirectory(PathBuf),
    #[error("failed to canonicalize selected Location path {path}")]
    CanonicalizeSelectedPath {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    InvalidName(#[from] LocationNameError),
    #[error(transparent)]
    InvalidRoot(#[from] LocationRootError),
    #[error(transparent)]
    Repository(#[from] LocationRepositoryError),
    #[error(transparent)]
    Discovery(#[from] WorkspaceDiscoveryError),
    #[error("Workspace candidate was not found for Location {location_id}: {relative_root}")]
    CandidateNotFound {
        location_id: LocationId,
        relative_root: PathBuf,
    },
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use forge_domain::{
        LocationId, LocationRevision, LocationState, RegisterLocation, RegisteredLocation,
        SetLocationState, TimestampMillis,
    };
    use forge_wire::WorkspaceLocator;
    use uuid::Uuid;

    use super::{
        LocationRepository, LocationRepositoryError, LocationService, LocationServiceError,
        WorkspaceDiscoveryError,
    };

    /// Holds one Location and moves its revision on every state change.
    #[derive(Debug, Default)]
    struct SingleLocation(Option<RegisteredLocation>);

    impl SingleLocation {
        fn store(
            &mut self,
            command: &RegisterLocation,
            state: LocationState,
            revision: LocationRevision,
        ) -> RegisteredLocation {
            self.0
                .insert(RegisteredLocation::from_parts_with_revision(
                    command.id(),
                    command.name().clone(),
                    command.root().clone(),
                    state,
                    command.observed_at(),
                    command.observed_at(),
                    revision,
                ))
                .clone()
        }
    }

    impl LocationRepository for SingleLocation {
        fn register_location(
            &mut self,
            command: &RegisterLocation,
        ) -> Result<RegisteredLocation, LocationRepositoryError> {
            Ok(self.store(command, LocationState::Enabled, LocationRevision::INITIAL))
        }

        fn list_locations(&self) -> Result<Vec<RegisteredLocation>, LocationRepositoryError> {
            Ok(self.0.iter().cloned().collect())
        }

        fn get_location(
            &self,
            _: LocationId,
        ) -> Result<Option<RegisteredLocation>, LocationRepositoryError> {
            Ok(self.0.clone())
        }

        fn set_location_state(
            &mut self,
            command: &SetLocationState,
        ) -> Result<RegisteredLocation, LocationRepositoryError> {
            let not_found = || LocationRepositoryError::NotFound(command.id());
            let current = self.0.clone().ok_or_else(not_found)?;
            let revision = current.revision().checked_next().map_err(|_| not_found())?;
            let register = RegisterLocation::new(
                current.id(),
                current.name().clone(),
                current.root().clone(),
                command.observed_at(),
            );
            Ok(self.store(&register, command.state(), revision))
        }
    }

    struct Fixture {
        root: PathBuf,
        service: LocationService<SingleLocation>,
        location: RegisteredLocation,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ignored = fs::remove_dir_all(&self.root);
        }
    }

    impl Fixture {
        /// One Location with the directories `child` and `replacement`.
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let root = std::env::temp_dir().join(format!("forge-location-{}", Uuid::now_v7()));
            fs::create_dir_all(root.join("child"))?;
            fs::create_dir_all(root.join("replacement"))?;
            let mut service = LocationService::new(SingleLocation::default());
            let location = service.register_selected_path(
                LocationId::from_uuid(Uuid::now_v7()),
                "Location",
                &root,
                TimestampMillis::new(1)?,
            )?;
            Ok(Self {
                root,
                service,
                location,
            })
        }

        fn disable(&mut self) -> Result<RegisteredLocation, Box<dyn std::error::Error>> {
            Ok(self.service.set_location_state(&SetLocationState::new(
                self.location.id(),
                self.location.revision(),
                LocationState::Disabled,
                TimestampMillis::new(2)?,
            ))?)
        }

        fn locator(
            &self,
            revision: LocationRevision,
            relative_root: &str,
        ) -> Result<WorkspaceLocator, Box<dyn std::error::Error>> {
            Ok(WorkspaceLocator::new(
                self.location.id(),
                revision,
                relative_root,
            )?)
        }
    }

    #[test]
    fn registration_refuses_a_file_and_stores_the_canonical_symlink_target()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = Fixture::new()?;
        let id = LocationId::from_uuid(Uuid::now_v7());
        let observed_at = TimestampMillis::new(1)?;
        let mut service = LocationService::new(SingleLocation::default());

        let file = fixture.root.join("not-a-location.txt");
        fs::write(&file, "not a directory")?;
        assert!(matches!(
            service.register_selected_path(id, "File", &file, observed_at),
            Err(LocationServiceError::SelectedPathIsNotDirectory(path)) if path == file
        ));

        let selected = fixture.root.join("selected");
        symlink(fixture.root.join("child"), &selected)?;
        let location = service.register_selected_path(id, "Symlink", &selected, observed_at)?;
        assert_eq!(
            location.root().as_path(),
            fs::canonicalize(fixture.root.join("child"))?
        );
        Ok(())
    }

    #[test]
    fn stale_revision_is_refused_before_the_filesystem_is_read()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut fixture = Fixture::new()?;
        let disabled = fixture.disable()?;
        fs::remove_dir_all(&fixture.root)?;
        assert!(matches!(
            fixture
                .service
                .discover_current(fixture.location.id(), fixture.location.revision()),
            Err(LocationServiceError::Repository(
                LocationRepositoryError::RevisionConflict { actual, .. }
            )) if actual == disabled.revision()
        ));
        Ok(())
    }

    #[test]
    fn locator_resolution_refuses_ignored_removed_symlinked_and_disabled_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut fixture = Fixture::new()?;
        let revision = fixture.location.revision();
        let child = fixture.root.join("child");
        let locator = fixture.locator(revision, "child")?;
        for candidate in [
            fixture.service.resolve_discovered_candidate(&locator)?,
            fixture.service.resolve_locator_current(&locator)?,
        ] {
            assert_eq!(candidate.absolute_root(), fs::canonicalize(&child)?);
        }

        fs::create_dir(fixture.root.join("target"))?;
        assert!(matches!(
            fixture
                .service
                .resolve_discovered_candidate(&fixture.locator(revision, "target")?),
            Err(LocationServiceError::CandidateNotFound { .. })
        ));

        fs::remove_dir(&child)?;
        for symlinked in [false, true] {
            if symlinked {
                symlink(fixture.root.join("replacement"), &child)?;
            }
            for resolved in [
                fixture.service.resolve_discovered_candidate(&locator),
                fixture.service.resolve_locator_current(&locator),
            ] {
                assert!(matches!(
                    resolved,
                    Err(LocationServiceError::CandidateNotFound { .. })
                ));
            }
        }

        let disabled = fixture.disable()?;
        assert!(matches!(
            fixture
                .service
                .resolve_locator_current(&fixture.locator(disabled.revision(), ".")?),
            Err(LocationServiceError::Discovery(
                WorkspaceDiscoveryError::LocationDisabled(id)
            )) if id == disabled.id()
        ));
        Ok(())
    }
}
