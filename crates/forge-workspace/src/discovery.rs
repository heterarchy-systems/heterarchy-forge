use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use forge_domain::{LocationId, LocationState, RegisteredLocation};
use forge_wire::WorkspaceLocator;
use thiserror::Error;

const MAX_WORKSPACE_CANDIDATES: usize = 256;

/// Directories that are never a Workspace, besides every hidden one.
const GENERATED_DIRECTORIES: [&str; 8] = [
    "target",
    "dist",
    "build",
    "node_modules",
    "coverage",
    "tmp",
    "__pycache__",
    "venv",
];

/// Bounded, read-only filesystem observation. Possession of this value never
/// grants Workspace registration or write authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceCandidate {
    relative_root: PathBuf,
    absolute_root: PathBuf,
    display_label: String,
}

impl WorkspaceCandidate {
    pub fn relative_root(&self) -> &Path {
        &self.relative_root
    }

    pub fn absolute_root(&self) -> &Path {
        &self.absolute_root
    }

    pub fn display_label(&self) -> &str {
        &self.display_label
    }
}

/// List the Location root, then its direct children in native-byte order.
pub(crate) fn scan_location(
    location: &RegisteredLocation,
) -> Result<Vec<WorkspaceCandidate>, WorkspaceDiscoveryError> {
    let location_root = validate_location_root(location)?;
    let mut candidates = vec![root_candidate(location, location_root)];
    let entries =
        fs::read_dir(location_root).map_err(|source| WorkspaceDiscoveryError::ReadLocation {
            path: location_root.to_path_buf(),
            source,
        })?;
    let mut directories = 1;
    for entry in entries {
        let entry = entry.map_err(|source| WorkspaceDiscoveryError::ReadEntry {
            path: location_root.to_path_buf(),
            source,
        })?;
        let file_type =
            entry
                .file_type()
                .map_err(|source| WorkspaceDiscoveryError::InspectEntry {
                    path: entry.path(),
                    source,
                })?;
        if !file_type.is_dir() {
            continue;
        }
        if directories == MAX_WORKSPACE_CANDIDATES {
            return Err(WorkspaceDiscoveryError::TooManyCandidates {
                maximum: MAX_WORKSPACE_CANDIDATES,
            });
        }
        directories += 1;
        if !is_ignored_directory(&entry.file_name()) {
            candidates.push(child_candidate(location_root, &entry.file_name())?);
        }
    }
    candidates[1..].sort_unstable_by(|left, right| {
        left.relative_root
            .as_os_str()
            .cmp(right.relative_root.as_os_str())
    });
    Ok(candidates)
}

fn validate_location_root(location: &RegisteredLocation) -> Result<&Path, WorkspaceDiscoveryError> {
    if location.state() != LocationState::Enabled {
        return Err(WorkspaceDiscoveryError::LocationDisabled(location.id()));
    }

    let stored_root = location.root().as_path();
    let metadata = fs::metadata(stored_root).map_err(|source| {
        WorkspaceDiscoveryError::LocationUnavailable {
            path: stored_root.to_path_buf(),
            source,
        }
    })?;
    if !metadata.is_dir() {
        return Err(WorkspaceDiscoveryError::LocationIsNotDirectory(
            stored_root.to_path_buf(),
        ));
    }

    let observed_root = fs::canonicalize(stored_root).map_err(|source| {
        WorkspaceDiscoveryError::CanonicalizeLocation {
            path: stored_root.to_path_buf(),
            source,
        }
    })?;
    if observed_root != stored_root {
        return Err(WorkspaceDiscoveryError::LocationIdentityMoved {
            stored: stored_root.to_path_buf(),
            observed: observed_root,
        });
    }
    Ok(stored_root)
}

pub(crate) fn resolve_locator_candidate(
    location: &RegisteredLocation,
    locator: &WorkspaceLocator,
) -> Result<Option<WorkspaceCandidate>, WorkspaceDiscoveryError> {
    let location_root = validate_location_root(location)?;
    if locator.relative_root() == Path::new(".") {
        return Ok(Some(root_candidate(location, location_root)));
    }

    let child_path = location_root.join(locator.relative_root());
    match fs::symlink_metadata(&child_path) {
        Ok(metadata) if metadata.is_dir() => {
            child_candidate(location_root, locator.relative_root().as_os_str()).map(Some)
        }
        Ok(_) => Ok(None),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(WorkspaceDiscoveryError::InspectEntry {
            path: child_path,
            source,
        }),
    }
}

fn root_candidate(location: &RegisteredLocation, location_root: &Path) -> WorkspaceCandidate {
    WorkspaceCandidate {
        relative_root: PathBuf::from("."),
        absolute_root: location_root.to_path_buf(),
        display_label: location.name().as_str().to_owned(),
    }
}

fn child_candidate(
    location_root: &Path,
    name: &OsStr,
) -> Result<WorkspaceCandidate, WorkspaceDiscoveryError> {
    let child_path = location_root.join(name);
    let canonical_child = fs::canonicalize(&child_path).map_err(|source| {
        WorkspaceDiscoveryError::CanonicalizeChild {
            path: child_path,
            source,
        }
    })?;
    if !canonical_child.starts_with(location_root) {
        return Err(WorkspaceDiscoveryError::ChildEscapesLocation {
            child: canonical_child,
            location_root: location_root.to_path_buf(),
        });
    }
    Ok(WorkspaceCandidate {
        relative_root: PathBuf::from(name),
        absolute_root: canonical_child,
        display_label: name.to_string_lossy().into_owned(),
    })
}

fn is_ignored_directory(name: &OsStr) -> bool {
    name.as_bytes().starts_with(b".")
        || GENERATED_DIRECTORIES
            .iter()
            .any(|generated| name.eq_ignore_ascii_case(generated))
}

#[derive(Debug, Error)]
pub enum WorkspaceDiscoveryError {
    #[error("Location is disabled: {0}")]
    LocationDisabled(LocationId),
    #[error("Location is unavailable: {path}")]
    LocationUnavailable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Location root is not a directory: {0}")]
    LocationIsNotDirectory(PathBuf),
    #[error("failed to canonicalize Location root {path}")]
    CanonicalizeLocation {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Location root moved: stored={stored}, observed={observed}")]
    LocationIdentityMoved { stored: PathBuf, observed: PathBuf },
    #[error("failed to read Location root {path}")]
    ReadLocation {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read an entry under Location root {path}")]
    ReadEntry {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to inspect candidate {path}")]
    InspectEntry {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to canonicalize direct child candidate {path}")]
    CanonicalizeChild {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("direct child candidate escapes Location: child={child}, root={location_root}")]
    ChildEscapesLocation {
        child: PathBuf,
        location_root: PathBuf,
    },
    #[error("Location exposes more than the supported {maximum} Workspace candidates")]
    TooManyCandidates { maximum: usize },
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::scan_location;
    use forge_domain::{
        LocationId, LocationName, LocationRevision, LocationRoot, LocationState,
        RegisteredLocation, TimestampMillis,
    };

    #[test]
    fn scan_lists_sorted_children_without_hidden_generated_or_symlink_dirs()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("scan")?;
        for name in [
            "B",
            "A",
            ".hidden",
            ".git",
            ".heterarchy-forge",
            "Target",
            "dist",
            "build",
            "node_modules",
            "coverage",
            "tmp",
            "__pycache__",
            "venv",
        ] {
            fs::create_dir_all(root.join(name))?;
        }
        symlink(root.join("A"), root.join("linked-a"))?;

        let candidates = scan_location(&registered_location(&root, LocationState::Enabled)?)?;
        let relative_roots: Vec<_> = candidates
            .iter()
            .map(super::WorkspaceCandidate::relative_root)
            .collect();
        assert_eq!(relative_roots, [".", "A", "B"].map(Path::new));

        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn disabled_location_is_not_scanned() -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("disabled")?;
        fs::create_dir_all(&root)?;
        let location = registered_location(&root, LocationState::Disabled)?;
        assert!(matches!(
            scan_location(&location),
            Err(super::WorkspaceDiscoveryError::LocationDisabled(id)) if id == location.id()
        ));
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn stored_root_identity_failures_are_rejected_without_repair_or_scan()
    -> Result<(), Box<dyn std::error::Error>> {
        let symlink_root = unique_test_root("identity-symlink")?;
        let stored = symlink_root.join("stored");
        let target = symlink_root.join("target");
        fs::create_dir_all(&stored)?;
        fs::create_dir_all(target.join("child"))?;
        let canonical_stored = fs::canonicalize(&stored)?;
        let canonical_target = fs::canonicalize(&target)?;
        let location = registered_location(&stored, LocationState::Enabled)?;
        fs::remove_dir(&stored)?;
        symlink(&target, &stored)?;

        let symlink_result = scan_location(&location);
        assert!(matches!(
            symlink_result,
            Err(super::WorkspaceDiscoveryError::LocationIdentityMoved {
                stored: observed_stored,
                observed
            }) if observed_stored == canonical_stored && observed == canonical_target
        ));
        fs::remove_dir_all(symlink_root)?;

        let deleted_root = unique_test_root("identity-deleted")?;
        fs::create_dir_all(&deleted_root)?;
        let canonical_deleted_root = fs::canonicalize(&deleted_root)?;
        let deleted_location = registered_location(&deleted_root, LocationState::Enabled)?;
        fs::remove_dir_all(&deleted_root)?;
        assert!(matches!(
            scan_location(&deleted_location),
            Err(super::WorkspaceDiscoveryError::LocationUnavailable { path, .. })
                if path == canonical_deleted_root
        ));

        let file_root = unique_test_root("identity-file")?;
        fs::create_dir_all(&file_root)?;
        let canonical_file_root = fs::canonicalize(&file_root)?;
        let file_location = registered_location(&file_root, LocationState::Enabled)?;
        fs::remove_dir(&file_root)?;
        fs::write(&file_root, "replacement")?;
        assert!(matches!(
            scan_location(&file_location),
            Err(super::WorkspaceDiscoveryError::LocationIsNotDirectory(path))
                if path == canonical_file_root
        ));
        fs::remove_file(file_root)?;
        Ok(())
    }

    fn registered_location(
        root: &Path,
        state: LocationState,
    ) -> Result<RegisteredLocation, Box<dyn std::error::Error>> {
        let canonical_root = fs::canonicalize(root)?;
        Ok(RegisteredLocation::from_parts_with_revision(
            LocationId::from_uuid(uuid::Uuid::from_u128(1)),
            LocationName::new("Root Location")?,
            LocationRoot::from_canonical(canonical_root)?,
            state,
            TimestampMillis::new(1)?,
            TimestampMillis::new(1)?,
            LocationRevision::INITIAL,
        ))
    }

    fn unique_test_root(label: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        Ok(std::env::temp_dir().join(format!("heterarchy-forge-{label}-{unique}")))
    }
}
