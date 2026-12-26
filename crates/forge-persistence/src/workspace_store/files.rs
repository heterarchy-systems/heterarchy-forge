//! Physical identity of the state root, the database and its sidecars.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use forge_domain::WorkspaceRootFingerprint;
use forge_workspace::{ObservedRootBinding, StateLayoutError, WorkspaceStateLayout};

use super::WorkspaceStoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileIdentity {
    device: u64,
    inode: u64,
}

/// File identity plus the metadata that changes when its content does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileObservation {
    identity: FileIdentity,
    size: u64,
    modified: SystemTime,
}

/// The paths and identities one connection was opened against.
#[derive(Debug)]
pub(super) struct LiveBinding {
    pub(super) root: ObservedRootBinding,
    workspace_root: PathBuf,
    state_root: PathBuf,
    state_root_identity: FileIdentity,
    pub(super) database: PathBuf,
    database_identity: FileIdentity,
    wal_identity: Option<FileIdentity>,
    shm_identity: Option<FileIdentity>,
}

impl LiveBinding {
    pub(super) fn capture(
        root: ObservedRootBinding,
        workspace_root: &Path,
        state_root: &Path,
        database: PathBuf,
    ) -> Result<Self, WorkspaceStoreError> {
        let database_identity = inspect_file(&database)?
            .ok_or_else(|| WorkspaceStoreError::MissingDatabase(database.clone()))?;
        let mut binding = Self {
            root,
            workspace_root: workspace_root.to_path_buf(),
            state_root: state_root.to_path_buf(),
            state_root_identity: inspect_directory(state_root)?,
            database,
            database_identity,
            wal_identity: None,
            shm_identity: None,
        };
        binding.capture_sidecars()?;
        Ok(binding)
    }

    pub(super) fn capture_sidecars(&mut self) -> Result<(), WorkspaceStoreError> {
        self.wal_identity = inspect_file(&sidecar_path(&self.database, "-wal"))?;
        self.shm_identity = inspect_file(&sidecar_path(&self.database, "-shm"))?;
        Ok(())
    }

    /// Whether a WAL is active. A WAL without its shared memory, or the
    /// reverse, is refused.
    pub(super) fn has_wal(&self) -> Result<bool, WorkspaceStoreError> {
        if self.wal_identity.is_some() == self.shm_identity.is_some() {
            Ok(self.wal_identity.is_some())
        } else {
            Err(WorkspaceStoreError::DatabaseSidecarPairMismatch {
                wal: sidecar_path(&self.database, "-wal"),
                shm: sidecar_path(&self.database, "-shm"),
            })
        }
    }

    pub(super) fn ensure(&self) -> Result<(), WorkspaceStoreError> {
        if inspect_directory(&self.state_root)? != self.state_root_identity {
            return Err(WorkspaceStoreError::StateRootChanged(
                self.state_root.clone(),
            ));
        }
        let expected = self.root.stable_fingerprint();
        let observed = observe_root_fingerprint(&self.workspace_root)?;
        if observed != expected {
            return Err(WorkspaceStoreError::WorkspaceRootFingerprintChanged {
                expected,
                observed,
            });
        }
        if inspect_file(&self.database)? != Some(self.database_identity) {
            return Err(WorkspaceStoreError::DatabasePathChanged(
                self.database.clone(),
            ));
        }
        // SQLite may create or remove a sidecar; only a replaced one fails.
        for (suffix, expected) in [("-wal", self.wal_identity), ("-shm", self.shm_identity)] {
            let path = sidecar_path(&self.database, suffix);
            if let (Some(expected), Some(observed)) = (expected, inspect_file(&path)?)
                && expected != observed
            {
                return Err(WorkspaceStoreError::DatabasePathChanged(path));
            }
        }
        Ok(())
    }
}

pub(super) fn sidecar_path(database: &Path, suffix: &str) -> PathBuf {
    let mut path = database.as_os_str().to_os_string();
    path.push(suffix);
    PathBuf::from(path)
}

pub(super) fn inspect_file(path: &Path) -> Result<Option<FileIdentity>, WorkspaceStoreError> {
    Ok(observe_file(path)?.map(|observation| observation.identity))
}

/// Observe a regular, singly linked file; `None` when it does not exist.
pub(super) fn observe_file(path: &Path) -> Result<Option<FileObservation>, WorkspaceStoreError> {
    let metadata_error = |source| WorkspaceStoreError::DatabasePathMetadata {
        path: path.to_path_buf(),
        source,
    };
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(metadata_error(source)),
    };
    if metadata.file_type().is_symlink() {
        return Err(WorkspaceStoreError::DatabasePathSymlink(path.to_path_buf()));
    }
    if !metadata.is_file() {
        return Err(WorkspaceStoreError::DatabasePathNotRegular(
            path.to_path_buf(),
        ));
    }
    if metadata.nlink() != 1 {
        return Err(WorkspaceStoreError::DatabasePathHardlink {
            path: path.to_path_buf(),
            links: metadata.nlink(),
        });
    }
    Ok(Some(FileObservation {
        identity: identity(&metadata),
        size: metadata.len(),
        modified: metadata.modified().map_err(metadata_error)?,
    }))
}

fn inspect_directory(path: &Path) -> Result<FileIdentity, WorkspaceStoreError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|source| WorkspaceStoreError::StateRootMetadata {
            path: path.to_path_buf(),
            source,
        })?;
    if metadata.file_type().is_symlink() {
        return Err(WorkspaceStoreError::StateRootSymlink(path.to_path_buf()));
    }
    if !metadata.is_dir() {
        return Err(WorkspaceStoreError::StateRootNotDirectory(
            path.to_path_buf(),
        ));
    }
    Ok(identity(&metadata))
}

fn identity(metadata: &fs::Metadata) -> FileIdentity {
    FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

fn observe_root_fingerprint(path: &Path) -> Result<WorkspaceRootFingerprint, WorkspaceStoreError> {
    WorkspaceStateLayout::observe_root_fingerprint(path).map_err(|source| match source {
        StateLayoutError::WorkspaceFingerprintRootIsSymlink(path) => {
            WorkspaceStoreError::WorkspaceRootSymlink(path)
        }
        StateLayoutError::WorkspaceFingerprintRootNotDirectory(path) => {
            WorkspaceStoreError::WorkspaceRootNotDirectory(path)
        }
        StateLayoutError::WorkspaceFingerprintRootMoved { stored, observed } => {
            WorkspaceStoreError::WorkspaceRootCanonicalPathChanged {
                expected: stored,
                observed,
            }
        }
        StateLayoutError::ReadWorkspaceFingerprint { path, source } => {
            WorkspaceStoreError::WorkspaceRootMetadata { path, source }
        }
        other => WorkspaceStoreError::LayoutFingerprintObservation { source: other },
    })
}
