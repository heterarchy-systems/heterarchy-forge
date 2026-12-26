use std::io;
use std::path::PathBuf;

use forge_domain::{LocationId, WorkspaceRevision, WorkspaceRootFingerprint};
use forge_workspace::{StateLayoutError, WorkspaceStateGateError};
use thiserror::Error;

/// Errors raised by one Workspace database.
#[derive(Debug, Error)]
pub enum WorkspaceStoreError {
    #[error("Workspace relocation blocked: {0}")]
    RelocationBlocked(&'static str),
    #[error(transparent)]
    StateGate(#[from] WorkspaceStateGateError),
    #[error("Workspace state database is missing: {0}")]
    MissingDatabase(PathBuf),
    #[error("Workspace state database is fresh and has not been established")]
    FreshDatabase,
    #[error("failed to open Workspace state database {path}")]
    Open {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("Workspace database has application id {actual:#x}; expected {expected:#x}")]
    DatabaseOwnershipMismatch { actual: i64, expected: i64 },
    #[error("Workspace database is non-empty but has no Forge ownership marker")]
    UnownedDatabase,
    #[error("Workspace schema is damaged: {detail}")]
    DamagedSchema { detail: String },
    #[error(
        "Workspace schema version {actual} is not supported; this build accepts versions {oldest} to {newest}"
    )]
    UnsupportedSchemaVersion {
        actual: i64,
        oldest: i64,
        newest: i64,
    },
    #[error("persisted Workspace field {field} is {actual} bytes; maximum is {maximum}")]
    PersistedFieldTooLarge {
        field: &'static str,
        actual: usize,
        maximum: usize,
    },
    #[error("persisted Workspace field {field} has {actual} bytes; expected exactly {expected}")]
    PersistedFieldLengthInvalid {
        field: &'static str,
        actual: usize,
        expected: usize,
    },
    #[error("persisted Workspace field {field} is invalid: {detail}")]
    CorruptRecord { field: &'static str, detail: String },
    #[error("input Workspace root is {actual} bytes; maximum is {maximum}")]
    InputRootTooLarge { actual: usize, maximum: usize },
    #[error("Workspace database path is a symbolic link: {0}")]
    DatabasePathSymlink(PathBuf),
    #[error("Workspace database path is not a regular file: {0}")]
    DatabasePathNotRegular(PathBuf),
    #[error("Workspace database path has {links} hard links: {path}")]
    DatabasePathHardlink { path: PathBuf, links: u64 },
    #[error("failed to inspect Workspace database path {path}: {source}")]
    DatabasePathMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace database sidecar exists without its main database: {0}")]
    DatabaseSidecarWithoutMain(PathBuf),
    #[error("Workspace database WAL/SHM sidecars are incomplete: WAL {wal}, SHM {shm}")]
    DatabaseSidecarPairMismatch { wal: PathBuf, shm: PathBuf },
    #[error("Workspace database path identity changed: {0}")]
    DatabasePathChanged(PathBuf),
    #[error("Workspace state root is a symbolic link: {0}")]
    StateRootSymlink(PathBuf),
    #[error("Workspace state root is not a directory: {0}")]
    StateRootNotDirectory(PathBuf),
    #[error("failed to inspect Workspace state root {path}: {source}")]
    StateRootMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace state root physical identity changed: {0}")]
    StateRootChanged(PathBuf),
    #[error("Workspace root is a symbolic link: {0}")]
    WorkspaceRootSymlink(PathBuf),
    #[error("Workspace root is not a directory: {0}")]
    WorkspaceRootNotDirectory(PathBuf),
    #[error("failed to inspect Workspace root {path}: {source}")]
    WorkspaceRootMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace root canonical path changed from {expected} to {observed}")]
    WorkspaceRootCanonicalPathChanged {
        expected: PathBuf,
        observed: PathBuf,
    },
    #[error("Workspace root fingerprint changed")]
    WorkspaceRootFingerprintChanged {
        expected: WorkspaceRootFingerprint,
        observed: WorkspaceRootFingerprint,
    },
    #[error("Workspace command root {command_root} does not match state layout root {layout_root}")]
    LayoutRootMismatch {
        layout_root: PathBuf,
        command_root: PathBuf,
    },
    #[error("failed to observe Workspace layout root fingerprint")]
    LayoutFingerprintObservation {
        #[source]
        source: StateLayoutError,
    },
    #[error("Workspace root fingerprint does not match layout observation")]
    LayoutFingerprintMismatch {
        expected: WorkspaceRootFingerprint,
        observed: WorkspaceRootFingerprint,
    },
    #[error("SQLite runtime policy {setting} is {actual}; expected {expected}")]
    UnhealthyConfiguration {
        setting: &'static str,
        actual: String,
        expected: &'static str,
    },
    #[error("Workspace identity row is missing")]
    WorkspaceIdentityMissing,
    #[error("Workspace Location binding conflict: stored {stored}, requested {requested}")]
    LocationBindingConflict {
        stored: LocationId,
        requested: LocationId,
    },
    #[error("Workspace root fingerprint conflict: expected {expected:?}, observed {observed:?}")]
    WorkspaceRootBindingConflict {
        expected: WorkspaceRootFingerprint,
        observed: WorkspaceRootFingerprint,
    },
    #[error("existing Workspace binding does not match the observed state layout")]
    ExistingWorkspaceBindingMismatch {
        stored_root: PathBuf,
        observed_root: PathBuf,
        stored_fingerprint: WorkspaceRootFingerprint,
        observed_fingerprint: WorkspaceRootFingerprint,
    },
    #[error("Workspace revision overflow at {current}")]
    WorkspaceRevisionOverflow { current: WorkspaceRevision },
    /// Raised from the registration commit onwards. Every other error means
    /// that this call registered nothing.
    #[error("Workspace registration may have been committed")]
    CommitUnconfirmed(#[source] Box<WorkspaceStoreError>),
}

impl WorkspaceStoreError {
    pub(super) fn commit_unconfirmed(error: impl Into<Self>) -> Self {
        Self::CommitUnconfirmed(Box::new(error.into()))
    }
}
