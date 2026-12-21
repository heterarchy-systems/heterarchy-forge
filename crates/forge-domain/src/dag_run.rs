//! Typed, deterministic DAG run, member, and workspace-mode models.

use std::fmt;
use std::str::FromStr;

use crate::{GitCommitId, WorkspaceRelativePath};
use thiserror::Error;
use uuid::Uuid;

pub const MAX_DAG_RUN_SCOPED_REPOSITORIES: usize = 32;
pub const MAX_DAG_RUN_SCOPED_UNTRACKED_PATHS: usize = 4_096;
pub const MAX_DAG_RUN_SCOPED_PATH_BYTES: usize = 512 * 1024;
pub const MAX_DAG_RUN_CANDIDATE_CHANGES: usize = 64;
pub const MAX_DAG_RUN_CANDIDATE_BYTES: usize = 128 * 1024;
pub const MAX_DAG_RUN_CANDIDATE_PATH_BYTES: usize = 64 * 1024;

/// One exact file replacement or deletion proposed for a scoped DAG-run candidate.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagRunCandidateFileChange {
    Write {
        path: WorkspaceRelativePath,
        bytes: Vec<u8>,
        executable: bool,
    },
    Delete {
        path: WorkspaceRelativePath,
    },
}

impl DagRunCandidateFileChange {
    pub const fn path(&self) -> &WorkspaceRelativePath {
        match self {
            Self::Write { path, .. } | Self::Delete { path } => path,
        }
    }
}

/// Canonically ordered, bounded exact input for one Forge-admitted candidate.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunCandidateProposal {
    changes: Vec<DagRunCandidateFileChange>,
    digest: [u8; 32],
}

impl DagRunCandidateProposal {
    pub fn new(
        mut changes: Vec<DagRunCandidateFileChange>,
    ) -> Result<Self, DagRunCandidateProposalError> {
        if changes.is_empty() {
            return Err(DagRunCandidateProposalError::Empty);
        }
        if changes.len() > MAX_DAG_RUN_CANDIDATE_CHANGES {
            return Err(DagRunCandidateProposalError::TooManyChanges);
        }
        changes.sort_by(|left, right| left.path().cmp(right.path()));
        let mut bytes = 0_usize;
        let mut path_bytes = 0_usize;
        for (index, change) in changes.iter().enumerate() {
            let path = change.path().as_path();
            if path.to_str().is_none() {
                return Err(DagRunCandidateProposalError::NonUtf8Path);
            }
            path_bytes = path_bytes
                .checked_add(path.as_os_str().as_encoded_bytes().len())
                .ok_or(DagRunCandidateProposalError::PathCapacity)?;
            if path_bytes > MAX_DAG_RUN_CANDIDATE_PATH_BYTES {
                return Err(DagRunCandidateProposalError::PathCapacity);
            }
            if index > 0 {
                let previous = changes[index - 1].path().as_path();
                if previous == path {
                    return Err(DagRunCandidateProposalError::DuplicatePath);
                }
                if previous.starts_with(path) || path.starts_with(previous) {
                    return Err(DagRunCandidateProposalError::OverlappingPaths);
                }
            }
            if let DagRunCandidateFileChange::Write { bytes: content, .. } = change {
                bytes = bytes
                    .checked_add(content.len())
                    .ok_or(DagRunCandidateProposalError::ByteCapacity)?;
                if bytes > MAX_DAG_RUN_CANDIDATE_BYTES {
                    return Err(DagRunCandidateProposalError::ByteCapacity);
                }
            }
        }
        let digest = digest_candidate_changes(&changes);
        Ok(Self { changes, digest })
    }

    pub fn changes(&self) -> &[DagRunCandidateFileChange] {
        &self.changes
    }

    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DagRunCandidateProposalError {
    #[error("DAG run candidate proposal must contain at least one file change")]
    Empty,
    #[error("DAG run candidate proposal exceeds its file-count bound")]
    TooManyChanges,
    #[error("DAG run candidate proposal exceeds its byte bound")]
    ByteCapacity,
    #[error("DAG run candidate proposal exceeds its path-byte bound")]
    PathCapacity,
    #[error("DAG run candidate proposal contains a duplicate path")]
    DuplicatePath,
    #[error("DAG run candidate proposal contains overlapping file paths")]
    OverlappingPaths,
    #[error("DAG run candidate proposal path is not valid UTF-8")]
    NonUtf8Path,
}

fn digest_candidate_changes(changes: &[DagRunCandidateFileChange]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"heterarchy-forge:dag-run-candidate-proposal:v1\0");
    hash.update(
        &u64::try_from(changes.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for change in changes {
        let path = change.path().as_path().as_os_str().as_encoded_bytes();
        hash.update(&u64::try_from(path.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(path);
        match change {
            DagRunCandidateFileChange::Write {
                bytes, executable, ..
            } => {
                hash.update(&[1, u8::from(*executable)]);
                hash.update(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
                hash.update(bytes);
            }
            DagRunCandidateFileChange::Delete { .. } => {
                hash.update(&[2]);
            }
        }
    }
    *hash.finalize().as_bytes()
}

macro_rules! uuid_identity {
    ($name:ident, $error:ident, $message:literal) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(Uuid);

        impl $name {
            /// Wrap a validated UUID value as a typed identity.
            pub const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            /// Return the underlying UUID value.
            pub const fn into_uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }

        impl FromStr for $name {
            type Err = $error;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(value)
                    .map(Self)
                    .map_err($error::InvalidUuid)
            }
        }

        #[derive(Debug, Error)]
        pub enum $error {
            #[error($message)]
            InvalidUuid(#[source] uuid::Error),
        }
    };
}

uuid_identity!(DagRunId, DagRunIdParseError, "invalid DAG run UUID");
uuid_identity!(
    DagRunCandidateAdmissionId,
    DagRunCandidateAdmissionIdParseError,
    "invalid DAG run candidate admission UUID"
);
uuid_identity!(
    DagRunCandidateSettlementId,
    DagRunCandidateSettlementIdParseError,
    "invalid DAG run candidate settlement UUID"
);
uuid_identity!(
    DagRunMemberId,
    DagRunMemberIdParseError,
    "invalid DAG run member UUID"
);

/// Workspace isolation mode assigned to a DAG run member.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DagRunWorkspaceMode {
    /// Read/verify-only view pinned to a baseline or converged candidate tree.
    Inherit,
    /// Isolated external worktree backed by `dag-store.git`.
    Share,
    /// Isolated standalone Git clone outside `<workspace_root>` with independent `.git` metadata.
    Branch,
}

impl DagRunWorkspaceMode {
    /// Return the canonical lowercase storage/wire tag for this mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::Share => "share",
            Self::Branch => "branch",
        }
    }
}

impl fmt::Display for DagRunWorkspaceMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for DagRunWorkspaceMode {
    type Err = DagRunWorkspaceModeParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "inherit" => Ok(Self::Inherit),
            "share" => Ok(Self::Share),
            "branch" => Ok(Self::Branch),
            _ => Err(DagRunWorkspaceModeParseError {
                value: value.to_owned(),
            }),
        }
    }
}

/// Invalid DAG run workspace mode tag encountered while parsing.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid DAG run workspace mode {value:?}")]
pub struct DagRunWorkspaceModeParseError {
    value: String,
}

/// Explicit bounded input for a Forge-owned DAG-run source snapshot.
///
/// Tracked files are taken from each listed repository's working tree. Only
/// the listed untracked paths are added. All paths are relative to the
/// registered Workspace root.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunScopedSource {
    repositories: Vec<DagRunScopedRepository>,
    digest: [u8; 32],
}

impl DagRunScopedSource {
    /// Canonicalize an exact set of repository roots and explicitly selected
    /// untracked paths.
    pub fn new(
        mut repositories: Vec<DagRunScopedRepository>,
    ) -> Result<Self, DagRunScopedSourceError> {
        if repositories.is_empty() || repositories.len() > MAX_DAG_RUN_SCOPED_REPOSITORIES {
            return Err(DagRunScopedSourceError::RepositoryCount);
        }
        repositories.sort_by(|left, right| left.root.cmp(&right.root));
        if repositories.windows(2).any(|pair| {
            pair[0].root == pair[1].root
                || pair[0].root.as_path().starts_with(pair[1].root.as_path())
                || pair[1].root.as_path().starts_with(pair[0].root.as_path())
        }) {
            return Err(DagRunScopedSourceError::OverlappingRepositoryRoots);
        }
        let mut untracked_path_count = 0_usize;
        let mut path_bytes = 0_usize;
        let mut all_paths = std::collections::BTreeSet::new();
        for repository in &repositories {
            validate_scope_path(&repository.root)?;
            path_bytes = path_bytes
                .checked_add(
                    repository
                        .root
                        .as_path()
                        .as_os_str()
                        .as_encoded_bytes()
                        .len(),
                )
                .ok_or(DagRunScopedSourceError::PathBytes)?;
            untracked_path_count = untracked_path_count
                .checked_add(repository.untracked_paths.len())
                .ok_or(DagRunScopedSourceError::UntrackedPathCount)?;
            for path in &repository.untracked_paths {
                validate_scope_path(path)?;
                path_bytes = path_bytes
                    .checked_add(path.as_path().as_os_str().as_encoded_bytes().len())
                    .ok_or(DagRunScopedSourceError::PathBytes)?;
                if path == &repository.root
                    || !path.as_path().starts_with(repository.root.as_path())
                {
                    return Err(DagRunScopedSourceError::UntrackedPathOutsideRepository);
                }
                if !all_paths.insert(path.clone()) {
                    return Err(DagRunScopedSourceError::DuplicateUntrackedPath);
                }
            }
        }
        if untracked_path_count > MAX_DAG_RUN_SCOPED_UNTRACKED_PATHS {
            return Err(DagRunScopedSourceError::UntrackedPathCount);
        }
        if path_bytes > MAX_DAG_RUN_SCOPED_PATH_BYTES {
            return Err(DagRunScopedSourceError::PathBytes);
        }
        let digest = digest_scoped_source(&repositories)?;
        Ok(Self {
            repositories,
            digest,
        })
    }

    pub fn repositories(&self) -> &[DagRunScopedRepository] {
        &self.repositories
    }

    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// One canonical repository root and the exact additional untracked files to
/// include in a scoped DAG-run input.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunScopedRepository {
    root: WorkspaceRelativePath,
    expected_head: GitCommitId,
    untracked_paths: Vec<WorkspaceRelativePath>,
}

impl DagRunScopedRepository {
    pub fn new(
        root: WorkspaceRelativePath,
        expected_head: GitCommitId,
        mut untracked_paths: Vec<WorkspaceRelativePath>,
    ) -> Result<Self, DagRunScopedSourceError> {
        validate_scope_path(&root)?;
        untracked_paths.sort();
        if untracked_paths.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(DagRunScopedSourceError::DuplicateUntrackedPath);
        }
        for path in &untracked_paths {
            validate_scope_path(path)?;
            if path == &root || !path.as_path().starts_with(root.as_path()) {
                return Err(DagRunScopedSourceError::UntrackedPathOutsideRepository);
            }
        }
        Ok(Self {
            root,
            expected_head,
            untracked_paths,
        })
    }

    pub fn root(&self) -> &WorkspaceRelativePath {
        &self.root
    }

    pub const fn expected_head(&self) -> GitCommitId {
        self.expected_head
    }

    pub fn untracked_paths(&self) -> &[WorkspaceRelativePath] {
        &self.untracked_paths
    }
}

fn validate_scope_path(path: &WorkspaceRelativePath) -> Result<(), DagRunScopedSourceError> {
    let Some(value) = path.as_path().to_str() else {
        return Err(DagRunScopedSourceError::NonUtf8Path);
    };
    if value
        .chars()
        .any(|character| matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(DagRunScopedSourceError::InvalidPath);
    }
    Ok(())
}

fn digest_scoped_source(
    repositories: &[DagRunScopedRepository],
) -> Result<[u8; 32], DagRunScopedSourceError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"heterarchy-forge:dag-run-scoped-source:v1\n");
    for repository in repositories {
        let root = repository
            .root
            .as_path()
            .to_str()
            .ok_or(DagRunScopedSourceError::NonUtf8Path)?;
        hasher.update(root.as_bytes());
        hasher.update(b"\0");
        hasher.update(repository.expected_head.object_id().as_bytes());
        hasher.update(b"\n");
        for path in &repository.untracked_paths {
            let path = path
                .as_path()
                .to_str()
                .ok_or(DagRunScopedSourceError::NonUtf8Path)?;
            hasher.update(path.as_bytes());
            hasher.update(b"\n");
        }
        hasher.update(b"\0");
    }
    Ok(*hasher.finalize().as_bytes())
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DagRunScopedSourceError {
    #[error("DAG-run scoped source repository count is out of bounds")]
    RepositoryCount,
    #[error("DAG-run scoped source repository roots overlap")]
    OverlappingRepositoryRoots,
    #[error("DAG-run scoped source untracked path count is out of bounds")]
    UntrackedPathCount,
    #[error("DAG-run scoped source path bytes exceed the bound")]
    PathBytes,
    #[error("DAG-run scoped source path is not valid UTF-8")]
    NonUtf8Path,
    #[error("DAG-run scoped source path contains unsupported characters")]
    InvalidPath,
    #[error("DAG-run untracked path is outside its repository root")]
    UntrackedPathOutsideRepository,
    #[error("DAG-run scoped source has a duplicate untracked path")]
    DuplicateUntrackedPath,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_proposal_is_canonical_and_binds_contents_and_modes()
    -> Result<(), Box<dyn std::error::Error>> {
        let first = DagRunCandidateFileChange::Write {
            path: WorkspaceRelativePath::new("repo/src/lib.rs".into())?,
            bytes: b"candidate\n".to_vec(),
            executable: false,
        };
        let second = DagRunCandidateFileChange::Delete {
            path: WorkspaceRelativePath::new("repo/src/old.rs".into())?,
        };
        let forward = DagRunCandidateProposal::new(vec![first.clone(), second.clone()])?;
        let reverse = DagRunCandidateProposal::new(vec![second, first])?;
        assert_eq!(forward, reverse);

        let changed = DagRunCandidateProposal::new(vec![
            DagRunCandidateFileChange::Write {
                path: WorkspaceRelativePath::new("repo/src/lib.rs".into())?,
                bytes: b"candidate\n".to_vec(),
                executable: true,
            },
            DagRunCandidateFileChange::Delete {
                path: WorkspaceRelativePath::new("repo/src/old.rs".into())?,
            },
        ])?;
        assert_ne!(forward.digest(), changed.digest());
        Ok(())
    }

    #[test]
    fn candidate_proposal_rejects_overlapping_paths_and_oversize()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = |value: &str| WorkspaceRelativePath::new(value.into());
        assert_eq!(
            DagRunCandidateProposal::new(vec![
                DagRunCandidateFileChange::Delete {
                    path: path("repo/a")?
                },
                DagRunCandidateFileChange::Write {
                    path: path("repo/a/b")?,
                    bytes: Vec::new(),
                    executable: false,
                },
            ]),
            Err(DagRunCandidateProposalError::OverlappingPaths)
        );
        assert_eq!(
            DagRunCandidateProposal::new(vec![DagRunCandidateFileChange::Write {
                path: path("repo/large")?,
                bytes: vec![0; MAX_DAG_RUN_CANDIDATE_BYTES + 1],
                executable: false,
            }]),
            Err(DagRunCandidateProposalError::ByteCapacity)
        );
        Ok(())
    }

    fn path(value: &str) -> Result<WorkspaceRelativePath, Box<dyn std::error::Error>> {
        Ok(WorkspaceRelativePath::new(value.into())?)
    }

    #[test]
    fn workspace_mode_round_trips_and_rejects_unknown_tags() {
        for mode in [
            DagRunWorkspaceMode::Inherit,
            DagRunWorkspaceMode::Share,
            DagRunWorkspaceMode::Branch,
        ] {
            assert_eq!(DagRunWorkspaceMode::from_str(mode.as_str()), Ok(mode));
            assert_eq!(mode.to_string(), mode.as_str());
        }
        assert!(DagRunWorkspaceMode::from_str("unknown").is_err());
    }

    #[test]
    fn scoped_source_is_canonical_bounded_and_binds_untracked_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let head = GitCommitId::from_sha1_bytes([0x12; 20]);
        let first =
            DagRunScopedRepository::new(path("repo-a")?, head, vec![path("repo-a/new.rs")?])?;
        let second = DagRunScopedRepository::new(path("repo-b")?, head, Vec::new())?;
        let scoped = DagRunScopedSource::new(vec![second.clone(), first.clone()])?;
        let canonical = DagRunScopedSource::new(vec![first, second])?;
        assert_eq!(scoped, canonical);

        let changed = DagRunScopedSource::new(vec![DagRunScopedRepository::new(
            path("repo-a")?,
            head,
            vec![path("repo-a/other.rs")?],
        )?])?;
        assert_ne!(scoped.digest(), changed.digest());
        Ok(())
    }

    #[test]
    fn scoped_source_rejects_overlapping_roots_and_untracked_escape()
    -> Result<(), Box<dyn std::error::Error>> {
        let head = GitCommitId::from_sha1_bytes([0x12; 20]);
        assert_eq!(
            DagRunScopedRepository::new(path("repo")?, head, vec![path("other.rs")?]).map(|_| ()),
            Err(DagRunScopedSourceError::UntrackedPathOutsideRepository)
        );
        assert_eq!(
            DagRunScopedSource::new(vec![
                DagRunScopedRepository::new(path("repo")?, head, Vec::new())?,
                DagRunScopedRepository::new(path("repo/nested")?, head, Vec::new())?,
            ]),
            Err(DagRunScopedSourceError::OverlappingRepositoryRoots)
        );
        Ok(())
    }
}
