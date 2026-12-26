use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Cursor, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::str::FromStr;

use base64::Engine;
use forge_domain::{
    DeleteOrphanDiffArtifact, DiffArtifactHealth, DiffArtifactInvalidInventoryEntry,
    DiffArtifactInvalidReason, DiffArtifactInventoryEntry, DiffArtifactInventoryKind,
    DiffArtifactInventoryLimit, DiffArtifactInventoryName, DiffByteCount, DiffId, DiffPayloadHash,
    FileEntryKind, WorkspaceRelativePath,
};
use rustix::fs::{AtFlags, Mode, OFlags, fstat, fsync, openat, unlinkat};
use rustix::io::Errno;
use thiserror::Error;

use crate::ConfinedFilesystemError;
#[cfg(target_os = "macos")]
use crate::confinement::reopen_workspace_root;
#[cfg(not(target_os = "macos"))]
use crate::confinement::walk_directories;
use crate::confinement::{
    DirectoryIdentity, ensure_directory_identity, require_regular_single_link,
};

/// Legacy whole-source renderer contract; patch windows use domain V2 versions.
pub const DIFF_RENDERER_VERSION: u32 = 1;
/// Legacy whole-source redaction contract; V2 preserves patch-window line counts.
pub const DIFF_REDACTION_POLICY_VERSION: u32 = 1;
/// Maximum redacted unified-diff bytes retained before compression.
pub const MAX_DIFF_RENDERED_BYTES: usize = 128 * 1024;
/// Maximum line count accepted on either side of the bounded text renderer.
pub const MAX_DIFF_SOURCE_LINES: usize = 4_096;
/// Maximum compressed bytes accepted for one `.diff.zst` artifact.
pub const MAX_DIFF_COMPRESSED_BYTES: usize = 128 * 1024;
/// Fixed zstd level used by renderer contract V1.
pub const DIFF_ZSTD_LEVEL: i32 = 3;

/// Descriptor-rooted owner for durable Diff Evidence artifacts.
pub struct DiffArtifactStore {
    #[cfg(target_os = "macos")]
    workspace_root: PathBuf,
    #[cfg(not(target_os = "macos"))]
    filesystem_root: OwnedFd,
    #[cfg(not(target_os = "macos"))]
    root_components: Vec<OsString>,
    root: OwnedFd,
    root_identity: DirectoryIdentity,
    state: OwnedFd,
    state_identity: DirectoryIdentity,
    diffs: OwnedFd,
    diffs_identity: DirectoryIdentity,
    diffs_path: PathBuf,
}

impl std::fmt::Debug for DiffArtifactStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DiffArtifactStore")
            .field("root_identity", &self.root_identity)
            .field("state_identity", &self.state_identity)
            .field("diffs_identity", &self.diffs_identity)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiffArtifactDeleteStatus {
    Deleted,
    AlreadyMissing,
}

/// Bounded deterministic directory inventory for orphan diagnosis.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffArtifactInventory {
    entries: Vec<DiffArtifactInventoryEntry>,
    invalid_entries: Vec<DiffArtifactInvalidInventoryEntry>,
    truncated: bool,
}

impl DiffArtifactInventory {
    pub fn entries(&self) -> &[DiffArtifactInventoryEntry] {
        &self.entries
    }

    pub fn invalid_entries(&self) -> &[DiffArtifactInvalidInventoryEntry] {
        &self.invalid_entries
    }

    pub const fn truncated(&self) -> bool {
        self.truncated
    }
}

impl DiffArtifactStore {
    pub(crate) fn from_parts(parts: DiffArtifactStoreParts) -> Self {
        Self {
            #[cfg(target_os = "macos")]
            workspace_root: parts.workspace_root,
            #[cfg(not(target_os = "macos"))]
            filesystem_root: parts.filesystem_root,
            #[cfg(not(target_os = "macos"))]
            root_components: parts.root_components,
            root: parts.root,
            root_identity: parts.root_identity,
            state: parts.state,
            state_identity: parts.state_identity,
            diffs: parts.diffs,
            diffs_identity: parts.diffs_identity,
            diffs_path: parts.diffs_path,
        }
    }

    /// Read and verify one published redacted artifact using durable expected
    /// hashes and exact sizes.
    pub fn read(
        &self,
        expected: &DiffArtifactExpectation,
    ) -> Result<Vec<u8>, DiffArtifactStoreError> {
        self.read_expected_named(&final_name(expected.id()), expected)
    }

    /// Observe a pre-effect pending artifact for recovery diagnostics without
    /// publishing or replaying it.
    pub fn doctor_pending(
        &self,
        expected: &DiffArtifactExpectation,
    ) -> Result<DiffArtifactHealth, DiffArtifactStoreError> {
        self.doctor_named(&pending_name(expected.id()), expected)
    }

    /// Delete the exact published artifact after verifying its compressed and
    /// uncompressed metadata. Missing is idempotent for crash recovery.
    pub fn delete_published(
        &self,
        expected: &DiffArtifactExpectation,
    ) -> Result<DiffArtifactDeleteStatus, DiffArtifactStoreError> {
        self.delete_expected_named(&final_name(expected.id()), expected)
    }

    /// Enumerate bounded regular Diff-directory entries from a freshly opened
    /// descriptor, retaining only native name/hash/size metadata.
    pub fn inventory(
        &self,
        limit: DiffArtifactInventoryLimit,
    ) -> Result<DiffArtifactInventory, DiffArtifactStoreError> {
        self.ensure_scope(false)?;
        self.ensure_diff_path_identity()?;
        let maximum =
            usize::try_from(limit.get()).map_err(|_| DiffArtifactStoreError::SizeOverflow)?;
        let mut entries = Vec::with_capacity(maximum.min(64));
        let mut invalid_entries = Vec::new();
        let mut observed = 0_usize;
        let mut truncated = false;
        let directory =
            std::fs::read_dir(&self.diffs_path).map_err(|source| DiffArtifactStoreError::Io {
                operation: DiffArtifactOperation::ReadDiffDirectory,
                source,
            })?;
        for entry in directory {
            let entry = entry.map_err(|source| DiffArtifactStoreError::Io {
                operation: DiffArtifactOperation::ReadDiffDirectory,
                source,
            })?;
            if observed >= maximum {
                truncated = true;
                break;
            }
            observed = observed.saturating_add(1);
            let file_name = entry.file_name();
            let name = file_name.as_os_str().as_bytes();
            let inventory_name = DiffArtifactInventoryName::new(name.to_vec())
                .map_err(|_| DiffArtifactStoreError::InvalidInventoryName)?;
            let (kind, diff_id) = classify_inventory_name(name);
            let bytes = match self.read_named(OsStr::from_bytes(name), MAX_DIFF_COMPRESSED_BYTES) {
                Ok(bytes) => bytes,
                Err(DiffArtifactStoreError::Missing) => continue,
                Err(DiffArtifactStoreError::Scope(ConfinedFilesystemError::SymlinkRejected)) => {
                    invalid_entries.push(DiffArtifactInvalidInventoryEntry::new(
                        inventory_name,
                        kind,
                        diff_id,
                        DiffArtifactInvalidReason::Symlink,
                    ));
                    continue;
                }
                Err(DiffArtifactStoreError::Scope(ConfinedFilesystemError::NonRegularLeaf)) => {
                    invalid_entries.push(DiffArtifactInvalidInventoryEntry::new(
                        inventory_name,
                        kind,
                        diff_id,
                        DiffArtifactInvalidReason::NonRegular,
                    ));
                    continue;
                }
                Err(DiffArtifactStoreError::Scope(ConfinedFilesystemError::InvalidPathKind {
                    actual,
                    ..
                })) => {
                    let reason = match actual {
                        FileEntryKind::SymbolicLink => DiffArtifactInvalidReason::Symlink,
                        FileEntryKind::Directory
                        | FileEntryKind::RegularFile
                        | FileEntryKind::Other => DiffArtifactInvalidReason::NonRegular,
                    };
                    invalid_entries.push(DiffArtifactInvalidInventoryEntry::new(
                        inventory_name,
                        kind,
                        diff_id,
                        reason,
                    ));
                    continue;
                }
                Err(DiffArtifactStoreError::Scope(ConfinedFilesystemError::HardlinkRejected)) => {
                    invalid_entries.push(DiffArtifactInvalidInventoryEntry::new(
                        inventory_name,
                        kind,
                        diff_id,
                        DiffArtifactInvalidReason::Hardlink,
                    ));
                    continue;
                }
                Err(error) => return Err(error),
            };
            entries.push(DiffArtifactInventoryEntry::new(
                inventory_name,
                kind,
                diff_id,
                payload_hash(&bytes),
                byte_count(bytes.len())?,
            ));
        }
        entries.sort_by(|left, right| left.name().as_bytes().cmp(right.name().as_bytes()));
        invalid_entries.sort_by(|left, right| left.name().as_bytes().cmp(right.name().as_bytes()));
        self.ensure_diff_path_identity()?;
        self.ensure_scope(false)?;
        Ok(DiffArtifactInventory {
            entries,
            invalid_entries,
            truncated,
        })
    }

    /// Delete one hash-bound orphan entry. The caller must hold the Workspace
    /// writer guard and recheck `SQLite` ownership immediately before calling.
    pub fn delete_orphan(
        &self,
        command: &DeleteOrphanDiffArtifact,
    ) -> Result<DiffArtifactDeleteStatus, DiffArtifactStoreError> {
        self.ensure_scope(false)?;
        let name = OsStr::from_bytes(command.name().as_bytes());
        let bytes = match self.read_named(name, MAX_DIFF_COMPRESSED_BYTES) {
            Ok(bytes) => bytes,
            Err(DiffArtifactStoreError::Missing) => {
                return Ok(DiffArtifactDeleteStatus::AlreadyMissing);
            }
            Err(error) => return Err(error),
        };
        verify_bytes(&bytes, command.expected_hash(), command.expected_size())?;
        self.unlink_and_sync(name)
    }

    fn read_expected_named(
        &self,
        name: &OsStr,
        expected: &DiffArtifactExpectation,
    ) -> Result<Vec<u8>, DiffArtifactStoreError> {
        self.ensure_scope(false)?;
        let compressed = self.read_named(name, MAX_DIFF_COMPRESSED_BYTES)?;
        verify_bytes(
            &compressed,
            expected.compressed_hash(),
            expected.compressed_size(),
        )?;
        let rendered = decompress_bounded(&compressed)?;
        verify_bytes(
            &rendered,
            expected.uncompressed_hash(),
            expected.uncompressed_size(),
        )?;
        std::str::from_utf8(&rendered).map_err(|_| DiffArtifactStoreError::CorruptPayload)?;
        self.ensure_scope(false)?;
        Ok(rendered)
    }

    fn delete_expected_named(
        &self,
        name: &OsStr,
        expected: &DiffArtifactExpectation,
    ) -> Result<DiffArtifactDeleteStatus, DiffArtifactStoreError> {
        match self.read_expected_named(name, expected) {
            Ok(_) => self.unlink_and_sync(name),
            Err(DiffArtifactStoreError::Missing) => Ok(DiffArtifactDeleteStatus::AlreadyMissing),
            Err(error) => Err(error),
        }
    }

    fn unlink_and_sync(
        &self,
        name: &OsStr,
    ) -> Result<DiffArtifactDeleteStatus, DiffArtifactStoreError> {
        match unlinkat(&self.diffs, name, AtFlags::empty()) {
            Ok(()) => {}
            Err(source) if source == Errno::NOENT => {
                return Ok(DiffArtifactDeleteStatus::AlreadyMissing);
            }
            Err(source) => {
                return Err(DiffArtifactStoreError::Syscall {
                    operation: DiffArtifactOperation::DeleteArtifact,
                    source,
                });
            }
        }
        fsync(&self.diffs).map_err(|source| DiffArtifactStoreError::Syscall {
            operation: DiffArtifactOperation::SyncDiffDirectory,
            source,
        })?;
        self.ensure_scope(false)?;
        Ok(DiffArtifactDeleteStatus::Deleted)
    }

    /// Observe artifact availability without changing durable metadata.
    pub fn doctor(
        &self,
        expected: &DiffArtifactExpectation,
    ) -> Result<DiffArtifactHealth, DiffArtifactStoreError> {
        self.doctor_named(&final_name(expected.id()), expected)
    }

    fn doctor_named(
        &self,
        name: &OsStr,
        expected: &DiffArtifactExpectation,
    ) -> Result<DiffArtifactHealth, DiffArtifactStoreError> {
        match self.read_expected_named(name, expected) {
            Ok(_) => Ok(DiffArtifactHealth::Available),
            Err(DiffArtifactStoreError::Missing) => Ok(DiffArtifactHealth::Missing),
            Err(
                DiffArtifactStoreError::CorruptPayload
                | DiffArtifactStoreError::CompressedTooLarge { .. }
                | DiffArtifactStoreError::RenderedTooLarge { .. }
                | DiffArtifactStoreError::Scope(
                    ConfinedFilesystemError::SymlinkRejected
                    | ConfinedFilesystemError::NonRegularLeaf
                    | ConfinedFilesystemError::HardlinkRejected
                    | ConfinedFilesystemError::InvalidPathKind { .. },
                ),
            ) => Ok(DiffArtifactHealth::Corrupt),
            Err(error) => Err(error),
        }
    }

    fn ensure_scope(&self, committed: bool) -> Result<(), DiffArtifactStoreError> {
        ensure_directory_identity(&self.root, self.root_identity, committed)
            .map_err(DiffArtifactStoreError::Scope)?;
        #[cfg(target_os = "macos")]
        let reopened_root = reopen_workspace_root(&self.workspace_root, committed)
            .map_err(DiffArtifactStoreError::Scope)?;
        #[cfg(not(target_os = "macos"))]
        let reopened_root =
            walk_directories(&self.filesystem_root, &self.root_components, committed)
                .map_err(DiffArtifactStoreError::Scope)?;
        ensure_directory_identity(&reopened_root, self.root_identity, committed)
            .map_err(DiffArtifactStoreError::Scope)?;
        ensure_directory_identity(&self.state, self.state_identity, committed)
            .map_err(DiffArtifactStoreError::Scope)?;
        let reopened_state = openat(
            &self.root,
            ".heterarchy-forge",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| DiffArtifactStoreError::Syscall {
            operation: DiffArtifactOperation::OpenStateDirectory,
            source,
        })?;
        ensure_directory_identity(&reopened_state, self.state_identity, committed)
            .map_err(DiffArtifactStoreError::Scope)?;
        ensure_directory_identity(&self.diffs, self.diffs_identity, committed)
            .map_err(DiffArtifactStoreError::Scope)?;
        let reopened_diffs = openat(
            &reopened_state,
            "diffs",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| DiffArtifactStoreError::Syscall {
            operation: DiffArtifactOperation::OpenDiffDirectory,
            source,
        })?;
        ensure_directory_identity(&reopened_diffs, self.diffs_identity, committed)
            .map_err(DiffArtifactStoreError::Scope)
    }

    fn ensure_diff_path_identity(&self) -> Result<(), DiffArtifactStoreError> {
        let metadata = std::fs::symlink_metadata(&self.diffs_path).map_err(|source| {
            DiffArtifactStoreError::Io {
                operation: DiffArtifactOperation::InspectDiffDirectoryPath,
                source,
            }
        })?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || !self.diffs_identity.matches_metadata(&metadata)
        {
            return Err(DiffArtifactStoreError::DirectoryPathChanged);
        }
        Ok(())
    }

    fn read_named(&self, name: &OsStr, maximum: usize) -> Result<Vec<u8>, DiffArtifactStoreError> {
        let fd = match openat(
            &self.diffs,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(source) if source == Errno::NOENT => return Err(DiffArtifactStoreError::Missing),
            Err(source) if source == Errno::LOOP => {
                return Err(DiffArtifactStoreError::Scope(
                    ConfinedFilesystemError::SymlinkRejected,
                ));
            }
            Err(source) => {
                return Err(DiffArtifactStoreError::Syscall {
                    operation: DiffArtifactOperation::OpenArtifact,
                    source,
                });
            }
        };
        require_regular_single_link(&fd).map_err(DiffArtifactStoreError::Scope)?;
        read_bounded_file(fd, maximum)
    }
}

#[derive(Debug)]
pub(crate) struct DiffArtifactStoreParts {
    #[cfg(target_os = "macos")]
    pub(crate) workspace_root: PathBuf,
    #[cfg(not(target_os = "macos"))]
    pub(crate) filesystem_root: OwnedFd,
    #[cfg(not(target_os = "macos"))]
    pub(crate) root_components: Vec<OsString>,
    pub(crate) root: OwnedFd,
    pub(crate) root_identity: DirectoryIdentity,
    pub(crate) state: OwnedFd,
    pub(crate) state_identity: DirectoryIdentity,
    pub(crate) diffs: OwnedFd,
    pub(crate) diffs_identity: DirectoryIdentity,
    pub(crate) diffs_path: PathBuf,
}

/// Durable metadata needed to verify and read a final artifact.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffArtifactExpectation {
    id: DiffId,
    compressed_hash: DiffPayloadHash,
    uncompressed_hash: DiffPayloadHash,
    compressed_size: DiffByteCount,
    uncompressed_size: DiffByteCount,
}

impl DiffArtifactExpectation {
    pub const fn new(
        id: DiffId,
        compressed_hash: DiffPayloadHash,
        uncompressed_hash: DiffPayloadHash,
        compressed_size: DiffByteCount,
        uncompressed_size: DiffByteCount,
    ) -> Self {
        Self {
            id,
            compressed_hash,
            uncompressed_hash,
            compressed_size,
            uncompressed_size,
        }
    }

    pub const fn id(self) -> DiffId {
        self.id
    }

    pub const fn compressed_hash(self) -> DiffPayloadHash {
        self.compressed_hash
    }

    pub const fn uncompressed_hash(self) -> DiffPayloadHash {
        self.uncompressed_hash
    }

    pub const fn compressed_size(self) -> DiffByteCount {
        self.compressed_size
    }

    pub const fn uncompressed_size(self) -> DiffByteCount {
        self.uncompressed_size
    }
}

fn decompress_bounded(compressed: &[u8]) -> Result<Vec<u8>, DiffArtifactStoreError> {
    let mut decoder = zstd::stream::read::Decoder::new(Cursor::new(compressed))
        .map_err(|_| DiffArtifactStoreError::CorruptPayload)?;
    let mut output = Vec::with_capacity(compressed.len().min(MAX_DIFF_RENDERED_BYTES));
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let read = decoder
            .read(&mut buffer)
            .map_err(|_| DiffArtifactStoreError::CorruptPayload)?;
        if read == 0 {
            break;
        }
        if read > MAX_DIFF_RENDERED_BYTES.saturating_sub(output.len()) {
            return Err(DiffArtifactStoreError::RenderedTooLarge {
                maximum: MAX_DIFF_RENDERED_BYTES,
            });
        }
        output.extend_from_slice(&buffer[..read]);
    }
    Ok(output)
}

fn read_bounded_file(fd: OwnedFd, maximum: usize) -> Result<Vec<u8>, DiffArtifactStoreError> {
    let before = fstat(&fd).map_err(|source| DiffArtifactStoreError::Syscall {
        operation: DiffArtifactOperation::InspectArtifact,
        source,
    })?;
    let size =
        usize::try_from(before.st_size).map_err(|_| DiffArtifactStoreError::CorruptPayload)?;
    if size > maximum {
        return Err(DiffArtifactStoreError::CompressedTooLarge { maximum });
    }
    let mut file = File::from(fd);
    let mut output = Vec::with_capacity(size);
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|source| DiffArtifactStoreError::Io {
                operation: DiffArtifactOperation::ReadArtifact,
                source,
            })?;
        if read == 0 {
            break;
        }
        if read > maximum.saturating_sub(output.len()) {
            return Err(DiffArtifactStoreError::CompressedTooLarge { maximum });
        }
        output.extend_from_slice(&buffer[..read]);
    }
    let after = fstat(&file).map_err(|source| DiffArtifactStoreError::Syscall {
        operation: DiffArtifactOperation::InspectArtifact,
        source,
    })?;
    if before.st_dev != after.st_dev
        || before.st_ino != after.st_ino
        || before.st_size != after.st_size
        || after.st_nlink != 1
        || output.len() != size
    {
        return Err(DiffArtifactStoreError::CorruptPayload);
    }
    Ok(output)
}

fn verify_bytes(
    bytes: &[u8],
    expected_hash: DiffPayloadHash,
    expected_size: DiffByteCount,
) -> Result<(), DiffArtifactStoreError> {
    let actual_size = byte_count(bytes.len())?;
    if actual_size != expected_size || payload_hash(bytes) != expected_hash {
        Err(DiffArtifactStoreError::CorruptPayload)
    } else {
        Ok(())
    }
}

fn payload_hash(bytes: &[u8]) -> DiffPayloadHash {
    DiffPayloadHash::for_content(bytes)
}

fn byte_count(length: usize) -> Result<DiffByteCount, DiffArtifactStoreError> {
    u64::try_from(length)
        .map(DiffByteCount::new)
        .map_err(|_| DiffArtifactStoreError::SizeOverflow)
}

fn pending_name(id: DiffId) -> OsString {
    OsString::from(format!(".diff-{id}.pending"))
}

fn final_name(id: DiffId) -> OsString {
    OsString::from(format!("diff_{id}.diff.zst"))
}

fn classify_inventory_name(value: &[u8]) -> (DiffArtifactInventoryKind, Option<DiffId>) {
    let original = value;
    let Ok(value) = std::str::from_utf8(original) else {
        return (DiffArtifactInventoryKind::Unknown, None);
    };
    if let Some(id) = value
        .strip_prefix(".diff-")
        .and_then(|value| value.strip_suffix(".pending"))
        .and_then(|value| DiffId::from_str(value).ok())
        && pending_name(id).as_bytes() == original
    {
        return (DiffArtifactInventoryKind::Pending, Some(id));
    }
    if let Some(id) = value
        .strip_prefix("diff_")
        .and_then(|value| value.strip_suffix(".diff.zst"))
        .and_then(|value| DiffId::from_str(value).ok())
        && final_name(id).as_bytes() == original
    {
        return (DiffArtifactInventoryKind::Final, Some(id));
    }
    (DiffArtifactInventoryKind::Unknown, None)
}

/// Stable artifact I/O operation tag with no absolute path disclosure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffArtifactOperation {
    OpenStateDirectory,
    OpenDiffDirectory,
    OpenArtifact,
    InspectArtifact,
    ReadArtifact,
    ReadDiffDirectory,
    InspectDiffDirectoryPath,
    DeleteArtifact,
    SyncDiffDirectory,
}

/// Typed bounded Diff artifact failure.
#[derive(Debug, Error)]
pub enum DiffArtifactStoreError {
    #[error("Diff artifact Workspace scope changed")]
    Scope(#[source] ConfinedFilesystemError),
    #[error("Diff artifact operation {operation:?} failed")]
    Syscall {
        operation: DiffArtifactOperation,
        #[source]
        source: Errno,
    },
    #[error("Diff artifact operation {operation:?} failed")]
    Io {
        operation: DiffArtifactOperation,
        #[source]
        source: io::Error,
    },
    #[error("Diff artifact is missing")]
    Missing,
    #[error("Diff artifact payload is corrupt")]
    CorruptPayload,
    #[error("compressed Diff artifact exceeds {maximum} bytes")]
    CompressedTooLarge { maximum: usize },
    #[error("rendered Diff artifact exceeds {maximum} bytes")]
    RenderedTooLarge { maximum: usize },
    #[error("Diff artifact size cannot be represented")]
    SizeOverflow,
    #[error("Diff artifact inventory name is invalid")]
    InvalidInventoryName,
    #[error("Diff artifact directory path changed")]
    DirectoryPathChanged,
}

/// Lossless human-safe label for a native Workspace-relative path.
pub fn diff_path_label(path: &WorkspaceRelativePath) -> String {
    let native = path.as_path().as_os_str();
    if let Some(value) = native.to_str()
        && !value.chars().any(char::is_control)
    {
        return value.to_owned();
    }
    format!(
        ".native/{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(native.as_bytes())
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use uuid::Uuid;

    use super::*;
    use crate::{ConfinedWorkspace, WorkspaceStateLayout};

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);
    const SEED_DIFF_BYTES: &[u8] = b"--- /dev/null\n+++ b/file.txt\n@@ -0,0 +1 @@\n+seed\n";
    const SEED_DIFF_ZST: &[u8] = &[
        40, 181, 47, 253, 4, 88, 137, 1, 0, 45, 45, 45, 32, 47, 100, 101, 118, 47, 110, 117, 108,
        108, 10, 43, 43, 43, 32, 98, 47, 102, 105, 108, 101, 46, 116, 120, 116, 10, 64, 64, 32, 45,
        48, 44, 48, 32, 43, 49, 32, 64, 64, 10, 43, 115, 101, 101, 100, 10, 35, 60, 242, 250,
    ];

    fn workspace_root(label: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let serial = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "forge-diff-{label}-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir_all(&root)?;
        WorkspaceStateLayout::initialize(&root)?;
        Ok(root)
    }

    #[test]
    fn read_doctor_inventory_and_hash_bound_deletion_are_bounded_and_idempotent()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = workspace_root("inventory-delete")?;
        let layout = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("missing layout")?;
        let confined = ConfinedWorkspace::open(&layout)?;
        let guard = confined.acquire_write_guard()?;
        let store = confined.diff_artifact_store()?;
        let id = DiffId::from_uuid(Uuid::from_u128(0xD400));
        let expected = DiffArtifactExpectation::new(
            id,
            payload_hash(SEED_DIFF_ZST),
            payload_hash(SEED_DIFF_BYTES),
            byte_count(SEED_DIFF_ZST.len())?,
            byte_count(SEED_DIFF_BYTES.len())?,
        );
        fs::write(layout.diffs().join(pending_name(id)), SEED_DIFF_ZST)?;
        let pending_inventory = store.inventory(DiffArtifactInventoryLimit::new(10)?)?;
        assert!(!pending_inventory.truncated());
        assert_eq!(pending_inventory.entries().len(), 1);
        assert_eq!(
            pending_inventory.entries()[0].kind(),
            DiffArtifactInventoryKind::Pending
        );
        assert_eq!(
            store.doctor_pending(&expected)?,
            DiffArtifactHealth::Available
        );
        fs::rename(
            layout.diffs().join(pending_name(id)),
            layout.diffs().join(final_name(id)),
        )?;
        assert_eq!(store.read(&expected)?, SEED_DIFF_BYTES);
        assert_eq!(store.doctor(&expected)?, DiffArtifactHealth::Available);
        let final_inventory = store.inventory(DiffArtifactInventoryLimit::new(10)?)?;
        assert_eq!(final_inventory.entries().len(), 1);
        assert_eq!(
            final_inventory.entries()[0].kind(),
            DiffArtifactInventoryKind::Final
        );
        assert_eq!(final_inventory.entries()[0].diff_id(), Some(id));
        assert_eq!(
            store.delete_published(&expected)?,
            DiffArtifactDeleteStatus::Deleted
        );
        assert_eq!(
            store.delete_published(&expected)?,
            DiffArtifactDeleteStatus::AlreadyMissing
        );

        let orphan_bytes = b"bounded orphan bytes";
        fs::write(layout.diffs().join("unexpected.orphan"), orphan_bytes)?;
        let inventory = store.inventory(DiffArtifactInventoryLimit::new(10)?)?;
        let orphan = &inventory.entries()[0];
        let wrong = DeleteOrphanDiffArtifact::new(
            orphan.name().clone(),
            DiffPayloadHash::from_bytes([9; 32]),
            orphan.compressed_size(),
        );
        assert!(matches!(
            store.delete_orphan(&wrong),
            Err(DiffArtifactStoreError::CorruptPayload)
        ));
        let delete = DeleteOrphanDiffArtifact::new(
            orphan.name().clone(),
            orphan.compressed_hash(),
            orphan.compressed_size(),
        );
        assert_eq!(
            store.delete_orphan(&delete)?,
            DiffArtifactDeleteStatus::Deleted
        );
        assert_eq!(
            store.delete_orphan(&delete)?,
            DiffArtifactDeleteStatus::AlreadyMissing
        );
        fs::write(layout.diffs().join("orphan-a"), b"a")?;
        fs::write(layout.diffs().join("orphan-b"), b"b")?;
        let truncated = store.inventory(DiffArtifactInventoryLimit::new(1)?)?;
        assert_eq!(truncated.entries().len(), 1);
        assert!(truncated.truncated());
        drop(store);
        drop(guard);
        drop(confined);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn inventory_classifies_invalid_nodes_and_bounds_all_observed_entries()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = workspace_root("invalid-inventory")?;
        let layout = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("missing layout")?;
        let confined = ConfinedWorkspace::open(&layout)?;
        let store = confined.diff_artifact_store()?;
        let diffs = layout.diffs();

        fs::write(diffs.join("valid.orphan"), b"valid")?;
        symlink("valid.orphan", diffs.join("bad-link"))?;
        fs::create_dir(diffs.join("bad-directory"))?;
        let hardlink_source = root.join("hardlink-source");
        fs::write(&hardlink_source, b"hardlink")?;
        fs::hard_link(&hardlink_source, diffs.join("bad-hardlink"))?;

        let inventory = store.inventory(DiffArtifactInventoryLimit::new(16)?)?;
        assert!(!inventory.truncated());
        assert_eq!(inventory.entries().len(), 1);
        assert_eq!(inventory.entries()[0].name().as_bytes(), b"valid.orphan");
        assert_eq!(inventory.invalid_entries().len(), 3);
        assert!(inventory.invalid_entries().iter().any(|entry| {
            entry.name().as_bytes() == b"bad-link"
                && entry.reason() == DiffArtifactInvalidReason::Symlink
        }));
        assert!(inventory.invalid_entries().iter().any(|entry| {
            entry.name().as_bytes() == b"bad-directory"
                && entry.reason() == DiffArtifactInvalidReason::NonRegular
        }));
        assert!(inventory.invalid_entries().iter().any(|entry| {
            entry.name().as_bytes() == b"bad-hardlink"
                && entry.reason() == DiffArtifactInvalidReason::Hardlink
        }));

        let bounded = store.inventory(DiffArtifactInventoryLimit::new(1)?)?;
        assert!(bounded.truncated());
        assert!(bounded.entries().len() + bounded.invalid_entries().len() <= 1);

        drop(store);
        drop(confined);
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
