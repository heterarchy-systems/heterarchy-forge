//! Fixed-path canonical verification worktree slot and atomic preimage rollback
//! (`2-7a`, `2-7b`).
//!
//! Keeping verification at one stable per-workspace slot path preserves
//! path-sensitive Cargo and proc-macro build cache reuse across batches while
//! isolating candidate application and rollback from `<workspace_root>`.
//!
//! Security and integrity invariants:
//! - Reserved workspace roots (`target`, `.git`, `.heterarchy-forge`,
//!   `.heterarchy-forge.initialize.lock`, `.heterarchy-forge.init.*`) are
//!   skipped during baseline synchronization so existing slot or external SSD
//!   caches are never clobbered, and are rejected fail-closed in candidate
//!   paths.
//! - Symlinks, hardlinks (`nlink > 1`), cross-device mounts, special files, and
//!   files larger than [`MAX_VERIFICATION_SLOT_FILE_BYTES`] (64 MiB) are
//!   rejected fail-closed, consistent with `dag_git_store`.
//! - Preimage rollback restores exact file bytes and executable bits, prunes
//!   newly created empty parent directories while preserving pre-existing
//!   directories, and fails closed if unauthorized scratch `target/` was
//!   materialized inside candidate outputs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;

use crate::{ExistingWorkspaceStateLayout, WorkspaceStateLayout};

/// Maximum regular-file size permitted in a canonical verification slot (64 MiB).
/// Matches Wave 1 `dag_git_store::MAX_HASHED_FILE_BYTES`.
pub const MAX_VERIFICATION_SLOT_FILE_BYTES: u64 = crate::dag_git_store::MAX_HASHED_FILE_BYTES;

const REGULAR_FILE_MODE: u32 = 0o644;
const EXECUTABLE_FILE_MODE: u32 = 0o755;
const TEMP_FILE_PREFIX: &str = ".forge-verify-slot-";

static NEXT_SLOT_NONCE: AtomicU64 = AtomicU64::new(1);

fn next_slot_nonce() -> u64 {
    NEXT_SLOT_NONCE.fetch_add(1, Ordering::Relaxed)
}

/// Typed failure from canonical verification slot synchronization, candidate
/// application, or atomic preimage rollback.
#[derive(Debug, Error)]
pub enum CanonicalVerificationError {
    #[error("canonical verification I/O failed during {context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("invalid baseline source root {}: {reason}", path.display())]
    InvalidSourceRoot { path: PathBuf, reason: &'static str },
    #[error("invalid canonical verification slot root {}: {reason}", path.display())]
    InvalidSlotRoot { path: PathBuf, reason: &'static str },
    #[error("invalid workspace-relative candidate path {path:?}")]
    InvalidRelativePath { path: String },
    #[error("candidate path {path:?} targets a reserved workspace root component")]
    ReservedRootPath { path: String },
    #[error("candidate path {path:?} attempts path traversal or uses an absolute root")]
    PathTraversal { path: String },
    #[error("symlink entry {path:?} is forbidden in canonical verification worktrees")]
    SymlinkRejected { path: String },
    #[error(
        "hardlink entry {path:?} (nlink={nlink}) is forbidden in canonical verification worktrees"
    )]
    HardlinkRejected { path: String, nlink: u64 },
    #[error(
        "cross-device filesystem entry {path:?} is forbidden in canonical verification worktrees"
    )]
    CrossDeviceEntry { path: String },
    #[error(
        "file {path:?} has {bytes} bytes which exceeds the {max_bytes}-byte canonical verification cap"
    )]
    OversizedFile {
        path: String,
        bytes: u64,
        max_bytes: u64,
    },
    #[error("special filesystem entry {path:?} is forbidden in canonical verification worktrees")]
    SpecialFileRejected { path: String },
    #[error("unauthorized scratch target directory detected at {}", path.display())]
    ScratchTargetDetected { path: PathBuf },
    #[error("duplicate candidate path {path:?} in change batch")]
    DuplicateCandidatePath { path: String },
    #[error(
        "preimage belongs to slot {} rather than {}",
        expected.display(),
        actual.display()
    )]
    PreimageSlotMismatch { expected: PathBuf, actual: PathBuf },
    #[error("candidate path conflict at {path:?}: {reason}")]
    TargetPathConflict { path: String, reason: &'static str },
}

/// Manifest fingerprint for one synchronized baseline file in the slot.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationManifestEntry {
    blake3_hex: String,
    executable: bool,
    byte_len: u64,
}

impl VerificationManifestEntry {
    pub fn blake3_hex(&self) -> &str {
        &self.blake3_hex
    }

    pub const fn executable(&self) -> bool {
        self.executable
    }

    pub const fn byte_len(&self) -> u64 {
        self.byte_len
    }
}

/// Exact pre-apply file state recorded by [`CanonicalVerificationWorktree::capture_preimage`].
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationFileState {
    Absent,
    Present { bytes: Vec<u8>, executable: bool },
}

/// One candidate file write or deletion to apply against a canonical verification slot.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationFileChange {
    Write {
        path: String,
        bytes: Vec<u8>,
        executable: bool,
    },
    Delete {
        path: String,
    },
}

impl VerificationFileChange {
    pub fn write(path: impl Into<String>, bytes: impl Into<Vec<u8>>, executable: bool) -> Self {
        Self::Write {
            path: path.into(),
            bytes: bytes.into(),
            executable,
        }
    }

    pub fn delete(path: impl Into<String>) -> Self {
        Self::Delete { path: path.into() }
    }

    pub fn path(&self) -> &str {
        match self {
            Self::Write { path, .. } | Self::Delete { path } => path,
        }
    }
}

/// Captured pre-apply snapshot for a batch of candidate paths within one slot.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationPreimage {
    slot_root: PathBuf,
    entries: BTreeMap<String, VerificationFileState>,
    pre_existing_dirs: BTreeSet<String>,
    had_root_target: bool,
}

impl VerificationPreimage {
    pub fn slot_root(&self) -> &Path {
        &self.slot_root
    }

    pub fn entries(&self) -> &BTreeMap<String, VerificationFileState> {
        &self.entries
    }

    pub fn state_of(&self, path: &str) -> Option<&VerificationFileState> {
        self.entries.get(path)
    }

    pub const fn had_root_target(&self) -> bool {
        self.had_root_target
    }
}

/// Fixed-path per-workspace verification worktree slot with deterministic
/// baseline sync and atomic preimage rollback.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalVerificationWorktree {
    slot_root: PathBuf,
    baseline_entries: BTreeMap<String, VerificationManifestEntry>,
    baseline_tree_blake3: String,
}

impl CanonicalVerificationWorktree {
    /// Synchronize eligible workspace files from `source_root` into the stable
    /// `slot_root` directory, skipping reserved roots (`.git`, `target`,
    /// `.heterarchy-forge*`) so existing slot or SSD build caches are never
    /// clobbered.
    pub fn prepare_from_baseline(
        source_root: &Path,
        slot_root: &Path,
    ) -> Result<Self, CanonicalVerificationError> {
        let canonical_source = validate_and_canonicalize_source_root(source_root)?;
        let canonical_slot = ensure_and_canonicalize_slot_root(&canonical_source, slot_root)?;

        let source_manifest = scan_tree_entries_checked(&canonical_source)?;
        let slot_manifest = scan_tree_entries_checked(&canonical_slot)?;

        // Remove stale non-reserved files from the slot that no longer exist in baseline.
        for slot_rel in slot_manifest.keys() {
            if !source_manifest.contains_key(slot_rel) {
                let slot_path = canonical_slot.join(slot_rel);
                ensure_no_symlink_ancestors(&canonical_slot, slot_rel, None)?;
                if fs::symlink_metadata(&slot_path).is_ok() {
                    fs::remove_file(&slot_path).map_err(|source| {
                        CanonicalVerificationError::Io {
                            context: "removing stale baseline file from verification slot",
                            source,
                        }
                    })?;
                }
                prune_empty_parent_dirs(&canonical_slot, &slot_path, None);
            }
        }

        // Synchronize only added or changed files so unchanged files preserve
        // their mtime/inode for Cargo incremental cache reuse.
        for (rel_path, src_entry) in &source_manifest {
            let needs_copy = slot_manifest.get(rel_path) != Some(src_entry);
            if needs_copy {
                let src_path = canonical_source.join(rel_path);
                let dst_path = canonical_slot.join(rel_path);
                ensure_no_symlink_ancestors(&canonical_slot, rel_path, None)?;
                let bytes = read_regular_file_bounded(&src_path, rel_path)?;
                write_file_atomically(&dst_path, &bytes, src_entry.executable)?;
            }
        }

        prune_stale_empty_dirs(&canonical_slot, &canonical_source)?;

        let baseline_tree_blake3 = compute_tree_blake3(&source_manifest);
        Ok(Self {
            slot_root: canonical_slot,
            baseline_entries: source_manifest,
            baseline_tree_blake3,
        })
    }

    /// Synchronize a workspace's baseline directly into its fixed canonical
    /// verification slot directory from [`WorkspaceStateLayout`].
    pub fn prepare_from_layout(
        layout: &WorkspaceStateLayout,
    ) -> Result<Self, CanonicalVerificationError> {
        Self::prepare_from_baseline(
            layout.workspace_root(),
            &layout.canonical_verification_worktree_dir(),
        )
    }

    /// Synchronize a workspace's baseline directly into its fixed canonical
    /// verification slot directory from [`ExistingWorkspaceStateLayout`].
    pub fn prepare_from_existing_layout(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<Self, CanonicalVerificationError> {
        Self::prepare_from_baseline(
            layout.workspace_root(),
            &layout.canonical_verification_worktree_dir(),
        )
    }

    pub fn slot_root(&self) -> &Path {
        &self.slot_root
    }

    pub fn baseline_tree_blake3(&self) -> &str {
        &self.baseline_tree_blake3
    }

    pub fn baseline_file_count(&self) -> usize {
        self.baseline_entries.len()
    }

    pub fn baseline_entries(&self) -> &BTreeMap<String, VerificationManifestEntry> {
        &self.baseline_entries
    }

    /// Capture exact pre-apply state (`Absent` vs `Present { bytes, executable }`)
    /// for every path a candidate batch intends to write or delete.
    pub fn capture_preimage<S: AsRef<str>>(
        &self,
        candidate_paths: &[S],
    ) -> Result<VerificationPreimage, CanonicalVerificationError> {
        #[cfg(unix)]
        let slot_dev = fs::symlink_metadata(&self.slot_root)
            .map_err(|source| CanonicalVerificationError::Io {
                context: "statting canonical verification slot root",
                source,
            })?
            .dev();

        let mut entries = BTreeMap::new();
        let mut pre_existing_dirs = BTreeSet::new();

        for raw_path in candidate_paths {
            let rel_path = validate_candidate_relative_path(raw_path.as_ref())?;
            if entries.contains_key(&rel_path) {
                continue;
            }
            record_existing_ancestor_dirs(&self.slot_root, &rel_path, &mut pre_existing_dirs)?;
            ensure_no_symlink_ancestors(&self.slot_root, &rel_path, None)?;

            let full_path = self.slot_root.join(&rel_path);
            let state = match fs::symlink_metadata(&full_path) {
                Ok(metadata) => {
                    let file_type = metadata.file_type();
                    if file_type.is_symlink() {
                        return Err(CanonicalVerificationError::SymlinkRejected { path: rel_path });
                    }
                    #[cfg(unix)]
                    if metadata.dev() != slot_dev {
                        return Err(CanonicalVerificationError::CrossDeviceEntry {
                            path: rel_path,
                        });
                    }
                    if file_type.is_dir() {
                        return Err(CanonicalVerificationError::TargetPathConflict {
                            path: rel_path,
                            reason: "candidate path refers to an existing directory",
                        });
                    }
                    if !file_type.is_file() {
                        return Err(CanonicalVerificationError::SpecialFileRejected {
                            path: rel_path,
                        });
                    }
                    #[cfg(unix)]
                    if metadata.nlink() > 1 {
                        return Err(CanonicalVerificationError::HardlinkRejected {
                            path: rel_path,
                            nlink: metadata.nlink(),
                        });
                    }
                    if metadata.len() > MAX_VERIFICATION_SLOT_FILE_BYTES {
                        return Err(CanonicalVerificationError::OversizedFile {
                            path: rel_path,
                            bytes: metadata.len(),
                            max_bytes: MAX_VERIFICATION_SLOT_FILE_BYTES,
                        });
                    }
                    let bytes = read_regular_file_bounded(&full_path, &rel_path)?;
                    let executable = (metadata.permissions().mode() & 0o111) != 0;
                    VerificationFileState::Present { bytes, executable }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    VerificationFileState::Absent
                }
                Err(source) => {
                    return Err(CanonicalVerificationError::Io {
                        context: "inspecting candidate path for verification preimage",
                        source,
                    });
                }
            };
            entries.insert(rel_path, state);
        }

        let had_root_target = self.slot_root.join("target").symlink_metadata().is_ok();
        Ok(VerificationPreimage {
            slot_root: self.slot_root.clone(),
            entries,
            pre_existing_dirs,
            had_root_target,
        })
    }

    /// Convenience wrapper capturing a preimage for every path touched by `changes`.
    pub fn capture_preimage_for_changes(
        &self,
        changes: &[VerificationFileChange],
    ) -> Result<VerificationPreimage, CanonicalVerificationError> {
        let paths: Vec<&str> = changes.iter().map(VerificationFileChange::path).collect();
        self.capture_preimage(&paths)
    }

    /// Validate and apply candidate file writes and deletions into the canonical
    /// verification slot. All paths, byte bounds, duplicate checks, and symlink
    /// guards are validated before any file is mutated on disk.
    pub fn apply_candidate_changes(
        &self,
        changes: &[VerificationFileChange],
    ) -> Result<(), CanonicalVerificationError> {
        self.validate_candidate_batch(changes)?;

        // Apply deletions first so replacing a file with a directory tree in the
        // same batch succeeds cleanly.
        for change in changes {
            if let VerificationFileChange::Delete { path } = change {
                let target_path = self.slot_root.join(path);
                match fs::symlink_metadata(&target_path) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(CanonicalVerificationError::SymlinkRejected {
                                path: path.clone(),
                            });
                        }
                        fs::remove_file(&target_path).map_err(|source| {
                            CanonicalVerificationError::Io {
                                context: "deleting candidate path in verification slot",
                                source,
                            }
                        })?;
                        prune_empty_parent_dirs(&self.slot_root, &target_path, None);
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(source) => {
                        return Err(CanonicalVerificationError::Io {
                            context: "statting deleted candidate path in verification slot",
                            source,
                        });
                    }
                }
            }
        }

        // Apply writes atomically with exact executable bit.
        for change in changes {
            if let VerificationFileChange::Write {
                path,
                bytes,
                executable,
            } = change
            {
                let target_path = self.slot_root.join(path);
                write_file_atomically(&target_path, bytes, *executable)?;
            }
        }

        Ok(())
    }

    fn validate_candidate_batch(
        &self,
        changes: &[VerificationFileChange],
    ) -> Result<(), CanonicalVerificationError> {
        let mut seen_paths = BTreeSet::new();
        let mut deleted_paths = BTreeSet::new();
        let mut written_paths = BTreeSet::new();

        for change in changes {
            let rel_path = validate_candidate_relative_path(change.path())?;
            if !seen_paths.insert(rel_path.clone()) {
                return Err(CanonicalVerificationError::DuplicateCandidatePath { path: rel_path });
            }
            match change {
                VerificationFileChange::Write { bytes, .. } => {
                    let byte_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    if byte_len > MAX_VERIFICATION_SLOT_FILE_BYTES {
                        return Err(CanonicalVerificationError::OversizedFile {
                            path: rel_path,
                            bytes: byte_len,
                            max_bytes: MAX_VERIFICATION_SLOT_FILE_BYTES,
                        });
                    }
                    written_paths.insert(rel_path);
                }
                VerificationFileChange::Delete { .. } => {
                    deleted_paths.insert(rel_path);
                }
            }
        }

        // Reject file-vs-directory prefix conflicts within the batch itself
        // (e.g. writing both `a` and `a/b`).
        for write_path in &written_paths {
            let mut prefix = Path::new(write_path.as_str()).parent();
            while let Some(dir) = prefix {
                if dir.as_os_str().is_empty() {
                    break;
                }
                if let Some(dir_str) = dir.to_str()
                    && written_paths.contains(dir_str)
                {
                    return Err(CanonicalVerificationError::TargetPathConflict {
                        path: write_path.clone(),
                        reason: "batch writes both a parent file and a nested path",
                    });
                }
                prefix = dir.parent();
            }
        }

        // Validate every target and ancestor inside the slot before mutating disk.
        for change in changes {
            let rel_path = change.path();
            ensure_no_symlink_ancestors(&self.slot_root, rel_path, Some(&deleted_paths))?;
            let full_path = self.slot_root.join(rel_path);
            match fs::symlink_metadata(&full_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CanonicalVerificationError::SymlinkRejected {
                            path: rel_path.to_owned(),
                        });
                    }
                    if meta.file_type().is_dir() {
                        return Err(CanonicalVerificationError::TargetPathConflict {
                            path: rel_path.to_owned(),
                            reason: "target path is an existing directory",
                        });
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(CanonicalVerificationError::Io {
                        context: "inspecting candidate target path in verification slot",
                        source,
                    });
                }
            }
        }
        Ok(())
    }

    /// Atomically restore the slot to the exact pre-apply state recorded in
    /// `preimage`, removing newly created files and empty parent directories
    /// created during the failed batch, and failing closed if unauthorized
    /// scratch `target/` was materialized during candidate execution.
    pub fn rollback_to_preimage(
        &self,
        preimage: &VerificationPreimage,
    ) -> Result<(), CanonicalVerificationError> {
        if preimage.slot_root != self.slot_root {
            return Err(CanonicalVerificationError::PreimageSlotMismatch {
                expected: self.slot_root.clone(),
                actual: preimage.slot_root.clone(),
            });
        }

        for rel_path in preimage.entries.keys() {
            validate_candidate_relative_path(rel_path)?;
        }

        // Phase 1: remove newly created files (paths that were Absent in preimage)
        // and prune any empty parent directories created during the candidate batch.
        for (rel_path, state) in &preimage.entries {
            if !matches!(state, VerificationFileState::Absent) {
                continue;
            }
            ensure_no_symlink_ancestors(&self.slot_root, rel_path, None)?;
            let target_path = self.slot_root.join(rel_path);
            match fs::symlink_metadata(&target_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CanonicalVerificationError::SymlinkRejected {
                            path: rel_path.clone(),
                        });
                    }
                    if meta.file_type().is_dir() {
                        return Err(CanonicalVerificationError::TargetPathConflict {
                            path: rel_path.clone(),
                            reason: "cannot roll back absent file over a directory",
                        });
                    }
                    fs::remove_file(&target_path).map_err(|source| {
                        CanonicalVerificationError::Io {
                            context: "removing newly created candidate file during rollback",
                            source,
                        }
                    })?;
                    prune_empty_parent_dirs(
                        &self.slot_root,
                        &target_path,
                        Some(&preimage.pre_existing_dirs),
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    prune_empty_parent_dirs(
                        &self.slot_root,
                        &target_path,
                        Some(&preimage.pre_existing_dirs),
                    );
                }
                Err(source) => {
                    return Err(CanonicalVerificationError::Io {
                        context: "inspecting absent preimage path during rollback",
                        source,
                    });
                }
            }
        }

        // Phase 2: restore exact prior bytes and executable bit for modified/deleted files.
        for (rel_path, state) in &preimage.entries {
            let VerificationFileState::Present { bytes, executable } = state else {
                continue;
            };
            ensure_no_symlink_ancestors(&self.slot_root, rel_path, None)?;
            let target_path = self.slot_root.join(rel_path);
            write_file_atomically(&target_path, bytes, *executable)?;
        }

        // Phase 3: verify no unauthorized scratch `target/` was materialized
        // inside the verification slot during the failed batch.
        let root_target = self.slot_root.join("target");
        if !preimage.had_root_target && root_target.symlink_metadata().is_ok() {
            remove_scratch_target_path(&root_target);
            return Err(CanonicalVerificationError::ScratchTargetDetected { path: root_target });
        }

        Ok(())
    }

    /// Inspect an external candidate output directory, failing closed if a
    /// scratch root `target` entry exists or if any entry violates the Wave 1
    /// symlink/hardlink/cross-device/size rules, and compute the exact diff
    /// against the current slot contents.
    pub fn collect_candidate_changes_from_dir(
        &self,
        candidate_dir: &Path,
    ) -> Result<Vec<VerificationFileChange>, CanonicalVerificationError> {
        let canonical_candidate = validate_and_canonicalize_source_root(candidate_dir)?;
        Self::verify_no_candidate_scratch_target(&canonical_candidate)?;

        let current_slot = scan_tree_entries_checked(&self.slot_root)?;
        let candidate_entries = scan_tree_entries_checked(&canonical_candidate)?;

        let mut changes = Vec::new();
        for slot_path in current_slot.keys() {
            if !candidate_entries.contains_key(slot_path) {
                changes.push(VerificationFileChange::Delete {
                    path: slot_path.clone(),
                });
            }
        }
        for (rel_path, cand_entry) in &candidate_entries {
            if current_slot.get(rel_path) != Some(cand_entry) {
                let bytes =
                    read_regular_file_bounded(&canonical_candidate.join(rel_path), rel_path)?;
                changes.push(VerificationFileChange::Write {
                    path: rel_path.clone(),
                    bytes,
                    executable: cand_entry.executable,
                });
            }
        }
        Ok(changes)
    }

    /// Verify that an external candidate directory did not materialize a root
    /// scratch `target` entry (directory, file, or symlink).
    pub fn verify_no_candidate_scratch_target(
        candidate_dir: &Path,
    ) -> Result<(), CanonicalVerificationError> {
        let scratch_target = candidate_dir.join("target");
        if scratch_target.symlink_metadata().is_ok() {
            return Err(CanonicalVerificationError::ScratchTargetDetected {
                path: scratch_target,
            });
        }
        Ok(())
    }

    /// Compute the deterministic BLAKE3 manifest digest of the slot's current
    /// non-reserved files (matching [`Self::baseline_tree_blake3`] when clean).
    pub fn compute_current_tree_blake3(&self) -> Result<String, CanonicalVerificationError> {
        let entries = scan_tree_entries_checked(&self.slot_root)?;
        Ok(compute_tree_blake3(&entries))
    }
}

fn validate_and_canonicalize_source_root(
    source_root: &Path,
) -> Result<PathBuf, CanonicalVerificationError> {
    let meta =
        fs::symlink_metadata(source_root).map_err(|source| CanonicalVerificationError::Io {
            context: "statting baseline source root",
            source,
        })?;
    if meta.file_type().is_symlink() {
        return Err(CanonicalVerificationError::InvalidSourceRoot {
            path: source_root.to_path_buf(),
            reason: "source root must not be a symlink",
        });
    }
    if !meta.file_type().is_dir() {
        return Err(CanonicalVerificationError::InvalidSourceRoot {
            path: source_root.to_path_buf(),
            reason: "source root must be a directory",
        });
    }
    fs::canonicalize(source_root).map_err(|source| CanonicalVerificationError::Io {
        context: "canonicalizing baseline source root",
        source,
    })
}

fn ensure_and_canonicalize_slot_root(
    canonical_source: &Path,
    slot_root: &Path,
) -> Result<PathBuf, CanonicalVerificationError> {
    if slot_root.as_os_str().is_empty() {
        return Err(CanonicalVerificationError::InvalidSlotRoot {
            path: slot_root.to_path_buf(),
            reason: "slot root must not be empty",
        });
    }
    match fs::symlink_metadata(slot_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CanonicalVerificationError::InvalidSlotRoot {
                    path: slot_root.to_path_buf(),
                    reason: "slot root must not be a symlink",
                });
            }
            if !meta.file_type().is_dir() {
                return Err(CanonicalVerificationError::InvalidSlotRoot {
                    path: slot_root.to_path_buf(),
                    reason: "slot root exists and is not a directory",
                });
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(slot_root).map_err(|source| CanonicalVerificationError::Io {
                context: "creating canonical verification slot root",
                source,
            })?;
        }
        Err(source) => {
            return Err(CanonicalVerificationError::Io {
                context: "inspecting canonical verification slot root",
                source,
            });
        }
    }

    let canonical_slot =
        fs::canonicalize(slot_root).map_err(|source| CanonicalVerificationError::Io {
            context: "canonicalizing verification slot root",
            source,
        })?;

    if canonical_slot == canonical_source || canonical_source.starts_with(&canonical_slot) {
        return Err(CanonicalVerificationError::InvalidSlotRoot {
            path: canonical_slot,
            reason: "slot root must not equal or enclose the baseline source root",
        });
    }
    if let Ok(rel_inside_source) = canonical_slot.strip_prefix(canonical_source) {
        let first_reserved = rel_inside_source
            .components()
            .next()
            .and_then(|component| match component {
                Component::Normal(name) => name.to_str(),
                _ => None,
            })
            .is_some_and(forge_domain::is_reserved_workspace_root_name);
        if !first_reserved {
            return Err(CanonicalVerificationError::InvalidSlotRoot {
                path: canonical_slot,
                reason: "slot root inside source root must reside under a reserved state directory",
            });
        }
    }
    Ok(canonical_slot)
}

fn validate_candidate_relative_path(raw: &str) -> Result<String, CanonicalVerificationError> {
    if raw.is_empty() {
        return Err(CanonicalVerificationError::InvalidRelativePath {
            path: raw.to_owned(),
        });
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(CanonicalVerificationError::PathTraversal {
            path: raw.to_owned(),
        });
    }
    if raw.contains('\0')
        || raw.contains('\n')
        || raw.contains('\r')
        || raw.contains('\t')
        || raw.contains('\\')
    {
        return Err(CanonicalVerificationError::InvalidRelativePath {
            path: raw.to_owned(),
        });
    }

    let mut parts = Vec::new();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(part) => {
                let Some(text) = part.to_str() else {
                    return Err(CanonicalVerificationError::InvalidRelativePath {
                        path: raw.to_owned(),
                    });
                };
                if text.is_empty() {
                    return Err(CanonicalVerificationError::InvalidRelativePath {
                        path: raw.to_owned(),
                    });
                }
                parts.push(text);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CanonicalVerificationError::PathTraversal {
                    path: raw.to_owned(),
                });
            }
            Component::CurDir => {
                return Err(CanonicalVerificationError::InvalidRelativePath {
                    path: raw.to_owned(),
                });
            }
        }
    }

    if parts.is_empty() {
        return Err(CanonicalVerificationError::InvalidRelativePath {
            path: raw.to_owned(),
        });
    }

    let normalized = parts.join("/");
    if normalized != raw {
        return Err(CanonicalVerificationError::InvalidRelativePath {
            path: raw.to_owned(),
        });
    }

    if forge_domain::is_reserved_workspace_root_name(parts[0]) {
        return Err(CanonicalVerificationError::ReservedRootPath { path: normalized });
    }
    if parts.iter().skip(1).any(|part| *part == ".git") {
        return Err(CanonicalVerificationError::ReservedRootPath { path: normalized });
    }

    Ok(normalized)
}

fn scan_tree_entries_checked(
    root: &Path,
) -> Result<BTreeMap<String, VerificationManifestEntry>, CanonicalVerificationError> {
    #[cfg(unix)]
    let root_dev = fs::symlink_metadata(root)
        .map_err(|source| CanonicalVerificationError::Io {
            context: "statting directory root for verification scan",
            source,
        })?
        .dev();
    scan_tree_entries_with_dev(
        root,
        #[cfg(unix)]
        root_dev,
    )
}

fn scan_tree_entries_with_dev(
    root: &Path,
    #[cfg(unix)] root_dev: u64,
) -> Result<BTreeMap<String, VerificationManifestEntry>, CanonicalVerificationError> {
    let mut entries = BTreeMap::new();
    scan_dir_recursive(
        root,
        root,
        true,
        #[cfg(unix)]
        root_dev,
        &mut entries,
    )?;
    Ok(entries)
}

fn scan_dir_recursive(
    root: &Path,
    current: &Path,
    is_root: bool,
    #[cfg(unix)] root_dev: u64,
    entries: &mut BTreeMap<String, VerificationManifestEntry>,
) -> Result<(), CanonicalVerificationError> {
    let read_dir = fs::read_dir(current).map_err(|source| CanonicalVerificationError::Io {
        context: "reading directory for canonical verification scan",
        source,
    })?;
    let mut children = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|source| CanonicalVerificationError::Io {
            context: "iterating directory entry for canonical verification scan",
            source,
        })?;
        children.push(entry);
    }
    children.sort_by_key(fs::DirEntry::file_name);

    for entry in children {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            return Err(CanonicalVerificationError::InvalidRelativePath {
                path: file_name.to_string_lossy().into_owned(),
            });
        };
        if is_root && forge_domain::is_reserved_workspace_root_name(name_str) {
            continue;
        }
        let path = entry.path();
        let relative = path.strip_prefix(root).map_err(|_| {
            CanonicalVerificationError::InvalidRelativePath {
                path: path.to_string_lossy().into_owned(),
            }
        })?;
        let rel_str = relative_path_to_slash_string(relative)?;
        if !is_root && name_str == ".git" {
            return Err(CanonicalVerificationError::ReservedRootPath { path: rel_str });
        }

        let metadata =
            fs::symlink_metadata(&path).map_err(|source| CanonicalVerificationError::Io {
                context: "statting directory entry for canonical verification scan",
                source,
            })?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return Err(CanonicalVerificationError::SymlinkRejected { path: rel_str });
        }
        #[cfg(unix)]
        if metadata.dev() != root_dev {
            return Err(CanonicalVerificationError::CrossDeviceEntry { path: rel_str });
        }
        if file_type.is_dir() {
            scan_dir_recursive(
                root,
                &path,
                false,
                #[cfg(unix)]
                root_dev,
                entries,
            )?;
        } else if file_type.is_file() {
            #[cfg(unix)]
            if metadata.nlink() > 1 {
                return Err(CanonicalVerificationError::HardlinkRejected {
                    path: rel_str,
                    nlink: metadata.nlink(),
                });
            }
            if metadata.len() > MAX_VERIFICATION_SLOT_FILE_BYTES {
                return Err(CanonicalVerificationError::OversizedFile {
                    path: rel_str,
                    bytes: metadata.len(),
                    max_bytes: MAX_VERIFICATION_SLOT_FILE_BYTES,
                });
            }
            let (blake3_hex, byte_len) = hash_file_blake3_bounded(&path, &rel_str)?;
            let executable = (metadata.permissions().mode() & 0o111) != 0;
            entries.insert(
                rel_str,
                VerificationManifestEntry {
                    blake3_hex,
                    executable,
                    byte_len,
                },
            );
        } else {
            return Err(CanonicalVerificationError::SpecialFileRejected { path: rel_str });
        }
    }
    Ok(())
}

fn relative_path_to_slash_string(path: &Path) -> Result<String, CanonicalVerificationError> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let Some(text) = part.to_str() else {
                    return Err(CanonicalVerificationError::InvalidRelativePath {
                        path: path.to_string_lossy().into_owned(),
                    });
                };
                if text.is_empty()
                    || text.contains('\n')
                    || text.contains('\r')
                    || text.contains('\t')
                    || text.contains('\0')
                {
                    return Err(CanonicalVerificationError::InvalidRelativePath {
                        path: path.to_string_lossy().into_owned(),
                    });
                }
                parts.push(text);
            }
            _ => {
                return Err(CanonicalVerificationError::InvalidRelativePath {
                    path: path.to_string_lossy().into_owned(),
                });
            }
        }
    }
    if parts.is_empty() {
        return Err(CanonicalVerificationError::InvalidRelativePath {
            path: path.to_string_lossy().into_owned(),
        });
    }
    Ok(parts.join("/"))
}

fn hash_file_blake3_bounded(
    path: &Path,
    rel_path: &str,
) -> Result<(String, u64), CanonicalVerificationError> {
    let mut file = File::open(path).map_err(|source| CanonicalVerificationError::Io {
        context: "opening file for canonical verification hash",
        source,
    })?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
    let mut total: u64 = 0;
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|source| CanonicalVerificationError::Io {
                context: "reading file for canonical verification hash",
                source,
            })?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if total > MAX_VERIFICATION_SLOT_FILE_BYTES {
            return Err(CanonicalVerificationError::OversizedFile {
                path: rel_path.to_owned(),
                bytes: total,
                max_bytes: MAX_VERIFICATION_SLOT_FILE_BYTES,
            });
        }
        hasher.update(&buf[..read]);
    }
    Ok((hasher.finalize().to_hex().to_string(), total))
}

fn read_regular_file_bounded(
    path: &Path,
    rel_path: &str,
) -> Result<Vec<u8>, CanonicalVerificationError> {
    let file = File::open(path).map_err(|source| CanonicalVerificationError::Io {
        context: "opening file for canonical verification read",
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_VERIFICATION_SLOT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CanonicalVerificationError::Io {
            context: "reading file for canonical verification snapshot",
            source,
        })?;
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_len > MAX_VERIFICATION_SLOT_FILE_BYTES {
        return Err(CanonicalVerificationError::OversizedFile {
            path: rel_path.to_owned(),
            bytes: actual_len,
            max_bytes: MAX_VERIFICATION_SLOT_FILE_BYTES,
        });
    }
    Ok(bytes)
}

fn compute_tree_blake3(entries: &BTreeMap<String, VerificationManifestEntry>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"heterarchy-forge.canonical-verification-tree.v1\0");
    for (rel_path, entry) in entries {
        let mode_label: &[u8] = if entry.executable { b"0755" } else { b"0644" };
        hasher.update(mode_label);
        hasher.update(b"\t");
        hasher.update(entry.blake3_hex.as_bytes());
        hasher.update(b"\t");
        hasher.update(rel_path.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().to_hex().to_string()
}

fn ensure_no_symlink_ancestors(
    root: &Path,
    rel_path: &str,
    batch_deleted: Option<&BTreeSet<String>>,
) -> Result<(), CanonicalVerificationError> {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    let mut current_abs = root.to_path_buf();
    let mut current_rel = String::new();
    for part in &parts[..parts.len() - 1] {
        current_abs.push(part);
        if !current_rel.is_empty() {
            current_rel.push('/');
        }
        current_rel.push_str(part);
        match fs::symlink_metadata(&current_abs) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CanonicalVerificationError::SymlinkRejected { path: current_rel });
                }
                if !meta.file_type().is_dir() {
                    let will_delete = batch_deleted.is_some_and(|set| set.contains(&current_rel));
                    if !will_delete {
                        return Err(CanonicalVerificationError::TargetPathConflict {
                            path: rel_path.to_owned(),
                            reason: "an ancestor path component is an existing non-directory",
                        });
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(CanonicalVerificationError::Io {
                    context: "inspecting ancestor component in canonical verification slot",
                    source,
                });
            }
        }
    }
    Ok(())
}

fn record_existing_ancestor_dirs(
    root: &Path,
    rel_path: &str,
    pre_existing_dirs: &mut BTreeSet<String>,
) -> Result<(), CanonicalVerificationError> {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    let mut current_abs = root.to_path_buf();
    let mut current_rel = String::new();
    for part in &parts[..parts.len() - 1] {
        current_abs.push(part);
        if !current_rel.is_empty() {
            current_rel.push('/');
        }
        current_rel.push_str(part);
        match fs::symlink_metadata(&current_abs) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CanonicalVerificationError::SymlinkRejected { path: current_rel });
                }
                if meta.file_type().is_dir() {
                    pre_existing_dirs.insert(current_rel.clone());
                } else {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(CanonicalVerificationError::Io {
                    context: "recording pre-existing ancestor directory in verification slot",
                    source,
                });
            }
        }
    }
    Ok(())
}

struct AtomicTempFileGuard {
    path: Option<PathBuf>,
}

impl AtomicTempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for AtomicTempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_file_atomically(
    dst: &Path,
    bytes: &[u8],
    executable: bool,
) -> Result<(), CanonicalVerificationError> {
    let parent = dst
        .parent()
        .ok_or_else(|| CanonicalVerificationError::InvalidRelativePath {
            path: dst.to_string_lossy().into_owned(),
        })?;
    fs::create_dir_all(parent).map_err(|source| CanonicalVerificationError::Io {
        context: "creating parent directories in canonical verification slot",
        source,
    })?;

    let mode = if executable {
        EXECUTABLE_FILE_MODE
    } else {
        REGULAR_FILE_MODE
    };
    let nonce = next_slot_nonce();
    let tmp_path = parent.join(format!(
        "{TEMP_FILE_PREFIX}{}-{nonce}.tmp",
        std::process::id()
    ));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .map_err(|source| CanonicalVerificationError::Io {
            context: "creating temporary file in canonical verification slot",
            source,
        })?;
    let mut guard = AtomicTempFileGuard::new(tmp_path.clone());

    file.write_all(bytes)
        .map_err(|source| CanonicalVerificationError::Io {
            context: "writing temporary file in canonical verification slot",
            source,
        })?;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|source| CanonicalVerificationError::Io {
            context: "setting permissions on canonical verification slot file",
            source,
        })?;
    file.sync_all()
        .map_err(|source| CanonicalVerificationError::Io {
            context: "syncing temporary file in canonical verification slot",
            source,
        })?;
    drop(file);

    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() {
            return Err(CanonicalVerificationError::SymlinkRejected {
                path: dst.to_string_lossy().into_owned(),
            });
        }
        if meta.file_type().is_dir() {
            return Err(CanonicalVerificationError::TargetPathConflict {
                path: dst.to_string_lossy().into_owned(),
                reason: "destination path is a directory",
            });
        }
    }

    fs::rename(&tmp_path, dst).map_err(|source| CanonicalVerificationError::Io {
        context: "renaming staged file into canonical verification slot",
        source,
    })?;
    guard.disarm();
    Ok(())
}

fn prune_empty_parent_dirs(
    root: &Path,
    removed_file: &Path,
    preserve_rel_dirs: Option<&BTreeSet<String>>,
) {
    let mut current = removed_file.parent();
    while let Some(dir) = current {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if let Some(preserve) = preserve_rel_dirs
            && let Ok(rel) = dir.strip_prefix(root)
            && let Ok(rel_str) = relative_path_to_slash_string(rel)
            && preserve.contains(&rel_str)
        {
            break;
        }
        match fs::read_dir(dir) {
            Ok(mut entries) => {
                if entries.next().is_none() {
                    if fs::remove_dir(dir).is_err() {
                        break;
                    }
                    current = dir.parent();
                } else {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn prune_stale_empty_dirs(
    slot_root: &Path,
    source_root: &Path,
) -> Result<(), CanonicalVerificationError> {
    prune_stale_empty_dirs_recursive(slot_root, slot_root, source_root, true)
}

fn prune_stale_empty_dirs_recursive(
    slot_root: &Path,
    current: &Path,
    source_root: &Path,
    is_root: bool,
) -> Result<(), CanonicalVerificationError> {
    let read_dir = fs::read_dir(current).map_err(|source| CanonicalVerificationError::Io {
        context: "scanning verification slot for stale empty directories",
        source,
    })?;
    let mut child_dirs = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|source| CanonicalVerificationError::Io {
            context: "iterating verification slot directory during cleanup",
            source,
        })?;
        let name = entry.file_name();
        if is_root
            && name
                .to_str()
                .is_some_and(forge_domain::is_reserved_workspace_root_name)
        {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_dir()
        {
            child_dirs.push(path);
        }
    }
    for dir in child_dirs {
        prune_stale_empty_dirs_recursive(slot_root, &dir, source_root, false)?;
        let Ok(rel) = dir.strip_prefix(slot_root) else {
            continue;
        };
        if !source_root.join(rel).is_dir()
            && let Ok(mut entries) = fs::read_dir(&dir)
            && entries.next().is_none()
        {
            let _ = fs::remove_dir(&dir);
        }
    }
    Ok(())
}

fn remove_scratch_target_path(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_dir() {
            let _ = fs::remove_dir_all(path);
        } else {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    struct TestDirGuard(PathBuf);

    impl TestDirGuard {
        fn new(label: &str) -> Result<Self, io::Error> {
            let dir = std::env::temp_dir().join(format!(
                "heterarchy-forge-canonical-verify-{label}-{}-{}",
                std::process::id(),
                next_slot_nonce()
            ));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn seed_rollback_baseline(source_root: &Path) -> Result<(), io::Error> {
        fs::create_dir_all(source_root.join("src"))?;
        fs::create_dir_all(source_root.join("scripts"))?;
        fs::create_dir_all(source_root.join("keep_empty"))?;
        fs::write(
            source_root.join("src/lib.rs"),
            b"pub fn answer() -> u32 { 41 }\n",
        )?;
        let script_path = source_root.join("scripts/verify.sh");
        fs::write(&script_path, b"#!/bin/sh\necho baseline\n")?;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))?;
        fs::write(
            source_root.join("src/obsolete.rs"),
            b"pub const OLD: u8 = 1;\n",
        )?;
        Ok(())
    }

    fn assert_baseline_files(slot: &CanonicalVerificationWorktree) -> Result<(), io::Error> {
        assert_eq!(
            fs::read(slot.slot_root().join("src/lib.rs"))?,
            b"pub fn answer() -> u32 { 41 }\n"
        );
        assert_eq!(
            fs::read(slot.slot_root().join("scripts/verify.sh"))?,
            b"#!/bin/sh\necho baseline\n"
        );
        assert_ne!(
            fs::metadata(slot.slot_root().join("scripts/verify.sh"))?
                .permissions()
                .mode()
                & 0o111,
            0
        );
        assert_eq!(
            fs::read(slot.slot_root().join("src/obsolete.rs"))?,
            b"pub const OLD: u8 = 1;\n"
        );
        assert!(!slot.slot_root().join("src/cand_a").exists());
        assert!(!slot.slot_root().join("src/cand_b").exists());
        assert!(slot.slot_root().join("keep_empty").is_dir());
        assert!(!slot.slot_root().join("keep_empty/from_a.txt").exists());
        Ok(())
    }

    #[test]
    fn multi_candidate_batch_rollback_and_single_candidate_reapply_are_byte_exact()
    -> Result<(), Box<dyn std::error::Error>> {
        let sandbox = TestDirGuard::new("batch-rollback")?;
        let source_root = sandbox.path().join("workspace");
        let slot_root = sandbox.path().join("slot");
        seed_rollback_baseline(&source_root)?;

        let slot = CanonicalVerificationWorktree::prepare_from_baseline(&source_root, &slot_root)?;
        fs::create_dir_all(slot.slot_root().join("keep_empty"))?;
        let baseline_digest = slot.baseline_tree_blake3().to_owned();
        assert_eq!(slot.baseline_file_count(), 3);
        assert_eq!(slot.compute_current_tree_blake3()?, baseline_digest);

        let candidate_a = vec![
            VerificationFileChange::write(
                "src/lib.rs",
                b"pub fn answer() -> u32 { 42 }\n".to_vec(),
                false,
            ),
            VerificationFileChange::write(
                "src/cand_a/helper.rs",
                b"pub const A: bool = true;\n".to_vec(),
                false,
            ),
            VerificationFileChange::write("keep_empty/from_a.txt", b"a-only\n".to_vec(), false),
        ];
        let candidate_b = vec![
            VerificationFileChange::write(
                "scripts/verify.sh",
                b"#!/bin/sh\nexit 1\n".to_vec(),
                false,
            ),
            VerificationFileChange::delete("src/obsolete.rs"),
            VerificationFileChange::write(
                "src/cand_b/deep/nested/file_b.rs",
                b"broken candidate b\n".to_vec(),
                true,
            ),
        ];

        let mut combined_batch = candidate_a.clone();
        combined_batch.extend(candidate_b);

        let preimage = slot.capture_preimage_for_changes(&combined_batch)?;
        assert_eq!(
            preimage.state_of("scripts/verify.sh"),
            Some(&VerificationFileState::Present {
                bytes: b"#!/bin/sh\necho baseline\n".to_vec(),
                executable: true,
            })
        );
        assert_eq!(
            preimage.state_of("src/cand_b/deep/nested/file_b.rs"),
            Some(&VerificationFileState::Absent)
        );

        slot.apply_candidate_changes(&combined_batch)?;
        assert_ne!(slot.compute_current_tree_blake3()?, baseline_digest);
        assert!(!slot.slot_root().join("src/obsolete.rs").exists());
        assert_eq!(
            fs::metadata(slot.slot_root().join("scripts/verify.sh"))?
                .permissions()
                .mode()
                & 0o111,
            0
        );

        // Candidate B fails -> atomic rollback restores exact baseline and is idempotent.
        slot.rollback_to_preimage(&preimage)?;
        assert_eq!(slot.compute_current_tree_blake3()?, baseline_digest);
        assert_baseline_files(&slot)?;
        slot.rollback_to_preimage(&preimage)?;
        assert_eq!(slot.compute_current_tree_blake3()?, baseline_digest);

        // Fallback re-apply of Candidate A alone matches independent baseline + A byte-for-byte.
        let preimage_a = slot.capture_preimage_for_changes(&candidate_a)?;
        slot.apply_candidate_changes(&candidate_a)?;
        assert!(!slot.slot_root().join("src/cand_b").exists());
        let expected_slot_root = sandbox.path().join("expected-slot-a");
        let expected_slot = CanonicalVerificationWorktree::prepare_from_baseline(
            &source_root,
            &expected_slot_root,
        )?;
        expected_slot.apply_candidate_changes(&candidate_a)?;
        assert_eq!(
            slot.compute_current_tree_blake3()?,
            expected_slot.compute_current_tree_blake3()?
        );

        slot.rollback_to_preimage(&preimage_a)?;
        assert_eq!(slot.compute_current_tree_blake3()?, baseline_digest);
        Ok(())
    }

    #[test]
    fn layout_slot_accessor_and_prepare_preserve_reserved_caches_and_unchanged_inodes()
    -> Result<(), Box<dyn std::error::Error>> {
        let sandbox = TestDirGuard::new("layout-slot")?;
        let workspace_root = sandbox.path().join("repo");
        fs::create_dir_all(workspace_root.join("src"))?;
        fs::create_dir_all(workspace_root.join("target/debug"))?;
        fs::write(workspace_root.join("src/main.rs"), b"fn main() {}\n")?;
        fs::write(
            workspace_root.join("target/debug/source_cache.o"),
            b"src-cache",
        )?;

        let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
        let slot_dir = layout.canonical_verification_worktree_dir();
        assert_eq!(slot_dir, layout.state_root().join("verification-worktree"));
        let existing = WorkspaceStateLayout::inspect_existing(&workspace_root)?
            .ok_or("expected initialized state layout")?;
        assert_eq!(existing.canonical_verification_worktree_dir(), slot_dir);

        // Pre-seed a build cache inside the fixed slot's reserved `target/` root.
        fs::create_dir_all(slot_dir.join("target/debug"))?;
        fs::write(slot_dir.join("target/debug/cached.rmeta"), b"warm-cache")?;

        let first = CanonicalVerificationWorktree::prepare_from_layout(&layout)?;
        assert_eq!(first.baseline_file_count(), 1);
        assert_eq!(
            fs::read(slot_dir.join("target/debug/cached.rmeta"))?,
            b"warm-cache"
        );
        assert!(!slot_dir.join("target/debug/source_cache.o").exists());
        assert!(!slot_dir.join(".heterarchy-forge").exists());

        #[cfg(unix)]
        let first_ino = fs::metadata(slot_dir.join("src/main.rs"))?.ino();

        // Re-preparing with unchanged baseline must not rewrite unchanged files.
        let second = CanonicalVerificationWorktree::prepare_from_existing_layout(&existing)?;
        assert_eq!(second.baseline_tree_blake3(), first.baseline_tree_blake3());
        #[cfg(unix)]
        assert_eq!(fs::metadata(slot_dir.join("src/main.rs"))?.ino(), first_ino);
        Ok(())
    }

    #[test]
    fn rejects_reserved_roots_traversal_and_scratch_target()
    -> Result<(), Box<dyn std::error::Error>> {
        let sandbox = TestDirGuard::new("path-boundaries")?;
        let source_root = sandbox.path().join("workspace");
        let slot_root = sandbox.path().join("slot");
        fs::create_dir_all(source_root.join("src"))?;
        fs::write(source_root.join("src/clean.rs"), b"pub const OK: u8 = 1;\n")?;
        let slot = CanonicalVerificationWorktree::prepare_from_baseline(&source_root, &slot_root)?;

        for reserved in [
            "target",
            "target/debug/out",
            ".git",
            ".git/HEAD",
            ".heterarchy-forge/state.sqlite3",
            ".heterarchy-forge.initialize.lock",
            ".heterarchy-forge.init.123/tmp",
            "nested/.git/config",
        ] {
            assert!(matches!(
                slot.capture_preimage(&[reserved]),
                Err(CanonicalVerificationError::ReservedRootPath { .. })
            ));
            assert!(matches!(
                slot.apply_candidate_changes(&[VerificationFileChange::write(
                    reserved,
                    b"x".to_vec(),
                    false,
                )]),
                Err(CanonicalVerificationError::ReservedRootPath { .. })
            ));
        }

        for bad_path in ["../escape.txt", "src/../../escape.txt", "/etc/passwd"] {
            assert!(matches!(
                slot.capture_preimage(&[bad_path]),
                Err(CanonicalVerificationError::PathTraversal { .. })
            ));
            assert!(matches!(
                slot.apply_candidate_changes(&[VerificationFileChange::delete(bad_path)]),
                Err(CanonicalVerificationError::PathTraversal { .. })
            ));
        }
        assert!(matches!(
            slot.capture_preimage(&["./src/clean.rs"]),
            Err(CanonicalVerificationError::InvalidRelativePath { .. })
        ));

        // Unauthorized scratch `target/` materialized during candidate batch fails
        // closed on rollback, restores preimage files, and purges scratch `target/`.
        let preimage = slot.capture_preimage(&["src/clean.rs"])?;
        slot.apply_candidate_changes(&[VerificationFileChange::write(
            "src/clean.rs",
            b"mutated\n".to_vec(),
            false,
        )])?;
        fs::create_dir_all(slot.slot_root().join("target/debug"))?;
        fs::write(slot.slot_root().join("target/debug/leak.o"), b"leak")?;
        assert!(matches!(
            slot.rollback_to_preimage(&preimage),
            Err(CanonicalVerificationError::ScratchTargetDetected { .. })
        ));
        assert_eq!(
            fs::read(slot.slot_root().join("src/clean.rs"))?,
            b"pub const OK: u8 = 1;\n"
        );
        assert!(!slot.slot_root().join("target").exists());

        let candidate_dir = sandbox.path().join("external-candidate");
        fs::create_dir_all(candidate_dir.join("target"))?;
        assert!(matches!(
            slot.collect_candidate_changes_from_dir(&candidate_dir),
            Err(CanonicalVerificationError::ScratchTargetDetected { .. })
        ));
        Ok(())
    }

    #[test]
    fn rejects_escaping_symlinks_hardlinks_oversized_files_and_cross_device_entries()
    -> Result<(), Box<dyn std::error::Error>> {
        let sandbox = TestDirGuard::new("fs-guards")?;
        let source_root = sandbox.path().join("workspace");
        let slot_root = sandbox.path().join("slot");
        fs::create_dir_all(source_root.join("src"))?;
        fs::write(source_root.join("src/clean.rs"), b"pub const OK: u8 = 1;\n")?;

        let outside_secret = sandbox.path().join("outside.secret");
        fs::write(&outside_secret, b"SECRET\n")?;

        let symlink_path = source_root.join("src/escape_link.rs");
        symlink(&outside_secret, &symlink_path)?;
        assert!(matches!(
            CanonicalVerificationWorktree::prepare_from_baseline(&source_root, &slot_root),
            Err(CanonicalVerificationError::SymlinkRejected { path })
                if path == "src/escape_link.rs"
        ));
        fs::remove_file(&symlink_path)?;

        let hardlink_path = source_root.join("src/hardlink_secret.rs");
        fs::hard_link(&outside_secret, &hardlink_path)?;
        assert!(matches!(
            CanonicalVerificationWorktree::prepare_from_baseline(&source_root, &slot_root),
            Err(CanonicalVerificationError::HardlinkRejected { path, nlink })
                if path == "src/hardlink_secret.rs" && nlink > 1
        ));
        fs::remove_file(&hardlink_path)?;

        let huge_path = source_root.join("src/oversized.bin");
        let huge_file = File::create(&huge_path)?;
        huge_file.set_len(MAX_VERIFICATION_SLOT_FILE_BYTES + 1)?;
        drop(huge_file);
        assert!(matches!(
            CanonicalVerificationWorktree::prepare_from_baseline(&source_root, &slot_root),
            Err(CanonicalVerificationError::OversizedFile { path, .. })
                if path == "src/oversized.bin"
        ));
        fs::remove_file(&huge_path)?;

        #[cfg(unix)]
        {
            let actual_dev = fs::symlink_metadata(&source_root)?.dev();
            let err = scan_tree_entries_with_dev(&source_root, actual_dev.wrapping_add(1));
            assert!(matches!(
                err,
                Err(CanonicalVerificationError::CrossDeviceEntry { path }) if path == "src"
            ));
        }
        Ok(())
    }
}
