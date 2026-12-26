//! Descriptor-relative scanning and removal of Forge-owned Rust CI trees.
//!
//! Every step re-checks directory identity, so a replaced path is never followed or removed.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use rustix_process::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, fstat, open, openat, statat, unlinkat,
};
use thiserror::Error;

use super::{
    FilesystemIdentity, RUST_CI_MAX_ENTRIES, RUST_CI_MAX_LOGICAL_BYTES, RustCiDiscoveryError,
    RustCiGeneratedPackageOutput, RustCiRuntimePaths, RustCiSourceComponent, validate_directory,
};

const MAX_RUST_CI_TRAVERSAL_DEPTH: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RustCiDiskUsage {
    logical_bytes: u64,
    entries: u64,
}

impl RustCiDiskUsage {
    pub const fn logical_bytes(self) -> u64 {
        self.logical_bytes
    }

    pub const fn entries(self) -> u64 {
        self.entries
    }
}

#[derive(Debug, Error)]
pub enum RustCiDiskError {
    #[error("Rust CI writable roots exceed the logical-byte policy")]
    LogicalBytesExceeded { logical_bytes: u64, maximum: u64 },
    #[error("Rust CI writable roots exceed the entry-count policy")]
    EntriesExceeded { entries: u64, maximum: u64 },
    #[error("Rust CI writable-root disk scan failed")]
    Inspect(#[source] io::Error),
    #[error("Rust CI writable-root disk scan overflowed")]
    Overflow,
}

/// Scan only product-owned Rust CI writable roots. Symlinks count as entries
/// but are never followed, so a source registry cannot bypass the policy.
pub fn inspect_rust_ci_disk(
    runtime: &RustCiRuntimePaths,
) -> Result<RustCiDiskUsage, RustCiDiskError> {
    inspect_rust_ci_disk_with_limits(
        runtime,
        None,
        RUST_CI_MAX_LOGICAL_BYTES,
        RUST_CI_MAX_ENTRIES,
    )
}

/// Scan ordinary Rust-CI writable roots plus the one retained package-output
/// root while a generated package command is running.
pub fn inspect_rust_ci_disk_with_generated_output(
    runtime: &RustCiRuntimePaths,
    output: &RustCiGeneratedPackageOutput,
) -> Result<RustCiDiskUsage, RustCiDiskError> {
    inspect_rust_ci_disk_with_limits(
        runtime,
        Some(output),
        RUST_CI_MAX_LOGICAL_BYTES,
        RUST_CI_MAX_ENTRIES,
    )
}

fn inspect_rust_ci_disk_with_limits(
    runtime: &RustCiRuntimePaths,
    generated_output: Option<&RustCiGeneratedPackageOutput>,
    maximum_logical_bytes: u64,
    maximum_entries: u64,
) -> Result<RustCiDiskUsage, RustCiDiskError> {
    let mut usage = DiskUsageAccumulator {
        logical_bytes: 0,
        entries: 0,
        maximum_logical_bytes,
        maximum_entries,
    };
    for (root, identity, parent_identity) in [
        (
            runtime.target_dir(),
            runtime.target_identity,
            runtime.workspace_identity,
        ),
        (
            runtime.temporary_dir(),
            runtime.temporary_identity,
            runtime.execution_identity,
        ),
        (
            runtime.home_dir(),
            runtime.home_identity,
            runtime.execution_identity,
        ),
        (
            runtime.cargo_home(),
            runtime.cargo_home_identity,
            runtime.execution_identity,
        ),
    ] {
        scan_rust_ci_tree(root, identity, parent_identity, &mut usage)?;
    }
    if let Some(output) = generated_output {
        scan_rust_ci_tree(
            output.root(),
            output.root_identity,
            output.namespace_identity,
            &mut usage,
        )?;
    }
    let usage = usage.finish();
    if usage.logical_bytes > maximum_logical_bytes {
        return Err(RustCiDiskError::LogicalBytesExceeded {
            logical_bytes: usage.logical_bytes,
            maximum: maximum_logical_bytes,
        });
    }
    if usage.entries > maximum_entries {
        return Err(RustCiDiskError::EntriesExceeded {
            entries: usage.entries,
            maximum: maximum_entries,
        });
    }
    Ok(usage)
}

struct DiskUsageAccumulator {
    logical_bytes: u64,
    entries: u64,
    maximum_logical_bytes: u64,
    maximum_entries: u64,
}

impl DiskUsageAccumulator {
    fn add_entry(&mut self, bytes: u64) -> Result<(), RustCiDiskError> {
        self.entries = self
            .entries
            .checked_add(1)
            .ok_or(RustCiDiskError::Overflow)?;
        if self.entries > self.maximum_entries {
            return Err(RustCiDiskError::EntriesExceeded {
                entries: self.entries,
                maximum: self.maximum_entries,
            });
        }
        self.logical_bytes = self
            .logical_bytes
            .checked_add(bytes)
            .ok_or(RustCiDiskError::Overflow)?;
        if self.logical_bytes > self.maximum_logical_bytes {
            return Err(RustCiDiskError::LogicalBytesExceeded {
                logical_bytes: self.logical_bytes,
                maximum: self.maximum_logical_bytes,
            });
        }
        Ok(())
    }

    fn finish(self) -> RustCiDiskUsage {
        RustCiDiskUsage {
            logical_bytes: self.logical_bytes,
            entries: self.entries,
        }
    }
}

pub(super) fn directory_open_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn split_parent_and_name(path: &Path) -> Option<(&Path, &OsStr)> {
    Some((path.parent()?, path.file_name()?))
}

/// Open an absolute directory path one component at a time.  Every component
/// is opened relative to the previous descriptor with `NOFOLLOW`, so a
/// concurrent symlink replacement cannot redirect traversal to another tree.
fn open_directory_path(path: &Path) -> Result<OwnedFd, io::Error> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime directory path must be absolute",
        ));
    }
    let mut current =
        open(Path::new("/"), directory_open_flags(), Mode::empty()).map_err(io::Error::from)?;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => {
                current = openat(&current, name, directory_open_flags(), Mode::empty())
                    .map_err(io::Error::from)?;
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "runtime directory path contains an unsupported component",
                ));
            }
        }
    }
    Ok(current)
}

// Shared callers retain the fallible signed-device conversion on macOS.
// Linux's native device value is already u64; keep the same error contract.
#[cfg_attr(
    target_os = "linux",
    expect(
        clippy::unnecessary_wraps,
        reason = "the shared signature preserves macOS negative-device rejection"
    )
)]
pub(super) fn filesystem_identity_from_stat(
    stat: &rustix_process::fs::Stat,
) -> Result<FilesystemIdentity, io::Error> {
    #[cfg(target_os = "linux")]
    let device = stat.st_dev;
    #[cfg(not(target_os = "linux"))]
    let device = u64::try_from(stat.st_dev)
        .map_err(|_| io::Error::other("filesystem device identity overflowed"))?;
    let inode = stat.st_ino;
    Ok(FilesystemIdentity { device, inode })
}

pub(super) fn filesystem_identity_from_fd(fd: &OwnedFd) -> Result<FilesystemIdentity, io::Error> {
    let stat = fstat(fd).map_err(io::Error::from)?;
    filesystem_identity_from_stat(&stat)
}

pub(super) fn filesystem_identity_from_metadata(metadata: &fs::Metadata) -> FilesystemIdentity {
    FilesystemIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

pub(super) fn open_verified_directory_path(path: &Path) -> Result<OwnedFd, io::Error> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::other("runtime parent is not a real directory"));
    }
    let expected = filesystem_identity_from_metadata(&metadata);
    let directory = open_directory_path(path)?;
    if filesystem_identity_from_fd(&directory)? != expected {
        return Err(io::Error::other("runtime parent changed during open"));
    }
    Ok(directory)
}

fn ensure_scan_entry_identity(
    parent: &OwnedFd,
    name: &OsStr,
    expected: FilesystemIdentity,
) -> Result<(), RustCiDiskError> {
    let stat = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|source| RustCiDiskError::Inspect(source.into()))?;
    let actual = filesystem_identity_from_stat(&stat).map_err(RustCiDiskError::Inspect)?;
    if actual != expected {
        return Err(RustCiDiskError::Inspect(io::Error::other(
            "runtime scan entry changed during traversal",
        )));
    }
    Ok(())
}

fn ensure_scan_entry_identity_after_traversal(
    parent: &OwnedFd,
    name: &OsStr,
    expected: FilesystemIdentity,
) -> Result<(), RustCiDiskError> {
    let stat = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(source) if source == rustix_process::io::Errno::NOENT => return Ok(()),
        Err(source) => return Err(RustCiDiskError::Inspect(source.into())),
    };
    let actual = filesystem_identity_from_stat(&stat).map_err(RustCiDiskError::Inspect)?;
    if actual != expected {
        return Err(RustCiDiskError::Inspect(io::Error::other(
            "runtime scan entry changed after traversal",
        )));
    }
    Ok(())
}

fn require_cleanup_entry_identity(
    parent: &OwnedFd,
    name: &OsStr,
    expected: FilesystemIdentity,
) -> Result<(), RustCiDiscoveryError> {
    let stat = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|source| {
        RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source: source.into(),
        }
    })?;
    let actual =
        filesystem_identity_from_stat(&stat).map_err(|source| RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source,
        })?;
    if actual != expected {
        return Err(RustCiDiscoveryError::ProductRuntimeMismatch);
    }
    Ok(())
}

#[derive(Default)]
struct CleanupBudget {
    entries: u64,
}

impl CleanupBudget {
    fn observe(&mut self) -> Result<(), RustCiDiscoveryError> {
        self.entries =
            self.entries
                .checked_add(1)
                .ok_or_else(|| RustCiDiscoveryError::Inspect {
                    component: RustCiSourceComponent::ProductRuntime,
                    source: io::Error::other("runtime cleanup entry count overflowed"),
                })?;
        if self.entries > RUST_CI_MAX_ENTRIES {
            return Err(RustCiDiscoveryError::Inspect {
                component: RustCiSourceComponent::ProductRuntime,
                source: io::Error::other("runtime cleanup entry limit exceeded"),
            });
        }
        Ok(())
    }
}

fn cleanup_directory_contents<F>(
    directory: &OwnedFd,
    hook: &mut F,
    budget: &mut CleanupBudget,
    depth: usize,
) -> Result<(), RustCiDiscoveryError>
where
    F: FnMut(&OwnedFd, &OsStr),
{
    let stream = Dir::read_from(directory).map_err(|source| RustCiDiscoveryError::Inspect {
        component: RustCiSourceComponent::ProductRuntime,
        source: source.into(),
    })?;
    let mut names = Vec::new();
    for entry in stream {
        let entry = entry.map_err(|source| RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source: source.into(),
        })?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        budget.observe()?;
        names.push(OsString::from_vec(bytes.to_vec()));
    }
    for name in names {
        remove_directory_entry(directory, &name, hook, budget, depth)?;
    }
    Ok(())
}

fn remove_directory_entry<F>(
    parent: &OwnedFd,
    name: &OsStr,
    hook: &mut F,
    budget: &mut CleanupBudget,
    depth: usize,
) -> Result<(), RustCiDiscoveryError>
where
    F: FnMut(&OwnedFd, &OsStr),
{
    let stat = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|source| {
        RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source: source.into(),
        }
    })?;
    let observed_identity =
        filesystem_identity_from_stat(&stat).map_err(|source| RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source,
        })?;
    let file_type = FileType::from_raw_mode(stat.st_mode);
    if file_type.is_dir() {
        if depth >= MAX_RUST_CI_TRAVERSAL_DEPTH {
            return Err(RustCiDiscoveryError::Inspect {
                component: RustCiSourceComponent::ProductRuntime,
                source: io::Error::other("runtime cleanup traversal depth limit exceeded"),
            });
        }
        let child =
            openat(parent, name, directory_open_flags(), Mode::empty()).map_err(|source| {
                RustCiDiscoveryError::Inspect {
                    component: RustCiSourceComponent::ProductRuntime,
                    source: source.into(),
                }
            })?;
        let child_identity = filesystem_identity_from_fd(&child).map_err(|source| {
            RustCiDiscoveryError::Inspect {
                component: RustCiSourceComponent::ProductRuntime,
                source,
            }
        })?;
        if child_identity != observed_identity {
            return Err(RustCiDiscoveryError::ProductRuntimeMismatch);
        }
        hook(parent, name);
        cleanup_directory_contents(&child, hook, budget, depth + 1)?;
        require_cleanup_entry_identity(parent, name, child_identity)?;
        unlinkat(parent, name, AtFlags::REMOVEDIR).map_err(|source| {
            RustCiDiscoveryError::Materialize {
                component: RustCiSourceComponent::ProductRuntime,
                source: source.into(),
            }
        })?;
        return Ok(());
    }
    if file_type.is_file() || file_type.is_symlink() {
        require_cleanup_entry_identity(parent, name, observed_identity)?;
        unlinkat(parent, name, AtFlags::empty()).map_err(|source| {
            RustCiDiscoveryError::Materialize {
                component: RustCiSourceComponent::ProductRuntime,
                source: source.into(),
            }
        })?;
        return Ok(());
    }
    Err(RustCiDiscoveryError::ProductRuntimeUnexpectedEntry)
}

fn scan_rust_ci_tree(
    root: &Path,
    expected_identity: FilesystemIdentity,
    expected_parent_identity: FilesystemIdentity,
    usage: &mut DiskUsageAccumulator,
) -> Result<(), RustCiDiskError> {
    let mut no_hook = |_parent: &std::os::fd::OwnedFd, _name: &OsStr| {};
    scan_rust_ci_tree_with_hook(
        root,
        expected_identity,
        expected_parent_identity,
        usage,
        &mut no_hook,
    )
}

fn scan_rust_ci_tree_with_hook<F>(
    root: &Path,
    expected_identity: FilesystemIdentity,
    expected_parent_identity: FilesystemIdentity,
    usage: &mut DiskUsageAccumulator,
    hook: &mut F,
) -> Result<(), RustCiDiskError>
where
    F: FnMut(&std::os::fd::OwnedFd, &OsStr),
{
    let metadata = fs::symlink_metadata(root).map_err(RustCiDiskError::Inspect)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(RustCiDiskError::Inspect(io::Error::other(
            "runtime scan root is not a real directory",
        )));
    }
    if filesystem_identity_from_metadata(&metadata) != expected_identity {
        return Err(RustCiDiskError::Inspect(io::Error::other(
            "runtime scan root changed before traversal",
        )));
    }
    scan_rust_ci_entry_with_hook(
        root,
        &metadata,
        usage,
        false,
        0,
        Some(expected_parent_identity),
        hook,
    )
}

#[cfg(test)]
fn scan_rust_ci_entry(
    path: &Path,
    metadata: &fs::Metadata,
    usage: &mut DiskUsageAccumulator,
    allow_disappeared_directory: bool,
) -> Result<(), RustCiDiskError> {
    let mut no_hook = |_parent: &std::os::fd::OwnedFd, _name: &OsStr| {};
    scan_rust_ci_entry_with_hook(
        path,
        metadata,
        usage,
        allow_disappeared_directory,
        0,
        None,
        &mut no_hook,
    )
}

fn scan_rust_ci_entry_with_hook<F>(
    path: &Path,
    metadata: &fs::Metadata,
    usage: &mut DiskUsageAccumulator,
    allow_disappeared_directory: bool,
    depth: usize,
    expected_parent_identity: Option<FilesystemIdentity>,
    hook: &mut F,
) -> Result<(), RustCiDiskError>
where
    F: FnMut(&std::os::fd::OwnedFd, &OsStr),
{
    usage.add_entry(metadata.len())?;
    if metadata.file_type().is_symlink() || metadata.is_file() {
        return Ok(());
    }
    if !metadata.is_dir() {
        return Err(RustCiDiskError::Inspect(io::Error::other(
            "unexpected runtime filesystem entry",
        )));
    }
    let (parent_path, name) = split_parent_and_name(path)
        .ok_or_else(|| RustCiDiskError::Inspect(io::Error::other("runtime path has no parent")))?;
    let parent = match open_verified_directory_path(parent_path) {
        Ok(parent) => parent,
        Err(error) if allow_disappeared_directory && error.kind() == io::ErrorKind::NotFound => {
            return Ok(());
        }
        Err(error) => return Err(RustCiDiskError::Inspect(error)),
    };
    if let Some(expected_parent_identity) = expected_parent_identity {
        let actual_parent_identity =
            filesystem_identity_from_fd(&parent).map_err(RustCiDiskError::Inspect)?;
        if actual_parent_identity != expected_parent_identity {
            return Err(RustCiDiskError::Inspect(io::Error::other(
                "runtime scan parent changed before traversal",
            )));
        }
    }
    let expected_identity = filesystem_identity_from_metadata(metadata);
    match ensure_scan_entry_identity(&parent, name, expected_identity) {
        Ok(()) => {}
        Err(RustCiDiskError::Inspect(error))
            if allow_disappeared_directory && error.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(());
        }
        Err(error) => return Err(error),
    }
    let directory = match openat(&parent, name, directory_open_flags(), Mode::empty()) {
        Ok(directory) => directory,
        Err(source)
            if allow_disappeared_directory && source == rustix_process::io::Errno::NOENT =>
        {
            return Ok(());
        }
        Err(source) => return Err(RustCiDiskError::Inspect(source.into())),
    };
    let opened_identity =
        filesystem_identity_from_fd(&directory).map_err(RustCiDiskError::Inspect)?;
    if opened_identity != expected_identity {
        return Err(RustCiDiskError::Inspect(io::Error::other(
            "runtime scan directory changed before traversal",
        )));
    }
    hook(&parent, name);
    scan_directory_fd(&directory, usage, depth, hook)?;
    match ensure_scan_entry_identity(&parent, name, opened_identity) {
        Ok(()) => Ok(()),
        Err(RustCiDiskError::Inspect(error))
            if allow_disappeared_directory && error.kind() == io::ErrorKind::NotFound =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn scan_directory_fd<F>(
    directory: &std::os::fd::OwnedFd,
    usage: &mut DiskUsageAccumulator,
    depth: usize,
    hook: &mut F,
) -> Result<(), RustCiDiskError>
where
    F: FnMut(&std::os::fd::OwnedFd, &OsStr),
{
    let stream =
        Dir::read_from(directory).map_err(|source| RustCiDiskError::Inspect(source.into()))?;
    for entry in stream {
        let entry = entry.map_err(|source| RustCiDiskError::Inspect(source.into()))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let name = OsString::from_vec(bytes.to_vec());
        let stat = match statat(directory, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(source) if source == rustix_process::io::Errno::NOENT => continue,
            Err(source) => return Err(RustCiDiskError::Inspect(source.into())),
        };
        let identity = filesystem_identity_from_stat(&stat).map_err(RustCiDiskError::Inspect)?;
        let size = u64::try_from(stat.st_size).map_err(|_| {
            RustCiDiskError::Inspect(io::Error::other("runtime scan size is negative"))
        })?;
        usage.add_entry(size)?;
        let file_type = FileType::from_raw_mode(stat.st_mode);
        if file_type.is_symlink() || file_type.is_file() {
            continue;
        }
        if !file_type.is_dir() {
            return Err(RustCiDiskError::Inspect(io::Error::other(
                "unexpected runtime filesystem entry",
            )));
        }
        if depth >= MAX_RUST_CI_TRAVERSAL_DEPTH {
            return Err(RustCiDiskError::Inspect(io::Error::other(
                "runtime scan traversal depth limit exceeded",
            )));
        }

        let child = match openat(directory, &name, directory_open_flags(), Mode::empty()) {
            Ok(child) => child,
            Err(source) if source == rustix_process::io::Errno::NOENT => continue,
            Err(source) => return Err(RustCiDiskError::Inspect(source.into())),
        };
        let child_identity =
            filesystem_identity_from_fd(&child).map_err(RustCiDiskError::Inspect)?;
        if child_identity != identity {
            return Err(RustCiDiskError::Inspect(io::Error::other(
                "runtime scan directory changed before traversal",
            )));
        }
        hook(directory, &name);
        scan_directory_fd(&child, usage, depth + 1, hook)?;
        ensure_scan_entry_identity_after_traversal(directory, &name, child_identity)?;
    }
    Ok(())
}

pub(super) fn remove_owned_directory(
    path: &Path,
    expected_identity: FilesystemIdentity,
    expected_parent_identity: FilesystemIdentity,
) -> Result<(), RustCiDiscoveryError> {
    let mut no_hook = |_parent: &std::os::fd::OwnedFd, _name: &OsStr| {};
    remove_owned_directory_with_hook(
        path,
        expected_identity,
        expected_parent_identity,
        &mut no_hook,
    )
}

fn remove_owned_directory_with_hook<F>(
    path: &Path,
    expected_identity: FilesystemIdentity,
    expected_parent_identity: FilesystemIdentity,
    hook: &mut F,
) -> Result<(), RustCiDiscoveryError>
where
    F: FnMut(&std::os::fd::OwnedFd, &OsStr),
{
    validate_directory(path, RustCiSourceComponent::ProductRuntime)?;
    let metadata = fs::symlink_metadata(path).map_err(|source| RustCiDiscoveryError::Inspect {
        component: RustCiSourceComponent::ProductRuntime,
        source,
    })?;
    if filesystem_identity_from_metadata(&metadata) != expected_identity {
        return Err(RustCiDiscoveryError::ProductRuntimeMismatch);
    }
    let (parent_path, name) =
        split_parent_and_name(path).ok_or(RustCiDiscoveryError::NonCanonical {
            component: RustCiSourceComponent::ProductRuntime,
        })?;
    let parent = open_verified_directory_path(parent_path).map_err(|source| {
        RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source,
        }
    })?;
    let parent_identity =
        filesystem_identity_from_fd(&parent).map_err(|source| RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source,
        })?;
    if parent_identity != expected_parent_identity {
        return Err(RustCiDiscoveryError::ProductRuntimeMismatch);
    }
    let observed = statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|source| {
        RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source: source.into(),
        }
    })?;
    if filesystem_identity_from_stat(&observed).map_err(|source| RustCiDiscoveryError::Inspect {
        component: RustCiSourceComponent::ProductRuntime,
        source,
    })? != expected_identity
    {
        return Err(RustCiDiscoveryError::ProductRuntimeMismatch);
    }
    let directory =
        openat(&parent, name, directory_open_flags(), Mode::empty()).map_err(|source| {
            RustCiDiscoveryError::Inspect {
                component: RustCiSourceComponent::ProductRuntime,
                source: source.into(),
            }
        })?;
    if filesystem_identity_from_fd(&directory).map_err(|source| RustCiDiscoveryError::Inspect {
        component: RustCiSourceComponent::ProductRuntime,
        source,
    })? != expected_identity
    {
        return Err(RustCiDiscoveryError::ProductRuntimeMismatch);
    }
    let mut budget = CleanupBudget::default();
    cleanup_directory_contents(&directory, hook, &mut budget, 0)?;
    require_cleanup_entry_identity(&parent, name, expected_identity)?;
    unlinkat(&parent, name, AtFlags::REMOVEDIR).map_err(|source| {
        RustCiDiscoveryError::Materialize {
            component: RustCiSourceComponent::ProductRuntime,
            source: source.into(),
        }
    })
}

pub(super) fn remove_owned_directory_if_empty(
    path: &Path,
    expected_identity: FilesystemIdentity,
    expected_parent_identity: FilesystemIdentity,
) -> Result<(), RustCiDiscoveryError> {
    validate_directory(path, RustCiSourceComponent::ProductRuntime)?;
    let metadata = fs::symlink_metadata(path).map_err(|source| RustCiDiscoveryError::Inspect {
        component: RustCiSourceComponent::ProductRuntime,
        source,
    })?;
    if filesystem_identity_from_metadata(&metadata) != expected_identity {
        return Err(RustCiDiscoveryError::ProductRuntimeMismatch);
    }
    let (parent_path, name) =
        split_parent_and_name(path).ok_or(RustCiDiscoveryError::NonCanonical {
            component: RustCiSourceComponent::ProductRuntime,
        })?;
    let parent = open_verified_directory_path(parent_path).map_err(|source| {
        RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source,
        }
    })?;
    if filesystem_identity_from_fd(&parent).map_err(|source| RustCiDiscoveryError::Inspect {
        component: RustCiSourceComponent::ProductRuntime,
        source,
    })? != expected_parent_identity
    {
        return Err(RustCiDiscoveryError::ProductRuntimeMismatch);
    }
    let directory =
        openat(&parent, name, directory_open_flags(), Mode::empty()).map_err(|source| {
            RustCiDiscoveryError::Inspect {
                component: RustCiSourceComponent::ProductRuntime,
                source: source.into(),
            }
        })?;
    if filesystem_identity_from_fd(&directory).map_err(|source| RustCiDiscoveryError::Inspect {
        component: RustCiSourceComponent::ProductRuntime,
        source,
    })? != expected_identity
    {
        return Err(RustCiDiscoveryError::ProductRuntimeMismatch);
    }
    let stream = Dir::read_from(&directory).map_err(|source| RustCiDiscoveryError::Inspect {
        component: RustCiSourceComponent::ProductRuntime,
        source: source.into(),
    })?;
    for entry in stream {
        let entry = entry.map_err(|source| RustCiDiscoveryError::Inspect {
            component: RustCiSourceComponent::ProductRuntime,
            source: source.into(),
        })?;
        let bytes = entry.file_name().to_bytes();
        if bytes != b"." && bytes != b".." {
            return Err(RustCiDiscoveryError::ProductRuntimeNotEmpty);
        }
    }
    require_cleanup_entry_identity(&parent, name, expected_identity)?;
    unlinkat(&parent, name, AtFlags::REMOVEDIR).map_err(|source| {
        RustCiDiscoveryError::Materialize {
            component: RustCiSourceComponent::ProductRuntime,
            source: source.into(),
        }
    })
}

#[cfg(test)]
mod tests {
    use forge_domain::{ExecutionId, WorkspaceId, WorkspaceRootFingerprint};
    use uuid::Uuid;

    use super::super::RustCiToolchainCapability;
    use super::super::tests::{Fixture, outer_rust_ci_native_filesystem_checks_unavailable};
    use super::*;

    #[test]
    fn disk_scan_counts_symlinks_without_following_their_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        if outer_rust_ci_native_filesystem_checks_unavailable() {
            return Ok(());
        }
        let fixture = Fixture::for_current_host()?;
        let capability = RustCiToolchainCapability::prepare(&fixture.input)?;
        let runtime = capability.ensure_runtime_paths(
            WorkspaceId::from_uuid(Uuid::from_u128(401)),
            WorkspaceRootFingerprint::from_bytes([4; 16]),
            ExecutionId::from_uuid(Uuid::from_u128(402)),
        )?;
        let before = inspect_rust_ci_disk(&runtime)?;
        let outside = fixture.root.join("outside-secret");
        fs::write(&outside, vec![b's'; 16 * 1024])?;
        let link = runtime.temporary_dir().join("outside-link");
        std::os::unix::fs::symlink(&outside, &link)?;
        let after = inspect_rust_ci_disk(&runtime)?;
        assert_eq!(after.entries(), before.entries() + 1);
        assert!(after.logical_bytes() < before.logical_bytes() + 16 * 1024);
        runtime.cleanup()?;
        assert_eq!(fs::read(&outside)?, vec![b's'; 16 * 1024]);
        assert!(!link.exists());
        Ok(())
    }

    #[test]
    fn disk_scan_rejects_top_level_real_directory_replacement()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = Fixture::for_current_host()?;
        let capability = RustCiToolchainCapability::prepare(&fixture.input)?;
        let runtime = capability.ensure_runtime_paths(
            WorkspaceId::from_uuid(Uuid::from_u128(551)),
            WorkspaceRootFingerprint::from_bytes([5; 16]),
            ExecutionId::from_uuid(Uuid::from_u128(552)),
        )?;
        let replacement = fixture.root.join("replacement-target");
        fs::create_dir(&replacement)?;
        let sentinel = replacement.join("sentinel");
        fs::write(&sentinel, b"must survive")?;
        fs::remove_dir(runtime.target_dir())?;
        fs::rename(&replacement, runtime.target_dir())?;

        let result = inspect_rust_ci_disk(&runtime);
        assert!(matches!(result, Err(RustCiDiskError::Inspect(_))));
        assert_eq!(
            fs::read(runtime.target_dir().join("sentinel"))?,
            b"must survive"
        );
        Ok(())
    }

    #[test]
    fn cleanup_rejects_directory_to_outside_symlink_swap() -> Result<(), Box<dyn std::error::Error>>
    {
        if outer_rust_ci_native_filesystem_checks_unavailable() {
            return Ok(());
        }
        let fixture = Fixture::for_current_host()?;
        let capability = RustCiToolchainCapability::prepare(&fixture.input)?;
        let runtime = capability.ensure_runtime_paths(
            WorkspaceId::from_uuid(Uuid::from_u128(601)),
            WorkspaceRootFingerprint::from_bytes([6; 16]),
            ExecutionId::from_uuid(Uuid::from_u128(602)),
        )?;
        let child = runtime.target_dir().join("swap-me");
        fs::create_dir(&child)?;
        let outside = fixture.root.join("cleanup-outside");
        fs::create_dir(&outside)?;
        let sentinel = outside.join("sentinel");
        fs::write(&sentinel, b"must survive")?;

        let mut hook_completed = false;
        let mut hook = |_: &OwnedFd, name: &OsStr| {
            if name == OsStr::new("swap-me") {
                hook_completed = fs::remove_dir(&child).is_ok()
                    && std::os::unix::fs::symlink(&outside, &child).is_ok();
            }
        };
        let result = remove_owned_directory_with_hook(
            runtime.target_dir(),
            runtime.target_identity,
            runtime.workspace_identity,
            &mut hook,
        );
        assert!(matches!(
            result,
            Err(RustCiDiscoveryError::ProductRuntimeMismatch)
        ));
        assert!(hook_completed);
        assert_eq!(fs::read(&sentinel)?, b"must survive");
        assert!(fs::symlink_metadata(&child)?.file_type().is_symlink());
        Ok(())
    }

    #[test]
    fn cleanup_and_disk_scan_reject_excessive_traversal_depth()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = Fixture::for_current_host()?;
        let capability = RustCiToolchainCapability::prepare(&fixture.input)?;
        let runtime = capability.ensure_runtime_paths(
            WorkspaceId::from_uuid(Uuid::from_u128(651)),
            WorkspaceRootFingerprint::from_bytes([6; 16]),
            ExecutionId::from_uuid(Uuid::from_u128(652)),
        )?;
        let mut nested = runtime.target_dir().to_path_buf();
        for _ in 0..=MAX_RUST_CI_TRAVERSAL_DEPTH {
            nested.push("d");
            fs::create_dir(&nested)?;
        }

        let scan_result = inspect_rust_ci_disk(&runtime);
        assert!(matches!(scan_result, Err(RustCiDiskError::Inspect(_))));
        let cleanup_result = runtime.cleanup();
        assert!(matches!(
            cleanup_result,
            Err(RustCiDiscoveryError::Inspect { .. })
        ));
        assert!(nested.is_dir());
        Ok(())
    }

    #[test]
    fn disk_scan_tolerates_nested_directory_removed_after_open()
    -> Result<(), Box<dyn std::error::Error>> {
        if outer_rust_ci_native_filesystem_checks_unavailable() {
            return Ok(());
        }
        let fixture = Fixture::for_current_host()?;
        let capability = RustCiToolchainCapability::prepare(&fixture.input)?;
        let runtime = capability.ensure_runtime_paths(
            WorkspaceId::from_uuid(Uuid::from_u128(681)),
            WorkspaceRootFingerprint::from_bytes([68; 16]),
            ExecutionId::from_uuid(Uuid::from_u128(682)),
        )?;
        let child = runtime.temporary_dir().join("remove-after-open");
        fs::create_dir(&child)?;

        let mut hook_completed = false;
        let mut hook = |_: &OwnedFd, name: &OsStr| {
            if name == OsStr::new("remove-after-open") {
                hook_completed = fs::remove_dir(&child).is_ok();
            }
        };
        let mut usage = DiskUsageAccumulator {
            logical_bytes: 0,
            entries: 0,
            maximum_logical_bytes: RUST_CI_MAX_LOGICAL_BYTES,
            maximum_entries: RUST_CI_MAX_ENTRIES,
        };
        scan_rust_ci_tree_with_hook(
            runtime.temporary_dir(),
            runtime.temporary_identity,
            runtime.execution_identity,
            &mut usage,
            &mut hook,
        )?;
        assert!(hook_completed);
        assert!(!child.exists());
        runtime.cleanup()?;
        Ok(())
    }

    #[test]
    fn disk_scan_rejects_directory_to_outside_symlink_swap_without_following()
    -> Result<(), Box<dyn std::error::Error>> {
        if outer_rust_ci_native_filesystem_checks_unavailable() {
            return Ok(());
        }
        let fixture = Fixture::for_current_host()?;
        let capability = RustCiToolchainCapability::prepare(&fixture.input)?;
        let runtime = capability.ensure_runtime_paths(
            WorkspaceId::from_uuid(Uuid::from_u128(701)),
            WorkspaceRootFingerprint::from_bytes([7; 16]),
            ExecutionId::from_uuid(Uuid::from_u128(702)),
        )?;
        let child = runtime.temporary_dir().join("swap-me");
        fs::create_dir(&child)?;
        let outside = fixture.root.join("scan-outside");
        fs::create_dir(&outside)?;
        let sentinel = outside.join("sentinel");
        fs::write(&sentinel, b"must survive")?;

        let mut hook_completed = false;
        let mut hook = |_: &OwnedFd, name: &OsStr| {
            if name == OsStr::new("swap-me") {
                hook_completed = fs::remove_dir(&child).is_ok()
                    && std::os::unix::fs::symlink(&outside, &child).is_ok();
            }
        };
        let mut usage = DiskUsageAccumulator {
            logical_bytes: 0,
            entries: 0,
            maximum_logical_bytes: RUST_CI_MAX_LOGICAL_BYTES,
            maximum_entries: RUST_CI_MAX_ENTRIES,
        };
        let result = scan_rust_ci_tree_with_hook(
            runtime.temporary_dir(),
            runtime.temporary_identity,
            runtime.execution_identity,
            &mut usage,
            &mut hook,
        );
        assert!(matches!(result, Err(RustCiDiskError::Inspect(_))));
        assert!(hook_completed);
        assert_eq!(fs::read(&sentinel)?, b"must survive");
        assert!(fs::symlink_metadata(&child)?.file_type().is_symlink());
        Ok(())
    }

    #[test]
    fn disk_scan_tolerates_disappeared_nested_entries_but_not_missing_roots()
    -> Result<(), Box<dyn std::error::Error>> {
        if outer_rust_ci_native_filesystem_checks_unavailable() {
            return Ok(());
        }
        let fixture = Fixture::for_current_host()?;
        let capability = RustCiToolchainCapability::prepare(&fixture.input)?;
        let runtime = capability.ensure_runtime_paths(
            WorkspaceId::from_uuid(Uuid::from_u128(501)),
            WorkspaceRootFingerprint::from_bytes([5; 16]),
            ExecutionId::from_uuid(Uuid::from_u128(502)),
        )?;
        let disappeared = runtime.temporary_dir().join("transient-directory");
        fs::create_dir(&disappeared)?;
        let observed = fs::symlink_metadata(&disappeared)?;
        fs::remove_dir(&disappeared)?;
        let mut usage = DiskUsageAccumulator {
            logical_bytes: 0,
            entries: 0,
            maximum_logical_bytes: RUST_CI_MAX_LOGICAL_BYTES,
            maximum_entries: RUST_CI_MAX_ENTRIES,
        };

        scan_rust_ci_entry(&disappeared, &observed, &mut usage, true)?;
        assert!(matches!(
            scan_rust_ci_entry(&disappeared, &observed, &mut usage, false),
            Err(RustCiDiskError::Inspect(error))
                if error.kind() == io::ErrorKind::NotFound
        ));
        Ok(())
    }
}
