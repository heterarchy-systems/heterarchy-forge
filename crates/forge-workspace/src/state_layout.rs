use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

use forge_domain::WorkspaceRootFingerprint;
use thiserror::Error;

use crate::git_safety::FORGE_GIT_PROGRAM;
use crate::root_fingerprint::{
    ObservedRootBinding, RootFingerprintError, observe_root_binding as observe_physical_binding,
};

const STATE_DIRECTORY_NAME: &str = ".heterarchy-forge";
const STATE_FORMAT_FILE_NAME: &str = "FORMAT";
const STATE_SUBDIRECTORIES: [&str; 1] = ["recovery"];
const STATE_FORMAT: &[u8] = b"heterarchy-forge-state-v1\n";
const LOCAL_EXCLUDE_COMMENT: &[u8] = b"# Heterarchy Forge local runtime state\n";
const LOCAL_EXCLUDE_STATE_SUFFIX: &[u8] = b".heterarchy-forge/";
const LOCAL_EXCLUDE_TEMP_SUFFIX: &[u8] = b".heterarchy-forge.init.*/";
const MAX_LOCAL_EXCLUDE_BYTES: usize = 1_048_576;
const MAX_GIT_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_TEMP_ATTEMPTS: u32 = 32;
const INITIALIZATION_LOCK_NAME: &str = ".heterarchy-forge.initialize.lock";
const MAX_INITIALIZATION_LOCK_ATTEMPTS: u32 = 1_024;
const INITIALIZATION_LOCK_WAIT: Duration = Duration::from_millis(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceStateLayout {
    workspace_root: PathBuf,
    state_root: PathBuf,
}

/// Read-only view of an already initialized Workspace state root.
///
/// Unlike [`WorkspaceStateLayout::initialize`], inspection creates nothing, opens
/// no database and runs no Git command. Callers must still revalidate the root
/// before granting an effect: this value is an observation, not a capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingWorkspaceStateLayout {
    workspace_root: PathBuf,
    state_root: PathBuf,
}

#[derive(Debug)]
struct GitLocalContext {
    exclude_path: PathBuf,
    state_rule: Vec<u8>,
    temporary_rule: Vec<u8>,
}

#[derive(Debug)]
struct InitializationLock {
    path: PathBuf,
}

impl Drop for InitializationLock {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir(&self.path);
    }
}

impl WorkspaceStateLayout {
    pub fn initialize(workspace_root: impl AsRef<Path>) -> Result<Self, StateLayoutError> {
        let workspace_root = canonical_workspace_root(workspace_root.as_ref())?;
        let git_context = discover_git_local_context(&workspace_root)?;
        let lock_parent = match git_context.as_ref() {
            Some(context) => context
                .exclude_path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .ok_or_else(|| StateLayoutError::MissingParent(context.exclude_path.clone()))?,
            None => workspace_root.clone(),
        };
        let _initialization_lock = acquire_initialization_lock(&lock_parent)?;
        if let Some(context) = &git_context {
            prepare_git_local_ignore(&workspace_root, context)?;
        }
        let state_root = workspace_root.join(STATE_DIRECTORY_NAME);

        if state_root.exists() {
            validate_owned_state_directory(&state_root)?;
        } else {
            create_owned_state_directory(&workspace_root, &state_root)?;
        }

        for name in STATE_SUBDIRECTORIES {
            ensure_owned_subdirectory(&state_root, &state_root.join(name))?;
        }
        sync_directory(&state_root)?;
        if git_context.is_some() {
            verify_state_is_git_invisible(&workspace_root)?;
        }
        Ok(Self {
            workspace_root,
            state_root,
        })
    }

    /// Inspect an already initialized state root without creating or mutating
    /// anything.
    ///
    /// `Ok(None)` is reserved for the one case where the state root itself is
    /// absent.  A malformed, inaccessible, symlinked, or otherwise unowned
    /// state root is an error so callers cannot mistake damage for a clean
    /// Workspace that is safe to initialize implicitly.
    pub fn inspect_existing(
        workspace_root: impl AsRef<Path>,
    ) -> Result<Option<ExistingWorkspaceStateLayout>, StateLayoutError> {
        let workspace_root = canonical_existing_workspace_root(workspace_root.as_ref())?;
        // Capture and validate the root identity before inspecting the child
        // state tree.  This is intentionally repeated by callers before any
        // effect because the filesystem may change after this observation.
        Self::observe_root_fingerprint(&workspace_root)?;

        let state_root = workspace_root.join(STATE_DIRECTORY_NAME);
        match fs::symlink_metadata(&state_root) {
            Ok(_) => {}
            Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(StateLayoutError::InspectStatePath {
                    path: state_root,
                    source,
                });
            }
        }

        validate_owned_state_directory(&state_root)?;
        validate_existing_subdirectories(&state_root)?;

        Ok(Some(ExistingWorkspaceStateLayout {
            workspace_root,
            state_root,
        }))
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    pub fn database_path(&self) -> PathBuf {
        self.state_root.join("state.sqlite3")
    }

    /// Observe the canonical Workspace directory's stable v2 fingerprint bound
    /// to its persistent volume identity and directory inode.
    ///
    /// Callers must treat the result as an observation and re-check it before
    /// granting any Workspace-scoped effect.
    pub fn root_fingerprint(&self) -> Result<WorkspaceRootFingerprint, StateLayoutError> {
        Self::observe_root_fingerprint(&self.workspace_root)
    }

    /// Observe a canonical Workspace root's current physical identity without
    /// creating or inspecting Forge-owned state.
    pub fn observe_root_fingerprint(
        workspace_root: &Path,
    ) -> Result<WorkspaceRootFingerprint, StateLayoutError> {
        observe_root_fingerprint(workspace_root)
    }

    /// Observe this root's physical binding.
    pub fn root_binding(&self) -> Result<ObservedRootBinding, StateLayoutError> {
        Self::observe_root_binding(&self.workspace_root)
    }

    /// Observe a canonical Workspace root's physical binding.
    pub fn observe_root_binding(
        workspace_root: &Path,
    ) -> Result<ObservedRootBinding, StateLayoutError> {
        observe_root_binding(workspace_root)
    }
}

impl ExistingWorkspaceStateLayout {
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    pub fn database_path(&self) -> PathBuf {
        self.state_root.join("state.sqlite3")
    }

    /// Re-observe the canonical Workspace root's stable physical identity.
    pub fn root_fingerprint(&self) -> Result<WorkspaceRootFingerprint, StateLayoutError> {
        WorkspaceStateLayout::observe_root_fingerprint(&self.workspace_root)
    }

    /// Re-observe the root's physical binding.
    pub fn root_binding(&self) -> Result<ObservedRootBinding, StateLayoutError> {
        WorkspaceStateLayout::observe_root_binding(&self.workspace_root)
    }
}

fn canonical_existing_workspace_root(path: &Path) -> Result<PathBuf, StateLayoutError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|source| StateLayoutError::InspectWorkspace {
            path: path.to_path_buf(),
            source,
        })?;
    if metadata.file_type().is_symlink() {
        return Err(StateLayoutError::WorkspaceFingerprintRootIsSymlink(
            path.to_path_buf(),
        ));
    }
    if !metadata.is_dir() {
        return Err(StateLayoutError::WorkspaceIsNotDirectory(
            path.to_path_buf(),
        ));
    }
    fs::canonicalize(path).map_err(|source| StateLayoutError::CanonicalizeWorkspace {
        path: path.to_path_buf(),
        source,
    })
}

fn observe_root_binding(workspace_root: &Path) -> Result<ObservedRootBinding, StateLayoutError> {
    observe_physical_binding(workspace_root).map_err(|error| match error {
        RootFingerprintError::ReadMetadata { path, source } => {
            StateLayoutError::ReadWorkspaceFingerprint { path, source }
        }
        RootFingerprintError::RootIsSymlink(path) => {
            StateLayoutError::WorkspaceFingerprintRootIsSymlink(path)
        }
        RootFingerprintError::RootNotDirectory(path) => {
            StateLayoutError::WorkspaceFingerprintRootNotDirectory(path)
        }
        RootFingerprintError::RootMoved { stored, observed } => {
            StateLayoutError::WorkspaceFingerprintRootMoved { stored, observed }
        }
        RootFingerprintError::OpenRoot { path, source }
        | RootFingerprintError::InspectDescriptor { path, source }
        | RootFingerprintError::InspectFilesystem { path, source } => {
            StateLayoutError::ReadWorkspaceFingerprint {
                path,
                source: io::Error::from(source),
            }
        }
        RootFingerprintError::VolumeIdentityUnavailable { path, detail } => {
            StateLayoutError::WorkspaceRootVolumeIdentityUnavailable { path, detail }
        }
    })
}

fn observe_root_fingerprint(
    workspace_root: &Path,
) -> Result<WorkspaceRootFingerprint, StateLayoutError> {
    observe_root_binding(workspace_root).map(|binding| binding.stable_fingerprint())
}

fn canonical_workspace_root(path: &Path) -> Result<PathBuf, StateLayoutError> {
    let metadata = fs::metadata(path).map_err(|source| StateLayoutError::InspectWorkspace {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(StateLayoutError::WorkspaceIsNotDirectory(
            path.to_path_buf(),
        ));
    }
    fs::canonicalize(path).map_err(|source| StateLayoutError::CanonicalizeWorkspace {
        path: path.to_path_buf(),
        source,
    })
}

fn discover_git_local_context(
    workspace_root: &Path,
) -> Result<Option<GitLocalContext>, StateLayoutError> {
    if !is_git_repository(workspace_root)? {
        return Ok(None);
    }

    let repository_root = git_repository_root(workspace_root)?;
    let relative_workspace = workspace_root.strip_prefix(&repository_root).map_err(|_| {
        StateLayoutError::WorkspaceOutsideGitRepository {
            workspace_root: workspace_root.to_path_buf(),
            repository_root,
        }
    })?;

    Ok(Some(GitLocalContext {
        exclude_path: git_info_exclude_path(workspace_root)?,
        state_rule: build_git_exclude_rule(relative_workspace, LOCAL_EXCLUDE_STATE_SUFFIX)?,
        temporary_rule: build_git_exclude_rule(relative_workspace, LOCAL_EXCLUDE_TEMP_SUFFIX)?,
    }))
}

fn git_repository_root(workspace_root: &Path) -> Result<PathBuf, StateLayoutError> {
    let output = run_git(workspace_root, &["rev-parse", "--show-cdup"])?;
    if !output.status.success() {
        return Err(StateLayoutError::GitCommandFailed {
            operation: "resolve Git repository root",
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    let cdup =
        strip_single_trailing_newline(bounded_stdout(&output, "resolve Git repository root")?);
    if !is_valid_git_cdup(cdup) {
        return Err(StateLayoutError::InvalidGitRepositoryPrefix);
    }
    let candidate = if cdup.is_empty() {
        workspace_root.to_path_buf()
    } else {
        workspace_root.join(OsStr::from_bytes(cdup))
    };
    let repository_root = fs::canonicalize(&candidate).map_err(|source| {
        StateLayoutError::CanonicalizeGitRepository {
            path: candidate.clone(),
            source,
        }
    })?;
    if !workspace_root.starts_with(&repository_root) {
        return Err(StateLayoutError::WorkspaceOutsideGitRepository {
            workspace_root: workspace_root.to_path_buf(),
            repository_root,
        });
    }
    Ok(repository_root)
}

fn is_valid_git_cdup(cdup: &[u8]) -> bool {
    if cdup.is_empty() {
        return true;
    }
    let Some(without_trailing_slash) = cdup.strip_suffix(b"/") else {
        return false;
    };
    !without_trailing_slash.is_empty()
        && without_trailing_slash
            .split(|byte| *byte == b'/')
            .all(|component| component == b"..")
}

fn strip_single_trailing_newline(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\n").unwrap_or(bytes)
}

/// One exclude line, without its newline.
fn build_git_exclude_rule(
    relative_workspace: &Path,
    suffix: &[u8],
) -> Result<Vec<u8>, StateLayoutError> {
    let relative_bytes = relative_workspace.as_os_str().as_bytes();
    let escaped = escape_git_exclude_path(relative_bytes)?;
    let separator_count: usize = if escaped.is_empty() { 1 } else { 2 };
    let line_length = separator_count
        .saturating_add(escaped.len())
        .saturating_add(suffix.len());
    if line_length > MAX_GIT_OUTPUT_BYTES {
        return Err(StateLayoutError::WorkspaceRelativePathTooLong {
            actual: line_length,
            maximum: MAX_GIT_OUTPUT_BYTES,
        });
    }

    let mut line = Vec::with_capacity(line_length);
    line.push(b'/');
    line.extend_from_slice(&escaped);
    if !escaped.is_empty() {
        line.push(b'/');
    }
    line.extend_from_slice(suffix);
    Ok(line)
}

fn escape_git_exclude_path(path: &[u8]) -> Result<Vec<u8>, StateLayoutError> {
    if path.len() > MAX_GIT_OUTPUT_BYTES {
        return Err(StateLayoutError::WorkspaceRelativePathTooLong {
            actual: path.len(),
            maximum: MAX_GIT_OUTPUT_BYTES,
        });
    }
    let mut escaped = Vec::with_capacity(path.len());
    for &byte in path {
        if matches!(byte, b'\n' | b'\r') {
            return Err(StateLayoutError::WorkspaceRelativePathNotRepresentable { byte });
        }
        if matches!(byte, b'\\' | b'*' | b'?' | b'[') {
            escaped.push(b'\\');
        }
        escaped.push(byte);
    }
    Ok(escaped)
}

fn acquire_initialization_lock(parent: &Path) -> Result<InitializationLock, StateLayoutError> {
    // `create_dir` is the cross-process atomic acquisition primitive. Git
    // workspaces share the lock beside info/exclude; non-Git workspaces use
    // their own root. The bounded wait plus Drop cleanup makes contention
    // converge without an ambient/global lock, while stale locks fail closed.
    let path = parent.join(INITIALIZATION_LOCK_NAME);
    for _attempt in 0..MAX_INITIALIZATION_LOCK_ATTEMPTS {
        match fs::create_dir(&path) {
            Ok(()) => return Ok(InitializationLock { path }),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                thread::sleep(INITIALIZATION_LOCK_WAIT);
            }
            Err(source) => {
                return Err(StateLayoutError::CreateInitializationLock { path, source });
            }
        }
    }
    Err(StateLayoutError::InitializationLockExhausted { path })
}

fn prepare_git_local_ignore(
    workspace_root: &Path,
    context: &GitLocalContext,
) -> Result<(), StateLayoutError> {
    reject_tracked_state_directory(workspace_root)?;
    ensure_local_exclude_rule(context)?;
    verify_local_exclude_rule(workspace_root)
}

fn is_git_repository(workspace_root: &Path) -> Result<bool, StateLayoutError> {
    let output = run_git(workspace_root, &["rev-parse", "--is-inside-work-tree"])?;
    if !output.status.success() {
        return Ok(false);
    }
    let stdout = bounded_stdout(&output, "detect Git repository")?;
    Ok(trim_ascii(stdout) == b"true")
}

fn reject_tracked_state_directory(workspace_root: &Path) -> Result<(), StateLayoutError> {
    let output = run_git(
        workspace_root,
        &["ls-files", "-z", "--", STATE_DIRECTORY_NAME],
    )?;
    if !output.status.success() {
        return Err(StateLayoutError::GitCommandFailed {
            operation: "inspect tracked Forge state",
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    if !bounded_stdout(&output, "inspect tracked Forge state")?.is_empty() {
        return Err(StateLayoutError::TrackedStateConflict(
            workspace_root.join(STATE_DIRECTORY_NAME),
        ));
    }
    Ok(())
}

fn git_info_exclude_path(workspace_root: &Path) -> Result<PathBuf, StateLayoutError> {
    let output = run_git(
        workspace_root,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "info/exclude",
        ],
    )?;
    if !output.status.success() {
        return Err(StateLayoutError::GitCommandFailed {
            operation: "resolve Git info/exclude",
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    let bytes = trim_ascii(bounded_stdout(&output, "resolve Git info/exclude")?);
    if bytes.is_empty() {
        return Err(StateLayoutError::EmptyGitExcludePath);
    }
    Ok(PathBuf::from(OsString::from_vec(bytes.to_vec())))
}

fn ensure_local_exclude_rule(context: &GitLocalContext) -> Result<(), StateLayoutError> {
    let GitLocalContext {
        exclude_path,
        state_rule,
        temporary_rule,
    } = context;
    let parent = exclude_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| StateLayoutError::MissingParent(exclude_path.clone()))?;
    fs::create_dir_all(parent).map_err(|source| StateLayoutError::CreateStatePath {
        path: parent.to_path_buf(),
        source,
    })?;

    if let Ok(metadata) = fs::symlink_metadata(exclude_path) {
        if metadata.file_type().is_symlink() {
            return Err(StateLayoutError::GitExcludeIsSymlink(exclude_path.clone()));
        }
        if !metadata.is_file() {
            return Err(StateLayoutError::GitExcludeIsNotFile(exclude_path.clone()));
        }
    }

    let existing = match File::open(exclude_path) {
        Ok(file) => read_capped(file, MAX_LOCAL_EXCLUDE_BYTES).map_err(|source| {
            StateLayoutError::ReadGitExclude {
                path: exclude_path.clone(),
                source,
            }
        })?,
        Err(source) if source.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(source) => {
            return Err(StateLayoutError::ReadGitExclude {
                path: exclude_path.clone(),
                source,
            });
        }
    };
    if existing.len() > MAX_LOCAL_EXCLUDE_BYTES {
        return Err(StateLayoutError::GitExcludeTooLarge {
            path: exclude_path.clone(),
            maximum: MAX_LOCAL_EXCLUDE_BYTES,
        });
    }
    let state_rule_present = contains_exact_line(&existing, state_rule);
    let temporary_rule_present = contains_exact_line(&existing, temporary_rule);
    if state_rule_present && temporary_rule_present {
        return Ok(());
    }

    let permissions = fs::metadata(exclude_path)
        .ok()
        .map(|metadata| metadata.permissions());
    let mut next = existing;
    if !next.is_empty() && !next.ends_with(b"\n") {
        next.push(b'\n');
    }
    if !state_rule_present {
        next.extend_from_slice(LOCAL_EXCLUDE_COMMENT);
        next.extend_from_slice(state_rule);
        next.push(b'\n');
    }
    if !temporary_rule_present {
        next.extend_from_slice(temporary_rule);
        next.push(b'\n');
    }
    atomic_replace(exclude_path, &next, permissions.as_ref())
}

fn verify_local_exclude_rule(workspace_root: &Path) -> Result<(), StateLayoutError> {
    for probe in [
        format!("{STATE_DIRECTORY_NAME}/probe"),
        ".heterarchy-forge.init.probe/probe".to_owned(),
    ] {
        let output = run_git(
            workspace_root,
            &["check-ignore", "--quiet", "--no-index", "--", &probe],
        )?;
        if !output.status.success() {
            return Err(StateLayoutError::LocalIgnoreVerificationFailed {
                workspace_root: workspace_root.to_path_buf(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }
    }
    Ok(())
}

fn verify_state_is_git_invisible(workspace_root: &Path) -> Result<(), StateLayoutError> {
    let output = run_git(
        workspace_root,
        &[
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--",
            STATE_DIRECTORY_NAME,
        ],
    )?;
    if !output.status.success() {
        return Err(StateLayoutError::GitCommandFailed {
            operation: "verify Forge state invisibility",
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    let stdout = bounded_stdout(&output, "verify Forge state invisibility")?;
    if stdout.is_empty() {
        Ok(())
    } else {
        Err(StateLayoutError::StateVisibleToGit {
            workspace_root: workspace_root.to_path_buf(),
        })
    }
}

fn create_owned_state_directory(
    workspace_root: &Path,
    state_root: &Path,
) -> Result<(), StateLayoutError> {
    let temporary = create_unique_temporary_directory(workspace_root)?;
    let result = (|| {
        let format_path = temporary.join(STATE_FORMAT_FILE_NAME);
        let mut format_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&format_path)
            .map_err(|source| StateLayoutError::WriteStateFormat {
                path: format_path.clone(),
                source,
            })?;
        format_file
            .write_all(STATE_FORMAT)
            .and_then(|()| format_file.sync_all())
            .map_err(|source| StateLayoutError::WriteStateFormat {
                path: format_path,
                source,
            })?;
        for name in STATE_SUBDIRECTORIES {
            let path = temporary.join(name);
            fs::create_dir(&path)
                .map_err(|source| StateLayoutError::CreateStatePath { path, source })?;
        }
        sync_directory(&temporary)?;
        fs::rename(&temporary, state_root).map_err(|source| {
            StateLayoutError::PublishStateRoot {
                from: temporary.clone(),
                to: state_root.to_path_buf(),
                source,
            }
        })?;
        sync_directory(workspace_root)
    })();

    if result.is_err() && temporary.exists() {
        let _ignored = fs::remove_dir_all(&temporary);
    }
    result
}

fn validate_owned_state_directory(state_root: &Path) -> Result<(), StateLayoutError> {
    let metadata =
        fs::symlink_metadata(state_root).map_err(|source| StateLayoutError::InspectStatePath {
            path: state_root.to_path_buf(),
            source,
        })?;
    if metadata.file_type().is_symlink() {
        return Err(StateLayoutError::StatePathIsSymlink(
            state_root.to_path_buf(),
        ));
    }
    if !metadata.is_dir() {
        return Err(StateLayoutError::StateRootIsNotDirectory(
            state_root.to_path_buf(),
        ));
    }
    let format_path = state_root.join(STATE_FORMAT_FILE_NAME);
    let format_metadata = fs::symlink_metadata(&format_path).map_err(|source| {
        StateLayoutError::StateDirectoryOwnershipUnknown {
            path: state_root.to_path_buf(),
            source,
        }
    })?;
    if format_metadata.file_type().is_symlink() {
        return Err(StateLayoutError::StatePathIsSymlink(format_path));
    }
    if !format_metadata.is_file() {
        return Err(StateLayoutError::StateFormatIsNotRegularFile(format_path));
    }
    if format_metadata.nlink() != 1 {
        return Err(StateLayoutError::StateFormatLinkCountInvalid {
            path: format_path,
            links: format_metadata.nlink(),
        });
    }
    let mut format_file = File::open(&format_path).map_err(|source| {
        StateLayoutError::StateDirectoryOwnershipUnknown {
            path: state_root.to_path_buf(),
            source,
        }
    })?;
    let opened_metadata = format_file.metadata().map_err(|source| {
        StateLayoutError::StateDirectoryOwnershipUnknown {
            path: state_root.to_path_buf(),
            source,
        }
    })?;
    validate_format_file_identity(&format_path, &format_metadata, &opened_metadata)?;
    let format = read_capped(&mut format_file, STATE_FORMAT.len()).map_err(|source| {
        StateLayoutError::StateDirectoryOwnershipUnknown {
            path: state_root.to_path_buf(),
            source,
        }
    })?;
    if format.len() > STATE_FORMAT.len() {
        return Err(StateLayoutError::StateFormatTooLarge {
            path: format_path,
            maximum: STATE_FORMAT.len(),
        });
    }
    if format != STATE_FORMAT {
        return Err(StateLayoutError::UnsupportedStateFormat { path: format_path });
    }
    Ok(())
}

fn validate_existing_subdirectories(state_root: &Path) -> Result<(), StateLayoutError> {
    let canonical_state_root =
        fs::canonicalize(state_root).map_err(|source| StateLayoutError::CanonicalizeStatePath {
            path: state_root.to_path_buf(),
            source,
        })?;
    for name in STATE_SUBDIRECTORIES {
        let path = state_root.join(name);
        let metadata = fs::symlink_metadata(&path).map_err(|source| {
            if source.kind() == io::ErrorKind::NotFound {
                StateLayoutError::StateSubpathMissing(path.clone())
            } else {
                StateLayoutError::InspectStatePath {
                    path: path.clone(),
                    source,
                }
            }
        })?;
        if metadata.file_type().is_symlink() {
            return Err(StateLayoutError::StatePathIsSymlink(path));
        }
        if !metadata.is_dir() {
            return Err(StateLayoutError::StateSubpathIsNotDirectory(path));
        }
        let canonical_path =
            fs::canonicalize(&path).map_err(|source| StateLayoutError::CanonicalizeStatePath {
                path: path.clone(),
                source,
            })?;
        if !canonical_path.starts_with(&canonical_state_root) {
            return Err(StateLayoutError::StatePathEscapesRoot {
                path: canonical_path,
                state_root: canonical_state_root,
            });
        }
        if canonical_path != path {
            return Err(StateLayoutError::StatePathIdentityChanged { path });
        }
    }
    Ok(())
}

fn validate_format_file_identity(
    format_path: &Path,
    path_metadata: &Metadata,
    opened_metadata: &Metadata,
) -> Result<(), StateLayoutError> {
    if !opened_metadata.is_file() {
        return Err(StateLayoutError::StateFormatIsNotRegularFile(
            format_path.to_path_buf(),
        ));
    }
    if path_metadata.nlink() != 1 || opened_metadata.nlink() != 1 {
        return Err(StateLayoutError::StateFormatLinkCountInvalid {
            path: format_path.to_path_buf(),
            links: opened_metadata.nlink(),
        });
    }
    if path_metadata.dev() != opened_metadata.dev() || path_metadata.ino() != opened_metadata.ino()
    {
        return Err(StateLayoutError::StateFormatIdentityChanged {
            path: format_path.to_path_buf(),
        });
    }
    Ok(())
}

fn ensure_owned_subdirectory(state_root: &Path, path: &Path) -> Result<(), StateLayoutError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(StateLayoutError::StatePathIsSymlink(path.to_path_buf()));
            }
            if !metadata.is_dir() {
                return Err(StateLayoutError::StateSubpathIsNotDirectory(
                    path.to_path_buf(),
                ));
            }
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(path).map_err(|source| StateLayoutError::CreateStatePath {
                path: path.to_path_buf(),
                source,
            })?;
        }
        Err(source) => {
            return Err(StateLayoutError::InspectStatePath {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let canonical_state_root =
        fs::canonicalize(state_root).map_err(|source| StateLayoutError::CanonicalizeStatePath {
            path: state_root.to_path_buf(),
            source,
        })?;
    let canonical_path =
        fs::canonicalize(path).map_err(|source| StateLayoutError::CanonicalizeStatePath {
            path: path.to_path_buf(),
            source,
        })?;
    if !canonical_path.starts_with(&canonical_state_root) {
        return Err(StateLayoutError::StatePathEscapesRoot {
            path: canonical_path,
            state_root: canonical_state_root,
        });
    }
    Ok(())
}

fn create_unique_temporary_directory(workspace_root: &Path) -> Result<PathBuf, StateLayoutError> {
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let path = workspace_root.join(format!(
            ".heterarchy-forge.init.{}.{}",
            std::process::id(),
            attempt
        ));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(StateLayoutError::CreateTemporaryStateRoot { path, source });
            }
        }
    }
    Err(StateLayoutError::TemporaryStateRootExhausted)
}

fn atomic_replace(
    destination: &Path,
    content: &[u8],
    permissions: Option<&Permissions>,
) -> Result<(), StateLayoutError> {
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| StateLayoutError::MissingParent(destination.to_path_buf()))?;
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let temporary = parent.join(format!(
            ".heterarchy-forge-exclude.{}.{}.tmp",
            std::process::id(),
            attempt
        ));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => file,
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(StateLayoutError::CreateTemporaryFile {
                    path: temporary,
                    source,
                });
            }
        };
        let result = (|| {
            file.write_all(content)
                .map_err(|source| StateLayoutError::WriteTemporaryFile {
                    path: temporary.clone(),
                    source,
                })?;
            file.sync_all()
                .map_err(|source| StateLayoutError::SyncFile {
                    path: temporary.clone(),
                    source,
                })?;
            if let Some(permissions) = permissions {
                fs::set_permissions(&temporary, permissions.clone()).map_err(|source| {
                    StateLayoutError::SetPermissions {
                        path: temporary.clone(),
                        source,
                    }
                })?;
            }
            fs::rename(&temporary, destination).map_err(|source| {
                StateLayoutError::ReplaceFile {
                    from: temporary.clone(),
                    to: destination.to_path_buf(),
                    source,
                }
            })?;
            sync_directory(parent)
        })();
        if result.is_err() && temporary.exists() {
            let _ignored = fs::remove_file(&temporary);
        }
        return result;
    }
    Err(StateLayoutError::TemporaryFileExhausted(
        destination.to_path_buf(),
    ))
}

fn sync_directory(path: &Path) -> Result<(), StateLayoutError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| StateLayoutError::SyncDirectory {
            path: path.to_path_buf(),
            source,
        })
}

fn contains_exact_line(body: &[u8], expected: &[u8]) -> bool {
    body.split(|byte| *byte == b'\n')
        .any(|line| line == expected)
}

#[derive(Debug)]
struct GitOutput {
    status: ExitStatus,
    /// At most one byte over [`MAX_GIT_OUTPUT_BYTES`].
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Read at most one byte past `maximum`, which is enough to prove an oversize.
fn read_capped(reader: impl Read, maximum: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn run_git(workspace_root: &Path, arguments: &[&str]) -> Result<GitOutput, StateLayoutError> {
    let mut command = Command::new(FORGE_GIT_PROGRAM);
    command
        .arg("-C")
        .arg(workspace_root)
        .args(arguments)
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|source| StateLayoutError::StartGit {
            arguments: arguments.iter().map(|value| (*value).to_owned()).collect(),
            source,
        })?;
    let Some(stdout) = child.stdout.take() else {
        let _ignored = child.kill();
        let _ignored = child.wait();
        return Err(StateLayoutError::GitOutputPipeUnavailable { stream: "stdout" });
    };
    let Some(stderr) = child.stderr.take() else {
        let _ignored = child.kill();
        let _ignored = child.wait();
        return Err(StateLayoutError::GitOutputPipeUnavailable { stream: "stderr" });
    };

    // Each reader drops its pipe when it stops, so Git cannot block on a full pipe.
    let (stdout, stderr) = thread::scope(|scope| {
        let stderr = scope.spawn(|| read_capped(stderr, MAX_GIT_OUTPUT_BYTES));
        (read_capped(stdout, MAX_GIT_OUTPUT_BYTES), stderr.join())
    });
    let status = child.wait().map_err(|source| StateLayoutError::WaitGit {
        arguments: arguments.iter().map(|value| (*value).to_owned()).collect(),
        source,
    })?;
    let stdout = stdout.map_err(|source| StateLayoutError::ReadGitOutput {
        stream: "stdout",
        source,
    })?;
    let stderr = stderr
        .map_err(|_| StateLayoutError::GitOutputReaderPanicked { stream: "stderr" })?
        .map_err(|source| StateLayoutError::ReadGitOutput {
            stream: "stderr",
            source,
        })?;
    Ok(GitOutput {
        status,
        stdout,
        stderr,
    })
}

fn bounded_stdout<'a>(
    output: &'a GitOutput,
    operation: &'static str,
) -> Result<&'a [u8], StateLayoutError> {
    if output.stdout.len() > MAX_GIT_OUTPUT_BYTES {
        Err(StateLayoutError::GitOutputTooLarge {
            operation,
            maximum: MAX_GIT_OUTPUT_BYTES,
        })
    } else {
        Ok(&output.stdout)
    }
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |position| position + 1);
    &bytes[start..end]
}

#[derive(Debug, Error)]
pub enum StateLayoutError {
    #[error("failed to inspect Workspace root {path}")]
    InspectWorkspace {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace root is not a directory: {0}")]
    WorkspaceIsNotDirectory(PathBuf),
    #[error("failed to canonicalize Workspace root {path}")]
    CanonicalizeWorkspace {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to canonicalize Git repository root {path}")]
    CanonicalizeGitRepository {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Git returned an invalid repository-relative prefix")]
    InvalidGitRepositoryPrefix,
    #[error("Workspace root {workspace_root} is outside Git repository root {repository_root}")]
    WorkspaceOutsideGitRepository {
        workspace_root: PathBuf,
        repository_root: PathBuf,
    },
    #[error("failed to read Workspace root fingerprint metadata {path}")]
    ReadWorkspaceFingerprint {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace fingerprint root is not a directory: {0}")]
    WorkspaceFingerprintRootNotDirectory(PathBuf),
    #[error("Workspace fingerprint root is a symlink: {0}")]
    WorkspaceFingerprintRootIsSymlink(PathBuf),
    #[error("Workspace fingerprint root moved: stored={stored}, observed={observed}")]
    WorkspaceFingerprintRootMoved { stored: PathBuf, observed: PathBuf },
    #[error("persistent volume identity is unavailable for Workspace root {path}: {detail}")]
    WorkspaceRootVolumeIdentityUnavailable { path: PathBuf, detail: String },
    #[error("Workspace-relative path contains byte {byte:#04x} that Git excludes cannot represent")]
    WorkspaceRelativePathNotRepresentable { byte: u8 },
    #[error("Workspace-relative Git exclude rule requires {actual} bytes; maximum is {maximum}")]
    WorkspaceRelativePathTooLong { actual: usize, maximum: usize },
    #[error("failed to start Git with arguments {arguments:?}")]
    StartGit {
        arguments: Vec<String>,
        #[source]
        source: io::Error,
    },
    #[error("Git operation {operation} failed with status {status:?}: {stderr}")]
    GitCommandFailed {
        operation: &'static str,
        status: Option<i32>,
        stderr: String,
    },
    #[error("Git operation {operation} returned more than {maximum} bytes")]
    GitOutputTooLarge {
        operation: &'static str,
        maximum: usize,
    },
    #[error("Git {stream} output pipe was unavailable")]
    GitOutputPipeUnavailable { stream: &'static str },
    #[error("Git {stream} output reader panicked")]
    GitOutputReaderPanicked { stream: &'static str },
    #[error("failed to read Git {stream} output")]
    ReadGitOutput {
        stream: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("failed to wait for Git with arguments {arguments:?}")]
    WaitGit {
        arguments: Vec<String>,
        #[source]
        source: io::Error,
    },
    #[error("Git returned an empty info/exclude path")]
    EmptyGitExcludePath,
    #[error("Git local exclude path is a symlink: {0}")]
    GitExcludeIsSymlink(PathBuf),
    #[error("Git local exclude path is not a regular file: {0}")]
    GitExcludeIsNotFile(PathBuf),
    #[error("path has no parent directory: {0}")]
    MissingParent(PathBuf),
    #[error("failed to create state path {path}")]
    CreateStatePath {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read Git local exclude file {path}")]
    ReadGitExclude {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Git local exclude file {path} holds more than {maximum} bytes")]
    GitExcludeTooLarge { path: PathBuf, maximum: usize },
    #[error("failed to create temporary file {path}")]
    CreateTemporaryFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to write temporary file {path}")]
    WriteTemporaryFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to sync file {path}")]
    SyncFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to set permissions on {path}")]
    SetPermissions {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to replace {to} from {from}")]
    ReplaceFile {
        from: PathBuf,
        to: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("temporary file attempts exhausted for {0}")]
    TemporaryFileExhausted(PathBuf),
    #[error("failed to sync directory {path}")]
    SyncDirectory {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Forge state path is already tracked: {0}")]
    TrackedStateConflict(PathBuf),
    #[error("Git local-ignore verification failed for {workspace_root}: {stderr}")]
    LocalIgnoreVerificationFailed {
        workspace_root: PathBuf,
        stderr: String,
    },
    #[error("Forge state remains visible to Git under {workspace_root}")]
    StateVisibleToGit { workspace_root: PathBuf },
    #[error("failed to create temporary Forge state root {path}")]
    CreateTemporaryStateRoot {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("temporary Forge state root attempts exhausted")]
    TemporaryStateRootExhausted,
    #[error("failed to create initialization lock {path}")]
    CreateInitializationLock {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("initialization lock attempts exhausted: {path}")]
    InitializationLockExhausted { path: PathBuf },
    #[error("failed to write Forge state format marker {path}")]
    WriteStateFormat {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to publish Forge state root from {from} to {to}")]
    PublishStateRoot {
        from: PathBuf,
        to: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to inspect Forge state path {path}")]
    InspectStatePath {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to canonicalize Forge state path {path}")]
    CanonicalizeStatePath {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Forge state path is a symlink: {0}")]
    StatePathIsSymlink(PathBuf),
    #[error("Forge state format marker is not a regular file: {0}")]
    StateFormatIsNotRegularFile(PathBuf),
    #[error("Forge state format marker has invalid hard-link count {links}: {path}")]
    StateFormatLinkCountInvalid { path: PathBuf, links: u64 },
    #[error("Forge state format marker identity changed before read: {path}")]
    StateFormatIdentityChanged { path: PathBuf },
    #[error("Forge state root is not a directory: {0}")]
    StateRootIsNotDirectory(PathBuf),
    #[error("Forge state subpath is not a directory: {0}")]
    StateSubpathIsNotDirectory(PathBuf),
    #[error("Forge state subpath is missing: {0}")]
    StateSubpathMissing(PathBuf),
    #[error("Forge state path identity changed before read: {path}")]
    StatePathIdentityChanged { path: PathBuf },
    #[error("Forge state path {path} escapes state root {state_root}")]
    StatePathEscapesRoot { path: PathBuf, state_root: PathBuf },
    #[error("Forge state directory ownership is unknown: {path}")]
    StateDirectoryOwnershipUnknown {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("unsupported Forge state format marker: {path}")]
    UnsupportedStateFormat { path: PathBuf },
    #[error("Forge state format marker {path} holds more than {maximum} bytes")]
    StateFormatTooLarge { path: PathBuf, maximum: usize },
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::FORGE_GIT_PROGRAM;

    use super::{
        INITIALIZATION_LOCK_NAME, STATE_DIRECTORY_NAME, STATE_FORMAT, STATE_FORMAT_FILE_NAME,
        StateLayoutError, WorkspaceStateLayout,
    };

    #[test]
    fn non_git_workspace_initializes_owned_local_state_idempotently()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("non-git")?;
        fs::create_dir_all(&root)?;

        let first = WorkspaceStateLayout::initialize(&root)?;
        let second = WorkspaceStateLayout::initialize(&root)?;
        assert_eq!(first, second);
        assert!(first.database_path().ends_with("state.sqlite3"));
        assert!(first.state_root().join("recovery").is_dir());

        // Older roots also hold these; `create_dir` shows that a new root does not.
        let retired =
            ["diffs", "checkpoints", "artifacts"].map(|name| first.state_root().join(name));
        for path in &retired {
            fs::create_dir(path)?;
        }
        assert_eq!(WorkspaceStateLayout::initialize(&root)?, first);
        assert!(WorkspaceStateLayout::inspect_existing(&root)?.is_some());
        assert!(retired.iter().all(|path| path.is_dir()));

        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn inspect_existing_is_read_only_and_returns_none_without_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("inspect-absent")?;
        fs::create_dir_all(&root)?;
        git(&root, &["init", "--quiet"])?;
        let exclude_path = root.join(".git/info/exclude");
        let exclude_before = fs::read(&exclude_path)?;

        assert!(WorkspaceStateLayout::inspect_existing(&root)?.is_none());
        assert!(!root.join(STATE_DIRECTORY_NAME).exists());
        assert_eq!(fs::read(&exclude_path)?, exclude_before);
        assert!(!root.join(INITIALIZATION_LOCK_NAME).exists());

        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn inspect_existing_rejects_missing_or_symlinked_subdirectories()
    -> Result<(), Box<dyn std::error::Error>> {
        let missing_root = unique_test_root("inspect-missing-subdir")?;
        fs::create_dir_all(&missing_root)?;
        let layout = WorkspaceStateLayout::initialize(&missing_root)?;
        let recovery = layout.state_root().join("recovery");
        fs::remove_dir(&recovery)?;
        assert!(matches!(
            WorkspaceStateLayout::inspect_existing(&missing_root),
            Err(StateLayoutError::StateSubpathMissing(path)) if path == recovery
        ));
        fs::remove_dir_all(missing_root)?;

        let symlink_root = unique_test_root("inspect-symlink-subdir")?;
        let target = symlink_root.join("target");
        fs::create_dir_all(&target)?;
        let symlink_layout = WorkspaceStateLayout::initialize(&symlink_root)?;
        let recovery = symlink_layout.state_root().join("recovery");
        fs::remove_dir(&recovery)?;
        symlink(&target, &recovery)?;
        assert!(matches!(
            WorkspaceStateLayout::inspect_existing(&symlink_root),
            Err(StateLayoutError::StatePathIsSymlink(path)) if path == recovery
        ));
        fs::remove_dir_all(symlink_root)?;
        Ok(())
    }

    #[test]
    fn root_fingerprint_rejects_a_symlink_substitution_after_layout_initialization()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = unique_test_root("fingerprint-symlink")?;
        let workspace = parent.join("workspace");
        let replacement = parent.join("replacement");
        fs::create_dir_all(&workspace)?;
        fs::create_dir_all(&replacement)?;
        let layout = WorkspaceStateLayout::initialize(&workspace)?;
        let canonical_workspace = layout.workspace_root().to_path_buf();

        fs::remove_dir_all(&workspace)?;
        symlink(&replacement, &workspace)?;
        assert!(matches!(
            layout.root_fingerprint(),
            Err(StateLayoutError::WorkspaceFingerprintRootIsSymlink(path))
                if path == canonical_workspace
        ));

        fs::remove_dir_all(parent)?;
        Ok(())
    }

    #[test]
    fn git_workspace_uses_info_exclude_without_mutating_gitignore()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("git")?;
        fs::create_dir_all(&root)?;
        git(&root, &["init", "--quiet"])?;
        fs::write(root.join(".gitignore"), "target/\n")?;
        let original_gitignore = fs::read(root.join(".gitignore"))?;

        WorkspaceStateLayout::initialize(&root)?;
        assert_eq!(fs::read(root.join(".gitignore"))?, original_gitignore);
        assert!(
            git_output(
                &root,
                &[
                    "check-ignore",
                    "--quiet",
                    "--no-index",
                    "--",
                    ".heterarchy-forge/probe"
                ]
            )?
            .status
            .success()
        );
        assert!(
            git_output(
                &root,
                &[
                    "check-ignore",
                    "--quiet",
                    "--no-index",
                    "--",
                    ".heterarchy-forge.init.probe/probe",
                ]
            )?
            .status
            .success()
        );
        let status = git_output(
            &root,
            &[
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
                "--",
                ".heterarchy-forge",
            ],
        )?;
        assert!(status.stdout.is_empty());

        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn nested_git_workspace_uses_exact_workspace_relative_exclude_rules()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("nested-git")?;
        let workspace = root.join("projects").join("selected");
        fs::create_dir_all(&workspace)?;
        git(&root, &["init", "--quiet"])?;

        WorkspaceStateLayout::initialize(&workspace)?;
        let exclude = fs::read(root.join(".git/info/exclude"))?;
        assert!(super::contains_exact_line(
            &exclude,
            b"/projects/selected/.heterarchy-forge/"
        ));
        assert!(super::contains_exact_line(
            &exclude,
            b"/projects/selected/.heterarchy-forge.init.*/"
        ));
        assert!(!super::contains_exact_line(
            &exclude,
            b"/.heterarchy-forge/"
        ));
        assert!(!super::contains_exact_line(
            &exclude,
            b"/.heterarchy-forge.init.*/"
        ));

        let status = git_output(
            &root,
            &[
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
                "--",
                "projects/selected/.heterarchy-forge",
            ],
        )?;
        assert!(status.stdout.is_empty());

        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn nested_git_workspace_escapes_git_pattern_bytes_without_broadening_scope()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("nested-pattern")?;
        let workspace = root.join("selected-*");
        let sibling = root.join("selected-other");
        fs::create_dir_all(&workspace)?;
        fs::create_dir_all(&sibling)?;
        git(&root, &["init", "--quiet"])?;

        WorkspaceStateLayout::initialize(&workspace)?;
        let exclude = fs::read(root.join(".git/info/exclude"))?;
        assert!(super::contains_exact_line(
            &exclude,
            b"/selected-\\*/.heterarchy-forge/"
        ));
        assert!(
            git_output(
                &root,
                &[
                    "check-ignore",
                    "--quiet",
                    "--no-index",
                    "--",
                    "selected-*/.heterarchy-forge/probe",
                ],
            )?
            .status
            .success()
        );
        assert!(
            !git_output(
                &root,
                &[
                    "check-ignore",
                    "--quiet",
                    "--no-index",
                    "--",
                    "selected-other/.heterarchy-forge/probe",
                ],
            )?
            .status
            .success()
        );

        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn concurrent_initialization_converges_and_preserves_each_git_exclude_rule()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("concurrent-git")?;
        fs::create_dir_all(&root)?;
        git(&root, &["init", "--quiet"])?;
        let first_workspace = root.join("first");
        let second_workspace = root.join("second");
        fs::create_dir_all(&first_workspace)?;
        fs::create_dir_all(&second_workspace)?;

        let barrier = Arc::new(Barrier::new(2));
        let first_barrier = Arc::clone(&barrier);
        let first_handle = thread::spawn(move || {
            first_barrier.wait();
            WorkspaceStateLayout::initialize(first_workspace)
        });
        let second_barrier = Arc::clone(&barrier);
        let second_handle = thread::spawn(move || {
            second_barrier.wait();
            WorkspaceStateLayout::initialize(second_workspace)
        });

        let first = first_handle
            .join()
            .map_err(|_| "first initializer thread panicked")??;
        let second = second_handle
            .join()
            .map_err(|_| "second initializer thread panicked")??;
        assert!(first.state_root().is_dir());
        assert!(second.state_root().is_dir());

        let exclude = fs::read(root.join(".git/info/exclude"))?;
        assert!(super::contains_exact_line(
            &exclude,
            b"/first/.heterarchy-forge/"
        ));
        assert!(super::contains_exact_line(
            &exclude,
            b"/first/.heterarchy-forge.init.*/"
        ));
        assert!(super::contains_exact_line(
            &exclude,
            b"/second/.heterarchy-forge/"
        ));
        assert!(super::contains_exact_line(
            &exclude,
            b"/second/.heterarchy-forge.init.*/"
        ));

        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn initialization_retries_colliding_temporary_names() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = unique_test_root("retry")?;
        fs::create_dir_all(&root)?;
        let process_id = std::process::id();
        let state_collision = root.join(format!(".heterarchy-forge.init.{process_id}.0"));
        fs::create_dir(&state_collision)?;

        git(&root, &["init", "--quiet"])?;
        let exclude_directory = root.join(".git/info");
        let exclude_collision =
            exclude_directory.join(format!(".heterarchy-forge-exclude.{process_id}.0.tmp"));
        fs::write(&exclude_collision, "collision")?;

        let layout = WorkspaceStateLayout::initialize(&root)?;
        assert!(layout.state_root().is_dir());
        assert!(state_collision.is_dir());
        assert_eq!(fs::read_to_string(&exclude_collision)?, "collision");
        assert!(
            !root
                .join(format!(".heterarchy-forge.init.{process_id}.1"))
                .exists()
        );
        assert!(
            !exclude_directory
                .join(format!(".heterarchy-forge-exclude.{process_id}.1.tmp"))
                .exists()
        );

        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn preexisting_unowned_or_tracked_state_fails_closed() -> Result<(), Box<dyn std::error::Error>>
    {
        let unowned_root = unique_test_root("unowned")?;
        fs::create_dir_all(unowned_root.join(".heterarchy-forge"))?;
        assert!(matches!(
            WorkspaceStateLayout::initialize(&unowned_root),
            Err(StateLayoutError::StateDirectoryOwnershipUnknown { .. })
        ));
        fs::remove_dir_all(unowned_root)?;

        let tracked_root = unique_test_root("tracked")?;
        fs::create_dir_all(tracked_root.join(".heterarchy-forge"))?;
        fs::write(
            tracked_root.join(".heterarchy-forge/user.txt"),
            "owned by user",
        )?;
        git(&tracked_root, &["init", "--quiet"])?;
        git(&tracked_root, &["add", "-f", ".heterarchy-forge/user.txt"])?;
        assert!(matches!(
            WorkspaceStateLayout::initialize(&tracked_root),
            Err(StateLayoutError::TrackedStateConflict(_))
        ));
        fs::remove_dir_all(tracked_root)?;
        Ok(())
    }

    #[test]
    fn oversized_git_exclude_fails_closed_without_mutation()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("oversized-exclude")?;
        fs::create_dir_all(&root)?;
        git(&root, &["init", "--quiet"])?;
        let exclude = root.join(".git/info/exclude");
        let original = vec![b'x'; 1_048_577];
        fs::write(&exclude, &original)?;

        assert!(matches!(
            WorkspaceStateLayout::initialize(&root),
            Err(StateLayoutError::GitExcludeTooLarge { .. })
        ));
        assert_eq!(fs::read(&exclude)?, original);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn oversized_format_marker_fails_closed_without_mutation()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("oversized-format")?;
        let state_root = root.join(".heterarchy-forge");
        fs::create_dir_all(&state_root)?;
        let original = vec![b'x'; STATE_FORMAT.len() + 1];
        let format_path = state_root.join(STATE_FORMAT_FILE_NAME);
        fs::write(&format_path, &original)?;

        assert!(matches!(
            WorkspaceStateLayout::initialize(&root),
            Err(StateLayoutError::StateFormatTooLarge { .. })
        ));
        assert_eq!(fs::read(&format_path)?, original);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn foreign_format_marker_symlink_is_rejected_before_following_target()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("foreign-format-marker")?;
        let state_root = root.join(".heterarchy-forge");
        let external_marker = root.join("foreign-FORMAT");
        fs::create_dir_all(&state_root)?;
        fs::write(&external_marker, STATE_FORMAT)?;
        symlink(&external_marker, state_root.join(STATE_FORMAT_FILE_NAME))?;
        let canonical_format_path = fs::canonicalize(&state_root)?.join(STATE_FORMAT_FILE_NAME);

        let result = WorkspaceStateLayout::initialize(&root);
        assert!(matches!(
            result,
            Err(StateLayoutError::StatePathIsSymlink(path))
                if path == canonical_format_path
        ));
        assert_eq!(fs::read(&external_marker)?, STATE_FORMAT);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn non_regular_format_marker_is_rejected_without_opening_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("non-regular-format-marker")?;
        let state_root = root.join(".heterarchy-forge");
        let format_path = state_root.join(STATE_FORMAT_FILE_NAME);
        fs::create_dir_all(&format_path)?;
        let canonical_format_path = fs::canonicalize(&format_path)?;

        assert!(matches!(
            WorkspaceStateLayout::initialize(&root),
            Err(StateLayoutError::StateFormatIsNotRegularFile(path))
                if path == canonical_format_path
        ));
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn hardlinked_format_marker_is_rejected_before_opening_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("hardlinked-format-marker")?;
        let state_root = root.join(".heterarchy-forge");
        let format_path = state_root.join(STATE_FORMAT_FILE_NAME);
        let hardlink_path = root.join("foreign-FORMAT");
        fs::create_dir_all(&state_root)?;
        fs::write(&format_path, STATE_FORMAT)?;
        fs::hard_link(&format_path, &hardlink_path)?;
        let canonical_format_path = fs::canonicalize(&format_path)?;

        assert!(matches!(
            WorkspaceStateLayout::initialize(&root),
            Err(StateLayoutError::StateFormatLinkCountInvalid { path, links })
                if path == canonical_format_path && links == 2
        ));
        assert_eq!(fs::read(&format_path)?, STATE_FORMAT);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn opened_format_identity_mismatch_is_rejected_deterministically()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_test_root("format-identity-mismatch")?;
        let state_root = root.join(".heterarchy-forge");
        let format_path = state_root.join(STATE_FORMAT_FILE_NAME);
        let replacement_path = root.join("replacement-FORMAT");
        fs::create_dir_all(&state_root)?;
        fs::write(&format_path, STATE_FORMAT)?;
        fs::write(&replacement_path, STATE_FORMAT)?;
        let expected = fs::symlink_metadata(&format_path)?;
        let opened = fs::metadata(&replacement_path)?;
        let canonical_format_path = fs::canonicalize(&format_path)?;

        assert!(matches!(
            super::validate_format_file_identity(&canonical_format_path, &expected, &opened),
            Err(StateLayoutError::StateFormatIdentityChanged { path })
                if path == canonical_format_path
        ));
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn git_capture_caps_large_stdout_and_reaps_producer() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = unique_test_root("large-git-output")?;
        fs::create_dir_all(&root)?;
        git(&root, &["init", "--quiet"])?;
        let suffix = "x".repeat(200);
        for index in 0..400 {
            fs::write(root.join(format!("{index}-{suffix}")), "x")?;
        }
        git(&root, &["add", "."])?;

        let output = super::run_git(&root, &["ls-files", "-z"])?;
        assert_eq!(output.stdout.len(), super::MAX_GIT_OUTPUT_BYTES + 1);
        assert!(matches!(
            super::bounded_stdout(&output, "list"),
            Err(StateLayoutError::GitOutputTooLarge { .. })
        ));

        fs::remove_dir_all(root)?;
        Ok(())
    }

    fn git(root: &Path, arguments: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
        let output = git_output(root, arguments)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "git {arguments:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into())
        }
    }

    fn git_output(
        root: &Path,
        arguments: &[&str],
    ) -> Result<std::process::Output, Box<dyn std::error::Error>> {
        Ok(Command::new(FORGE_GIT_PROGRAM)
            .arg("-C")
            .arg(root)
            .args(arguments)
            .env_clear()
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin")
            .output()?)
    }

    fn unique_test_root(label: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        Ok(std::env::temp_dir().join(format!("heterarchy-forge-{label}-{unique}")))
    }
}
