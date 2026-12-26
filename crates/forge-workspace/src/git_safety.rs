//! Git-only checkpoint cleanup and bounded Git process adapter.
//!
//! Legacy checkpoint capture has been retired; this module retains only the
//! read-only inspection and CAS ref-deletion subset used by goal deletion plus
//! the bounded Git process runner shared with DAG-run workspace adapters.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use forge_domain::{CheckpointId, GitCommitId, GitObjectId};
use thiserror::Error;

use crate::confinement::{DirectoryIdentity, directory_identity_by_path};
use crate::{ConfinedFilesystemError, ConfinedWorkspace, ExistingWorkspaceStateLayout};

/// Pinned Git executable used for all Forge-owned Git operations.
///
/// macOS uses the Command Line Tools binary directly, avoiding the xcrun shim.
/// Linux uses the system Git binary provisioned in the execution image.
/// Neither platform resolves Git through the caller's PATH; every call keeps
/// its environment explicitly bounded.
#[cfg(not(target_os = "linux"))]
pub const FORGE_GIT_PROGRAM: &str = "/Library/Developer/CommandLineTools/usr/bin/git";
#[cfg(target_os = "linux")]
pub const FORGE_GIT_PROGRAM: &str = "/usr/bin/git";
const STATE_DIRECTORY_NAME: &[u8] = b".heterarchy-forge";
const CHECKPOINT_DIRECTORY_NAME: &[u8] = b"checkpoints";
const GIT_REF_PREFIX: &str = "refs/heterarchy-forge/checkpoints/";
const MAX_GIT_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_CHECKPOINT_FILE_BYTES: usize = crate::MAX_HASHED_FILE_BYTES;
const MAX_GIT_STDIN_BYTES: usize = MAX_CHECKPOINT_FILE_BYTES;
const GIT_PROCESS_TIMEOUT: Duration = Duration::from_secs(10);
const GIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The two durable refs retained for one checkpoint identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CheckpointSide {
    Pre,
    Post,
}

impl CheckpointSide {
    const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Pre => b"pre",
            Self::Post => b"post",
        }
    }
}

/// Errors returned by the Git checkpoint effect boundary.
#[derive(Debug, Error)]
pub enum GitSafetyError {
    #[error("Workspace root is not a canonical regular directory: {path}")]
    InvalidWorkspaceRoot { path: PathBuf },
    #[error("checkpoint root must be the product-owned absolute directory: {path}")]
    InvalidCheckpointRoot { path: PathBuf },
    #[error("Workspace is not inside a Git worktree")]
    NotGitRepository,
    #[error("Workspace is outside the Git repository root")]
    WorkspaceOutsideRepository,
    #[error("Git repository uses a Gitfile, worktree, submodule, or symlink layout")]
    UnsupportedGitLayout,
    #[error("Git object format is unsupported: {actual:?}")]
    UnsupportedObjectFormat { actual: Vec<u8> },
    #[error("Git object identifier returned by {operation} is invalid")]
    InvalidObjectId { operation: String, value: Vec<u8> },
    #[error("Git ref name is invalid")]
    InvalidRefName,
    #[error("Git ref CAS conflict for {name}; expected {expected:?}, observed {actual:?}")]
    RefConflict {
        name: String,
        expected: Option<GitCommitId>,
        actual: Option<GitCommitId>,
    },
    #[error("Git ref is tampered or does not point to a commit: {name}")]
    TamperedRef { name: String },
    #[error("Git command failed while {operation} with status {status:?}: {stderr}")]
    GitCommandFailed {
        operation: String,
        status: Option<i32>,
        stderr: String,
    },
    #[error("Git command could not start while {operation}")]
    StartGit {
        operation: String,
        #[source]
        source: io::Error,
    },
    #[error("Git command could not be awaited while {operation}")]
    WaitGit {
        operation: String,
        #[source]
        source: io::Error,
    },
    #[error("Git operation {operation} exceeded the bounded timeout")]
    GitTimeout { operation: String },
    #[error("Git operation {operation} was cancelled after dispatch")]
    GitCancelled { operation: String },
    #[error("Git process group could not be terminated")]
    GitProcessCleanupFailed,
    #[error("Git {stream} exceeded the {maximum}-byte capture bound")]
    GitOutputTooLarge {
        stream: &'static str,
        maximum: usize,
    },
    #[error("Git {stream} pipe was unavailable")]
    GitOutputPipeUnavailable { stream: &'static str },
    #[error("Git {stream} reader failed")]
    GitOutputRead {
        stream: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("Git output reader panicked for {stream}")]
    GitOutputReaderPanicked { stream: &'static str },
    #[error("Git stdin exceeded the {maximum}-byte bound")]
    GitInputTooLarge { maximum: usize },
    #[error("Git stdin failed while {operation}")]
    GitInputWrite {
        operation: String,
        #[source]
        source: io::Error,
    },
    #[error("filesystem operation failed while {operation} at {path}")]
    Filesystem {
        operation: String,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("checkpoint path is a symbolic link: {path}")]
    SymlinkPath { path: PathBuf },
    #[error("descriptor-confined checkpoint capture failed")]
    Confined(#[source] ConfinedFilesystemError),
    #[error("Workspace or Git directory changed after Git execution; effect may have committed")]
    GitPathChangedAfter(#[source] ConfinedFilesystemError),
}

/// Git object/ref adapter for a canonical Workspace root.
#[derive(Debug)]
pub struct GitCheckpointStore {
    checkpoints: PathBuf,
    confined: ConfinedWorkspace,
    /// Product-owned bare object/ref store below the validated checkpoint
    /// root.  Apple Git rejects descriptor `GIT_DIR` values, so the safe
    /// boundary is naming Forge durable state instead of the user repository.
    store: PathBuf,
    store_identity: DirectoryIdentity,
}

impl GitCheckpointStore {
    /// Open an already-created Forge-owned checkpoint store without creating,
    /// repairing, or migrating any state. `None` means no owned store exists.
    pub fn inspect_existing_read_only(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<Option<Self>, GitSafetyError> {
        let workspace_root = canonical_workspace_root(layout.workspace_root())?;
        let repository_root = match resolve_repository_root(&workspace_root) {
            Ok(root) => root,
            Err(GitSafetyError::NotGitRepository) => return Ok(None),
            Err(error) => return Err(error),
        };
        if !workspace_root.starts_with(&repository_root) {
            return Err(GitSafetyError::WorkspaceOutsideRepository);
        }
        let checkpoints_root = validate_checkpoint_root(&workspace_root, layout.checkpoints())?;
        let confined = ConfinedWorkspace::open(layout).map_err(GitSafetyError::Confined)?;
        let store_path = checkpoints_root.join("store.git");
        let metadata = match fs::symlink_metadata(&store_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(GitSafetyError::Filesystem {
                    operation: "inspect checkpoint store".to_owned(),
                    path: store_path,
                    source,
                });
            }
        };
        if metadata.file_type().is_symlink() {
            return Err(GitSafetyError::SymlinkPath { path: store_path });
        }
        if !metadata.is_dir() {
            return Err(GitSafetyError::InvalidCheckpointRoot { path: store_path });
        }
        validate_owned_store_shape(&store_path)?;
        let store_identity =
            directory_identity_by_path(&store_path).map_err(GitSafetyError::Confined)?;
        let store = Self {
            checkpoints: checkpoints_root,
            confined,
            store: store_path,
            store_identity,
        };
        store.ensure_sha1_object_format()?;
        Ok(Some(store))
    }

    /// Delete a retained side ref using expected-value CAS. Git objects are
    /// intentionally retained; this method never runs `gc` or deletes blobs,
    /// trees, or commits.
    pub fn delete_snapshot(
        &self,
        checkpoint_id: CheckpointId,
        side: CheckpointSide,
        expected: GitCommitId,
    ) -> Result<(), GitSafetyError> {
        self.ensure_sha1_object_format()?;
        let actual = self.read_ref(checkpoint_id, side)?;
        if actual != Some(expected) {
            return Err(GitSafetyError::RefConflict {
                name: Self::ref_name(checkpoint_id, side)?,
                expected: Some(expected),
                actual,
            });
        }
        self.update_ref_cas(checkpoint_id, side, None, Some(expected))
    }

    /// Read a retained side ref and validate that it names a commit.
    pub fn read_ref(
        &self,
        checkpoint_id: CheckpointId,
        side: CheckpointSide,
    ) -> Result<Option<GitCommitId>, GitSafetyError> {
        let ref_name = Self::ref_name(checkpoint_id, side)?;
        let output = self.run_git(
            "read checkpoint ref",
            &[
                arg("show-ref"),
                arg("--verify"),
                arg("--hash"),
                os(&ref_name),
            ],
            None,
            &[],
        )?;
        if !output.status.success() {
            if output.stdout.is_empty()
                && (output.status.code() == Some(1)
                    || (output.status.code() == Some(128)
                        && output
                            .stderr
                            .windows(b"not a valid ref".len())
                            .any(|window| window == b"not a valid ref")))
            {
                return Ok(None);
            }
            return Err(command_failed("read checkpoint ref", &output));
        }
        let object = parse_git_object_id("read checkpoint ref", &output.stdout)?;
        let object_hex = object_hex(object);
        let type_output = self.run_git(
            "validate checkpoint ref object",
            &[arg("cat-file"), arg("-t"), arg_bytes(&object_hex)],
            None,
            &[],
        )?;
        if !type_output.status.success() || trim_single_newline(&type_output.stdout) != b"commit" {
            return Err(GitSafetyError::TamperedRef { name: ref_name });
        }
        Ok(Some(GitCommitId::from_sha1_bytes(*object.as_bytes())))
    }

    fn ref_name(
        checkpoint_id: CheckpointId,
        side: CheckpointSide,
    ) -> Result<String, GitSafetyError> {
        let id = checkpoint_id.to_string();
        if id.len() != 36
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        {
            return Err(GitSafetyError::InvalidRefName);
        }
        let mut name = String::with_capacity(GIT_REF_PREFIX.len() + id.len() + 1 + 4);
        name.push_str(GIT_REF_PREFIX);
        name.push_str(&id);
        name.push('/');
        name.push_str(std::str::from_utf8(side.as_bytes()).unwrap_or("invalid"));
        Ok(name)
    }

    fn ensure_sha1_object_format(&self) -> Result<(), GitSafetyError> {
        let output = self.run_git(
            "detect Git object format",
            &[arg("rev-parse"), arg("--show-object-format")],
            None,
            &[],
        )?;
        if !output.status.success() {
            return Err(command_failed("detect Git object format", &output));
        }
        let actual = trim_single_newline(&output.stdout).to_vec();
        if actual != b"sha1" {
            return Err(GitSafetyError::UnsupportedObjectFormat { actual });
        }
        Ok(())
    }

    fn update_ref_cas(
        &self,
        checkpoint_id: CheckpointId,
        side: CheckpointSide,
        new_value: Option<GitCommitId>,
        expected: Option<GitCommitId>,
    ) -> Result<(), GitSafetyError> {
        let ref_name = Self::ref_name(checkpoint_id, side)?;
        let mut args = vec![arg("update-ref")];
        if let Some(value) = new_value {
            args.push(os(&ref_name));
            args.push(arg_bytes(&object_hex(value.object_id())));
        } else {
            args.push(arg("-d"));
            args.push(os(&ref_name));
        }
        args.push(match expected {
            Some(value) => arg_bytes(&object_hex(value.object_id())),
            None => OsString::new(),
        });
        let output = self.run_git("update checkpoint ref with CAS", &args, None, &[])?;
        if !output.status.success() {
            if let Ok(actual) = self.read_ref(checkpoint_id, side)
                && actual != expected
            {
                return Err(GitSafetyError::RefConflict {
                    name: ref_name,
                    expected,
                    actual,
                });
            }
            return Err(command_failed("update checkpoint ref with CAS", &output));
        }
        Ok(())
    }

    fn run_git(
        &self,
        operation: &str,
        arguments: &[OsString],
        stdin: Option<&[u8]>,
        extra_env: &[(&str, OsString)],
    ) -> Result<GitOutput, GitSafetyError> {
        self.run_git_with_limit(operation, arguments, stdin, extra_env, MAX_GIT_OUTPUT_BYTES)
    }

    fn run_git_with_limit(
        &self,
        operation: &str,
        arguments: &[OsString],
        stdin: Option<&[u8]>,
        extra_env: &[(&str, OsString)],
        output_limit: usize,
    ) -> Result<GitOutput, GitSafetyError> {
        let mut environment = extra_env.to_vec();
        environment.push(("GIT_DIR", self.store.clone().into_os_string()));
        let specification = GitProcessSpec {
            operation,
            current_dir: &self.checkpoints,
            arguments,
            stdin,
            extra_env: &environment,
            output_limit,
            cancellation: None,
        };
        run_bounded_git_process(
            &specification,
            || {
                self.confined
                    .ensure_for_git(false)
                    .map_err(GitSafetyError::Confined)?;
                let observed_store =
                    directory_identity_by_path(&self.store).map_err(GitSafetyError::Confined)?;
                if observed_store != self.store_identity {
                    return Err(GitSafetyError::Confined(
                        ConfinedFilesystemError::CommittedPathChanged,
                    ));
                }
                Ok(())
            },
            || {
                self.confined
                    .ensure_for_git(true)
                    .map_err(GitSafetyError::GitPathChangedAfter)?;
                if directory_identity_by_path(&self.store).map_err(GitSafetyError::Confined)?
                    != self.store_identity
                {
                    return Err(GitSafetyError::GitPathChangedAfter(
                        ConfinedFilesystemError::CommittedPathChanged,
                    ));
                }
                Ok(())
            },
        )
    }
}

#[derive(Debug)]
pub(crate) struct GitOutput {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Bounded Git invocation specification shared by product-owned Git adapters.
/// The caller owns the source/worktree identity fences; this helper owns only
/// process isolation, bounded pipes, timeout, cancellation, and joining.
#[derive(Debug)]
pub(crate) struct GitProcessSpec<'a> {
    pub(crate) operation: &'a str,
    pub(crate) current_dir: &'a Path,
    pub(crate) arguments: &'a [OsString],
    pub(crate) stdin: Option<&'a [u8]>,
    pub(crate) extra_env: &'a [(&'a str, OsString)],
    pub(crate) output_limit: usize,
    /// A caller-owned cancellation flag. Checkpoint callers deliberately pass
    /// `None`.
    pub(crate) cancellation: Option<&'a AtomicBool>,
}

/// Run one bounded Git process with caller-supplied before/after identity
/// fences. Errors after process dispatch remain typed so callers can retain
/// an unknown outcome and perform exact read-back instead of retrying blindly.
pub(crate) fn run_bounded_git_process<Before, After>(
    spec: &GitProcessSpec<'_>,
    before: Before,
    after: After,
) -> Result<GitOutput, GitSafetyError>
where
    Before: FnOnce() -> Result<(), GitSafetyError>,
    After: FnOnce() -> Result<(), GitSafetyError>,
{
    before()?;
    if spec
        .cancellation
        .is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        return Err(GitSafetyError::GitCancelled {
            operation: spec.operation.to_owned(),
        });
    }
    let mut child = spawn_bounded_git_process(spec)?;
    let Some(stdout) = child.stdout.take() else {
        let cleanup_ok = terminate_git_process_group_and_reap(&mut child);
        if !cleanup_ok {
            return Err(GitSafetyError::GitProcessCleanupFailed);
        }
        return Err(GitSafetyError::GitOutputPipeUnavailable { stream: "stdout" });
    };
    let Some(stderr) = child.stderr.take() else {
        let cleanup_ok = terminate_git_process_group_and_reap(&mut child);
        if !cleanup_ok {
            return Err(GitSafetyError::GitProcessCleanupFailed);
        }
        return Err(GitSafetyError::GitOutputPipeUnavailable { stream: "stderr" });
    };
    let input_thread = if let Some(bytes) = spec.stdin {
        let Some(mut input) = child.stdin.take() else {
            let cleanup_ok = terminate_git_process_group_and_reap(&mut child);
            if !cleanup_ok {
                return Err(GitSafetyError::GitProcessCleanupFailed);
            }
            return Err(GitSafetyError::GitOutputPipeUnavailable { stream: "stdin" });
        };
        let bytes = bytes.to_vec();
        Some(thread::spawn(move || input.write_all(&bytes)))
    } else {
        None
    };
    let (stdout_result, stderr_result, timed_out, cancelled, mut cleanup_failed) =
        capture_git_streams(
            &mut child,
            stdout,
            stderr,
            spec.output_limit,
            spec.cancellation,
        );
    let input_error = input_thread.and_then(|thread| match thread.join() {
        Ok(Ok(())) => None,
        Ok(Err(source)) => Some(GitSafetyError::GitInputWrite {
            operation: spec.operation.to_owned(),
            source,
        }),
        Err(_) => Some(GitSafetyError::GitOutputReaderPanicked { stream: "stdin" }),
    });
    if input_error.is_some() {
        cleanup_failed |= !terminate_git_process_group(&mut child);
    }
    let status = child.wait().map_err(|source| GitSafetyError::WaitGit {
        operation: spec.operation.to_owned(),
        source,
    })?;
    after()?;
    if cleanup_failed {
        return Err(GitSafetyError::GitProcessCleanupFailed);
    }
    if timed_out {
        return Err(GitSafetyError::GitTimeout {
            operation: spec.operation.to_owned(),
        });
    }
    if cancelled {
        return Err(GitSafetyError::GitCancelled {
            operation: spec.operation.to_owned(),
        });
    }
    let stdout = map_capture_result(stdout_result, "stdout", spec.output_limit)?;
    let stderr = map_capture_result(stderr_result, "stderr", spec.output_limit)?;
    if let Some(error) = input_error {
        return Err(error);
    }
    Ok(GitOutput {
        status,
        stdout: stdout.bytes,
        stderr: stderr.bytes,
    })
}

fn spawn_bounded_git_process(spec: &GitProcessSpec<'_>) -> Result<Child, GitSafetyError> {
    if spec
        .stdin
        .is_some_and(|bytes| bytes.len() > MAX_GIT_STDIN_BYTES)
    {
        return Err(GitSafetyError::GitInputTooLarge {
            maximum: MAX_GIT_STDIN_BYTES,
        });
    }
    let mut command = Command::new(FORGE_GIT_PROGRAM);
    command
        .current_dir(spec.current_dir)
        .args(spec.arguments)
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_PROTOCOL_FROM_USER", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if spec.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    for (key, value) in spec.extra_env {
        command.env(key, value);
    }
    command
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0");
    command.spawn().map_err(|source| GitSafetyError::StartGit {
        operation: spec.operation.to_owned(),
        source,
    })
}

#[derive(Debug)]
struct BoundedCapture {
    bytes: Vec<u8>,
    total: usize,
}

#[derive(Debug)]
enum BoundedReadError {
    Io(io::Error),
}

fn canonical_workspace_root(path: &Path) -> Result<PathBuf, GitSafetyError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| GitSafetyError::InvalidWorkspaceRoot {
            path: path.to_path_buf(),
        })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(GitSafetyError::InvalidWorkspaceRoot {
            path: path.to_path_buf(),
        });
    }
    fs::canonicalize(path).map_err(|_| GitSafetyError::InvalidWorkspaceRoot {
        path: path.to_path_buf(),
    })
}

fn validate_owned_store_shape(store: &Path) -> Result<(), GitSafetyError> {
    let head =
        fs::symlink_metadata(store.join("HEAD")).map_err(|source| GitSafetyError::Filesystem {
            operation: "inspect checkpoint store HEAD".to_owned(),
            path: store.to_path_buf(),
            source,
        })?;
    if head.file_type().is_symlink() || !head.is_file() {
        return Err(GitSafetyError::InvalidCheckpointRoot {
            path: store.to_path_buf(),
        });
    }
    for required in ["objects", "refs"] {
        let path = store.join(required);
        let metadata =
            fs::symlink_metadata(&path).map_err(|source| GitSafetyError::Filesystem {
                operation: "inspect checkpoint store directory".to_owned(),
                path: path.clone(),
                source,
            })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(GitSafetyError::InvalidCheckpointRoot {
                path: store.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn validate_checkpoint_root(
    workspace_root: &Path,
    requested: &Path,
) -> Result<PathBuf, GitSafetyError> {
    if !requested.is_absolute() {
        return Err(GitSafetyError::InvalidCheckpointRoot {
            path: requested.to_path_buf(),
        });
    }
    if let Ok(metadata) = fs::symlink_metadata(requested)
        && metadata.file_type().is_symlink()
    {
        return Err(GitSafetyError::SymlinkPath {
            path: requested.to_path_buf(),
        });
    }
    let expected = workspace_root
        .join(OsStr::from_bytes(STATE_DIRECTORY_NAME))
        .join(OsStr::from_bytes(CHECKPOINT_DIRECTORY_NAME));
    ensure_no_symlink_components(&expected)?;
    let expected =
        fs::canonicalize(&expected).map_err(|_| GitSafetyError::InvalidCheckpointRoot {
            path: expected.clone(),
        })?;
    let actual = fs::canonicalize(requested).map_err(|source| GitSafetyError::Filesystem {
        operation: "canonicalize requested checkpoint root".to_owned(),
        path: requested.to_path_buf(),
        source,
    })?;
    if actual != expected {
        return Err(GitSafetyError::InvalidCheckpointRoot { path: actual });
    }
    Ok(actual)
}

fn ensure_no_symlink_components(path: &Path) -> Result<(), GitSafetyError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(GitSafetyError::SymlinkPath { path: current });
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(GitSafetyError::Filesystem {
                    operation: "inspect checkpoint root component".to_owned(),
                    path: current,
                    source,
                });
            }
        }
    }
    Ok(())
}

fn resolve_repository_root(workspace_root: &Path) -> Result<PathBuf, GitSafetyError> {
    let mut candidate = Some(workspace_root);
    while let Some(current) = candidate {
        let git_path = current.join(".git");
        match fs::symlink_metadata(&git_path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(GitSafetyError::UnsupportedGitLayout);
            }
            Ok(metadata) if metadata.is_dir() => return Ok(current.to_path_buf()),
            Ok(_) => return Err(GitSafetyError::UnsupportedGitLayout),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                candidate = current.parent();
            }
            Err(source) => {
                return Err(GitSafetyError::Filesystem {
                    operation: "inspect Git directory".to_owned(),
                    path: git_path,
                    source,
                });
            }
        }
    }
    Err(GitSafetyError::NotGitRepository)
}

// Terminate the dedicated Git process group with the macOS kill utility. The
// negative PGID targets descendants as well as the Git leader.
fn terminate_git_process_group(child: &mut Child) -> bool {
    let pid = child.id();
    let _term_sent = run_group_signal(pid, "-TERM");
    let term_deadline = Instant::now() + Duration::from_millis(50);
    while Instant::now() < term_deadline {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => thread::sleep(GIT_POLL_INTERVAL),
            Err(_) => return false,
        }
    }
    let _kill_sent = run_group_signal(pid, "-KILL");
    let reap_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < reap_deadline {
        if !run_group_signal(pid, "-0") {
            return true;
        }
        thread::sleep(GIT_POLL_INTERVAL);
    }
    let _direct_kill = child.kill();
    !run_group_signal(pid, "-0")
}

fn terminate_git_process_group_and_reap(child: &mut Child) -> bool {
    let cleanup_ok = terminate_git_process_group(child);
    let wait_ok = child.wait().is_ok();
    cleanup_ok && wait_ok
}

fn run_group_signal(pid: u32, signal: &str) -> bool {
    let group = format!("-{pid}");
    let mut command = Command::new("/bin/kill");
    command
        .arg(signal)
        .arg("--")
        .arg(group)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut killer) = command.spawn() else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_millis(100);
    loop {
        match killer.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => thread::sleep(GIT_POLL_INTERVAL),
            Ok(None) | Err(_) => {
                let _ignored = killer.kill();
                let _ignored = killer.wait();
                return false;
            }
        }
    }
}

fn capture_git_streams(
    child: &mut Child,
    stdout: ChildStdout,
    stderr: ChildStderr,
    maximum: usize,
    cancellation: Option<&AtomicBool>,
) -> (
    Result<BoundedCapture, BoundedReadError>,
    Result<BoundedCapture, BoundedReadError>,
    bool,
    bool,
    bool,
) {
    capture_git_streams_until(
        child,
        stdout,
        stderr,
        maximum,
        Instant::now() + GIT_PROCESS_TIMEOUT,
        cancellation,
    )
}

fn capture_git_streams_until(
    child: &mut Child,
    stdout: ChildStdout,
    stderr: ChildStderr,
    maximum: usize,
    deadline: Instant,
    cancellation: Option<&AtomicBool>,
) -> (
    Result<BoundedCapture, BoundedReadError>,
    Result<BoundedCapture, BoundedReadError>,
    bool,
    bool,
    bool,
) {
    thread::scope(|scope| {
        let (sender, receiver) = mpsc::sync_channel(2);
        let stdout_sender = sender.clone();
        let stdout_thread = scope.spawn(move || {
            let _ignored =
                stdout_sender.send(BoundedReadResult::Stdout(read_capped(stdout, maximum)));
        });
        let stderr_thread = scope.spawn(move || {
            let _ignored = sender.send(BoundedReadResult::Stderr(read_capped(stderr, maximum)));
        });
        let mut stdout_result = None;
        let mut stderr_result = None;
        let mut terminated = false;
        let mut timed_out = false;
        let mut cancelled = false;
        let mut cleanup_failed = false;
        while stdout_result.is_none() || stderr_result.is_none() {
            let now = Instant::now();
            if cancellation.is_some_and(|flag| flag.load(Ordering::Acquire)) && !terminated {
                cleanup_failed |= !terminate_git_process_group(child);
                terminated = true;
                cancelled = true;
            } else if now >= deadline && !terminated {
                cleanup_failed |= !terminate_git_process_group(child);
                terminated = true;
                timed_out = true;
            }
            let wait = if terminated {
                GIT_POLL_INTERVAL
            } else {
                deadline
                    .saturating_duration_since(now)
                    .min(GIT_POLL_INTERVAL)
            };
            let result = match receiver.recv_timeout(wait) {
                Ok(result) => result,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => break,
            };
            match result {
                BoundedReadResult::Stdout(result) => {
                    if result.as_ref().is_ok_and(|capture| capture.total > maximum) && !terminated {
                        cleanup_failed |= !terminate_git_process_group(child);
                        terminated = true;
                    }
                    stdout_result = Some(result);
                }
                BoundedReadResult::Stderr(result) => {
                    if result.as_ref().is_ok_and(|capture| capture.total > maximum) && !terminated {
                        cleanup_failed |= !terminate_git_process_group(child);
                        terminated = true;
                    }
                    stderr_result = Some(result);
                }
            }
        }
        if (stdout_result.is_none() || stderr_result.is_none()) && !terminated {
            cleanup_failed |= !terminate_git_process_group(child);
        }
        let stdout_panicked = stdout_thread.join().is_err();
        let stderr_panicked = stderr_thread.join().is_err();
        if stdout_panicked || stderr_panicked {
            cleanup_failed |= !terminate_git_process_group(child);
        }
        (
            stdout_result
                .unwrap_or_else(|| Err(BoundedReadError::Io(io::Error::other("reader missing")))),
            stderr_result
                .unwrap_or_else(|| Err(BoundedReadError::Io(io::Error::other("reader missing")))),
            timed_out,
            cancelled,
            cleanup_failed,
        )
    })
}

enum BoundedReadResult {
    Stdout(Result<BoundedCapture, BoundedReadError>),
    Stderr(Result<BoundedCapture, BoundedReadError>),
}

fn read_capped<R: Read>(mut reader: R, maximum: usize) -> Result<BoundedCapture, BoundedReadError> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 8 * 1024];
    let mut total = 0_usize;
    loop {
        let read = reader.read(&mut buffer).map_err(BoundedReadError::Io)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read);
        let retained = read.min(maximum.saturating_add(1).saturating_sub(bytes.len()));
        bytes.extend_from_slice(&buffer[..retained]);
        if total > maximum {
            break;
        }
    }
    Ok(BoundedCapture { bytes, total })
}

fn map_capture_result(
    result: Result<BoundedCapture, BoundedReadError>,
    stream: &'static str,
    maximum: usize,
) -> Result<BoundedCapture, GitSafetyError> {
    match result {
        Ok(capture) if capture.total > maximum => {
            Err(GitSafetyError::GitOutputTooLarge { stream, maximum })
        }
        Ok(capture) => Ok(capture),
        Err(BoundedReadError::Io(source)) => Err(GitSafetyError::GitOutputRead {
            stream,
            source: io::Error::new(source.kind(), source),
        }),
    }
}

fn parse_git_object_id(operation: &str, output: &[u8]) -> Result<GitObjectId, GitSafetyError> {
    let value = trim_single_newline(output);
    if value.len() != GitObjectId::BYTE_LEN * 2
        || !value.iter().all(u8::is_ascii_hexdigit)
        || value.iter().any(u8::is_ascii_uppercase)
    {
        return Err(GitSafetyError::InvalidObjectId {
            operation: operation.to_owned(),
            value: value.to_vec(),
        });
    }
    let mut bytes = [0_u8; GitObjectId::BYTE_LEN];
    for (index, pair) in value.as_chunks::<2>().0.iter().enumerate() {
        bytes[index] = (hex(pair[0]) << 4) | hex(pair[1]);
    }
    Ok(GitObjectId::from_sha1_bytes(bytes))
}

const fn hex(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        _ => 0,
    }
}

fn object_hex(object: GitObjectId) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(GitObjectId::BYTE_LEN * 2);
    for byte in object.as_bytes() {
        bytes.push(b"0123456789abcdef"[(byte >> 4) as usize]);
        bytes.push(b"0123456789abcdef"[(byte & 0x0f) as usize]);
    }
    bytes
}

fn trim_single_newline(value: &[u8]) -> &[u8] {
    value.strip_suffix(b"\n").unwrap_or(value)
}

fn arg(value: &str) -> OsString {
    OsString::from(value)
}

fn arg_bytes(value: &[u8]) -> OsString {
    OsString::from_vec(value.to_vec())
}

fn os(value: &str) -> OsString {
    OsString::from(value)
}

fn command_failed(operation: &str, output: &GitOutput) -> GitSafetyError {
    GitSafetyError::GitCommandFailed {
        operation: operation.to_owned(),
        status: output.status.code(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use crate::WorkspaceStateLayout;

    use super::*;

    const RUST_CI_SANDBOX_MARKER_ENV: &str = "HETERARCHY_FORGE_RUST_CI_SANDBOX";
    const RUST_CI_SANDBOX_MARKER_VALUE: &str = "v1";
    const RUST_CI_TEST_POLICY_ENV: &str = "HETERARCHY_FORGE_RUST_CI_TEST_POLICY";
    const RUST_CI_TEST_POLICY_VALUE: &str = "outer-rust-ci-v1";

    fn nested_sandbox_process_tests_are_unavailable() -> bool {
        env::var(RUST_CI_SANDBOX_MARKER_ENV).as_deref() == Ok(RUST_CI_SANDBOX_MARKER_VALUE)
            && env::var(RUST_CI_TEST_POLICY_ENV).as_deref() == Ok(RUST_CI_TEST_POLICY_VALUE)
    }

    struct TestRepo {
        root: PathBuf,
    }

    impl TestRepo {
        fn create(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let root = env::temp_dir().join(format!(
                "heterarchy-forge-git-{name}-{}",
                std::process::id()
            ));
            let _ignored = fs::remove_dir_all(&root);
            fs::create_dir_all(&root)?;
            run_git_test(&root, &["init", "-q"])?;
            run_git_test(&root, &["config", "user.name", "Test"])?;
            run_git_test(&root, &["config", "user.email", "test@example.invalid"])?;
            Ok(Self { root })
        }

        fn commit_initial(&self) -> Result<(), Box<dyn std::error::Error>> {
            fs::write(self.root.join("tracked.txt"), b"base\n")?;
            run_git_test(&self.root, &["add", "tracked.txt"])?;
            run_git_test(&self.root, &["commit", "-qm", "initial"])?;
            Ok(())
        }
    }

    impl Drop for TestRepo {
        fn drop(&mut self) {
            let _ignored = fs::remove_dir_all(&self.root);
        }
    }

    fn run_git_test(root: &Path, args: &[&str]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let output = Command::new(FORGE_GIT_PROGRAM)
            .arg("-C")
            .arg(root)
            .args(args)
            .env_clear()
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .output()?;
        if !output.status.success() {
            return Err(format!(
                "git {:?}: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        Ok(output.stdout)
    }

    #[test]
    fn forge_git_program_is_pinned_to_the_platform_binary() {
        #[cfg(target_os = "linux")]
        assert_eq!(FORGE_GIT_PROGRAM, "/usr/bin/git");
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            FORGE_GIT_PROGRAM,
            "/Library/Developer/CommandLineTools/usr/bin/git"
        );
    }

    #[test]
    fn bounded_git_capture_kills_and_reaps_a_hanging_child()
    -> Result<(), Box<dyn std::error::Error>> {
        if nested_sandbox_process_tests_are_unavailable() {
            return Ok(());
        }
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let stderr = child.stderr.take().ok_or("missing stderr")?;
        let started = std::time::Instant::now();
        let (_, _, timed_out, _cancelled, cleanup_failed) = capture_git_streams_until(
            &mut child,
            stdout,
            stderr,
            MAX_GIT_OUTPUT_BYTES,
            std::time::Instant::now() + Duration::from_millis(50),
            None,
        );
        let _status = child.wait()?;
        assert!(timed_out);
        assert!(!cleanup_failed);
        assert!(started.elapsed() < Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn bounded_git_capture_cancellation_kills_and_reaps_running_group()
    -> Result<(), Box<dyn std::error::Error>> {
        if nested_sandbox_process_tests_are_unavailable() {
            return Ok(());
        }
        let marker =
            env::temp_dir().join(format!("forge-git-cancel-marker-{}", std::process::id()));
        let _ignored = fs::remove_file(&marker);
        let command = format!("touch {}; sleep 30", marker.display());
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(command)
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !marker.exists() && Instant::now() < deadline {
            thread::yield_now();
        }
        assert!(
            marker.exists(),
            "test child did not reach its running state"
        );
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let stderr = child.stderr.take().ok_or("missing stderr")?;
        let cancellation = AtomicBool::new(true);
        let (_, _, timed_out, cancelled, cleanup_failed) = capture_git_streams_until(
            &mut child,
            stdout,
            stderr,
            MAX_GIT_OUTPUT_BYTES,
            Instant::now() + Duration::from_secs(2),
            Some(&cancellation),
        );
        let _status = child.wait()?;
        assert!(!timed_out);
        assert!(cancelled);
        assert!(!cleanup_failed);
        let _ignored = fs::remove_file(marker);
        Ok(())
    }

    #[test]
    fn process_group_cleanup_kills_pipe_holding_shell_descendant()
    -> Result<(), Box<dyn std::error::Error>> {
        if nested_sandbox_process_tests_are_unavailable() {
            return Ok(());
        }
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("/bin/sleep 30 &")
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let pid = child.id();
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let stderr = child.stderr.take().ok_or("missing stderr")?;
        let started = std::time::Instant::now();
        let (_, _, timed_out, _cancelled, cleanup_failed) = capture_git_streams_until(
            &mut child,
            stdout,
            stderr,
            MAX_GIT_OUTPUT_BYTES,
            std::time::Instant::now() + Duration::from_millis(50),
            None,
        );
        let _status = child.wait()?;
        assert!(timed_out);
        assert!(!cleanup_failed);
        assert!(!run_group_signal(pid, "-0"));
        assert!(started.elapsed() < Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn read_only_checkpoint_store_inspection_never_initializes_missing_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let repo = TestRepo::create("doctor-missing-store")?;
        repo.commit_initial()?;
        let layout = WorkspaceStateLayout::initialize(&repo.root)?;
        let existing =
            WorkspaceStateLayout::inspect_existing(&repo.root)?.ok_or("existing layout missing")?;
        let store_path = layout.checkpoints().join("store.git");
        assert!(!store_path.exists());
        assert!(GitCheckpointStore::inspect_existing_read_only(&existing)?.is_none());
        assert!(!store_path.exists());
        Ok(())
    }
}
