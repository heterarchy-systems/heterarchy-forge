//! Bounded Git process runner shared by the DAG-run workspace adapters.

use std::ffi::OsString;

use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process_group, test_kill_process_group};
use thiserror::Error;

/// Pinned Git executable used for all Forge-owned Git operations.
///
/// macOS uses the Command Line Tools binary directly, avoiding the xcrun shim.
/// Linux uses the system Git binary provisioned in the container image.
/// Neither platform resolves Git through the caller's PATH; every call keeps
/// its environment explicitly bounded.
#[cfg(not(target_os = "linux"))]
pub const FORGE_GIT_PROGRAM: &str = "/Library/Developer/CommandLineTools/usr/bin/git";
#[cfg(target_os = "linux")]
pub const FORGE_GIT_PROGRAM: &str = "/usr/bin/git";
const MAX_CHECKPOINT_FILE_BYTES: usize = crate::MAX_HASHED_FILE_BYTES;
const MAX_GIT_STDIN_BYTES: usize = MAX_CHECKPOINT_FILE_BYTES;
const GIT_PROCESS_TIMEOUT: Duration = Duration::from_secs(10);
const GIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Errors returned by the bounded Git process runner.
#[derive(Debug, Error)]
pub enum GitSafetyError {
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
}

#[derive(Debug)]
pub(crate) struct GitOutput {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
}

/// Bounded Git invocation specification shared by product-owned Git adapters.
/// This helper owns process isolation, bounded pipes, timeout, and joining.
#[derive(Debug)]
pub(crate) struct GitProcessSpec<'a> {
    pub(crate) operation: &'a str,
    pub(crate) current_dir: &'a Path,
    pub(crate) arguments: &'a [OsString],
    pub(crate) stdin: Option<&'a [u8]>,
    pub(crate) output_limit: usize,
}

/// Run one bounded Git process. Errors after process dispatch remain typed so callers can retain
/// an unknown outcome and perform exact read-back instead of retrying blindly.
pub(crate) fn run_bounded_git_process(
    spec: &GitProcessSpec<'_>,
) -> Result<GitOutput, GitSafetyError> {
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
    let (stdout_result, stderr_result, timed_out, mut cleanup_failed) =
        capture_git_streams(&mut child, stdout, stderr, spec.output_limit);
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
    if cleanup_failed {
        return Err(GitSafetyError::GitProcessCleanupFailed);
    }
    if timed_out {
        return Err(GitSafetyError::GitTimeout {
            operation: spec.operation.to_owned(),
        });
    }
    let stdout = map_capture_result(stdout_result, "stdout", spec.output_limit)?;
    map_capture_result(stderr_result, "stderr", spec.output_limit)?;
    if let Some(error) = input_error {
        return Err(error);
    }
    Ok(GitOutput {
        status,
        stdout: stdout.bytes,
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

// Terminate the dedicated Git process group. Signalling the group targets
// descendants as well as the Git leader.
fn terminate_git_process_group(child: &mut Child) -> bool {
    let group = Pid::from_child(child);
    let _term_sent = kill_process_group(group, Signal::TERM);
    let term_deadline = Instant::now() + Duration::from_millis(50);
    while Instant::now() < term_deadline {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => thread::sleep(GIT_POLL_INTERVAL),
            Err(_) => return false,
        }
    }
    let _kill_sent = kill_process_group(group, Signal::KILL);
    let reap_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < reap_deadline {
        // An exited leader keeps the group alive until it is reaped.
        let _status = child.try_wait();
        if process_group_is_gone(group) {
            return true;
        }
        thread::sleep(GIT_POLL_INTERVAL);
    }
    let _direct_kill = child.kill();
    process_group_is_gone(group)
}

/// Only "no such process" proves absence; any other probe error does not.
fn process_group_is_gone(group: Pid) -> bool {
    test_kill_process_group(group) == Err(Errno::SRCH)
}

fn terminate_git_process_group_and_reap(child: &mut Child) -> bool {
    let cleanup_ok = terminate_git_process_group(child);
    let wait_ok = child.wait().is_ok();
    cleanup_ok && wait_ok
}

fn capture_git_streams(
    child: &mut Child,
    stdout: ChildStdout,
    stderr: ChildStderr,
    maximum: usize,
) -> (
    Result<BoundedCapture, BoundedReadError>,
    Result<BoundedCapture, BoundedReadError>,
    bool,
    bool,
) {
    capture_git_streams_until(
        child,
        stdout,
        stderr,
        maximum,
        Instant::now() + GIT_PROCESS_TIMEOUT,
    )
}

fn capture_git_streams_until(
    child: &mut Child,
    stdout: ChildStdout,
    stderr: ChildStderr,
    maximum: usize,
    deadline: Instant,
) -> (
    Result<BoundedCapture, BoundedReadError>,
    Result<BoundedCapture, BoundedReadError>,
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
        let mut cleanup_failed = false;
        while stdout_result.is_none() || stderr_result.is_none() {
            let now = Instant::now();
            if now >= deadline && !terminated {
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

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    use super::*;

    const CAPTURE_LIMIT: usize = 64 * 1024;

    #[test]
    fn bounded_git_capture_kills_and_reaps_a_hanging_child()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let stderr = child.stderr.take().ok_or("missing stderr")?;
        let started = std::time::Instant::now();
        let (_, _, timed_out, cleanup_failed) = capture_git_streams_until(
            &mut child,
            stdout,
            stderr,
            CAPTURE_LIMIT,
            std::time::Instant::now() + Duration::from_millis(50),
        );
        let _status = child.wait()?;
        assert!(timed_out);
        assert!(!cleanup_failed);
        assert!(started.elapsed() < Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn bounded_git_capture_kills_a_child_that_ignores_term()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("trap '' TERM; echo ready; exec /bin/sleep 30")
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdout = child.stdout.take().ok_or("missing stdout")?;
        let stderr = child.stderr.take().ok_or("missing stderr")?;
        stdout.read_exact(&mut [0_u8; 6])?;
        let started = std::time::Instant::now();
        let (_, _, timed_out, cleanup_failed) = capture_git_streams_until(
            &mut child,
            stdout,
            stderr,
            CAPTURE_LIMIT,
            std::time::Instant::now() + Duration::from_millis(50),
        );
        let status = child.wait()?;
        assert!(timed_out);
        assert!(!cleanup_failed);
        assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
        assert!(started.elapsed() < Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn process_group_cleanup_kills_pipe_holding_shell_descendant()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("/bin/sleep 30 &")
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let group = Pid::from_child(&child);
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let stderr = child.stderr.take().ok_or("missing stderr")?;
        let started = std::time::Instant::now();
        let (_, _, timed_out, cleanup_failed) = capture_git_streams_until(
            &mut child,
            stdout,
            stderr,
            CAPTURE_LIMIT,
            std::time::Instant::now() + Duration::from_millis(50),
        );
        let _status = child.wait()?;
        assert!(timed_out);
        assert!(!cleanup_failed);
        assert!(process_group_is_gone(group));
        assert!(started.elapsed() < Duration::from_secs(2));
        Ok(())
    }
}
