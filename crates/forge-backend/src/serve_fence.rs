//! Exclusive serve fence for one Registry path.
//!
//! An advisory `flock` on `<registry>.serve-lock` is held for the process
//! lifetime, so a second `serve` fails closed at startup. The Registry file itself
//! is never locked: SQLite holds POSIX `fcntl` locks there, which conflict with
//! `flock` on macOS.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use rustix::io::Errno;
use thiserror::Error;

/// Held from successful acquisition until process exit or explicit drop.
#[derive(Debug)]
pub struct ServeFence {
    path: PathBuf,
    /// The locked descriptor itself is the fence, so it must stay owned for
    /// the process lifetime.
    descriptor: OwnedFd,
}

fn fence_path(registry_path: &Path) -> PathBuf {
    let mut path = registry_path.as_os_str().to_os_string();
    path.push(".serve-lock");
    PathBuf::from(path)
}

impl ServeFence {
    /// Take the exclusive non-blocking fence beside the exact Registry path.
    ///
    /// # Errors
    /// Fails when the fence sidecar cannot be created or opened, is a
    /// symbolic link, or is already fenced by another live `serve` process.
    pub fn acquire(registry_path: &Path) -> Result<Self, ServeFenceError> {
        let fence_path = fence_path(registry_path);
        let descriptor = open(
            &fence_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|source| ServeFenceError::Open {
            path: fence_path.clone(),
            source,
        })?;
        match flock(&descriptor, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Self {
                path: fence_path,
                descriptor,
            }),
            Err(source) if source == Errno::AGAIN || source == Errno::WOULDBLOCK => {
                Err(ServeFenceError::Busy {
                    path: registry_path.to_path_buf(),
                })
            }
            Err(source) => Err(ServeFenceError::Lock {
                path: fence_path,
                source,
            }),
        }
    }

    pub const fn path(&self) -> &PathBuf {
        &self.path
    }
}

impl Drop for ServeFence {
    fn drop(&mut self) {
        // A child spawned concurrently holds a copy of the descriptor until its
        // exec, and closing ours would leave the lock with that copy.
        let _ = flock(&self.descriptor, FlockOperation::Unlock);
    }
}

/// Typed failures from the serve fence.
#[derive(Debug, Error)]
pub enum ServeFenceError {
    #[error("failed to open the serve fence {path}")]
    Open {
        path: PathBuf,
        #[source]
        source: Errno,
    },
    #[error("another forge-backend serve process already owns the Registry {path}")]
    Busy { path: PathBuf },
    #[error("failed to lock the serve fence {path}")]
    Lock {
        path: PathBuf,
        #[source]
        source: Errno,
    },
}

#[cfg(test)]
mod tests {
    use super::ServeFence;
    use std::fs;

    #[test]
    fn second_serve_process_is_refused_until_the_first_releases()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!(
            "heterarchy-forge-serve-fence-{}",
            uuid::Uuid::now_v7()
        ));
        fs::create_dir_all(&root)?;
        let registry = root.join("registry.sqlite3");
        fs::write(&registry, b"registry placeholder")?;
        let registry = fs::canonicalize(&registry)?;

        let first = ServeFence::acquire(&registry)?;
        assert!(
            ServeFence::acquire(&registry).is_err(),
            "a second serve fence must fail closed while the first is live"
        );
        drop(first);
        let second = ServeFence::acquire(&registry)?;
        assert_eq!(
            second.path(),
            &registry.with_extension("sqlite3.serve-lock"),
            "the fence lives on its own sidecar lock file"
        );
        drop(second);

        fs::remove_dir_all(&root)?;
        Ok(())
    }

    #[test]
    fn drop_releases_the_fence_while_a_copied_descriptor_is_open()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!(
            "heterarchy-forge-serve-fence-copy-{}",
            uuid::Uuid::now_v7()
        ));
        fs::create_dir_all(&root)?;
        let registry = root.join("registry.sqlite3");

        let fence = ServeFence::acquire(&registry)?;
        let copy = fence.descriptor.try_clone()?;
        drop(fence);
        drop(ServeFence::acquire(&registry)?);

        drop(copy);
        fs::remove_dir_all(&root)?;
        Ok(())
    }

    #[test]
    fn the_fence_never_conflicts_with_a_live_sqlite_registry_connection()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!(
            "heterarchy-forge-serve-fence-sqlite-{}",
            uuid::Uuid::now_v7()
        ));
        fs::create_dir_all(&root)?;
        let registry = root.join("registry.sqlite3");
        let connection = rusqlite::Connection::open(&registry)?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.execute_batch("CREATE TABLE t (x)")?;

        let fence = ServeFence::acquire(&registry)?;
        drop(fence);

        drop(connection);
        fs::remove_dir_all(&root)?;
        Ok(())
    }
}
