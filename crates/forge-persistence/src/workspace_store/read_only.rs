//! Read-only access to an existing Workspace database.

use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::thread;
use std::time::Duration;

use forge_domain::RegisteredWorkspace;
use forge_workspace::{
    ExistingWorkspaceStateLayout, ObservedRootBinding, WorkspaceStateSharedGate,
};
use rusqlite::{Connection, OpenFlags};

use super::files::{FileObservation, LiveBinding, inspect_file, observe_file, sidecar_path};
use super::row::require_workspace;
use super::schema::{BUSY_TIMEOUT, validate_existing};
use super::{WorkspaceStore, WorkspaceStoreError, observe_layout, validate_fingerprint};
use crate::workspace_root_binding::validate_row_matches_binding;

const LIVE_IDENTITY_RETRY_LIMIT: usize = 8;
/// `SQLite` syncs the disk between the two sidecars, which takes milliseconds.
const LIVE_IDENTITY_RETRY_WAIT: Duration = Duration::from_millis(10);

struct ReadOnlyDatabase {
    binding: LiveBinding,
    /// Set when there is no WAL: `SQLite` then reads the main file as immutable,
    /// so the file must stay exactly as observed.
    immutable: Option<FileObservation>,
    connection: Connection,
}

impl ReadOnlyDatabase {
    fn open(
        layout: &ExistingWorkspaceStateLayout,
        root: ObservedRootBinding,
    ) -> Result<Self, WorkspaceStoreError> {
        let binding = LiveBinding::capture(
            root,
            layout.workspace_root(),
            layout.state_root(),
            layout.database_path(),
        )?;
        // Immutable mode cannot create sidecars; mode=ro sees committed WAL frames.
        let (immutable, mode) = if binding.has_wal()? {
            (None, "mode=ro")
        } else {
            (observe_file(&binding.database)?, "immutable=1")
        };
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI;
        let connection = Connection::open_with_flags(sqlite_uri(&binding.database, mode), flags)
            .map_err(|source| WorkspaceStoreError::Open {
                path: binding.database.clone(),
                source,
            })?;
        connection.busy_timeout(BUSY_TIMEOUT)?;
        connection.pragma_update(None, "query_only", true)?;
        let database = Self {
            binding,
            immutable,
            connection,
        };
        database.ensure_unchanged()?;
        Ok(database)
    }

    fn ensure_unchanged(&self) -> Result<(), WorkspaceStoreError> {
        self.binding.ensure()?;
        if self.immutable.is_none() {
            return Ok(());
        }
        let database = &self.binding.database;
        if observe_file(database)? != self.immutable {
            return Err(WorkspaceStoreError::DatabasePathChanged(database.clone()));
        }
        for suffix in ["-wal", "-shm"] {
            let path = sidecar_path(database, suffix);
            if inspect_file(&path)?.is_some() {
                return Err(WorkspaceStoreError::DatabasePathChanged(path));
            }
        }
        Ok(())
    }
}

/// Read the identity bound to this physical root. The stored path is not
/// compared, so that a relocation can read it across its own rename.
pub(super) fn read_identity(
    layout: &ExistingWorkspaceStateLayout,
    root: ObservedRootBinding,
) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
    let database = ReadOnlyDatabase::open(layout, root)?;
    let transaction = database.connection.unchecked_transaction()?;
    validate_existing(&transaction)?;
    let workspace = require_workspace(&transaction)?;
    validate_fingerprint(&workspace, layout.workspace_root(), &database.binding.root)?;
    validate_row_matches_binding(&transaction, &workspace, &database.binding.root)?;
    transaction.commit()?;
    database.ensure_unchanged()?;
    Ok(workspace)
}

impl WorkspaceStore {
    /// Read the registered identity while other connections keep writing.
    ///
    /// Nothing durable changes; `SQLite` may update shared-memory read marks of
    /// an active WAL.
    pub fn inspect_existing_identity_live_read_only(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        let root = observe_layout(layout.root_binding())?;
        let _state_gate =
            WorkspaceStateSharedGate::acquire(layout.workspace_root(), root.stable_fingerprint())?;
        let database = layout.database_path();
        let mut attempt = 1;
        let workspace = loop {
            match read_identity(layout, root) {
                Err(error)
                    if attempt < LIVE_IDENTITY_RETRY_LIMIT && sidecars_moved(&error, &database) =>
                {
                    attempt += 1;
                    thread::sleep(LIVE_IDENTITY_RETRY_WAIT);
                }
                result => break result?,
            }
        };
        if workspace.root().as_path() == layout.workspace_root() {
            Ok(workspace)
        } else {
            Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch {
                stored_root: workspace.root().as_path().to_path_buf(),
                observed_root: layout.workspace_root().to_path_buf(),
                stored_fingerprint: workspace.root_fingerprint(),
                observed_fingerprint: root.stable_fingerprint(),
            })
        }
    }
}

/// `SQLite` creates and removes sidecars when connections come and go.
fn sidecars_moved(error: &WorkspaceStoreError, database: &Path) -> bool {
    match error {
        WorkspaceStoreError::DatabaseSidecarPairMismatch { .. } => true,
        WorkspaceStoreError::DatabasePathChanged(path) => path != database,
        _ => false,
    }
}

/// Encode the path from its native bytes, so non-UTF-8 roots stay reachable.
fn sqlite_uri(path: &Path, query: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-') {
            uri.push(char::from(byte));
        } else {
            uri.push('%');
            uri.push(char::from(HEX[usize::from(byte >> 4)]));
            uri.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    uri.push('?');
    uri.push_str(query);
    uri
}
