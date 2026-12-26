//! The database that records one registered project's identity.

use std::path::{Path, PathBuf};

use forge_domain::{
    EstablishWorkspace, RegisteredWorkspace, WorkspaceRevision, WorkspaceRootDecision,
    WorkspaceRootDecisionError, decide_workspace_root,
};
use forge_workspace::{
    ObservedRootBinding, StateLayoutError, WorkspaceStateLayout, WorkspaceStateSharedGate,
};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};

use crate::workspace_root_binding::{insert_binding, validate_row_matches_binding};

mod error;
mod files;
mod read_only;
mod relocation;
mod row;
mod schema;

pub use error::WorkspaceStoreError;
use files::{LiveBinding, inspect_file, sidecar_path};
use row::{read_workspace, require_workspace, root_path_bytes};

/// One open Workspace database, bound to the physical files it was opened on.
#[derive(Debug)]
pub struct WorkspaceStore {
    binding: LiveBinding,
    connection: Connection,
    _state_gate: Option<WorkspaceStateSharedGate>,
}

impl WorkspaceStore {
    /// Open or create the database and register or confirm the observed root.
    /// Only [`WorkspaceStoreError::CommitUnconfirmed`] leaves the outcome open.
    pub fn open(
        layout: &WorkspaceStateLayout,
        command: &EstablishWorkspace,
    ) -> Result<Self, WorkspaceStoreError> {
        if command.root().as_path() != layout.workspace_root() {
            return Err(WorkspaceStoreError::LayoutRootMismatch {
                layout_root: layout.workspace_root().to_path_buf(),
                command_root: command.root().as_path().to_path_buf(),
            });
        }
        let root = observe_layout(layout.root_binding())?;
        let fingerprint = root.stable_fingerprint();
        if command.root_fingerprint() != fingerprint {
            return Err(WorkspaceStoreError::LayoutFingerprintMismatch {
                expected: fingerprint,
                observed: command.root_fingerprint(),
            });
        }
        root_path_bytes(command.root().as_path())?;
        let gate = WorkspaceStateSharedGate::acquire(layout.workspace_root(), fingerprint)?;
        let database = layout.database_path();
        if inspect_file(&database)?.is_none() {
            create_database_file(&database)?;
        }
        let mut store = Self::connect(
            root,
            layout.workspace_root(),
            layout.state_root(),
            database,
            Some(gate),
        )?;
        schema::open_or_create(&mut store.connection)?;
        store.confirm_binding()?;
        store.establish(command, None)?;
        store
            .confirm_binding()
            .map_err(WorkspaceStoreError::commit_unconfirmed)?;
        Ok(store)
    }

    /// The registered project identity.
    pub fn workspace(&self) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        self.binding.ensure()?;
        let workspace = require_workspace(&self.connection)?;
        self.binding.ensure()?;
        Ok(workspace)
    }

    fn connect(
        root: ObservedRootBinding,
        workspace_root: &Path,
        state_root: &Path,
        database: PathBuf,
        state_gate: Option<WorkspaceStateSharedGate>,
    ) -> Result<Self, WorkspaceStoreError> {
        let binding = LiveBinding::capture(root, workspace_root, state_root, database)?;
        let connection = open_connection(&binding.database, OpenFlags::empty())?;
        binding.ensure()?;
        Ok(Self {
            binding,
            connection,
            _state_gate: state_gate,
        })
    }

    /// Adopt the sidecars `SQLite` created or rotated, then check every path.
    fn confirm_binding(&mut self) -> Result<(), WorkspaceStoreError> {
        self.binding.capture_sidecars()?;
        self.binding.ensure()
    }

    /// Register a new root, confirm an unchanged one, or record its new path.
    /// With `expected`, any other stored row is refused.
    fn establish(
        &mut self,
        command: &EstablishWorkspace,
        expected: Option<&RegisteredWorkspace>,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        let root = &self.binding.root;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = read_workspace(&transaction)?;
        if expected.is_some() && stored.as_ref() != expected {
            return Err(WorkspaceStoreError::RelocationBlocked(
                "Workspace snapshot changed",
            ));
        }
        let Some(stored) = stored else {
            let inserted = insert_workspace(&transaction, command, root)?;
            transaction
                .commit()
                .map_err(WorkspaceStoreError::commit_unconfirmed)?;
            return Ok(inserted);
        };
        if stored.location_id() != command.location_id() {
            return Err(WorkspaceStoreError::LocationBindingConflict {
                stored: stored.location_id(),
                requested: command.location_id(),
            });
        }
        let decision = decide_workspace_root(
            &stored,
            command.root().clone(),
            command.root_fingerprint(),
            command.observed_at(),
        )
        .map_err(|error| match error {
            WorkspaceRootDecisionError::FingerprintMismatch { expected, observed } => {
                WorkspaceStoreError::WorkspaceRootBindingConflict { expected, observed }
            }
            WorkspaceRootDecisionError::RevisionOverflow { current } => {
                WorkspaceStoreError::WorkspaceRevisionOverflow { current }
            }
        })?;
        validate_row_matches_binding(&transaction, &stored, root)?;
        let WorkspaceRootDecision::Rebind {
            root,
            observed_at,
            next_revision,
        } = decision
        else {
            return Ok(stored);
        };
        // The immediate transaction already excludes other writers.
        transaction.execute(
            "UPDATE workspace SET root_path = ?1, updated_at_ms = ?2, revision = ?3
             WHERE singleton = 1",
            params![
                root_path_bytes(root.as_path())?,
                observed_at.get(),
                next_revision.get(),
            ],
        )?;
        let updated = require_workspace(&transaction)?;
        transaction
            .commit()
            .map_err(WorkspaceStoreError::commit_unconfirmed)?;
        Ok(updated)
    }
}

/// Create an empty database file. Sidecars without a main file are leftovers of
/// a lost database, not a new one.
fn create_database_file(database: &Path) -> Result<(), WorkspaceStoreError> {
    for suffix in ["-wal", "-shm"] {
        let path = sidecar_path(database, suffix);
        if inspect_file(&path)?.is_some() {
            return Err(WorkspaceStoreError::DatabaseSidecarWithoutMain(path));
        }
    }
    open_connection(database, OpenFlags::SQLITE_OPEN_CREATE).map(drop)
}

fn open_connection(database: &Path, extra: OpenFlags) -> Result<Connection, WorkspaceStoreError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | extra;
    Connection::open_with_flags(database, flags).map_err(|source| WorkspaceStoreError::Open {
        path: database.to_path_buf(),
        source,
    })
}

fn insert_workspace(
    transaction: &Transaction<'_>,
    command: &EstablishWorkspace,
    root: &ObservedRootBinding,
) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
    transaction.execute(
        "INSERT INTO workspace (
            singleton, workspace_id, location_id, root_path,
            root_fingerprint, created_at_ms, updated_at_ms, revision
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?5, ?6)",
        params![
            command.id().into_uuid().as_bytes(),
            command.location_id().into_uuid().as_bytes(),
            root_path_bytes(command.root().as_path())?,
            command.root_fingerprint().into_bytes(),
            command.observed_at().get(),
            WorkspaceRevision::INITIAL.get(),
        ],
    )?;
    let inserted = require_workspace(transaction)?;
    insert_binding(transaction, inserted.id(), root)?;
    Ok(inserted)
}

fn observe_layout(
    binding: Result<ObservedRootBinding, StateLayoutError>,
) -> Result<ObservedRootBinding, WorkspaceStoreError> {
    binding.map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })
}

fn validate_fingerprint(
    workspace: &RegisteredWorkspace,
    observed_root: &Path,
    root: &ObservedRootBinding,
) -> Result<(), WorkspaceStoreError> {
    if workspace.root_fingerprint() == root.stable_fingerprint() {
        return Ok(());
    }
    Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch {
        stored_root: workspace.root().as_path().to_path_buf(),
        observed_root: observed_root.to_path_buf(),
        stored_fingerprint: workspace.root_fingerprint(),
        observed_fingerprint: root.stable_fingerprint(),
    })
}

#[cfg(test)]
mod tests;
