//! Same-physical-root rebind while the offline operator owns the exclusive gate.

use forge_domain::{EstablishWorkspace, RegisteredWorkspace, TimestampMillis, WorkspaceRoot};
use forge_workspace::{ExistingWorkspaceStateLayout, WorkspaceStateExclusiveGate};

use super::read_only::read_identity;
use super::{WorkspaceStore, WorkspaceStoreError, observe_layout, schema};

impl WorkspaceStore {
    /// Read the stored identity across a planned same-inode rename without rebinding.
    pub fn inspect_relocation_under_exclusive(
        layout: &ExistingWorkspaceStateLayout,
        gate: &WorkspaceStateExclusiveGate,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        let root = observe_layout(layout.root_binding())?;
        gate.ensure_root_binding(layout.workspace_root(), root.stable_fingerprint())?;
        read_identity(layout, root)
    }

    /// Record the new root path. Only the `workspace` row changes.
    /// The caller retains the new-root exclusive gate throughout this operation.
    pub fn relocate_root_under_exclusive(
        layout: &ExistingWorkspaceStateLayout,
        gate: &WorkspaceStateExclusiveGate,
        expected: &RegisteredWorkspace,
        observed_at: TimestampMillis,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        let root = observe_layout(layout.root_binding())?;
        let fingerprint = root.stable_fingerprint();
        gate.ensure_root_binding(layout.workspace_root(), fingerprint)?;
        if fingerprint != expected.root_fingerprint()
            || layout.workspace_root() == expected.root().as_path()
            || observed_at.get() < expected.updated_at().get()
        {
            return Err(WorkspaceStoreError::RelocationBlocked(
                "root identity or time differs",
            ));
        }
        let command = EstablishWorkspace::new(
            expected.id(),
            expected.location_id(),
            WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())
                .map_err(|_| WorkspaceStoreError::RelocationBlocked("invalid new root"))?,
            fingerprint,
            observed_at,
        );
        let mut store = Self::connect(
            root,
            layout.workspace_root(),
            layout.state_root(),
            layout.database_path(),
            None,
        )?;
        schema::open_existing(&store.connection)?;
        store.confirm_binding()?;
        let updated = store.establish(&command, Some(expected))?;
        store.confirm_binding()?;
        gate.ensure_root_binding(layout.workspace_root(), fingerprint)?;
        if updated.id() != expected.id()
            || updated.location_id() != expected.location_id()
            || updated.root_fingerprint() != fingerprint
            || updated.revision().get() != expected.revision().get() + 1
        {
            return Err(WorkspaceStoreError::RelocationBlocked(
                "rebind readback differs",
            ));
        }
        Ok(updated)
    }
}
