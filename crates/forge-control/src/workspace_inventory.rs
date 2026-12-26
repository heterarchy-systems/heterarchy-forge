//! Bounded read-only inventory of registered Workspaces at one Location.
//!
//! Walks the Location root and its direct children. No candidate is
//! initialized or opened through a write-capable connection.

use std::collections::HashMap;

use forge_domain::{
    LocationId, LocationRevision, LocationState, MAX_LISTED_LOCATIONS, RegisteredWorkspace,
    WorkspaceId,
};
use forge_persistence::WorkspaceStore;
use forge_wire::{ResolvedWorkspaceScope, WorkspaceLocator};
use forge_workspace::{WorkspaceCandidate, WorkspaceStateLayout};

use crate::service::{ForgeControl, inspect_candidate, map_location_error};
use crate::{ControlError, ControlErrorCode};

/// Read-only inventory of registered Workspaces at one observed Location
/// revision.  Entries retain discovery order: the Location root comes first,
/// followed by direct children in native-byte path order.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceInventory {
    location_id: LocationId,
    location_revision: LocationRevision,
    entries: Vec<WorkspaceInventoryEntry>,
}

impl WorkspaceInventory {
    pub const fn location_id(&self) -> LocationId {
        self.location_id
    }

    pub const fn location_revision(&self) -> LocationRevision {
        self.location_revision
    }

    pub fn entries(&self) -> &[WorkspaceInventoryEntry] {
        &self.entries
    }
}

/// One bounded inventory row.  A diagnostic row never carries a fabricated
/// scope: `known_workspace_id` is populated only when a separate read-only
/// identity observation could verify the durable UUID.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceInventoryEntry {
    Registered {
        scope: ResolvedWorkspaceScope,
        workspace: RegisteredWorkspace,
        display_name: String,
    },
    Unavailable {
        locator: WorkspaceLocator,
        code: ControlErrorCode,
        known_workspace_id: Option<WorkspaceId>,
    },
}

impl WorkspaceInventoryEntry {
    pub const fn locator(&self) -> &WorkspaceLocator {
        match self {
            Self::Registered { scope, .. } => scope.locator(),
            Self::Unavailable { locator, .. } => locator,
        }
    }

    pub const fn known_workspace_id(&self) -> Option<WorkspaceId> {
        match self {
            Self::Registered { workspace, .. } => Some(workspace.id()),
            Self::Unavailable {
                known_workspace_id, ..
            } => *known_workspace_id,
        }
    }
}

impl ForgeControl {
    /// Return every currently registered root/direct-child Workspace at one
    /// Location.  Uninitialized discovery candidates are omitted; malformed,
    /// foreign, or corrupt candidates remain explicit diagnostics so one bad
    /// child cannot hide healthy siblings.
    pub fn registered_workspace_inventory(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<WorkspaceInventory, ControlError> {
        let candidates = self
            .locations
            .discover_current(location_id, expected_revision)
            .map_err(map_location_error)?;

        let mut entries = Vec::new();
        let mut known_ids: HashMap<WorkspaceId, Vec<usize>> = HashMap::new();
        for candidate in candidates {
            let inspected = inspect_candidate(location_id, &candidate);
            let locator =
                WorkspaceLocator::new(location_id, expected_revision, candidate.relative_root())
                    .map_err(|source| {
                        ControlError::with_source(ControlErrorCode::InvalidInput, source)
                    })?;
            let entry = match inspected {
                Ok(None) => continue,
                Ok(Some(workspace)) => WorkspaceInventoryEntry::Registered {
                    scope: ResolvedWorkspaceScope::from_observation(
                        workspace.id(),
                        workspace.revision(),
                        locator,
                    ),
                    workspace,
                    display_name: candidate.display_label().to_owned(),
                },
                Err(error) => WorkspaceInventoryEntry::Unavailable {
                    locator,
                    code: error.code(),
                    known_workspace_id: known_workspace_id(&candidate),
                },
            };
            if let Some(workspace_id) = entry.known_workspace_id() {
                known_ids
                    .entry(workspace_id)
                    .or_default()
                    .push(entries.len());
            }
            entries.push(entry);
        }

        classify_duplicate_identities(&mut entries, known_ids);

        // The scan above holds one Location revision.  Recheck it before
        // publishing the aggregate so a Location transition during the
        // bounded read is never hidden.
        self.locations
            .get_current_location(location_id, expected_revision)
            .map_err(map_location_error)?;

        Ok(WorkspaceInventory {
            location_id,
            location_revision: expected_revision,
            entries,
        })
    }

    /// Find one registered Workspace by identity across every enabled Location
    /// and return its Location's inventory reduced to that one entry.
    ///
    /// Another Location can report the same folder as a conflict (`/p` and
    /// `/p/x` both enabled), so a diagnostic decides only after every Location
    /// was read without a registered match.
    pub fn find_registered_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<WorkspaceInventory, ControlError> {
        let unavailable =
            |source| ControlError::with_source(ControlErrorCode::LocationUnavailable, source);
        let locations = self.location_list().map_err(unavailable)?;
        // shortcut: a full list page counts as truncated, so 100 or more listed
        // Locations never prove absence; read further pages once that many exist.
        let mut unread = u32::try_from(locations.len())
            .map_or(true, |listed| listed >= MAX_LISTED_LOCATIONS)
            .then(|| ControlError::new(ControlErrorCode::LocationUnavailable));
        let mut diagnostic = None;
        for location in locations {
            if location.state() == LocationState::Disabled {
                continue;
            }
            let mut inventory =
                match self.registered_workspace_inventory(location.id(), location.revision()) {
                    Ok(inventory) => inventory,
                    Err(source) => {
                        unread.get_or_insert(unavailable(source));
                        continue;
                    }
                };
            inventory
                .entries
                .retain(|entry| entry.known_workspace_id() == Some(workspace_id));
            match inventory.entries.first() {
                Some(WorkspaceInventoryEntry::Registered { .. }) => return Ok(inventory),
                Some(WorkspaceInventoryEntry::Unavailable { code, .. }) => {
                    diagnostic.get_or_insert(*code);
                }
                None => {}
            }
        }
        Err(diagnostic
            .map(ControlError::new)
            .or(unread)
            .unwrap_or_else(|| ControlError::new(ControlErrorCode::WorkspaceNotRegistered)))
    }
}

fn known_workspace_id(candidate: &WorkspaceCandidate) -> Option<WorkspaceId> {
    let layout = WorkspaceStateLayout::inspect_existing(candidate.absolute_root()).ok()??;
    WorkspaceStore::inspect_existing_identity_live_read_only(&layout)
        .ok()
        .map(|workspace| workspace.id())
}

fn classify_duplicate_identities(
    entries: &mut [WorkspaceInventoryEntry],
    known_ids: HashMap<WorkspaceId, Vec<usize>>,
) {
    for (workspace_id, indices) in known_ids {
        if indices.len() < 2 {
            continue;
        }
        for index in indices {
            let locator = entries[index].locator().clone();
            entries[index] = WorkspaceInventoryEntry::Unavailable {
                locator,
                code: ControlErrorCode::WorkspaceIdentityConflict,
                known_workspace_id: Some(workspace_id),
            };
        }
    }
}

#[cfg(test)]
mod tests;
