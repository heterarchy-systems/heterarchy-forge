//! Synchronous control services for Location and Workspace registration.
//!
//! Adapters submit bounded commands through [`ForgeControlClient`]. Durable
//! state stays in the Global Registry and one Workspace-local `SQLite` store.

#![deny(unsafe_code)]

mod error;
mod queue;
mod service;
mod worker;
mod workspace_inventory;
mod workspace_registration;
mod workspace_removal;

pub use error::{
    ControlError, ControlErrorCategory, ControlErrorCode, ControlErrorDetails, ControlErrorView,
    ControlOperationOutcome, ControlRecoveryAction,
};
pub use forge_wire::ResolvedWorkspaceScope;
pub use forge_workspace::WorkspaceLocator;
pub use service::{ForgeControl, RegisterLocationRequest};
pub use worker::{ControlClientError, ControlWorkerError, ForgeControlClient, ForgeControlWorker};
pub use workspace_inventory::{WorkspaceInventory, WorkspaceInventoryEntry};
pub use workspace_registration::{
    WorkspaceRegistrationError, WorkspaceRegistrationOutcome, WorkspaceRegistrationProbe,
    WorkspaceRegistrationRequest, WorkspaceRevalidationReason,
};
