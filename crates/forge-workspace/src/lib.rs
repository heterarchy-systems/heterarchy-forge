//! Owner-approved Location discovery and explicit Workspace resolution.

mod discovery;
mod git_safety;
mod root_fingerprint;
mod service;
mod state_gate;
mod state_layout;

pub use discovery::{WorkspaceCandidate, WorkspaceDiscoveryError};
pub use git_safety::FORGE_GIT_PROGRAM;
pub use root_fingerprint::{
    ObservedRootBinding, VolumeIdentity, VolumeIdentityKind, derive_stable_root_fingerprint,
};
pub use service::{
    LocationRepository, LocationRepositoryError, LocationService, LocationServiceError,
};
pub use state_gate::{
    WorkspaceStateExclusiveGate, WorkspaceStateGateError, WorkspaceStateSharedGate,
};
pub use state_layout::{ExistingWorkspaceStateLayout, StateLayoutError, WorkspaceStateLayout};
