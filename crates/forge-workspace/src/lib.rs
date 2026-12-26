//! Owner-approved Location discovery and explicit Workspace resolution.

mod discovery;
mod git_safety;
mod root_fingerprint;
mod service;
mod state_gate;
mod state_layout;

pub use discovery::{
    WorkspaceCandidate, WorkspaceCandidateKey, WorkspaceCandidateKind, WorkspaceDiscovery,
    WorkspaceDiscoveryDisposition, WorkspaceDiscoveryError, WorkspaceDiscoveryObservation,
    WorkspaceDiscoveryReason, WorkspaceKeyResolveError, WorkspaceLocator, WorkspaceLocatorError,
    WorkspaceSignals,
};
pub use git_safety::FORGE_GIT_PROGRAM;
pub use root_fingerprint::{
    ObservedRootBinding, RootFingerprintError, VolumeIdentity, VolumeIdentityKind,
    derive_stable_root_fingerprint, observe_root_binding, observe_root_binding_from_fd,
    observe_root_fingerprint, observe_root_fingerprint_from_fd,
};
pub use service::{
    BoxedRepositoryError, LocationRepository, LocationRepositoryError, LocationService,
    LocationServiceError,
};
pub use state_gate::{
    WorkspaceStateExclusiveGate, WorkspaceStateGateError, WorkspaceStateSharedGate,
};
pub use state_layout::{
    ExistingWorkspaceStateLayout, GitLocalState, StateLayoutError, WorkspaceStateLayout,
};
