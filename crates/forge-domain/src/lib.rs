//! Typed, deterministic domain models for Heterarchy Forge.
//!
//! Orchestration builds against this crate by path. The Activity, Agent, DAG
//! and Goal identities are kept for it; Forge itself only registers Workspaces.

mod dag;
mod identity;
mod location;
mod principal;
mod workspace;

pub use dag::{DagRevisionNumber, DagRevisionNumberError};
pub use identity::{
    ActivityId, AgentAssignmentId, AgentSessionId, DagNodeId, DirectTokenId, ForgeBackendId,
    GoalId, LocationId, OAuthGrantId, OrchestrationIssuerId, WorkspaceId,
};
pub use location::{
    LocationName, LocationNameError, LocationRevision, LocationRevisionError, LocationRoot,
    LocationRootError, LocationState, MAX_LISTED_LOCATIONS, RegisterLocation, RegisteredLocation,
    SetLocationState, TimestampMillis, TimestampMillisError,
};
pub use principal::AuthenticatedPrincipal;
pub use workspace::{
    EstablishWorkspace, RegisteredWorkspace, WorkspaceRevision, WorkspaceRevisionError,
    WorkspaceRoot, WorkspaceRootDecision, WorkspaceRootDecisionError, WorkspaceRootError,
    WorkspaceRootFingerprint, decide_workspace_root,
};
