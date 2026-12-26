//! Typed, deterministic domain models for Heterarchy Forge.
//!
//! Orchestration builds against this crate by path. The Activity, Agent, DAG
//! and Goal identities are kept for it; Forge itself only registers Workspaces.

mod agent_assignment;
mod agent_session;
mod dag;
mod execution_admission;
mod goal;
mod location;
mod principal;
mod workspace;

pub use agent_assignment::{AgentAssignmentId, AgentAssignmentIdParseError};
pub use agent_session::{
    AgentSessionId, AgentSessionIdParseError, AgentSessionOpenOutcome, AgentSessionOpenRequestId,
    AgentSessionOpenRequestIdParseError, AgentSessionRecordParts, AgentSessionRevision,
    AgentSessionRevisionError, AgentSessionState, AgentSessionTransitionError, OpenAgentSession,
    RegisteredAgentSession,
};
pub use dag::{DagNodeId, DagNodeIdParseError, DagRevisionNumber, DagRevisionNumberError};
pub use execution_admission::{
    ForgeBackendId, ForgeBackendIdParseError, OrchestrationIssuerId,
    OrchestrationIssuerIdParseError,
};
pub use goal::{GoalId, GoalIdParseError};
pub use location::{
    LocationId, LocationIdParseError, LocationListLimit, LocationListLimitError, LocationName,
    LocationNameError, LocationRevision, LocationRevisionError, LocationRoot, LocationRootError,
    LocationState, RegisterLocation, RegisteredLocation, SetLocationState, TimestampMillis,
    TimestampMillisError,
};
pub use principal::{
    AuthenticatedPrincipal, DirectTokenId, DirectTokenIdParseError, OAuthGrantId,
    OAuthGrantIdParseError,
};
pub use workspace::{
    ActivityId, ActivityIdParseError, EstablishWorkspace, RegisteredWorkspace, WorkspaceId,
    WorkspaceIdParseError, WorkspaceRevision, WorkspaceRevisionError, WorkspaceRoot,
    WorkspaceRootDecision, WorkspaceRootDecisionError, WorkspaceRootError,
    WorkspaceRootFingerprint, decide_workspace_root,
};
