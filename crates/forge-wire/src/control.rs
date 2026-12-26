//! Pure control-plane scope, error, authority, and command-request DTOs.

pub mod agent_assignment;
pub mod agent_session;
pub mod dag_run;
pub mod error;
pub mod migration_requests;
pub mod scope;

pub use agent_assignment::AgentAssignmentMutation;
pub use agent_session::{
    AgentSessionAuthority, AgentSessionAuthorityFailure, AgentSessionResolveRequest,
};
pub use dag_run::{
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest, DagRunConvergeRequest,
    DagRunConvergenceCandidate, DagRunMemberCaptureRequest, DagRunPurgeRequest,
    DagRunSettleRequest, DagRunSettlementGetRequest, DagRunWorkspaceGetRequest,
    DagRunWorkspaceProvisionRequest, MAX_DAG_RUN_CONVERGENCE_CANDIDATES,
};
pub use error::{
    ControlError, ControlErrorCategory, ControlErrorCode, ControlErrorDetails, ControlErrorView,
    ControlOperationOutcome, ControlRecoveryAction,
};
pub use migration_requests::{
    AgentOperationsFreezeReadRequest, AgentOperationsFreezeReleaseRequest,
    AgentOperationsFreezeRequest, EffectFactOutboxReadRequest,
};
pub use scope::{
    FileActivityScope, MAX_WORKSPACE_CATALOG_ENTRIES, RUST_CI_SANDBOX_MARKER_ENV,
    RUST_CI_SANDBOX_MARKER_VALUE, ResolvedWorkspaceScope,
};
