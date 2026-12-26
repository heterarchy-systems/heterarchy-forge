//! Request, error and configuration types shared between Forge and
//! Orchestration.
//!
//! This crate must stay free of `rusqlite`, `axum` and the local filesystem
//! crates: Orchestration builds against it by path.

#![forbid(unsafe_code)]

pub mod auth;
pub mod client;
pub mod config;
pub mod control;
pub mod locator;
pub mod ops;
pub mod persistence;

pub use auth::IssuerAuth;
pub use client::{ForgeHttpClientConfigError, ForgeHttpClientError, ForgeHttpServiceCode};
pub use config::{FORGE_API_VERSION, MAX_BODY_BYTES};
pub use control::{
    ControlError, ControlErrorCategory, ControlErrorCode, ControlErrorDetails, ControlErrorView,
    ControlOperationOutcome, ControlRecoveryAction, MAX_WORKSPACE_CATALOG_ENTRIES,
    ResolvedWorkspaceScope,
};
pub use locator::{WorkspaceCandidateKey, WorkspaceLocator, WorkspaceLocatorError};
pub use ops::{CommandOp, LocatorDto, ScopeDto, WireDecodeError};
pub use persistence::{
    AgentAssignmentOfferSealAuthority, AgentAssignmentOfferSealSnapshot, AgentBindingActivation,
    AgentBindingActivationRequest, AgentBindingActivationValidationError,
    AgentBindingRejectionOperation, AgentBindingRejectionReceipt, AgentBindingRejectionRequest,
    AgentBindingReservation, AgentBindingReservationRequest,
    AgentBindingReservationValidationError, AgentDepartureCommand, AgentDepartureKind,
    AgentDepartureReconciliation, AgentDepartureReconciliationRequest,
    AgentDepartureValidationError, AgentOperationsDelegation,
    AgentOperationsDelegationValidationError, AgentOperationsFreeze, AgentOperationsFreezeRequest,
    AgentOperationsFreezeState, AgentOperationsFreezeValidationError, AssignmentOfferedEffectFact,
    AssignmentReviewedEffectFact, AssignmentReviewedOutcome, AssignmentSourceRefError,
    AssignmentSubmittedEffectFact, AssignmentSubmittedSourceRef, ChangeSetTerminalEffectFact,
    DAG_RUN_SETTLED_KIND, DAG_SETTLED_KIND, DagHead, DagNodeAssignmentSnapshot,
    DagNodeEvidenceScope, DagRunSettledEffectFact, DagRunSettledEffectFactParts,
    DagRunSettledOutboxEntry, DagSettledEffectFact, DagSettledEffectFactParts, EffectFact,
    EffectFactOutboxEntry, EffectFactValidationError, EffectFactVerificationEvidence,
    ExecutionTerminalEffectFact, MAX_DAG_RUN_SETTLED_QUERY_LIMIT,
};
