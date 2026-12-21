//! Lightweight pure DTO, wire protocol, and bounded HTTP client crate for Heterarchy Forge.
//!
//! This crate intentionally excludes `rusqlite`, `axum`, `rustix`, and all
//! local filesystem/process/control-worker crates so external services such as
//! `heterarchy-orchestration` can share exact Forge contracts and call Forge
//! over HTTP without pulling in Forge's local execution or persistence stack.

#![forbid(unsafe_code)]

pub mod auth;
pub mod client;
pub mod config;
pub mod control;
pub mod locator;
pub mod ops;
pub mod persistence;
pub mod session_protocol;

// Core transport auth & bounds
pub use auth::IssuerAuth;
pub use config::{FORGE_API_VERSION, MAX_BODY_BYTES};

// Bounded HTTP client
pub use client::{
    ForgeHttpClient, ForgeHttpClientConfigError, ForgeHttpClientError,
    ForgeHttpEvaluationEvidenceError, ForgeHttpHomeTransferSourceError, ForgeHttpMutationError,
    ForgeHttpMutationRequest, ForgeHttpServiceCode, MAX_CLIENT_RESPONSE_BYTES,
    PreparedHomeTransferSourceCommand, ReservedHomeTransferSourceSend,
};

// Workspace locator DTOs
pub use locator::{WorkspaceCandidateKey, WorkspaceLocator, WorkspaceLocatorError};

// Pure control DTOs & ports
pub use control::{
    AgentAssignmentMutation, AgentOperationsExportRequest, AgentOperationsFreezeReadRequest,
    AgentOperationsFreezeReleaseRequest, AgentSessionAuthority, AgentSessionAuthorityFailure,
    AgentSessionResolveRequest, ControlError, ControlErrorCategory, ControlErrorCode,
    ControlErrorDetails, ControlErrorView, ControlOperationOutcome, ControlRecoveryAction,
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest, DagRunConvergeRequest,
    DagRunConvergenceCandidate, DagRunMemberCaptureRequest, DagRunPurgeRequest,
    DagRunSettleRequest, DagRunSettlementGetRequest, DagRunWorkspaceGetRequest,
    DagRunWorkspaceProvisionRequest, EffectFactOutboxReadRequest, EvaluationEvidenceOperation,
    EvaluationEvidenceRequest, FileActivityScope, HomeTransferSourceCommand,
    HomeTransferSourceOperation, HomeTransferSourceResponse, HomeTransferSourceService,
    MAX_DAG_RUN_CONVERGENCE_CANDIDATES, MAX_WORKSPACE_CATALOG_ENTRIES, RUST_CI_SANDBOX_MARKER_ENV,
    RUST_CI_SANDBOX_MARKER_VALUE, ResolvedWorkspaceScope,
};

// Pure persistence witness/receipt/effect-fact/export/home-transfer DTOs & codecs
pub use persistence::{
    AGENT_OPERATIONS_EXPORT_PAGE_ROWS, AgentAssignmentOfferSealAuthority,
    AgentAssignmentOfferSealSnapshot, AgentBindingActivation, AgentBindingActivationRequest,
    AgentBindingActivationValidationError, AgentBindingRejectionOperation,
    AgentBindingRejectionReceipt, AgentBindingRejectionRequest, AgentBindingReservation,
    AgentBindingReservationRequest, AgentBindingReservationValidationError, AgentDepartureCommand,
    AgentDepartureKind, AgentDepartureReconciliation, AgentDepartureReconciliationRequest,
    AgentDepartureValidationError, AgentOperationsDelegation,
    AgentOperationsDelegationValidationError, AgentOperationsExportCursor,
    AgentOperationsExportPage, AgentOperationsExportRecord, AgentOperationsExportValidationError,
    AgentOperationsFreeze, AgentOperationsFreezeRequest, AgentOperationsFreezeState,
    AgentOperationsFreezeValidationError, AgentOperationsInboxKey, AgentOperationsInboxReceipt,
    AgentOperationsPresenceRow, AgentOperationsRowValidationError, AssignmentOfferedEffectFact,
    AssignmentReviewedEffectFact, AssignmentReviewedOutcome, AssignmentSourceRefError,
    AssignmentSubmittedEffectFact, AssignmentSubmittedSourceRef, ChangeSetTerminalEffectFact,
    DAG_RUN_SETTLED_KIND, DAG_SETTLED_KIND, DagHead, DagNodeAssignmentSnapshot,
    DagNodeEvidenceScope, DagRunSettledEffectFact, DagRunSettledEffectFactParts,
    DagRunSettledOutboxEntry, DagSettledEffectFact, DagSettledEffectFactParts, EffectFact,
    EffectFactOutboxEntry, EffectFactValidationError, EffectFactVerificationEvidence,
    EvaluationEvidenceMutationIdentity, EvaluationT1ClosureOutcome, ExecutionTerminalEffectFact,
    HomeTransferSourceCodecError, HomeTransferSourceInventoryCodecError, HomeTransferSourceOutcome,
    HomeTransferSourceRecord, HomeTransferSourceRecordParts, HomeTransferSourceState,
    MAX_DAG_RUN_SETTLED_QUERY_LIMIT, decode_home_transfer_source_request,
    encode_home_transfer_source_request,
};

// Pure ops DTOs & assignment mutate parser
pub use ops::agent_operations_migration::ExportCursorWire;
pub use ops::dag_run::{
    DagRunCandidateAdmissionGetWire, DagRunCandidateAdmissionReceiptWire,
    DagRunCandidateSettlementGetWire, DagRunCandidateSettlementPathReceiptWire,
    DagRunCandidateSettlementPathStateWire, DagRunCandidateSettlementReceiptWire,
    DagRunConvergenceCandidateDto, DagRunConvergenceOutcomeWire, DagRunMemberOutputWire,
    DagRunPurgeWire, DagRunScopedRepositoryWire, DagRunScopedSourceWire, DagRunSettleWire,
    DagRunSettledOutboxEntryWire, DagRunSettlementGetWire, DagRunSettlementReceiptWire,
    DagRunWorkspaceGetWire, DagRunWorkspaceModeWire, DagRunWorkspaceReceiptWire,
    SettlementJournalStateWire,
};
pub use ops::{
    ActivityDto, CommandOp, LocatorDto, PrincipalDto, ScopeDto, SessionActorDto, WireDecodeError,
    decode_principal, decode_scope, encode_principal, encode_principal_json,
    parse_agent_assignment_mutate_payload,
};
