//! Pure witness, receipt, effect-fact, export, and Home-transfer DTOs and codecs.
//!
//! Contains zero SQLite or filesystem I/O dependencies.

pub mod agent_binding;
pub mod agent_departure;
pub mod agent_migration;
pub mod dag_snapshots;
pub mod effect_facts;
pub mod evaluation_evidence;
pub mod home_transfer;

pub use agent_binding::{
    AgentBindingActivation, AgentBindingActivationRequest, AgentBindingActivationValidationError,
    AgentBindingRejectionOperation, AgentBindingReservation, AgentBindingReservationRequest,
    AgentBindingReservationValidationError, AgentOperationsDelegation,
    AgentOperationsDelegationValidationError,
};
pub use agent_departure::{
    AgentDepartureCommand, AgentDepartureKind, AgentDepartureReconciliation,
    AgentDepartureReconciliationParts, AgentDepartureReconciliationRequest,
    AgentDepartureValidationError,
};
pub use agent_migration::{
    AGENT_OPERATIONS_EXPORT_PAGE_ROWS, AgentOperationsExportCursor, AgentOperationsExportPage,
    AgentOperationsExportRecord, AgentOperationsExportValidationError, AgentOperationsFreeze,
    AgentOperationsFreezeRequest, AgentOperationsFreezeState, AgentOperationsFreezeValidationError,
    AgentOperationsInboxKey, AgentOperationsInboxReceipt, AgentOperationsPresenceRow,
    AgentOperationsRowValidationError, InboxReceipt, PresenceRow,
};
pub use dag_snapshots::{
    AgentAssignmentOfferSealAuthority, AgentAssignmentOfferSealSnapshot, DagHead,
    DagNodeAssignmentSnapshot, DagNodeEvidenceScope,
};
pub use effect_facts::{
    AssignmentOfferedEffectFact, AssignmentReviewedEffectFact, AssignmentReviewedOutcome,
    AssignmentSourceRefError, AssignmentSubmittedEffectFact, AssignmentSubmittedSourceRef,
    ChangeSetTerminalEffectFact, DAG_RUN_SETTLED_KIND, DAG_SETTLED_KIND, DagRunSettledEffectFact,
    DagRunSettledEffectFactParts, DagRunSettledOutboxEntry, DagSettledEffectFact,
    DagSettledEffectFactParts, EffectFact, EffectFactOutboxEntry, EffectFactValidationError,
    EffectFactVerificationEvidence, ExecutionTerminalEffectFact, MAX_DAG_RUN_SETTLED_QUERY_LIMIT,
    SubmissionSources,
};
pub use evaluation_evidence::{EvaluationEvidenceMutationIdentity, EvaluationT1ClosureOutcome};
pub use forge_domain::{AgentBindingRejectionReceipt, AgentBindingRejectionRequest};
pub use home_transfer::{
    HomeTransferSourceCodecError, HomeTransferSourceInventoryCodecError, HomeTransferSourceOutcome,
    HomeTransferSourceRecord, HomeTransferSourceRecordParts, HomeTransferSourceState,
    MAX_REQUEST_BYTES as HOME_TRANSFER_MAX_REQUEST_BYTES, decode_home_transfer_source_request,
    encode_home_transfer_source_request,
};
