//! Pure witness, receipt, effect-fact, and export DTOs and codecs.
//!
//! Contains zero SQLite or filesystem I/O dependencies.

pub mod agent_binding;
pub mod agent_departure;
pub mod agent_migration;
pub mod dag_snapshots;
pub mod effect_facts;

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
    AgentOperationsFreeze, AgentOperationsFreezeRequest, AgentOperationsFreezeState,
    AgentOperationsFreezeValidationError,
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
pub use forge_domain::{AgentBindingRejectionReceipt, AgentBindingRejectionRequest};
