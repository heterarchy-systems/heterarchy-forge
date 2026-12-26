//! Durable persistence adapters for Heterarchy Forge.

#[cfg(any(test, feature = "test-support"))]
mod agent_session_catalog;
mod dag_run_settled;
mod global_registry;
mod schema_sql;
mod workspace_activity_successors;
mod workspace_admission_envelopes;
mod workspace_agent_assignments;
mod workspace_agent_binding_activation;
mod workspace_agent_binding_rejections;
mod workspace_agent_binding_reservations;
mod workspace_agent_dag;
mod workspace_agent_delegation;
mod workspace_agent_departure_reconciliation;
mod workspace_agent_events;
mod workspace_agent_migration;
mod workspace_agents;
mod workspace_approvals;
mod workspace_coordinators;
mod workspace_dag_node_candidates;
mod workspace_dag_node_evidence;
mod workspace_dag_node_receipts;
mod workspace_dags;
mod workspace_diffs;
mod workspace_effect_fact_outbox;
mod workspace_executions;
mod workspace_goal_creation_watermarks;
mod workspace_goal_deletion;
mod workspace_goal_mutations;
mod workspace_goals;
mod workspace_recovery_runs;
pub use workspace_recovery_runs::{
    RecoveryActivityFact, RecoveryExecutionFact, RecoveryRunReceipt, RecoveryRunRequest,
    RecoveryRunStoreError,
};

pub use workspace_agent_assignments::{
    AgentAssignmentOfferSealAuthority, AgentAssignmentOfferSealSnapshot, AgentAssignmentStoreError,
    DagNodeAssignmentSnapshot,
};
pub use workspace_goal_deletion::{
    GoalDeletionArtifact, GoalDeletionArtifactKind, GoalDeletionArtifactProof,
    GoalDeletionArtifactStatus, GoalDeletionCleanupOutcome, GoalDeletionCleanupReadback,
    GoalDeletionCleanupStatus, GoalDeletionPendingInventory, GoalDeletionPendingSummary,
    GoalDeletionStage, GoalDeletionStoreError,
};
pub use workspace_store::{GoalDeletionAdmission, GoalDeletionStore};
pub(crate) mod workspace_evaluation_evidence;
mod workspace_home_transfers;
mod workspace_queue_settings;
mod workspace_recovery;
mod workspace_root_binding;
mod workspace_semantic_events;
mod workspace_store;
mod workspace_verification;
mod workspace_writer_leases;

#[cfg(test)]
#[path = "legacy_agent_seed.rs"]
pub(crate) mod legacy_agent_seed;

#[cfg(test)]
pub(crate) mod evaluation_schema_fixture;

#[cfg(any(test, feature = "test-support"))]
pub use agent_session_catalog::{
    AGENT_SESSION_APPLICATION_ID, AGENT_SESSION_SCHEMA_VERSION, AgentSessionCatalog,
    AgentSessionCatalogError,
};
pub use dag_run_settled::{
    DAG_RUN_SETTLED_KIND, DagRunSettledEffectFact, DagRunSettledEffectFactParts,
    DagRunSettledOutboxEntry, MAX_DAG_RUN_SETTLED_QUERY_LIMIT, enqueue_dag_run_settled,
    query_dag_run_settled,
};
pub use forge_domain::AuthorizedExecutionRead;
pub use forge_domain::{AgentBindingRejectionReceipt, AgentBindingRejectionRequest};
#[cfg(any(test, feature = "test-support"))]
pub use global_registry::RegistryHealth;
pub use global_registry::{GlobalRegistry, RegistryError};
pub use workspace_activity_successors::ActivitySuccessorStoreError;
pub use workspace_admission_envelopes::{
    AdmissionConsumeOutcome, AdmissionEnvelopeConsumption, AdmissionEnvelopeError,
};
pub use workspace_agent_binding_activation::{
    AgentBindingActivation, AgentBindingActivationError, AgentBindingActivationRequest,
};
pub use workspace_agent_binding_rejections::{
    AgentBindingRejectionOperation, AgentBindingRejectionStoreError,
    AgentBindingRejectionStoreRequest, agent_binding_rejection_delegation_digest,
    agent_binding_rejection_intent_digest, agent_binding_rejection_intent_digest_for_attestation,
};
pub use workspace_agent_dag::{AgentDagPlanCommitResult, AgentDagPlanRecord, AgentDagStoreError};
pub use workspace_agent_delegation::{AgentOperationsDelegation, AgentOperationsDelegationError};
pub use workspace_agent_departure_reconciliation::{
    AgentDepartureCommand, AgentDepartureKind, AgentDepartureReconciliation,
    AgentDepartureReconciliationError, AgentDepartureReconciliationRequest,
};
pub use workspace_agent_events::AgentEventStoreError;
pub use workspace_agent_migration::{
    AgentOperationsExportCursor, AgentOperationsExportError, AgentOperationsExportPage,
    AgentOperationsExportRecord, AgentOperationsFreeze, AgentOperationsFreezeRequest,
    AgentOperationsFreezeState, AgentOperationsInboxKey, AgentOperationsInboxReceipt,
    AgentOperationsMigrationError, AgentOperationsPresenceRow,
};
pub use workspace_agents::AgentStoreError;
pub use workspace_approvals::ExecutionAdmissionContext;
pub use workspace_approvals::{
    ApprovalAuthorityCleanupReport, ApprovalCleanupApplyOutcome, ApprovalCleanupAttemptId,
    ApprovalCleanupMode, ApprovalCleanupPlan, ApprovalCleanupReadback, ApprovalCleanupRejection,
    ApprovalCleanupSelector, ApprovalStoreError,
};
pub use workspace_coordinators::CoordinatorStoreError;
pub use workspace_dag_node_candidates::{
    DagNodeCandidateAcceptanceState, DagNodeCandidateRecord, DagNodeCandidateStoreError,
    DagNodeCandidateVerificationBinding, DagNodeCandidateWrite,
};
pub use workspace_dag_node_evidence::{DagNodeEvidenceError, DagNodeEvidenceScope};
pub use workspace_dag_node_receipts::{
    DagNodeCompletionHandoff, DagNodeCompletionReceipt, DagNodeCompletionReceiptState,
    DagNodeCompletionReceiptStoreError, DagNodeCompletionReceiptWrite,
};
pub use workspace_dags::{
    DAG_DOCTOR_MAX_CURRENT_DAGS, DagDoctorFinding, DagDoctorIssue, DagDoctorNodeSummary,
    DagDoctorReport, DagDoctorState, DagHead, DagNodeEvidenceSummary, DagNodeTransition,
    DagStoreError, DagTransitionScope, StoredDagRevision,
};
pub use workspace_diffs::{
    DIFF_DOCTOR_MAX_REFERENCES, DiffDoctorArtifactReference, DiffDoctorReference, DiffDoctorReport,
    DiffStoreError,
};
pub use workspace_effect_fact_outbox::{
    AssignmentOfferedEffectFact, AssignmentReviewedEffectFact, AssignmentReviewedOutcome,
    AssignmentSourceRefError, AssignmentSubmittedEffectFact, AssignmentSubmittedSourceRef,
    ChangeSetTerminalEffectFact, DAG_SETTLED_KIND, DagSettledEffectFact, DagSettledEffectFactParts,
    EffectFact, EffectFactOutboxEntry, EffectFactOutboxError, EffectFactVerificationEvidence,
    ExecutionTerminalEffectFact,
};
pub use workspace_executions::{
    BeginExecutionRecord, BeginExecutionStatus, ExecutionEvidenceInventory, ExecutionEvidenceRead,
    ExecutionEvidenceRecord, ExecutionStoreError,
};
pub use workspace_goals::{GoalCompletionReceipt, GoalEvidenceRecord, GoalStoreError};
pub use workspace_queue_settings::{
    QueueSettings, QueueSettingsRevision, QueueSettingsRevisionError, QueueSettingsTransitionError,
    RegisteredQueueSettings, WorkspaceQueueSettingsStoreError,
};
pub use workspace_recovery::{
    RecoveryLeaseClaimResult, RecoveryLeaseClaimStatus, RecoveryStoreError,
};
pub use workspace_semantic_events::{
    GoalSnapshotState, GoalSnapshotSummary, MAX_WORKSPACE_SNAPSHOT_GOAL_SUMMARIES,
    SemanticEventAppend, SemanticEventError, SemanticEventKind, SemanticEventPage,
    SemanticEventRecord, SemanticEventSubjects, WorkspaceSemanticSnapshot,
};
pub use workspace_store::{
    CurrentDagNodeReceiptRefScope, CurrentDagNodeReceiptRefsSnapshot, DagNodeCompletionReceiptRef,
    DagNodeCompletionReceiptRefIdentity, EvaluationAssignmentReview,
    EvaluationAssignmentSubmission, EvaluationEvidenceMutationIdentity, EvaluationT1ClosureOutcome,
    RecoveryRunOperation, WORKSPACE_APPLICATION_ID, WorkspaceDoctorCount, WorkspaceDoctorIntegrity,
    WorkspaceDoctorOutcome, WorkspaceDoctorReport, WorkspaceDoctorSourceObservation,
    WorkspaceJournalBinding, WorkspaceStateRemovalBlocker, WorkspaceStore, WorkspaceStoreError,
    WorkspaceStoreHealth,
};
pub use workspace_verification::{VerificationBeginResult, VerificationStoreError};
pub use workspace_writer_leases::{MAX_ACTIVE_WRITER_LEASES, WriterLeaseStoreError};

pub use workspace_agent_binding_reservations::{
    AgentBindingReservation, AgentBindingReservationError, AgentBindingReservationRequest,
};

pub use workspace_goal_mutations::{GoalMutationResult, GoalMutationStoreError};

pub use workspace_executions::AuthorizedExecutionSnapshot;
pub use workspace_executions::native_closure::ExecutionNativeClosureSnapshot;

pub use workspace_store::CURRENT_SCHEMA_VERSION as CURRENT_WORKSPACE_SCHEMA_VERSION;

pub use workspace_home_transfers::{
    HomeTransferSourceInventoryError, HomeTransferSourceOutcome, HomeTransferSourceRecord,
    HomeTransferSourceRecordParts, HomeTransferSourceState, HomeTransferStoreError,
    decode_home_transfer_source_request, encode_home_transfer_source_request,
};

pub(crate) const SQLITE_IN_CLAUSE_CHUNK: usize = 128;

pub(crate) fn sql_placeholders(count: usize) -> String {
    vec!["?"; count].join(",")
}
