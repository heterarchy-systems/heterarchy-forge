//! Typed, deterministic domain models for Heterarchy Forge.

mod activity_successor;
mod agent;
mod agent_assignment;
mod agent_binding_rejection;
mod agent_coordination;
mod agent_dag;
mod agent_session;
mod approval;
mod checkpoint;
mod coordinator;
mod dag;
mod dag_run;
mod diff;
mod diff_retention;
mod execution;
mod execution_admission;
mod filesystem;
mod generated_command;
mod goal;
mod goal_mutation;
mod location;
mod principal;
mod recovery;
mod verification;
mod verification_input;
mod workspace;
mod writer_lease;

pub use agent_assignment::{
    AcknowledgeAgentAssignmentCancellation, AgentAssignmentContinuationOrigin,
    AgentAssignmentCoordinator, AgentAssignmentId, AgentAssignmentIdParseError,
    AgentAssignmentOrigin, AgentAssignmentResult, AgentAssignmentResultError,
    AgentAssignmentRevision, AgentAssignmentRevisionError, AgentAssignmentSourceError,
    AgentAssignmentSourceRef, AgentAssignmentSourceUrl, AgentAssignmentState,
    AgentAssignmentSummary, AgentAssignmentTarget, AgentAssignmentTransitionError,
    AgentAssignmentWorktreeReceipt, CancelAgentAssignment, ClaimAgentAssignment,
    InterruptAgentAssignment, MAX_AGENT_ASSIGNMENT_RESULT_BYTES, MAX_AGENT_ASSIGNMENT_SOURCE_BYTES,
    MAX_AGENT_ASSIGNMENT_SOURCE_URL_BYTES, MAX_AGENT_ASSIGNMENT_SOURCES,
    MAX_AGENT_ASSIGNMENTS_PER_WORKSPACE, OfferAgentAssignment, RegisteredAgentAssignment,
    ReviewAgentAssignment, SubmitAgentAssignment, WorkCreditBudget, WorkCreditBudgetError,
};

pub use activity_successor::{
    ActivitySuccessor, ActivitySuccessorCommandError, ActivitySuccessorError,
    ActivitySuccessorResult, CreateActivitySuccessor,
};
pub use agent::{
    AgentAttachmentProjection, AgentAttachmentState, AgentContextProjection, AgentDeclaredRole,
    AgentDisplayName, AgentFocus, AgentFocusError, AgentFocusEvent, AgentFocusEventKind,
    AgentFocusEventSequence, AgentFocusEventSequenceError, AgentFocusNode, AgentInstanceId,
    AgentInstanceIdParseError, AgentInstanceRevision, AgentInstanceRevisionError, AgentListLimit,
    AgentListLimitError, AgentMetadataError, AgentRecordParts, AgentTransitionError,
    AgentTransportKind, AgentWorkPhase, AgentWorkSummary, AgentWorkSummaryError, AgentWorkUpdate,
    AgentWorkUpdateError, AgentWorkUpdateId, AgentWorkUpdateIdParseError, AgentWorkUpdateSequence,
    AgentWorkUpdateSequenceError, DetachAgent, MAX_AGENT_DISPLAY_NAME_BYTES,
    MAX_AGENT_LIST_RESULTS, MAX_AGENT_ROLE_BYTES, MAX_AGENT_WORK_EVIDENCE_REFS,
    MAX_AGENT_WORK_SUMMARY_BYTES, RegisteredAgentInstance, SetAgentFocus,
};
pub use agent_binding_rejection::{
    AGENT_BINDING_REJECTION_DIGEST_BYTES, AgentBindingRejectionReason,
    AgentBindingRejectionReceipt, AgentBindingRejectionRequest,
    AgentBindingRejectionValidationError,
};
pub use agent_coordination::{
    ActivityPresenceSnapshot, ActivityPresenceSnapshotError, AgentEvent, AgentEventId,
    AgentEventIdParseError, AgentEventKind, AgentEventListLimit, AgentHandoff, AgentInboxListLimit,
    AgentMembershipRevision, AgentMembershipRevisionError, AgentParticipantRef,
    AgentPresenceRevision, AgentPresenceRevisionError, CoordinationSnapshot,
    CoordinationSnapshotError, CoordinatorSnapshot, InboxEntry, InboxReceiptRevision,
    InboxReceiptRevisionError, MAX_AGENT_EVENT_TEXT_BYTES, MAX_AGENT_INBOX_RESULTS, PresenceCounts,
    PresencePartition, PresenceSnapshot,
};
pub use agent_dag::{
    AgentDagDraft, AgentDagDraftDigest, AgentDagDraftError, AgentDagPlanReceipt,
    AgentDagPlanRequest, AgentDagPlanRequestId, AgentDagPlanRequestIdParseError,
};
pub use agent_session::{
    AgentSessionId, AgentSessionIdParseError, AgentSessionOpenOutcome, AgentSessionOpenRequestId,
    AgentSessionOpenRequestIdParseError, AgentSessionRecordParts, AgentSessionRevision,
    AgentSessionRevisionError, AgentSessionState, AgentSessionTransitionError, OpenAgentSession,
    RegisteredAgentSession,
};
pub use approval::ApprovalRequestId;
pub use checkpoint::{
    CheckpointFileMode, CheckpointFileModeError, CheckpointId, CheckpointIdParseError, GitCommitId,
    GitObjectFormat, GitObjectId, GitObjectIdParseError,
};
pub use coordinator::{
    ActivityCoordinatorActor, ActivityCoordinatorBinding, ActivityCoordinatorRevision,
    ActivityCoordinatorRevisionError, ClaimActivityCoordinator, TransferActivityCoordinator,
};
pub use dag::{
    DagAcceptanceCriterion, DagBoundError, DagEdge, DagHeadRevision, DagHeadRevisionError,
    DagLineageKind, DagNodeDefinition, DagNodeId, DagNodeIdParseError, DagNodeLifecycle,
    DagNodeLineage, DagNodeObjective, DagNodeOrdinal, DagNodeProjection, DagNodeRevision,
    DagNodeRevisionError, DagNodeStatus, DagNodeTitle, DagNodeTransitionError,
    DagNodeVerificationDeclaration, DagNodeVerificationDeclarationError, DagReadinessError,
    DagRevision, DagRevisionId, DagRevisionIdParseError, DagRevisionNumber, DagRevisionNumberError,
    DagStructureError, DagTextError, GoalNodeAttribution, MAX_DAG_ACCEPTANCE_BYTES, MAX_DAG_EDGES,
    MAX_DAG_NODE_OBJECTIVE_BYTES, MAX_DAG_NODE_TITLE_BYTES, MAX_DAG_NODE_VERIFICATION_PATHS,
    MAX_DAG_NODES, RegisteredDagNode, is_reserved_workspace_root_component,
    is_reserved_workspace_root_name,
};
pub use diff::{
    DiffArtifactHealth, DiffArtifactRelativePath, DiffArtifactRelativePathError, DiffAttribution,
    DiffByteCount, DiffChangeKind, DiffContractVersions, DiffEntrySubject, DiffEntrySummary,
    DiffEvidenceState, DiffEvidenceTimestamps, DiffId, DiffIdParseError, DiffLineCount,
    DiffListLimit, DiffListLimitError, DiffOrigin, DiffPayloadHash, DiffPayloadProjection,
    DiffRedactionPolicyVersion, DiffRenderKind, DiffRendererVersion, DiffRevision,
    DiffRevisionError, DiffTransitionError, DiffVersionError, MAX_TREE_CHANGESET_MUTATIONS,
    RegisteredDiffEvidence,
};
pub use diff_retention::{
    DiffArtifactInvalidInventoryEntry, DiffArtifactInvalidReason, DiffArtifactInventoryEntry,
    DiffArtifactInventoryLimit, DiffArtifactInventoryName, DiffArtifactInventoryNameError,
    DiffRetentionBoundError,
};
pub use execution::{
    BoundedExecutionOutput, EXECUTION_OUTPUT_CHUNK_BYTES, EXECUTION_OUTPUT_EVENT_METADATA_BYTES,
    ExecutionAgentProvenance, ExecutionAttribution, ExecutionCommandId, ExecutionCommandIdError,
    ExecutionCompletionStatus, ExecutionFailureCode, ExecutionId, ExecutionIdParseError,
    ExecutionLimits, ExecutionMode, ExecutionObservationHeader, ExecutionObservationLifecycle,
    ExecutionObservationSelection, ExecutionOutcome, ExecutionOutputChunk,
    ExecutionOutputChunkError, ExecutionOutputCursor, ExecutionOutputEvent,
    ExecutionOutputEventKey, ExecutionOutputGap, ExecutionOutputGapCause, ExecutionOutputGapError,
    ExecutionOutputGapParts, ExecutionOutputLimit, ExecutionOutputLimitError, ExecutionOutputRead,
    ExecutionOutputSequence, ExecutionOutputSequenceError, ExecutionOutputStream,
    ExecutionOutputSummary, ExecutionPermissions, ExecutionRecordDefinition, ExecutionRecordError,
    ExecutionRecordLifecycle, ExecutionRequestDigest, ExecutionRevision, ExecutionRevisionError,
    ExecutionState, ExecutionTerminalSummary, ExecutionTermination, ExecutionTimeoutError,
    ExecutionTimeoutMillis, ExecutionTimestamps, MAX_EXECUTION_COMMAND_ID_BYTES,
    MAX_EXECUTION_OUTPUT_READ_BYTES, MAX_EXECUTION_OUTPUT_READ_EVENTS,
    MIN_EXECUTION_OUTPUT_READ_BYTES, RegisteredExecution, VerificationEvidenceSnapshot,
};
pub use execution_admission::{
    ForgeBackendId, ForgeBackendIdParseError, OrchestrationIssuerId,
    OrchestrationIssuerIdParseError,
};
pub use filesystem::{
    ChangeSetId, ChangeSetIdParseError, ChangeSetRevision, ChangeSetRevisionError, ChangeSetState,
    FileByteCount, FileContentHash, FileContentHashParseError, FileEntryKind,
    FileMutationFailureCode, FileMutationId, FileMutationIdParseError, FilePathState,
    MAX_WORKSPACE_RELATIVE_PATH_BYTES, WorkspaceRelativePath, WorkspaceRelativePathError,
};
pub use generated_command::{
    ProjectCommandCatalogFingerprint, ProjectCommandClass, ProjectCommandEvidence,
};
pub use goal::{
    GoalAttribution, GoalBlocker, GoalBlockerKind, GoalCompletionBlocker, GoalContract,
    GoalContractError, GoalEvidenceKind, GoalEvidenceRef, GoalFailure, GoalHardCheck, GoalId,
    GoalIdParseError, GoalListLimit, GoalListLimitError, GoalObjective, GoalPublicReason,
    GoalReview, GoalReviewError, GoalRevision, GoalRevisionError, GoalStatement, GoalStatus,
    GoalStatusKind, GoalTextError, GoalTimestamps, GoalTransitionError,
    GoalVerificationRequirement, MAX_GOAL_CONTRACT_BYTES, MAX_GOAL_LIST_RESULTS,
    MAX_GOAL_OBJECTIVE_BYTES, MAX_GOAL_REASON_BYTES, MAX_GOAL_REVIEW_CHECKS,
    MAX_GOAL_STATEMENT_BYTES, MAX_GOAL_STATEMENTS_PER_KIND, MAX_GOAL_VERIFICATION_REQUIREMENTS,
    RegisteredGoal,
};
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
pub use recovery::{
    ClaimRecoveryLease, MAX_RECOVERY_LEASE_DURATION_MILLIS, MIN_RECOVERY_LEASE_DURATION_MILLIS,
    RecoveryLeaseClaimDecision, RecoveryLeaseDurationError, RecoveryLeaseDurationMillis,
    RecoveryLeaseEpoch, RecoveryLeaseEpochError, RecoveryLeaseReleaseDecision,
    RecoveryLeaseRevision, RecoveryLeaseRevisionError, RecoveryLeaseTransitionError,
    RecoveryMaintenanceLease, RecoveryMaintenanceLeaseError, ReleaseRecoveryLease,
};
pub use verification::{
    VerificationInputEvidence, VerificationInputEvidenceError, VerificationOutputFingerprint,
    VerificationOutputFingerprintError, VerificationOutputIntegrity,
    VerificationRequirementAssociation, VerificationRequirementAssociationError, VerificationRun,
    VerificationRunDisposition, VerificationRunError, VerificationRunState,
    VerificationRunTerminalStatus, VerificationRunTerminalStatusError,
};
pub use verification_input::{
    MAX_VERIFICATION_INPUT_BYTES, MAX_VERIFICATION_INPUT_FILES, VerificationInputFingerprint,
    VerificationInputFingerprintError, VerificationInputId, VerificationInputIdError,
    VerificationInputManifestError, VerificationInputPolicy,
};
pub use workspace::{
    ActivityId, ActivityIdParseError, ActivityLeaseBatchLimit, ActivityLeaseBatchLimitError,
    ActivityLeaseProjection, ActivityLeaseProjectionError, ActivityLeaseRevision,
    ActivityLeaseRevisionError, ActivityListLimit, ActivityListLimitError, ActivityLiveness,
    ActivityProjection, ActivityRevision, ActivityRevisionError, ActivityState, BootstrapActivity,
    BootstrapActivityDecision, CloseActivity, CreateActivity, EstablishWorkspace,
    MAX_ACTIVITY_LEASE_BATCH, ReconcileExpiredActivities, RegisteredActivity, RegisteredWorkspace,
    ReleaseActivityLease, RenewActivityLease, RuntimeInstanceId, RuntimeInstanceIdParseError,
    SetActivityState, WorkspaceId, WorkspaceIdParseError, WorkspaceRevision,
    WorkspaceRevisionError, WorkspaceRoot, WorkspaceRootDecision, WorkspaceRootDecisionError,
    WorkspaceRootError, WorkspaceRootFingerprint, decide_bootstrap_activity, decide_workspace_root,
};
pub use writer_lease::{
    AcquireWriterLease, MAX_WRITER_LEASE_DURATION_MILLIS, MAX_WRITER_LEASE_SCOPE_ENTRIES,
    MIN_WRITER_LEASE_DURATION_MILLIS, ReleaseWriterLease, RenewWriterLease, SourceWriteAuthority,
    WriterLease, WriterLeaseDurationError, WriterLeaseDurationMillis, WriterLeaseError,
    WriterLeaseId, WriterLeaseIdParseError, WriterLeaseRevision, WriterLeaseRevisionError,
    WriterLeaseScope, WriterLeaseScopeEntry, WriterLeaseScopeError, WriterLeaseScopeKind,
    WriterLeaseState, WriterLeaseStatus, WriterLeaseTransitionError,
};

pub use dag_run::{
    DagRunCandidateAdmissionId, DagRunCandidateAdmissionIdParseError, DagRunCandidateFileChange,
    DagRunCandidateProposal, DagRunCandidateProposalError, DagRunCandidateSettlementId,
    DagRunCandidateSettlementIdParseError, DagRunId, DagRunIdParseError, DagRunMemberId,
    DagRunMemberIdParseError, DagRunScopedRepository, DagRunScopedSource, DagRunScopedSourceError,
    DagRunWorkspaceMode, DagRunWorkspaceModeParseError, MAX_DAG_RUN_CANDIDATE_BYTES,
    MAX_DAG_RUN_CANDIDATE_CHANGES, MAX_DAG_RUN_CANDIDATE_PATH_BYTES, MAX_DAG_RUN_SCOPED_PATH_BYTES,
    MAX_DAG_RUN_SCOPED_REPOSITORIES, MAX_DAG_RUN_SCOPED_UNTRACKED_PATHS,
};
pub use goal_mutation::{
    GoalLifecycleAction, GoalMutationAction, GoalMutationCommand, GoalMutationDigest,
    GoalMutationError, GoalMutationKind, GoalMutationKindError, GoalMutationReceipt,
    GoalMutationReceiptData, GoalMutationRequestId,
};
