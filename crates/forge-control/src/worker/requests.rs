use super::{
    ActivityBootstrap, ActivityCoordinatorActor, ActivityId, ActivityLeaseOperation,
    ActivityLeaseRevision, ActivityListLimit, ActivityProjection, ActivityReadRequest,
    ActivityReadSnapshot, ActivitySuccessorCreateRequest, AgentBindingActivateReferenceRequest,
    AgentBindingActivateRequest, AgentBindingActivationReadRequest, AgentBindingRejectRequest,
    AgentBindingRejectionReadRequest, AgentBindingReservationReadRequest,
    AgentBindingReserveReferenceRequest, AgentBindingReserveRequest, AgentContextRequest,
    AgentCoordinationQuery, AgentCoordinationView, AgentDagPlanCommitRequest,
    AgentDepartureReconcileDestinationRequest, AgentDepartureReconcileReadRequest,
    AgentDepartureReconcileRequest, AgentExecutionAuthorityRequest, AgentFocusRequest,
    AgentInboxListRequest, AgentListRequest, AgentOperationsDelegateReferenceRequest,
    AgentOperationsDelegationReadRequest, AgentOperationsDelegationRequest,
    AgentOperationsExportRequest, AgentOperationsFreezeReadRequest,
    AgentOperationsFreezeReleaseRequest, AgentOperationsFreezeRequest, AgentSessionProofRequest,
    AgentSessionResolveRequest, AgentWorkUpdateRequest, ApprovalCleanupApplyOutcome,
    ApprovalCleanupAttemptId, ApprovalCleanupOwner, ApprovalCleanupPermit, ApprovalCleanupPlan,
    ApprovalCleanupReadback, ApprovalCleanupSelector, ApprovalCreateRequest,
    ApprovalDecisionRequest, ApprovalExecutionGrantReadback, ApprovalExpiryPlan,
    ApprovalGrantConsumeRequest, ApprovalGrantConsumeResult, ApprovalOnceRequest,
    ApprovalRequestId, Arc, AtomicBool, AuthorizedExecutionRead, AutoApprovalConsumeRequest,
    AutoApprovalConsumeResult, AutoApprovalScope, AutoApprovalScopeCreateRequest,
    AutoApprovalScopeId, AutoApprovalScopeRevokeRequest, ClaimRecoveryLease, CloseActivity,
    CompleteExecution, ControlError, ControlErrorCode, ControlErrorView, CoordinatorClaimRequest,
    CoordinatorGetRequest, CoordinatorTransferRequest, DagNodeAssignmentSnapshot,
    DagNodeCompleteRequest, DagNodeCompletionReceiptGetRequest,
    DagNodeCompletionReceiptRefsListCurrentRequest,
    DagNodeCompletionReceiptRefsListCurrentSnapshot, DagNodeCompletionReceiptSnapshot,
    DagNodeEvidenceScope, DagNodeId, DagNodeStartRequest, DagNodeUpdateRequest, DagRevisionNumber,
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest,
    DagRunCandidateSettlementView, DagRunConvergeRequest, DagRunMemberCaptureRequest,
    DagRunPurgeRequest, DagRunSettleOutcome, DagRunSettleRequest, DagRunSettlementGetRequest,
    DagRunSettlementView, DagRunWorkspaceGetRequest, DagRunWorkspaceProvisionRequest,
    DagSettleRequest, DeleteOrphanDiffArtifactRequest, DeleteOrphanDiffArtifactResult,
    DiffArtifactDoctorRequest, DiffArtifactDoctorResult, DiffDoctorRequest, DiffDoctorResult,
    DiffListRequest, DiffListResult, DiffPurgeRequest, DiffPurgeResult, DiffReadRequest,
    DiffReadResult, DiffRetentionPlanRequest, DiffRetentionPlanResult, EffectFactOutboxReadRequest,
    ExecutionGrant, ExecutionId, ExecutionListLimit, ExecutionOutputCursor, ExecutionOutputEvent,
    ExecutionOutputRead, FailExecution, GoalCompletionRequest, GoalContractRevisionRequest, GoalId,
    GoalLifecycleRequest, GoalListLimit, GoalReview, LocationId, LocationRevision,
    MarkExecutionRunning, OwnedActivityLease, PreparedProjectCommandVerification,
    ProjectCommandListRequest, ProjectCommandListResult, Receiver, RecoveryLeaseClaimOperation,
    RecoveryMaintenanceLease, RecoveryMaintenanceReport, RecoveryMaintenanceRequest,
    RegisterLocationRequest, RegisteredActivity, RegisteredApprovalRequest, RegisteredDagNode,
    RegisteredExecution, RegisteredGoal, RegisteredLocation, ReleaseActivityLease,
    ReleaseRecoveryLease, RenewActivityLease, RenewRecoveryLease, ResolvedWorkspaceScope,
    RuntimeInstanceId, SetLocationState, StoredDagRevision, SyncSender, TimestampMillis,
    VerificationProjection, WorkspaceActivityProjection, WorkspaceActivityProjectionRequest,
    WorkspaceCatalogEntry, WorkspaceDiscoveryEntry, WorkspaceDoctorRequest, WorkspaceDoctorResult,
    WorkspaceIdentityDoctorReport, WorkspaceLocator, WorkspacePolicy,
    WorkspacePolicyReplaceRequest, WorkspaceQueueSettingsRequest, WriterLeaseAcquireRequest,
    WriterLeaseGetRequest, WriterLeaseListPage, WriterLeaseListRequest,
    WriterLeaseRecoveryReleaseRequest, WriterLeaseReleaseRequest, WriterLeaseRenewRequest,
};

pub(super) type Response<T> = SyncSender<Result<T, ControlError>>;

pub(super) fn send_response<T>(response: &Response<T>, result: Result<T, ControlError>) {
    let _ignored = response.send(result);
}

/// Internal requests accepted by [`ForgeControlWorker`].
///
/// Adapters use the typed [`ForgeControlClient`] methods; the raw worker
/// channel is crate-private so internal response types never become API.
#[derive(Debug)]
pub(crate) enum ForgeControlRequest {
    HomeTransferSource {
        command: crate::HomeTransferSourceCommand,
        response: Response<crate::HomeTransferSourceResponse>,
    },
    GoalDeletePending {
        scope: ResolvedWorkspaceScope,
        limit: u32,
        response: Response<forge_persistence::GoalDeletionPendingInventory>,
    },
    GoalDelete {
        request: crate::GoalDeleteRequest,
        product_cache_root: Option<std::path::PathBuf>,
        response: Response<crate::GoalDeleteOutcome>,
    },
    AgentAssignmentMutate {
        request: crate::AgentAssignmentMutationRequest,
        response: Response<forge_domain::RegisteredAgentAssignment>,
    },
    AgentAssignmentMutateWithSourceClock {
        request: crate::AgentAssignmentMutationRequest,
        service: crate::EvaluationEvidenceService,
        response: Response<forge_domain::RegisteredAgentAssignment>,
    },
    EvaluationEvidence {
        request: crate::EvaluationEvidenceRequest,
        service: crate::EvaluationEvidenceService,
        response: Response<crate::EvaluationEvidenceResponse>,
    },
    AgentAssignmentOfferSeal {
        request: crate::AgentAssignmentOfferSealRequest,
        response: Response<forge_persistence::AgentAssignmentOfferSealSnapshot>,
    },
    AgentAssignmentOfferSealGet {
        request: crate::AgentAssignmentOfferSealRequest,
        response: Response<Option<forge_persistence::AgentAssignmentOfferSealSnapshot>>,
    },
    AgentAssignmentGet {
        request: crate::AgentAssignmentGetRequest,
        response: Response<Option<forge_domain::RegisteredAgentAssignment>>,
    },
    AgentAssignmentList {
        request: crate::AgentAssignmentListRequest,
        response: Response<Vec<forge_domain::AgentAssignmentSummary>>,
    },
    ActivitySuccessorCreate {
        request: ActivitySuccessorCreateRequest,
        response: Response<forge_domain::ActivitySuccessorResult>,
    },
    ActivitySuccessorGet {
        scope: ResolvedWorkspaceScope,
        predecessor_activity_id: ActivityId,
        response: Response<
            Option<(
                forge_domain::ActivitySuccessor,
                forge_domain::RegisteredActivity,
            )>,
        >,
    },
    AgentCoordinationView {
        request: AgentCoordinationQuery,
        response: Response<AgentCoordinationView>,
    },
    AgentInboxList {
        request: AgentInboxListRequest,
        response: Response<Vec<forge_domain::InboxEntry>>,
    },
    AgentSessionOpen {
        request: forge_domain::OpenAgentSession,
        response: Response<forge_domain::AgentSessionOpenOutcome>,
    },
    AgentBindingReserve {
        request: AgentBindingReserveRequest,
        response: Response<forge_persistence::AgentBindingReservation>,
    },
    AgentBindingReserveReference {
        request: AgentBindingReserveReferenceRequest,
        response: Response<forge_persistence::AgentBindingReservation>,
    },
    AgentBindingReservationRead {
        request: AgentBindingReservationReadRequest,
        response: Response<Option<forge_persistence::AgentBindingReservation>>,
    },
    AgentOperationsDelegation {
        request: AgentOperationsDelegationRequest,
        response: Response<forge_persistence::AgentOperationsDelegation>,
    },
    AgentOperationsDelegationReference {
        request: AgentOperationsDelegateReferenceRequest,
        response: Response<forge_persistence::AgentOperationsDelegation>,
    },
    AgentOperationsDelegationRead {
        request: AgentOperationsDelegationReadRequest,
        response: Response<Option<forge_persistence::AgentOperationsDelegation>>,
    },
    AgentOperationsFreeze {
        request: AgentOperationsFreezeRequest,
        response: Response<forge_persistence::AgentOperationsFreeze>,
    },
    AgentOperationsFreezeRead {
        request: AgentOperationsFreezeReadRequest,
        response: Response<Option<forge_persistence::AgentOperationsFreeze>>,
    },
    AgentOperationsExport {
        request: AgentOperationsExportRequest,
        response: Response<forge_persistence::AgentOperationsExportPage>,
    },
    AgentOperationsFreezeRelease {
        request: AgentOperationsFreezeReleaseRequest,
        response: Response<forge_persistence::AgentOperationsFreeze>,
    },
    AgentBindingActivate {
        request: AgentBindingActivateRequest,
        response: Response<forge_persistence::AgentBindingActivation>,
    },
    AgentBindingActivateReference {
        request: AgentBindingActivateReferenceRequest,
        response: Response<forge_persistence::AgentBindingActivation>,
    },
    AgentBindingActivationRead {
        request: AgentBindingActivationReadRequest,
        response: Response<Option<forge_persistence::AgentBindingActivation>>,
    },
    AgentBindingReject {
        request: AgentBindingRejectRequest,
        response: Response<forge_persistence::AgentBindingRejectionOperation>,
    },
    AgentBindingRejectionRead {
        request: AgentBindingRejectionReadRequest,
        response: Response<Option<forge_persistence::AgentBindingRejectionReceipt>>,
    },
    AgentDepartureReconcile {
        request: AgentDepartureReconcileRequest,
        response: Response<forge_persistence::AgentDepartureReconciliation>,
    },
    AgentDepartureReconcileDestination {
        request: AgentDepartureReconcileDestinationRequest,
        response: Response<forge_persistence::AgentDepartureReconciliation>,
    },
    AgentDepartureReconciliationRead {
        request: AgentDepartureReconcileReadRequest,
        response: Response<Option<forge_persistence::AgentDepartureReconciliation>>,
    },
    EffectFactOutboxRead {
        request: EffectFactOutboxReadRequest,
        response: Response<Vec<forge_persistence::EffectFactOutboxEntry>>,
    },
    SemanticEventsPage {
        request: crate::semantic_projection::SemanticEventsPageRequest,
        response: Response<crate::semantic_projection::SemanticEventsPageResult>,
    },
    WorkspaceSemanticSnapshot {
        request: crate::semantic_projection::WorkspaceSemanticSnapshotRequest,
        response: Response<crate::semantic_projection::WorkspaceSemanticSnapshotResult>,
    },
    AgentSessionResolve {
        request: AgentSessionResolveRequest,
        response: Response<forge_domain::RegisteredAgentSession>,
    },
    AgentSessionProve {
        request: AgentSessionProofRequest,
        response: Response<forge_domain::RegisteredAgentInstance>,
    },
    LocationList {
        response: Response<Vec<RegisteredLocation>>,
    },
    LocationRemovalProbe {
        id: LocationId,
        response: Response<crate::LocationRemovalProbe>,
    },
    LocationRemove {
        request: crate::LocationRemovalRequest,
        response: Response<crate::WorkspaceRemovalOutcome>,
    },
    RegisterLocation {
        request: RegisterLocationRequest,
        response: Response<RegisteredLocation>,
    },
    RegisterWorkspace {
        request: crate::WorkspaceRegistrationRequest,
        response: Response<crate::WorkspaceRegistrationOutcome>,
    },
    ProbeWorkspaceRegistration {
        locator: WorkspaceLocator,
        response: Response<crate::WorkspaceRegistrationProbe>,
    },
    WorkspaceInventory {
        location_id: LocationId,
        expected_revision: LocationRevision,
        response: Response<crate::WorkspaceInventory>,
    },
    SetLocationState {
        command: SetLocationState,
        response: Response<RegisteredLocation>,
    },
    WorkspaceList {
        location_id: LocationId,
        expected_revision: LocationRevision,
        response: Response<Vec<WorkspaceCatalogEntry>>,
    },
    WorkspaceDiscover {
        location_id: LocationId,
        expected_revision: LocationRevision,
        response: Response<Vec<WorkspaceDiscoveryEntry>>,
    },
    ResolveWorkspace {
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: WorkspaceLocator,
        response: Response<ResolvedWorkspaceScope>,
    },
    WorkspaceDoctor {
        request: WorkspaceDoctorRequest,
        response: Response<WorkspaceDoctorResult>,
    },
    WorkspaceIdentityDoctor {
        response: Response<WorkspaceIdentityDoctorReport>,
    },
    BootstrapActivity {
        scope: ResolvedWorkspaceScope,
        caller_activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
        response: Response<ActivityBootstrap>,
    },
    RenewActivityLease {
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
        response: Response<ActivityLeaseOperation>,
    },
    RenewActivityLeaseBatch {
        scope: ResolvedWorkspaceScope,
        commands: Vec<RenewActivityLease>,
        response: Response<ActivityLeaseOperation>,
    },
    CloseActivity {
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
        response: Response<ActivityLeaseOperation>,
    },
    CloseOwnedActivityBatch {
        scope: ResolvedWorkspaceScope,
        commands: Vec<CloseActivity>,
        response: Response<ActivityLeaseOperation>,
    },
    ReleaseActivityLease {
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
        response: Response<ActivityLeaseOperation>,
    },
    ReleaseActivityLeaseBatch {
        scope: ResolvedWorkspaceScope,
        commands: Vec<ReleaseActivityLease>,
        response: Response<ActivityLeaseOperation>,
    },
    ObserveActivityLeases {
        scope: ResolvedWorkspaceScope,
        activity_ids: Vec<ActivityId>,
        response: Response<Vec<RegisteredActivity>>,
    },
    ListActivityProjections {
        scope: ResolvedWorkspaceScope,
        now: TimestampMillis,
        limit: ActivityListLimit,
        response: Response<Vec<ActivityProjection>>,
    },
    ListWorkspaceActivityProjections {
        request: WorkspaceActivityProjectionRequest,
        response: Response<WorkspaceActivityProjection>,
    },
    ActivityRead {
        request: ActivityReadRequest,
        response: Response<ActivityReadSnapshot>,
    },
    AgentSetFocus {
        request: AgentFocusRequest,
        response: Response<forge_domain::RegisteredAgentInstance>,
    },
    AgentPublishWorkUpdate {
        request: AgentWorkUpdateRequest,
        response: Response<forge_domain::AgentWorkUpdate>,
    },
    AgentList {
        request: AgentListRequest,
        response: Response<Vec<forge_domain::AgentAttachmentProjection>>,
    },
    AgentGetContext {
        request: AgentContextRequest,
        response: Response<Option<forge_domain::AgentContextProjection>>,
    },
    WriterLeaseAcquire {
        request: WriterLeaseAcquireRequest,
        response: Response<forge_domain::WriterLease>,
    },
    WriterLeaseRenew {
        request: WriterLeaseRenewRequest,
        response: Response<forge_domain::WriterLease>,
    },
    WriterLeaseRelease {
        request: WriterLeaseReleaseRequest,
        response: Response<forge_domain::WriterLease>,
    },
    WriterLeaseGet {
        request: WriterLeaseGetRequest,
        response: Response<
            Option<(
                forge_domain::WriterLease,
                Option<forge_domain::AgentSessionId>,
            )>,
        >,
    },
    WriterLeaseList {
        request: WriterLeaseListRequest,
        response: Response<WriterLeaseListPage>,
    },
    WriterLeaseRecoveryRelease {
        request: WriterLeaseRecoveryReleaseRequest,
        response: Response<forge_domain::WriterLease>,
    },
    CoordinatorActor {
        request: crate::CoordinatorActorRequest,
        response: Response<Option<forge_domain::ActivityCoordinatorActor>>,
    },
    CoordinatorGet {
        request: CoordinatorGetRequest,
        response: Response<Option<forge_domain::ActivityCoordinatorBinding>>,
    },
    CoordinatorClaim {
        request: CoordinatorClaimRequest,
        response: Response<forge_domain::ActivityCoordinatorBinding>,
    },
    CoordinatorTransfer {
        request: CoordinatorTransferRequest,
        response: Response<forge_domain::ActivityCoordinatorBinding>,
    },
    AgentDagPlanCommit {
        request: AgentDagPlanCommitRequest,
        response: Response<forge_persistence::AgentDagPlanCommitResult>,
    },
    AgentVerifyExecutionAuthority {
        request: AgentExecutionAuthorityRequest,
        response: Response<()>,
    },
    ProjectCommandResolve {
        request: ProjectCommandListRequest,
        command_id: crate::ProjectCommandId,
        expected_fingerprint: forge_domain::ProjectCommandCatalogFingerprint,
        execution_id: ExecutionId,
        response: Response<crate::ResolvedProjectCommandExecution>,
    },
    ProjectCommandPrepareVerification {
        request: ProjectCommandListRequest,
        command_id: crate::ProjectCommandId,
        expected_fingerprint: forge_domain::ProjectCommandCatalogFingerprint,
        execution_id: ExecutionId,
        cancellation: Arc<AtomicBool>,
        response: Response<PreparedProjectCommandVerification>,
    },
    WorkspaceVerificationPrepare {
        scope: ResolvedWorkspaceScope,
        activity: crate::FileActivityScope,
        input_id: forge_domain::VerificationInputId,
        cancellation: Arc<AtomicBool>,
        response: Response<forge_workspace::PublishedVerificationInput>,
    },
    ProjectCommandList {
        request: ProjectCommandListRequest,
        response: Response<ProjectCommandListResult>,
    },
    GoalMutation {
        request: Box<crate::GoalMutationRequest>,
        response: Response<forge_persistence::GoalMutationResult>,
    },
    GoalMutationReadback {
        request: crate::GoalMutationReadbackRequest,
        response: Response<Option<forge_domain::GoalMutationReceipt>>,
    },
    DagPlanReadback {
        request: crate::DagPlanReadbackRequest,
        response: Response<Option<forge_persistence::AgentDagPlanRecord>>,
    },
    ExecutionMarkRunning {
        scope: ResolvedWorkspaceScope,
        command: MarkExecutionRunning,
        response: Response<RegisteredExecution>,
    },
    ExecutionComplete {
        scope: ResolvedWorkspaceScope,
        command: CompleteExecution,
        response: Response<RegisteredExecution>,
    },
    ExecutionJournalOutput {
        authority: crate::execution_journal::ExecutionJournalAuthority,
        events: Vec<ExecutionOutputEvent>,
        response: Response<()>,
    },
    ExecutionJournalComplete {
        authority: crate::execution_journal::ExecutionJournalAuthority,
        command: CompleteExecution,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
        response: Response<RegisteredExecution>,
    },
    ExecutionJournalCompleteGenerated {
        authority: crate::execution_journal::ExecutionJournalAuthority,
        command: CompleteExecution,
        manifest: forge_domain::GeneratedPackageManifest,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
        response: Response<RegisteredExecution>,
    },
    ExecutionJournalFail {
        authority: crate::execution_journal::ExecutionJournalAuthority,
        command: FailExecution,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
        response: Response<RegisteredExecution>,
    },
    ExecutionJournalReconcileOutput {
        authority: crate::execution_journal::ExecutionJournalAuthority,
        before: RegisteredExecution,
        events: Vec<ExecutionOutputEvent>,
        response: Response<crate::execution_journal::JournalReadback>,
    },
    ExecutionJournalReconcileTerminal {
        authority: crate::execution_journal::ExecutionJournalAuthority,
        before: RegisteredExecution,
        command: Box<crate::execution_journal::JournalTerminalCommand>,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
        response: Response<crate::execution_journal::JournalReadback>,
    },
    ExecutionFail {
        scope: ResolvedWorkspaceScope,
        command: FailExecution,
        response: Response<RegisteredExecution>,
    },
    ExecutionReconcile {
        scope: ResolvedWorkspaceScope,
        observed_at: TimestampMillis,
        limit: ExecutionListLimit,
        response: Response<Vec<RegisteredExecution>>,
    },
    ExecutionGet {
        scope: ResolvedWorkspaceScope,
        id: ExecutionId,
        response: Response<Option<RegisteredExecution>>,
    },
    VerificationProjection {
        scope: ResolvedWorkspaceScope,
        response: Response<VerificationProjection>,
    },
    ExecutionEvidenceInventory {
        scope: ResolvedWorkspaceScope,
        selection: forge_domain::ExecutionObservationSelection,
        limit: ExecutionListLimit,
        response: Response<forge_persistence::ExecutionEvidenceInventory>,
    },
    ExecutionEvidenceRead {
        scope: ResolvedWorkspaceScope,
        selection: forge_domain::ExecutionObservationSelection,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
        response: Response<forge_persistence::ExecutionEvidenceRead>,
    },
    ExecutionGeneratedPackage {
        scope: ResolvedWorkspaceScope,
        id: ExecutionId,
        response: Response<Option<forge_domain::GeneratedPackageManifest>>,
    },
    ExecutionGetEvidence {
        request: AgentExecutionAuthorityRequest,
        id: ExecutionId,
        response: Response<forge_persistence::AuthorizedExecutionSnapshot>,
    },
    ExecutionGetAuthorized {
        request: AgentExecutionAuthorityRequest,
        id: ExecutionId,
        response: Response<RegisteredExecution>,
    },
    ExecutionList {
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        limit: ExecutionListLimit,
        response: Response<Vec<RegisteredExecution>>,
    },
    ExecutionOutputAppendBatch {
        scope: ResolvedWorkspaceScope,
        events: Vec<ExecutionOutputEvent>,
        response: Response<()>,
    },
    ExecutionOutputRead {
        scope: ResolvedWorkspaceScope,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
        response: Response<ExecutionOutputRead>,
    },
    ExecutionOutputReadAuthorized {
        request: AgentExecutionAuthorityRequest,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
        response: Response<ExecutionOutputRead>,
    },
    ExecutionReadAuthorized {
        request: AgentExecutionAuthorityRequest,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
        response: Response<AuthorizedExecutionRead>,
    },
    GoalCreate {
        scope: ResolvedWorkspaceScope,
        actor: ActivityCoordinatorActor,
        goal: RegisteredGoal,
        response: Response<RegisteredGoal>,
    },
    GoalGet {
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        goal_id: GoalId,
        response: Response<Option<RegisteredGoal>>,
    },
    GoalList {
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        limit: GoalListLimit,
        response: Response<Vec<RegisteredGoal>>,
    },
    GoalReviseContract {
        request: GoalContractRevisionRequest,
        response: Response<RegisteredGoal>,
    },
    GoalTransition {
        request: GoalLifecycleRequest,
        response: Response<RegisteredGoal>,
    },
    GoalReview {
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        goal_id: GoalId,
        response: Response<GoalReview>,
    },
    GoalComplete {
        request: GoalCompletionRequest,
        response: Response<RegisteredGoal>,
    },
    DagGetCurrent {
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
        response: Response<Option<StoredDagRevision>>,
    },
    DagNodeAssignmentSnapshot {
        scope: ResolvedWorkspaceScope,
        node_scope: DagNodeEvidenceScope,
        response: Response<Option<DagNodeAssignmentSnapshot>>,
    },
    DagGetRevision {
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
        number: DagRevisionNumber,
        response: Response<Option<StoredDagRevision>>,
    },
    DagNodeWorkspace {
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
        response: Response<Option<forge_workspace::NodeWorkspaceReceipt>>,
    },
    DagNodeStart {
        request: DagNodeStartRequest,
        response: Response<RegisteredDagNode>,
    },
    DagNodeSealCandidate {
        request: crate::DagNodeSealCandidateRequest,
        response: Response<forge_persistence::DagNodeCandidateRecord>,
    },
    DagNodeComplete {
        request: DagNodeCompleteRequest,
        response: Response<RegisteredDagNode>,
    },
    LookupSealedDagNodeCandidateForExecution {
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        node_attribution: Option<forge_domain::GoalNodeAttribution>,
        execution_id: ExecutionId,
        cancellation: Arc<AtomicBool>,
        response: Response<crate::DagNodeCandidateLookup>,
    },
    PrepareSealedNodeProjectCommandVerification {
        scope: ResolvedWorkspaceScope,
        activity: crate::FileActivityScope,
        execution_id: ExecutionId,
        candidate_input: Box<crate::SealedDagNodeCandidateInput>,
        cancellation: Arc<AtomicBool>,
        response: Response<PreparedProjectCommandVerification>,
    },
    DagNodeCompletionReceiptGet {
        request: DagNodeCompletionReceiptGetRequest,
        response: Response<DagNodeCompletionReceiptSnapshot>,
    },
    DagNodeCompletionReceiptRefsListCurrent {
        request: DagNodeCompletionReceiptRefsListCurrentRequest,
        response: Response<DagNodeCompletionReceiptRefsListCurrentSnapshot>,
    },
    DagNodeUpdate {
        request: DagNodeUpdateRequest,
        response: Response<RegisteredDagNode>,
    },
    DagSettle {
        request: DagSettleRequest,
        response: Response<forge_workspace::DagSettlementReceipt>,
    },
    DagRunWorkspaceProvision {
        request: DagRunWorkspaceProvisionRequest,
        response: Response<forge_workspace::DagRunWorkspaceReceipt>,
    },
    DagRunCandidateAdmit {
        request: DagRunCandidateAdmissionRequest,
        response: Response<forge_workspace::DagRunCandidateAdmissionReceipt>,
    },
    DagRunCandidateAdmissionGet {
        request: DagRunCandidateAdmissionGetRequest,
        response: Response<Option<forge_workspace::DagRunCandidateAdmissionReceipt>>,
    },
    DagRunCandidateSettle {
        request: DagRunCandidateSettleRequest,
        response: Response<forge_workspace::DagRunCandidateSettlementReceipt>,
    },
    DagRunCandidateSettlementGet {
        request: DagRunCandidateSettlementGetRequest,
        response: Response<DagRunCandidateSettlementView>,
    },
    DagRunWorkspaceGet {
        request: DagRunWorkspaceGetRequest,
        response: Response<Option<forge_workspace::DagRunWorkspaceReceipt>>,
    },
    DagRunMemberCapture {
        request: DagRunMemberCaptureRequest,
        response: Response<forge_workspace::DagRunMemberOutputReceipt>,
    },
    DagRunConverge {
        request: DagRunConvergeRequest,
        response: Response<forge_workspace::DagRunConvergenceOutcome>,
    },
    DagRunSettle {
        request: DagRunSettleRequest,
        response: Response<DagRunSettleOutcome>,
    },
    DagRunSettlementGet {
        request: DagRunSettlementGetRequest,
        response: Response<DagRunSettlementView>,
    },
    DagRunPurge {
        request: DagRunPurgeRequest,
        response: Response<()>,
    },
    RecoveryLeaseGet {
        scope: ResolvedWorkspaceScope,
        response: Response<RecoveryMaintenanceLease>,
    },
    RecoveryLeaseClaim {
        scope: ResolvedWorkspaceScope,
        command: ClaimRecoveryLease,
        response: Response<RecoveryLeaseClaimOperation>,
    },
    RecoveryLeaseRenew {
        scope: ResolvedWorkspaceScope,
        command: RenewRecoveryLease,
        response: Response<RecoveryMaintenanceLease>,
    },
    RecoveryLeaseRelease {
        scope: ResolvedWorkspaceScope,
        command: ReleaseRecoveryLease,
        response: Response<RecoveryMaintenanceLease>,
    },
    RecoveryMaintenanceRun {
        request: RecoveryMaintenanceRequest,
        response: Response<RecoveryMaintenanceReport>,
    },
    RecoveryMaintenanceDurable {
        request: crate::DurableRecoveryMaintenanceRequest,
        response: Response<RecoveryMaintenanceReport>,
    },
    RecoveryMaintenanceGet {
        scope: ResolvedWorkspaceScope,
        request_id: uuid::Uuid,
        request_digest: [u8; 32],
        response: Response<Option<forge_persistence::RecoveryRunReceipt>>,
    },
    EnsureWorkspacePolicy {
        scope: ResolvedWorkspaceScope,
        response: Response<WorkspacePolicy>,
    },
    GetWorkspacePolicy {
        scope: ResolvedWorkspaceScope,
        response: Response<Option<WorkspacePolicy>>,
    },
    WorkspaceQueueSettingsGet {
        scope: ResolvedWorkspaceScope,
        response: Response<Option<forge_persistence::RegisteredQueueSettings>>,
    },
    WorkspaceQueueSettingsReplace {
        request: WorkspaceQueueSettingsRequest,
        response: Response<forge_persistence::RegisteredQueueSettings>,
    },
    ReplaceWorkspacePolicy {
        request: WorkspacePolicyReplaceRequest,
        response: Response<WorkspacePolicy>,
    },
    ApprovalCreate {
        request: ApprovalCreateRequest,
        response: Response<RegisteredApprovalRequest>,
    },
    ApprovalListPending {
        scope: ResolvedWorkspaceScope,
        limit: ExecutionListLimit,
        response: Response<Vec<RegisteredApprovalRequest>>,
    },
    ApprovalGet {
        scope: ResolvedWorkspaceScope,
        approval_id: ApprovalRequestId,
        response: Response<Option<(RegisteredApprovalRequest, Option<RegisteredExecution>)>>,
    },
    ApprovalGetWithGrant {
        scope: ResolvedWorkspaceScope,
        approval_id: ApprovalRequestId,
        response: Response<ApprovalExecutionGrantReadback>,
    },
    ApprovalApproveOnce {
        request: ApprovalOnceRequest,
        response: Response<(RegisteredApprovalRequest, ExecutionGrant)>,
    },
    ApprovalDecide {
        request: ApprovalDecisionRequest,
        response: Response<RegisteredApprovalRequest>,
    },
    AutoApprovalScopeCreate {
        request: AutoApprovalScopeCreateRequest,
        response: Response<AutoApprovalScope>,
    },
    AutoApprovalScopeRevoke {
        request: AutoApprovalScopeRevokeRequest,
        response: Response<AutoApprovalScope>,
    },
    AutoApprovalScopeGet {
        scope: ResolvedWorkspaceScope,
        id: AutoApprovalScopeId,
        response: Response<Option<AutoApprovalScope>>,
    },
    ApprovalGrantConsume {
        request: ApprovalGrantConsumeRequest,
        response: Response<ApprovalGrantConsumeResult>,
    },
    AutoApprovalConsume {
        request: AutoApprovalConsumeRequest,
        response: Response<AutoApprovalConsumeResult>,
    },
    ApprovalCleanupPermitMint {
        owner: ApprovalCleanupOwner,
        scope: ResolvedWorkspaceScope,
        selector: ApprovalCleanupSelector,
        response: Response<ApprovalCleanupPermit>,
    },
    ApprovalCleanupPrepare {
        permit: ApprovalCleanupPermit,
        owner: ApprovalCleanupOwner,
        selector: ApprovalCleanupSelector,
        observed_at: TimestampMillis,
        limit: ExecutionListLimit,
        response: Response<ApprovalCleanupPlan>,
    },
    ApprovalCleanupApply {
        owner: ApprovalCleanupOwner,
        plan: ApprovalCleanupPlan,
        attempt: ApprovalCleanupAttemptId,
        response: Response<ApprovalCleanupApplyOutcome>,
    },
    ApprovalCleanupObserve {
        owner: ApprovalCleanupOwner,
        plan: ApprovalCleanupPlan,
        response: Response<ApprovalCleanupReadback>,
    },
    ApprovalExpiryPrepare {
        scope: ResolvedWorkspaceScope,
        observed_at: TimestampMillis,
        limit: ExecutionListLimit,
        response: Response<ApprovalExpiryPlan>,
    },
    ApprovalExpiryApply {
        plan: ApprovalExpiryPlan,
        attempt: ApprovalCleanupAttemptId,
        response: Response<ApprovalCleanupApplyOutcome>,
    },
    ApprovalExpiryObserve {
        plan: ApprovalExpiryPlan,
        response: Response<ApprovalCleanupReadback>,
    },
    DiffList {
        request: DiffListRequest,
        response: Response<DiffListResult>,
    },
    DiffRead {
        request: DiffReadRequest,
        response: Response<DiffReadResult>,
    },
    DiffDoctor {
        request: DiffDoctorRequest,
        response: Response<DiffDoctorResult>,
    },
    DiffRetentionPlan {
        request: DiffRetentionPlanRequest,
        response: Response<DiffRetentionPlanResult>,
    },
    DiffPurge {
        request: DiffPurgeRequest,
        response: Response<DiffPurgeResult>,
    },
    DiffArtifactDoctor {
        request: DiffArtifactDoctorRequest,
        response: Response<DiffArtifactDoctorResult>,
    },
    DeleteOrphanDiffArtifact {
        request: DeleteOrphanDiffArtifactRequest,
        response: Response<DeleteOrphanDiffArtifactResult>,
    },
    Shutdown {
        owned_activities: Vec<OwnedActivityLease>,
        response: Option<SyncSender<ShutdownReport>>,
    },
}

/// Redacted, bounded outcome of graceful owned-Activity shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    pub(super) attempted: usize,
    pub(super) closed: usize,
    pub(super) committed_but_unconfirmed: usize,
    pub(super) failures: Vec<crate::ControlErrorView>,
}

impl ShutdownReport {
    pub(super) fn empty() -> Self {
        Self {
            attempted: 0,
            closed: 0,
            committed_but_unconfirmed: 0,
            failures: Vec::new(),
        }
    }

    pub const fn attempted(&self) -> usize {
        self.attempted
    }

    pub const fn closed(&self) -> usize {
        self.closed
    }

    pub const fn committed_but_unconfirmed(&self) -> usize {
        self.committed_but_unconfirmed
    }

    pub fn failures(&self) -> &[crate::ControlErrorView] {
        &self.failures
    }
}

/// Client-side admission/response error for the bounded worker.
#[derive(Debug)]
pub enum ControlClientError {
    QueueFull,
    WorkerClosed,
    WorkerShuttingDown,
    ResponseDropped,
    Service(ControlError),
}

impl ControlClientError {
    pub const fn code(&self) -> ControlErrorCode {
        match self {
            Self::QueueFull => ControlErrorCode::CapacityExceeded,
            Self::WorkerClosed | Self::ResponseDropped => ControlErrorCode::WorkerClosed,
            Self::WorkerShuttingDown => ControlErrorCode::WorkerShuttingDown,
            Self::Service(error) => error.code(),
        }
    }

    pub const fn service_error(&self) -> Option<&ControlError> {
        match self {
            Self::Service(error) => Some(error),
            Self::QueueFull
            | Self::WorkerClosed
            | Self::WorkerShuttingDown
            | Self::ResponseDropped => None,
        }
    }

    /// Return one bounded, redacted recovery projection for both admission
    /// failures and service responses.
    pub const fn view(&self) -> ControlErrorView {
        match self {
            Self::QueueFull => ControlErrorView::retryable_admission(),
            Self::WorkerClosed | Self::WorkerShuttingDown => {
                ControlErrorView::not_admitted(self.code())
            }
            Self::ResponseDropped => ControlErrorView::unknown(self.code()),
            Self::Service(error) => error.view(),
        }
    }
}

impl std::fmt::Display for ControlClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code().summary())
    }
}

impl std::error::Error for ControlClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Service(error) => Some(error),
            Self::QueueFull
            | Self::WorkerClosed
            | Self::WorkerShuttingDown
            | Self::ResponseDropped => None,
        }
    }
}

/// One admitted response that can be polled without blocking the caller.
#[derive(Debug)]
pub struct PendingControl<T> {
    pub(super) receiver: Receiver<Result<T, ControlError>>,
}

impl<T> PendingControl<T> {
    pub(super) fn new(receiver: Receiver<Result<T, ControlError>>) -> Self {
        Self { receiver }
    }

    #[cfg(test)]
    pub(crate) fn from_receiver(receiver: Receiver<Result<T, ControlError>>) -> Self {
        Self::new(receiver)
    }

    /// Blocking completion path for non-UI callers such as HTTP adapters.
    pub fn recv(self) -> Result<T, ControlClientError> {
        self.receiver
            .recv()
            .map_err(|_| ControlClientError::ResponseDropped)?
            .map_err(ControlClientError::Service)
    }

    /// Nonblocking completion poll.  `Ok(None)` means the worker is still
    /// processing; a disconnected response channel means the request was
    /// already admitted but its response was lost, so its durable outcome is
    /// unknown.
    pub fn try_recv(&self) -> Result<Option<Result<T, ControlError>>, ControlClientError> {
        match self.receiver.try_recv() {
            Ok(result) => Ok(Some(result)),
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(None),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Err(ControlClientError::ResponseDropped)
            }
        }
    }
}

/// Worker lifecycle/join errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlWorkerError {
    AlreadyShutdown,
    WorkerClosed,
    JoinFailed,
    TooManyOwnedActivities,
}

impl std::fmt::Display for ControlWorkerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::AlreadyShutdown => "control worker is already shut down",
            Self::WorkerClosed => "control worker is closed",
            Self::JoinFailed => "control worker failed to join",
            Self::TooManyOwnedActivities => "too many owned Activities for graceful shutdown",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for ControlWorkerError {}
