use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_domain::{
    ActivityId, ApprovalAgentBindingDigest, ApprovalRequestId, ApprovalRequestState,
    ExecutionActionClass, ExecutionAuthorizationRequest, ExecutionId, ExecutionKind,
    ExecutionListLimit, ExecutionRequest, GoalNodeAttribution, ProjectCommandEvidence,
    RegisteredApprovalRequest, RequestedExecutionPermissions, RuntimeInstanceId, TimestampMillis,
    WorkspaceId,
};
use forge_execution::execution_request_digest;
use forge_persistence::{ApprovalCleanupApplyOutcome, ApprovalCleanupAttemptId};
use thiserror::Error;
use uuid::Uuid;

use crate::approval_cleanup::{
    ApprovalCleanupOwner, ApprovalCleanupPermit, ApprovalCleanupPlan, ApprovalCleanupReadback,
};
use crate::approval_expiry::ApprovalExpiryPlan;
use crate::execution_coordinator::ExecutionOrigin;
use crate::{
    AgentExecutionAuthorityRequest, ApprovalActivityScope, ApprovalCreateRequest,
    ControlClientError, ControlErrorDetails, ExecutionStartResult, ForgeControlClient,
    ForgeExecutionCoordinatorClient, ForgeExecutionCoordinatorError, ResolvedWorkspaceScope,
};

const APPROVAL_COORDINATOR_CAPACITY: usize = 16;
const MAX_PENDING_APPROVALS: usize = 128;
const MAX_ATTACHED_WORKSPACES: usize = 32;
const APPROVAL_WINDOW_MILLIS: i64 = 10 * 60 * 1_000;
const CLEANUP_LIMIT: u16 = 256;
const CLEANUP_ROUNDS: usize = 4;
const THREAD_NAME: &str = "heterarchy-forge-approval-coordinator";

type Response<T> = SyncSender<Result<T, ForgeApprovalCoordinatorError>>;

#[must_use]
#[derive(Debug, Clone)]
pub struct SubmitExecutionForApproval {
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
    runtime_instance_id: RuntimeInstanceId,
    request: ExecutionRequest,
    approval_id: Option<ApprovalRequestId>,
    origin: ExecutionOrigin,
}

impl SubmitExecutionForApproval {
    /// Reserve a stable approval identity before submission so a durable
    /// coordinator can safely retry after restart without inventing a second
    /// approval request for the same execution.
    pub const fn with_approval_id(mut self, approval_id: ApprovalRequestId) -> Self {
        self.approval_id = Some(approval_id);
        self
    }

    pub fn with_goal_node(mut self, attribution: GoalNodeAttribution) -> Self {
        self.origin.goal = Some(attribution.into());
        self
    }

    /// Submit a command only after the control layer has re-resolved its
    /// exact catalog fingerprint. The caller cannot choose the policy action:
    /// generated packages retain a distinct durable class but use the
    /// direct-structured `Ask` policy rule.
    pub fn project_command(
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        request: ExecutionRequest,
        evidence: ProjectCommandEvidence,
        authority: AgentExecutionAuthorityRequest,
    ) -> Result<Self, ForgeApprovalCoordinatorError> {
        if !matches!(request.kind(), ExecutionKind::Structured { .. }) {
            return Err(ForgeApprovalCoordinatorError::AttributionMismatch);
        }
        Ok(Self {
            scope,
            activity_id,
            runtime_instance_id,
            request,
            approval_id: None,
            origin: ExecutionOrigin {
                goal: None,
                authority: Box::new(authority),
                project_command: evidence,
            },
        })
    }

    pub(crate) fn action(&self) -> ExecutionActionClass {
        self.origin.action()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalSubmissionStatus {
    Pending,
    Existing,
    Denied,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalSubmission {
    status: ApprovalSubmissionStatus,
    approval_id: ApprovalRequestId,
    execution_id: ExecutionId,
}

impl ApprovalSubmission {
    pub const fn status(&self) -> ApprovalSubmissionStatus {
        self.status
    }

    pub const fn approval_id(&self) -> ApprovalRequestId {
        self.approval_id
    }

    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingApprovalProjection {
    approval_id: ApprovalRequestId,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    execution_id: ExecutionId,
    action: ExecutionActionClass,
    expires_at: TimestampMillis,
    actionable: bool,
}

impl PendingApprovalProjection {
    fn from_record(record: &RegisteredApprovalRequest, actionable: bool) -> Self {
        let request = record.request();
        Self {
            approval_id: record.id(),
            workspace_id: request.workspace_id(),
            activity_id: request.activity_id(),
            execution_id: request.execution_id(),
            action: request.action(),
            expires_at: record.expires_at(),
            actionable,
        }
    }

    pub const fn approval_id(self) -> ApprovalRequestId {
        self.approval_id
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }

    pub const fn execution_id(self) -> ExecutionId {
        self.execution_id
    }

    pub const fn action(self) -> ExecutionActionClass {
        self.action
    }

    pub const fn expires_at(self) -> TimestampMillis {
        self.expires_at
    }

    pub const fn actionable(self) -> bool {
        self.actionable
    }
}

#[derive(Debug)]
enum ApprovalCoordinatorRequest {
    StartApproved {
        request: Box<crate::ApprovedAgentExecutionRequest>,
        response: Response<ExecutionStartResult>,
    },
    Submit {
        request: Box<SubmitExecutionForApproval>,
        response: Response<ApprovalSubmission>,
    },
    ListPending {
        scope: ResolvedWorkspaceScope,
        response: Response<Vec<PendingApprovalProjection>>,
    },
    Shutdown {
        response: Response<ForgeApprovalCoordinatorShutdown>,
    },
}

#[derive(Debug, Clone)]
pub struct ForgeApprovalCoordinatorClient {
    sender: SyncSender<ApprovalCoordinatorRequest>,
    accepting: Arc<AtomicBool>,
}

impl ForgeApprovalCoordinatorClient {
    /// Submit an already approved execution through this application's sole
    /// cleanup owner without creating another approval or issuing a grant.
    pub fn start_approved_agent_execution(
        &self,
        request: crate::ApprovedAgentExecutionRequest,
    ) -> Result<ExecutionStartResult, ForgeApprovalCoordinatorError> {
        self.submit(|response| ApprovalCoordinatorRequest::StartApproved {
            request: Box::new(request),
            response,
        })
    }
    pub fn submit_execution(
        &self,
        request: SubmitExecutionForApproval,
    ) -> Result<ApprovalSubmission, ForgeApprovalCoordinatorError> {
        self.submit(|response| ApprovalCoordinatorRequest::Submit {
            request: Box::new(request),
            response,
        })
    }

    pub fn list_pending(
        &self,
        scope: ResolvedWorkspaceScope,
    ) -> Result<Vec<PendingApprovalProjection>, ForgeApprovalCoordinatorError> {
        self.submit(|response| ApprovalCoordinatorRequest::ListPending { scope, response })
    }

    fn submit<T>(
        &self,
        build: impl FnOnce(Response<T>) -> ApprovalCoordinatorRequest,
    ) -> Result<T, ForgeApprovalCoordinatorError> {
        if !self.accepting.load(Ordering::Acquire) {
            return Err(ForgeApprovalCoordinatorError::Closed);
        }
        let (response_sender, response_receiver) = mpsc::sync_channel(1);
        match self.sender.try_send(build(response_sender)) {
            Ok(()) => response_receiver
                .recv()
                .map_err(|_| ForgeApprovalCoordinatorError::ResponseDropped)?,
            Err(TrySendError::Full(_)) => Err(ForgeApprovalCoordinatorError::QueueFull),
            Err(TrySendError::Disconnected(_)) => Err(ForgeApprovalCoordinatorError::Closed),
        }
    }
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgeApprovalCoordinatorShutdown {
    pending_cancelled: usize,
    executions_cancelled: usize,
}

impl ForgeApprovalCoordinatorShutdown {
    pub const fn pending_cancelled(self) -> usize {
        self.pending_cancelled
    }

    pub const fn executions_cancelled(self) -> usize {
        self.executions_cancelled
    }
}

#[derive(Debug)]
pub struct ForgeApprovalCoordinator {
    client: ForgeApprovalCoordinatorClient,
    thread: Option<JoinHandle<()>>,
}

impl ForgeApprovalCoordinator {
    pub fn start(
        control: ForgeControlClient,
        execution: ForgeExecutionCoordinatorClient,
    ) -> Result<Self, ForgeApprovalCoordinatorError> {
        let (sender, receiver) = mpsc::sync_channel(APPROVAL_COORDINATOR_CAPACITY);
        let accepting = Arc::new(AtomicBool::new(true));
        let runtime_accepting = Arc::clone(&accepting);
        let thread = thread::Builder::new()
            .name(THREAD_NAME.to_owned())
            .spawn(move || {
                ApprovalRuntime::new(control, execution, receiver, runtime_accepting).run();
            })
            .map_err(ForgeApprovalCoordinatorError::SpawnThread)?;
        Ok(Self {
            client: ForgeApprovalCoordinatorClient { sender, accepting },
            thread: Some(thread),
        })
    }

    pub fn client(&self) -> ForgeApprovalCoordinatorClient {
        self.client.clone()
    }

    pub fn shutdown(
        &mut self,
    ) -> Result<ForgeApprovalCoordinatorShutdown, ForgeApprovalCoordinatorError> {
        self.client.accepting.store(false, Ordering::Release);
        let Some(thread) = self.thread.take() else {
            return Err(ForgeApprovalCoordinatorError::AlreadyShutdown);
        };
        let (response_sender, response_receiver) = mpsc::sync_channel(0);
        if self
            .client
            .sender
            .send(ApprovalCoordinatorRequest::Shutdown {
                response: response_sender,
            })
            .is_err()
        {
            return match thread.join() {
                Ok(()) => Err(ForgeApprovalCoordinatorError::Closed),
                Err(_) => Err(ForgeApprovalCoordinatorError::ThreadPanicked),
            };
        }
        // A failed shutdown reply still leaves a thread to join. Do not
        // propagate the reply before accounting for the owned worker.
        let report = response_receiver.recv();
        let joined = thread
            .join()
            .map_err(|_| ForgeApprovalCoordinatorError::ThreadPanicked);
        joined?;
        report.map_err(|_| ForgeApprovalCoordinatorError::ResponseDropped)?
    }
}

impl Drop for ForgeApprovalCoordinator {
    fn drop(&mut self) {
        if self.thread.is_some() {
            let _ignored = self.shutdown();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingCleanupPhase {
    Apply,
    Observe,
    Settled,
}

#[derive(Debug, Clone)]
struct PendingCleanupBatch {
    plan: ApprovalCleanupPlan,
    phase: PendingCleanupPhase,
}

#[derive(Debug, Clone)]
struct PendingExpiryBatch {
    plan: ApprovalExpiryPlan,
    phase: PendingCleanupPhase,
}

struct ApprovalRuntime {
    control: ForgeControlClient,
    execution: ForgeExecutionCoordinatorClient,
    receiver: Receiver<ApprovalCoordinatorRequest>,
    accepting: Arc<AtomicBool>,
    /// Expiry of each approval this coordinator submitted and can still act on.
    pending: HashMap<ApprovalRequestId, TimestampMillis>,
    known_scopes: HashMap<WorkspaceId, ResolvedWorkspaceScope>,
    cleanup_owner: ApprovalCleanupOwner,
    cleanup_permits: HashMap<WorkspaceId, ApprovalCleanupPermit>,
    pending_cleanup: HashMap<WorkspaceId, PendingCleanupBatch>,
    pending_expiry: HashMap<WorkspaceId, PendingExpiryBatch>,
}

impl ApprovalRuntime {
    fn new(
        control: ForgeControlClient,
        execution: ForgeExecutionCoordinatorClient,
        receiver: Receiver<ApprovalCoordinatorRequest>,
        accepting: Arc<AtomicBool>,
    ) -> Self {
        Self {
            control,
            execution,
            receiver,
            accepting,
            pending: HashMap::new(),
            known_scopes: HashMap::new(),
            cleanup_owner: ApprovalCleanupOwner::new(),
            cleanup_permits: HashMap::new(),
            pending_cleanup: HashMap::new(),
            pending_expiry: HashMap::new(),
        }
    }

    fn run(mut self) {
        while let Ok(request) = self.receiver.recv() {
            match request {
                ApprovalCoordinatorRequest::Shutdown { response } => {
                    self.accepting.store(false, Ordering::Release);
                    let result = self.shutdown_runtime();
                    self.pending.clear();
                    let _ignored = response.send(result);
                    break;
                }
                request => self.handle_request(request),
            }
        }
        self.pending.clear();
        self.accepting.store(false, Ordering::Release);
    }

    fn handle_request(&mut self, request: ApprovalCoordinatorRequest) {
        match request {
            ApprovalCoordinatorRequest::StartApproved { request, response } => {
                let result = self.start_approved_agent_execution(*request);
                let _ignored = response.send(result);
            }
            ApprovalCoordinatorRequest::Submit { request, response } => {
                let result = self.submit_execution(&request);
                let _ignored = response.send(result);
            }
            ApprovalCoordinatorRequest::ListPending { scope, response } => {
                let result = self.list_pending(&scope);
                let _ignored = response.send(result);
            }
            ApprovalCoordinatorRequest::Shutdown { .. } => {}
        }
    }

    fn submit_execution(
        &mut self,
        submit: &SubmitExecutionForApproval,
    ) -> Result<ApprovalSubmission, ForgeApprovalCoordinatorError> {
        if submit.request.workspace_id() != submit.scope.workspace_id()
            || submit.request.activity_id() != submit.activity_id
        {
            return Err(ForgeApprovalCoordinatorError::AttributionMismatch);
        }
        let action = submit.action();
        self.attach_workspace(&submit.scope)?;
        let observed_at = current_timestamp_millis()?;
        self.forget_expired_pending(observed_at);
        let authorization = ExecutionAuthorizationRequest::new(
            submit.request.id(),
            submit.scope.workspace_id(),
            submit.activity_id,
            execution_request_digest(&submit.request),
            action,
            RequestedExecutionPermissions::new(submit.request.permissions()),
        );
        let agent_provenance = submit.origin.provenance(submit.request.id());
        let agent_binding = Some(ApprovalAgentBindingDigest::from_provenance(
            &agent_provenance,
        ));
        if let Some(approval_id) = submit.approval_id
            && let Some(record) = self
                .control
                .approval_get(submit.scope.clone(), approval_id)?
        {
            let (record, joined_execution) = record;
            if !pending_approval_matches_submission(&record, authorization, agent_binding) {
                return Err(ForgeApprovalCoordinatorError::PendingApprovalConflict {
                    approval_id: record.id(),
                    execution_id: authorization.execution_id(),
                });
            }
            return self.submission_from_approval_record(
                submit,
                &record,
                joined_execution.as_ref(),
                authorization,
            );
        }
        if self.pending.len() >= MAX_PENDING_APPROVALS {
            return Err(ForgeApprovalCoordinatorError::PendingCapacity);
        }
        let approval_id = submit
            .approval_id
            .unwrap_or_else(|| ApprovalRequestId::from_uuid(Uuid::now_v7()));
        let expires_at = add_millis(observed_at, APPROVAL_WINDOW_MILLIS)?;
        let record = self
            .control
            .create_pending_approval(ApprovalCreateRequest {
                scope: submit.scope.clone(),
                activity: ApprovalActivityScope {
                    activity_id: submit.activity_id,
                    runtime_instance_id: submit.runtime_instance_id,
                    observed_at,
                },
                goal: submit.origin.goal,
                approval_id,
                request: authorization,
                agent_binding,
                agent_provenance: Some(agent_provenance),
                expires_at,
            })?;
        self.submission_from_approval_record(submit, &record, None, authorization)
    }

    fn start_approved_agent_execution(
        &mut self,
        request: crate::ApprovedAgentExecutionRequest,
    ) -> Result<ExecutionStartResult, ForgeApprovalCoordinatorError> {
        let scope = request.scope.clone();
        let authority = request.agent_authority.clone();
        let start = request.into_start_request().map_err(|error| match error {
            ForgeExecutionCoordinatorError::AttributionMismatch => {
                ForgeApprovalCoordinatorError::AttributionMismatch
            }
            other => ForgeApprovalCoordinatorError::Execution(other),
        })?;
        self.control.verify_agent_execution_authority(authority)?;
        // This is a checked mutating submission, following the existing Submit
        // ownership boundary. Passive projections never enter this attachment.
        self.attach_workspace(&scope)?;
        self.execution.start_execution(start).map_err(Into::into)
    }

    fn submission_from_approval_record(
        &mut self,
        submit: &SubmitExecutionForApproval,
        record: &RegisteredApprovalRequest,
        joined_execution: Option<&forge_domain::RegisteredExecution>,
        authorization: ExecutionAuthorizationRequest,
    ) -> Result<ApprovalSubmission, ForgeApprovalCoordinatorError> {
        let status = match record.state() {
            ApprovalRequestState::Pending => {
                if self.pending.len() >= MAX_PENDING_APPROVALS
                    && !self.pending.contains_key(&record.id())
                {
                    return Err(ForgeApprovalCoordinatorError::PendingCapacity);
                }
                self.pending.insert(record.id(), record.expires_at());
                ApprovalSubmissionStatus::Pending
            }
            ApprovalRequestState::Approved | ApprovalRequestState::AutoApproved => {
                let execution = joined_execution.ok_or(
                    ForgeApprovalCoordinatorError::PendingApprovalExecutionMissing {
                        approval_id: record.id(),
                        execution_id: authorization.execution_id(),
                    },
                )?;
                if !execution_matches_submission(execution, submit, authorization) {
                    return Err(ForgeApprovalCoordinatorError::ExistingExecutionConflict {
                        execution_id: authorization.execution_id(),
                    });
                }
                ApprovalSubmissionStatus::Existing
            }
            ApprovalRequestState::Denied
            | ApprovalRequestState::Rejected
            | ApprovalRequestState::Cancelled
            | ApprovalRequestState::Expired
            | ApprovalRequestState::Superseded => ApprovalSubmissionStatus::Denied,
        };
        Ok(ApprovalSubmission {
            status,
            approval_id: record.id(),
            execution_id: authorization.execution_id(),
        })
    }

    fn forget_expired_pending(&mut self, observed_at: TimestampMillis) {
        self.pending
            .retain(|_, expires_at| expires_at.get() > observed_at.get());
    }

    fn list_pending(
        &mut self,
        scope: &ResolvedWorkspaceScope,
    ) -> Result<Vec<PendingApprovalProjection>, ForgeApprovalCoordinatorError> {
        let observed_at = current_timestamp_millis()?;
        self.drive_expiry_page(scope, observed_at)?;
        self.forget_expired_pending(observed_at);
        let records = self
            .control
            .list_pending_approvals(scope.clone(), approval_limit()?)?;
        Ok(records
            .iter()
            .map(|record| {
                PendingApprovalProjection::from_record(
                    record,
                    self.pending.contains_key(&record.id()),
                )
            })
            .collect())
    }

    fn drive_expiry_page(
        &mut self,
        scope: &ResolvedWorkspaceScope,
        observed_at: TimestampMillis,
    ) -> Result<(), ForgeApprovalCoordinatorError> {
        let workspace_id = scope.workspace_id();
        if self.pending_cleanup.contains_key(&workspace_id) {
            return Err(ForgeApprovalCoordinatorError::CleanupIncomplete);
        }
        for _ in 0..=CLEANUP_ROUNDS {
            let (plan, phase) = self.ensure_expiry_batch(scope, observed_at)?;
            if plan.persistence().is_empty() {
                self.pending_expiry.remove(&workspace_id);
                return Ok(());
            }
            if phase == PendingCleanupPhase::Settled {
                // A list operation advances at most one settled page. The
                // next listing prepares the next bounded expiry page.
                return Ok(());
            }
            if phase == PendingCleanupPhase::Apply {
                let attempt = ApprovalCleanupAttemptId::from_uuid(Uuid::now_v7());
                let applied = self
                    .control
                    .apply_approval_expiry_plan(plan.clone(), attempt);
                if let Ok(ApprovalCleanupApplyOutcome::RejectedBeforeWrite(rejection)) = &applied {
                    if rejection.matches(plan.persistence(), attempt) {
                        self.pending_expiry.remove(&workspace_id);
                        continue;
                    }
                    if let Some(batch) = self.pending_expiry.get_mut(&workspace_id) {
                        batch.phase = PendingCleanupPhase::Observe;
                    }
                    return Err(ForgeApprovalCoordinatorError::CleanupIncomplete);
                }
                let apply_requires_observe = self
                    .pending_expiry
                    .get_mut(&workspace_id)
                    .is_some_and(|batch| {
                        cleanup_apply_phase_transition(&mut batch.phase, &applied)
                    });
                if !apply_requires_observe && let Err(error) = applied {
                    return Err(error.into());
                }
            }
            let readback = self.control.observe_approval_expiry_plan(plan.clone());
            let disposition = {
                let Some(batch) = self.pending_expiry.get_mut(&workspace_id) else {
                    return Err(ForgeApprovalCoordinatorError::InternalInvariant);
                };
                cleanup_observe_phase_transition(&mut batch.phase, readback)?
            };
            match disposition {
                CleanupReadbackDisposition::Settled => {
                    if !plan.persistence().has_more() {
                        self.pending_expiry.remove(&workspace_id);
                    }
                    return Ok(());
                }
                CleanupReadbackDisposition::Absent => {}
            }
        }
        Err(ForgeApprovalCoordinatorError::CleanupIncomplete)
    }

    fn ensure_expiry_batch(
        &mut self,
        scope: &ResolvedWorkspaceScope,
        observed_at: TimestampMillis,
    ) -> Result<(ApprovalExpiryPlan, PendingCleanupPhase), ForgeApprovalCoordinatorError> {
        let workspace_id = scope.workspace_id();
        if let Some(batch) = self.pending_expiry.get(&workspace_id)
            && batch.plan.scope() != scope
            && batch.phase != PendingCleanupPhase::Settled
        {
            return Err(ForgeApprovalCoordinatorError::Control(
                ControlClientError::Service(crate::ControlError::new(
                    crate::ControlErrorCode::WorkspaceRevisionConflict,
                )),
            ));
        }
        if self.pending_expiry.get(&workspace_id).is_some_and(|batch| {
            batch.plan.scope() != scope && batch.phase == PendingCleanupPhase::Settled
        }) {
            self.pending_expiry.remove(&workspace_id);
        }
        if let Some(batch) = self.pending_expiry.get(&workspace_id)
            && batch.phase != PendingCleanupPhase::Settled
        {
            return Ok((batch.plan.clone(), batch.phase));
        }
        if !self.pending_expiry.contains_key(&workspace_id)
            && self
                .pending_cleanup
                .len()
                .saturating_add(self.pending_expiry.len())
                >= MAX_ATTACHED_WORKSPACES
        {
            return Err(ForgeApprovalCoordinatorError::WorkspaceCapacity);
        }
        let plan = self.control.prepare_approval_expiry_plan(
            scope.clone(),
            observed_at,
            approval_limit()?,
        )?;
        self.pending_expiry.insert(
            workspace_id,
            PendingExpiryBatch {
                plan: plan.clone(),
                phase: PendingCleanupPhase::Apply,
            },
        );
        Ok((plan, PendingCleanupPhase::Apply))
    }

    fn settle_expiry_for_workspace(
        &mut self,
        workspace_id: WorkspaceId,
    ) -> Result<(), ForgeApprovalCoordinatorError> {
        let Some(batch) = self.pending_expiry.get(&workspace_id).cloned() else {
            return Ok(());
        };
        let readback = self
            .control
            .observe_approval_expiry_plan(batch.plan.clone());
        let disposition = {
            let Some(current) = self.pending_expiry.get_mut(&workspace_id) else {
                return Err(ForgeApprovalCoordinatorError::InternalInvariant);
            };
            cleanup_observe_phase_transition(&mut current.phase, readback)?
        };
        match disposition {
            CleanupReadbackDisposition::Settled | CleanupReadbackDisposition::Absent => {
                self.pending_expiry.remove(&workspace_id);
                Ok(())
            }
        }
    }

    fn settle_all_expiry(&mut self) -> Result<(), ForgeApprovalCoordinatorError> {
        let workspaces: Vec<_> = self.pending_expiry.keys().copied().collect();
        let mut first_error = None;
        for workspace_id in workspaces {
            if let Err(error) = self.settle_expiry_for_workspace(workspace_id)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn shutdown_approval_phases(&mut self) -> Result<usize, ForgeApprovalCoordinatorError> {
        let observed_at = current_timestamp_millis()?;
        let scopes: Vec<_> = self.known_scopes.values().cloned().collect();
        let mut pending_cancelled = 0_usize;
        let mut first_error = self.settle_all_expiry().err();
        for scope in scopes {
            match self.cleanup_workspace(scope.workspace_id(), observed_at) {
                Ok(cancelled) => pending_cancelled = pending_cancelled.saturating_add(cancelled),
                Err(error) if first_error.is_none() => first_error = Some(error),
                Err(_) => {}
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(pending_cancelled),
        }
    }

    fn shutdown_runtime(
        &mut self,
    ) -> Result<ForgeApprovalCoordinatorShutdown, ForgeApprovalCoordinatorError> {
        let cleanup = self.shutdown_approval_phases();
        // Native stop is an independent phase. In particular, an approval
        // read/decision/revocation failure must not prevent execution stop.
        let execution = self.execution.stop_all();
        combine_shutdown_phases(cleanup, execution)
    }

    fn attach_workspace(
        &mut self,
        scope: &ResolvedWorkspaceScope,
    ) -> Result<(), ForgeApprovalCoordinatorError> {
        self.release_settled_expiry(scope.workspace_id());
        if self.pending_cleanup.contains_key(&scope.workspace_id())
            || self.pending_expiry.contains_key(&scope.workspace_id())
        {
            return Err(ForgeApprovalCoordinatorError::Control(
                ControlClientError::Service(crate::ControlError::new(
                    crate::ControlErrorCode::WorkspaceRevisionConflict,
                )),
            ));
        }
        if let Some(known) = self.known_scopes.get(&scope.workspace_id())
            && known == scope
            && self.cleanup_permits.contains_key(&scope.workspace_id())
        {
            return Ok(());
        }
        if self.known_scopes.len() >= MAX_ATTACHED_WORKSPACES
            && !self.known_scopes.contains_key(&scope.workspace_id())
        {
            return Err(ForgeApprovalCoordinatorError::WorkspaceCapacity);
        }
        let permit = self
            .control
            .mint_approval_cleanup_permit(self.cleanup_owner, scope.clone())?;
        self.known_scopes
            .insert(scope.workspace_id(), scope.clone());
        self.cleanup_permits.insert(scope.workspace_id(), permit);
        Ok(())
    }

    fn cleanup_workspace(
        &mut self,
        workspace_id: WorkspaceId,
        observed_at: TimestampMillis,
    ) -> Result<usize, ForgeApprovalCoordinatorError> {
        self.release_settled_expiry(workspace_id);
        let permit = self
            .cleanup_permits
            .get(&workspace_id)
            .cloned()
            .ok_or(ForgeApprovalCoordinatorError::CleanupIncomplete)?;
        if self.pending_expiry.contains_key(&workspace_id) {
            return Err(ForgeApprovalCoordinatorError::CleanupIncomplete);
        }
        let mut approvals_settled = 0_usize;
        for _ in 0..=CLEANUP_ROUNDS {
            let (plan, phase) = self.ensure_cleanup_batch(&permit, workspace_id, observed_at)?;

            if plan.persistence().is_empty() {
                self.pending_cleanup.remove(&workspace_id);
                return Ok(approvals_settled);
            }

            if phase == PendingCleanupPhase::Apply {
                let attempt = ApprovalCleanupAttemptId::from_uuid(Uuid::now_v7());
                let applied = self.control.apply_approval_cleanup_plan(
                    self.cleanup_owner,
                    plan.clone(),
                    attempt,
                );
                let proof_mismatch = matches!(
                    &applied,
                    Ok(ApprovalCleanupApplyOutcome::RejectedBeforeWrite(rejection))
                        if !rejection.matches(plan.persistence(), attempt)
                );
                let apply_requires_observe = self
                    .pending_cleanup
                    .get_mut(&workspace_id)
                    .is_some_and(|batch| {
                        cleanup_apply_phase_transition(&mut batch.phase, &applied)
                    });
                if proof_mismatch {
                    return Err(ForgeApprovalCoordinatorError::CleanupIncomplete);
                }
                if !apply_requires_observe && let Err(error) = applied {
                    return Err(error.into());
                }
            }

            let readback = self
                .control
                .observe_approval_cleanup_plan(self.cleanup_owner, plan.clone());
            let disposition = {
                let Some(batch) = self.pending_cleanup.get_mut(&workspace_id) else {
                    return Err(ForgeApprovalCoordinatorError::InternalInvariant);
                };
                cleanup_observe_phase_transition(&mut batch.phase, readback)?
            };
            match disposition {
                CleanupReadbackDisposition::Settled => {
                    approvals_settled =
                        approvals_settled.saturating_add(plan.persistence().report().approvals());
                    if !plan.persistence().has_more() {
                        self.pending_cleanup.remove(&workspace_id);
                        return Ok(approvals_settled);
                    }
                }
                CleanupReadbackDisposition::Absent => {}
            }
        }
        Err(ForgeApprovalCoordinatorError::CleanupIncomplete)
    }

    fn release_settled_expiry(&mut self, workspace_id: WorkspaceId) {
        if self
            .pending_expiry
            .get(&workspace_id)
            .is_some_and(|batch| batch.phase == PendingCleanupPhase::Settled)
        {
            self.pending_expiry.remove(&workspace_id);
        }
    }

    fn ensure_cleanup_batch(
        &mut self,
        permit: &ApprovalCleanupPermit,
        workspace_id: WorkspaceId,
        observed_at: TimestampMillis,
    ) -> Result<(ApprovalCleanupPlan, PendingCleanupPhase), ForgeApprovalCoordinatorError> {
        if let Some(batch) = self.pending_cleanup.get(&workspace_id)
            && batch.phase != PendingCleanupPhase::Settled
        {
            return Ok((batch.plan.clone(), batch.phase));
        }
        if !self.pending_cleanup.contains_key(&workspace_id)
            && self
                .pending_cleanup
                .len()
                .saturating_add(self.pending_expiry.len())
                >= MAX_ATTACHED_WORKSPACES
        {
            return Err(ForgeApprovalCoordinatorError::WorkspaceCapacity);
        }
        let plan = self.control.prepare_approval_cleanup_plan(
            permit.clone(),
            self.cleanup_owner,
            observed_at,
            approval_limit()?,
        )?;
        self.pending_cleanup.insert(
            workspace_id,
            PendingCleanupBatch {
                plan: plan.clone(),
                phase: PendingCleanupPhase::Apply,
            },
        );
        Ok((plan, PendingCleanupPhase::Apply))
    }
}

fn execution_matches_submission(
    execution: &forge_domain::RegisteredExecution,
    submit: &SubmitExecutionForApproval,
    authorization: ExecutionAuthorizationRequest,
) -> bool {
    let provenance_matches =
        execution.provenance() == Some(&submit.origin.provenance(execution.id()));
    execution.id() == authorization.execution_id()
        && execution.workspace_id() == submit.scope.workspace_id()
        && execution.activity_id() == submit.activity_id
        && execution.mode() == submit.request.kind().mode()
        && execution.cwd() == submit.request.cwd()
        && execution.limits().timeout() == submit.request.timeout()
        && execution.limits().output() == submit.request.output_limit()
        && execution.permissions() == submit.request.permissions()
        && execution.request_digest() == authorization.request_digest()
        && provenance_matches
}

fn pending_approval_matches_submission(
    record: &RegisteredApprovalRequest,
    authorization: ExecutionAuthorizationRequest,
    agent_binding: Option<ApprovalAgentBindingDigest>,
) -> bool {
    record.request() == authorization && record.agent_binding() == agent_binding
}

fn cleanup_control_error_requires_readback(error: &ControlClientError) -> bool {
    matches!(error, ControlClientError::ResponseDropped)
        || matches!(error, ControlClientError::Service(error) if error.is_committed())
}

fn cleanup_apply_requires_observe<T>(result: &Result<T, ControlClientError>) -> bool {
    match result {
        Ok(_) => true,
        Err(error) => cleanup_control_error_requires_readback(error),
    }
}

fn cleanup_apply_phase_transition<T>(
    phase: &mut PendingCleanupPhase,
    result: &Result<T, ControlClientError>,
) -> bool {
    // Every Apply attempt crosses the retry boundary. A successful or
    // unknown attempt may observe immediately; known QueueFull/CAS failures
    // return now but the next call must still read back before reapplying.
    *phase = PendingCleanupPhase::Observe;
    cleanup_apply_requires_observe(result)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanupReadbackDisposition {
    Settled,
    Absent,
}

fn cleanup_observe_phase_transition(
    phase: &mut PendingCleanupPhase,
    result: Result<ApprovalCleanupReadback, ControlClientError>,
) -> Result<CleanupReadbackDisposition, ForgeApprovalCoordinatorError> {
    match result {
        Ok(ApprovalCleanupReadback::SettledTargetState) => {
            *phase = PendingCleanupPhase::Settled;
            Ok(CleanupReadbackDisposition::Settled)
        }
        Ok(ApprovalCleanupReadback::Absent) => {
            // Only an exact before-image readback permits reapplying the same
            // immutable plan.
            *phase = PendingCleanupPhase::Apply;
            Ok(CleanupReadbackDisposition::Absent)
        }
        Ok(ApprovalCleanupReadback::Mismatch) => {
            Err(ForgeApprovalCoordinatorError::CleanupIncomplete)
        }
        Err(error) => {
            // Preserve Observe across QueueFull, response loss, and
            // committed-but-unconfirmed errors.
            Err(error.into())
        }
    }
}

fn combine_shutdown_phases(
    cleanup: Result<usize, ForgeApprovalCoordinatorError>,
    execution: Result<usize, ForgeExecutionCoordinatorError>,
) -> Result<ForgeApprovalCoordinatorShutdown, ForgeApprovalCoordinatorError> {
    match (cleanup, execution) {
        (Ok(pending_cancelled), Ok(executions_cancelled)) => Ok(ForgeApprovalCoordinatorShutdown {
            pending_cancelled,
            executions_cancelled,
        }),
        (Err(cleanup), Ok(_)) => Err(cleanup),
        (Ok(_), Err(execution)) => Err(ForgeApprovalCoordinatorError::Execution(execution)),
        (Err(cleanup), Err(execution)) => {
            Err(ForgeApprovalCoordinatorError::ApprovalCleanupAndExecution {
                cleanup: Box::new(cleanup),
                execution: Box::new(execution),
            })
        }
    }
}

fn approval_limit() -> Result<ExecutionListLimit, ForgeApprovalCoordinatorError> {
    ExecutionListLimit::new(CLEANUP_LIMIT)
        .map_err(|_| ForgeApprovalCoordinatorError::InternalInvariant)
}

fn current_timestamp_millis() -> Result<TimestampMillis, ForgeApprovalCoordinatorError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ForgeApprovalCoordinatorError::Clock)?;
    let millis =
        i64::try_from(elapsed.as_millis()).map_err(|_| ForgeApprovalCoordinatorError::Clock)?;
    TimestampMillis::new(millis).map_err(|_| ForgeApprovalCoordinatorError::Clock)
}

fn add_millis(
    timestamp: TimestampMillis,
    duration: i64,
) -> Result<TimestampMillis, ForgeApprovalCoordinatorError> {
    timestamp
        .get()
        .checked_add(duration)
        .and_then(|value| TimestampMillis::new(value).ok())
        .ok_or(ForgeApprovalCoordinatorError::Clock)
}

#[derive(Debug, Error)]
pub enum ForgeApprovalCoordinatorError {
    #[error("approval coordinator queue is full")]
    QueueFull,
    #[error("approval coordinator is closed")]
    Closed,
    #[error("approval coordinator reply was dropped after admission")]
    ResponseDropped,
    #[error("approval coordinator is already shut down")]
    AlreadyShutdown,
    #[error("failed to spawn approval coordinator thread")]
    SpawnThread(#[source] std::io::Error),
    #[error("approval coordinator thread panicked")]
    ThreadPanicked,
    #[error("approval pending capacity is full")]
    PendingCapacity,
    #[error("approval {approval_id} has no durable execution {execution_id}")]
    PendingApprovalExecutionMissing {
        approval_id: ApprovalRequestId,
        execution_id: ExecutionId,
    },
    #[error("approval workspace capacity is full")]
    WorkspaceCapacity,
    #[error("approval cleanup did not converge within its bound")]
    CleanupIncomplete,
    #[error("approval cleanup and execution stop both failed")]
    ApprovalCleanupAndExecution {
        cleanup: Box<ForgeApprovalCoordinatorError>,
        execution: Box<ForgeExecutionCoordinatorError>,
    },
    #[error("approval request attribution is invalid")]
    AttributionMismatch,
    #[error("approval {approval_id} conflicts with execution {execution_id}")]
    PendingApprovalConflict {
        approval_id: ApprovalRequestId,
        execution_id: ExecutionId,
    },
    #[error("execution {execution_id} conflicts with approval attribution")]
    ExistingExecutionConflict { execution_id: ExecutionId },
    #[error("approval coordinator clock is unavailable")]
    Clock,
    #[error("approval coordinator invariant failed")]
    InternalInvariant,
    #[error(transparent)]
    Control(#[from] ControlClientError),
    #[error(transparent)]
    Execution(#[from] ForgeExecutionCoordinatorError),
}

impl ForgeApprovalCoordinatorError {
    /// Shared redacted projection; no effect is retried here.
    pub fn view(&self) -> crate::ControlErrorView {
        use crate::{ControlErrorCode as Code, ControlErrorView as View};
        match self {
            Self::Control(error) => error.view().after_admission(),
            Self::Execution(error) => error.view().after_admission(),
            Self::QueueFull => View::retryable_admission(),
            Self::PendingCapacity | Self::WorkspaceCapacity => {
                // Capacity is checked before creating the requested approval;
                // do not retry automatically.
                View::not_admitted(Code::CapacityExceeded)
            }
            Self::Closed => View::not_admitted(Code::WorkerClosed),
            Self::ResponseDropped
            | Self::AlreadyShutdown
            | Self::ThreadPanicked
            | Self::SpawnThread(_) => View::unknown(Code::WorkerClosed),
            Self::CleanupIncomplete | Self::ApprovalCleanupAndExecution { .. } => {
                View::unknown(Code::ApprovalConflict)
            }
            Self::PendingApprovalExecutionMissing {
                approval_id,
                execution_id,
            } => View::unknown(Code::ApprovalConflict).with_details(
                ControlErrorDetails::ApprovalTarget {
                    approval_id: *approval_id,
                    execution_id: *execution_id,
                },
            ),
            Self::PendingApprovalConflict {
                approval_id,
                execution_id,
            } => View::unknown(Code::ExecutionProvenanceConflict).with_details(
                ControlErrorDetails::ApprovalTarget {
                    approval_id: *approval_id,
                    execution_id: *execution_id,
                },
            ),
            Self::ExistingExecutionConflict { execution_id } => View::unknown(
                Code::ExecutionConflict,
            )
            .with_details(ControlErrorDetails::ExecutionTarget {
                execution_id: *execution_id,
            }),
            Self::AttributionMismatch => View::unknown(Code::ExecutionProvenanceConflict),
            Self::Clock | Self::InternalInvariant => View::unknown(Code::Internal),
        }
    }
}

#[cfg(test)]
mod tests;
