use super::{
    ActivityId, AgentExecutionAuthorityRequest, ApprovalActivityScope, ApprovalGrantConsumeRequest,
    Arc, AsyncExecutionWaitRequest, AtomicBool, AutoApprovalConsumeRequest, BeginExecution,
    CompleteExecution, ControlClientError, CoordinatorAuthorization, CoordinatorRequest, Duration,
    EXECUTION_WAIT_PENDING, ExecutionCoordinatorStartRequest, ExecutionFailureCode, ExecutionId,
    ExecutionJournalAuthority, ExecutionLaunchKind, ExecutionOutputCursor, ExecutionOutputEvent,
    ExecutionOutputEventKey, ExecutionOutputRead, ExecutionRevision, ExecutionStartDisposition,
    ExecutionStartIdentity, ExecutionStartOrigin, ExecutionStartResult, ExecutionState,
    ExecutionSupervisor, ExecutionSupervisorError, ExecutionSupervisorEvent,
    ExecutionWaitCancellation, ExecutionWaitObservation, ExecutionWaitRequest, ExecutionWaiterId,
    FailExecution, FileActivityScope, ForgeControlClient, ForgeExecutionCoordinatorError,
    ForgeExecutionCoordinatorShutdown, HashMap, Instant, JournalFailure, JournalFailureStage,
    JournalProgress, JournalReadback, JournalTerminalCommand, MAX_EXECUTION_WAITERS,
    MAX_TERMINAL_BACKLOG, MarkExecutionRunning, Ordering, POLL_INTERVAL, PendingExecutionWait,
    ProjectCommandEvidence, ProjectCommandId, ProjectCommandListRequest, Receiver,
    RecvTimeoutError, RegisteredExecution, RustCiRuntimeMode, STOP_DEADLINE,
    SupervisorStartIdentity, SupervisorStartOutcome, SupervisorStartReceipt, SystemTime,
    TerminalEventKey, TimestampMillis, TryRecvError, UNIX_EPOCH, VecDeque, WorkspaceId,
    begin_execution_for_start, derive_launch_kind_parts, is_exact_research_package_request,
    pre_spawn_rejection, start_diagnostic, thread, validate_start_request,
};

#[derive(Debug, Clone)]
pub(super) struct ActiveExecution {
    pub(super) workspace_id: WorkspaceId,
    pub(super) activity_id: ActivityId,
    /// The exact durable running record returned by the admission transition.
    /// Output journaling does not change this record; reconciliation uses it
    /// to distinguish an absent effect from an effect whose identity changed.
    pub(super) running: RegisteredExecution,
    pub(super) identity: ExecutionStartIdentity,
    /// The exact native Start identity retained for terminal-event ownership
    /// validation after the Start receipt itself has been acknowledged.
    pub(super) native_identity: Option<SupervisorStartIdentity>,
    pub(super) journal: ExecutionJournalAuthority,
    pub(super) terminal_journaled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingStartAckPhase {
    Ready,
    Observe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingStartOutcome {
    Unknown,
    Accepted {
        ack: PendingStartAckPhase,
    },
    Rejected {
        failure_code: ExecutionFailureCode,
        journal_confirmed: bool,
        ack: PendingStartAckPhase,
    },
}

/// Bounded ownership retained between native Start submission and receipt
/// acknowledgement.  The owner remains exact even when the native reply is
/// lost, so the coordinator cannot consume another grant or launch a second
/// child while admission is unresolved.
#[derive(Debug, Clone)]
pub(super) struct PendingStart {
    pub(super) native_identity: SupervisorStartIdentity,
    pub(super) owner: ActiveExecution,
    pub(super) outcome: PendingStartOutcome,
}

impl PendingStart {
    pub(super) fn new(native_identity: SupervisorStartIdentity, owner: ActiveExecution) -> Self {
        Self {
            native_identity,
            owner,
            outcome: PendingStartOutcome::Unknown,
        }
    }

    pub(super) fn id(&self) -> ExecutionId {
        self.owner.running.id()
    }

    pub(super) fn workspace_id(&self) -> WorkspaceId {
        self.owner.workspace_id
    }

    pub(super) fn activity_id(&self) -> ActivityId {
        self.owner.activity_id
    }
}

#[derive(Debug)]
pub(super) struct AdmittedExecution {
    pub(super) layout: forge_workspace::ExistingWorkspaceStateLayout,
    pub(super) begin_revision: ExecutionRevision,
    pub(super) status: forge_persistence::BeginExecutionStatus,
    pub(super) state: ExecutionState,
    pub(super) journal: ExecutionJournalAuthority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JournalWorkState {
    Write,
    Readback,
    Confirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TerminalAckPhase {
    Ready,
    Observe,
    Settled,
}

pub(super) enum TerminalStep {
    Done,
    Back,
    FrontAndStop,
}

pub(super) struct PendingOutputGroup {
    pub(super) execution_id: ExecutionId,
    pub(super) events: Vec<ExecutionOutputEvent>,
    pub(super) before: RegisteredExecution,
    pub(super) journal: ExecutionJournalAuthority,
    pub(super) state: JournalWorkState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutputAckState {
    Pending,
    Readback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AckReadback {
    Pending,
    Confirmed,
    Mismatch,
}

/// One exact supervisor output prefix retained until every durable group and
/// the supervisor acknowledgement have been confirmed.
pub(super) struct PendingOutput {
    pub(super) events: Vec<ExecutionOutputEvent>,
    pub(super) ack_key: ExecutionOutputEventKey,
    pub(super) groups: Vec<PendingOutputGroup>,
    pub(super) ack_state: OutputAckState,
}

pub(super) struct ResolvedTerminalJournal {
    pub(super) journal: ExecutionJournalAuthority,
    pub(super) before: RegisteredExecution,
    pub(super) command: JournalTerminalCommand,
    pub(super) closure: Option<forge_domain::ExecutionNativeClosureFact>,
}

pub(super) enum PendingTerminalKind {
    SupervisorEvent {
        key: TerminalEventKey,
        native_identity: Box<SupervisorStartIdentity>,
        event: Box<ExecutionSupervisorEvent>,
        ack: TerminalAckPhase,
        resolved: Option<Box<ResolvedTerminalJournal>>,
    },
    LaunchFailure {
        resolved: Box<ResolvedTerminalJournal>,
    },
}

pub(super) struct PendingTerminal {
    pub(super) execution_id: ExecutionId,
    pub(super) state: JournalWorkState,
    pub(super) durable_recorded: bool,
    pub(super) kind: PendingTerminalKind,
}

impl PendingTerminal {
    pub(super) fn new(event: ExecutionSupervisorEvent) -> Self {
        Self {
            execution_id: event.execution_id(),
            state: JournalWorkState::Write,
            durable_recorded: false,
            kind: PendingTerminalKind::SupervisorEvent {
                key: event.key(),
                native_identity: Box::new(event.identity()),
                event: Box::new(event),
                ack: TerminalAckPhase::Ready,
                resolved: None,
            },
        }
    }

    pub(super) fn launch_failure(
        execution_id: ExecutionId,
        journal: ExecutionJournalAuthority,
        before: RegisteredExecution,
        command: FailExecution,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
    ) -> Self {
        Self {
            execution_id,
            state: JournalWorkState::Write,
            durable_recorded: false,
            kind: PendingTerminalKind::LaunchFailure {
                resolved: Box::new(ResolvedTerminalJournal {
                    journal,
                    before,
                    command: JournalTerminalCommand::Fail { command },
                    closure,
                }),
            },
        }
    }

    pub(super) const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    pub(super) fn resolved(&self) -> Option<&ResolvedTerminalJournal> {
        match &self.kind {
            PendingTerminalKind::SupervisorEvent { resolved, .. } => resolved.as_deref(),
            PendingTerminalKind::LaunchFailure { resolved } => Some(resolved),
        }
    }

    pub(super) fn matches_event(&self, candidate: &ExecutionSupervisorEvent) -> bool {
        matches!(
            &self.kind,
            PendingTerminalKind::SupervisorEvent {
                key,
                native_identity,
                event,
                ..
            } if *key == candidate.key()
                && native_identity.as_ref() == &candidate.identity()
                && event.as_ref() == candidate
        )
    }

    pub(super) fn has_event_key(&self, candidate: &TerminalEventKey) -> bool {
        matches!(
            &self.kind,
            PendingTerminalKind::SupervisorEvent { key, .. } if key == candidate
        )
    }

    pub(super) const fn is_supervisor_event(&self) -> bool {
        matches!(self.kind, PendingTerminalKind::SupervisorEvent { .. })
    }

    pub(super) fn belongs_to_workspace(&self, workspace_id: WorkspaceId) -> bool {
        self.resolved()
            .is_some_and(|resolved| resolved.before.workspace_id() == workspace_id)
    }

    pub(super) fn belongs_to_activity(
        &self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
    ) -> bool {
        self.resolved().is_some_and(|resolved| {
            resolved.before.workspace_id() == workspace_id
                && resolved.before.activity_id() == activity_id
        })
    }
}

pub(super) enum CoordinatorReceive {
    Request(CoordinatorRequest),
    Timeout,
    Closed,
}

pub(super) struct CoordinatorRuntime {
    pub(super) control: ForgeControlClient,
    pub(super) supervisor: ExecutionSupervisor,
    pub(super) receiver: Receiver<CoordinatorRequest>,
    pub(super) cancellation_receiver: Receiver<ExecutionWaitCancellation>,
    pub(super) accepting: Arc<AtomicBool>,
    pub(super) verification_cancellation: Arc<AtomicBool>,
    pub(super) rust_ci_mode: RustCiRuntimeMode,
    pub(super) active: HashMap<ExecutionId, ActiveExecution>,
    pub(super) terminal_backlog: VecDeque<PendingTerminal>,
    pub(super) pending_output: Option<PendingOutput>,
    pub(super) terminal_records: usize,
    pub(super) journal_failed: bool,
    pub(super) first_journal_failure: Option<JournalFailure>,
    pub(super) waiters: VecDeque<PendingExecutionWait>,
    pub(super) launch_failure: Option<PendingTerminal>,
    pub(super) pending_start: Option<PendingStart>,
}

impl CoordinatorRuntime {
    pub(super) fn new(
        control: ForgeControlClient,
        supervisor: ExecutionSupervisor,
        receiver: Receiver<CoordinatorRequest>,
        cancellation_receiver: Receiver<ExecutionWaitCancellation>,
        accepting: Arc<AtomicBool>,
        verification_cancellation: Arc<AtomicBool>,
        rust_ci_mode: RustCiRuntimeMode,
    ) -> Self {
        Self {
            control,
            supervisor,
            receiver,
            cancellation_receiver,
            accepting,
            verification_cancellation,
            rust_ci_mode,
            active: HashMap::new(),
            terminal_backlog: VecDeque::new(),
            pending_output: None,
            terminal_records: 0,
            journal_failed: false,
            first_journal_failure: None,
            waiters: VecDeque::new(),
            launch_failure: None,
            pending_start: None,
        }
    }

    pub(super) fn run(
        mut self,
    ) -> Result<ForgeExecutionCoordinatorShutdown, ForgeExecutionCoordinatorError> {
        loop {
            self.drain_wait_cancellations();
            let progress = self.poll_and_journal();
            self.drain_wait_cancellations();
            self.service_waiters(&progress);
            self.drain_wait_cancellations();
            match self.receive_request() {
                CoordinatorReceive::Request(CoordinatorRequest::Shutdown)
                | CoordinatorReceive::Closed => {
                    return self.teardown();
                }
                CoordinatorReceive::Request(request) => {
                    self.drain_wait_cancellations();
                    self.handle_request(request);
                    self.drain_wait_cancellations();
                }
                CoordinatorReceive::Timeout => {
                    self.drain_wait_cancellations();
                }
            }
        }
    }

    pub(super) fn teardown(
        &mut self,
    ) -> Result<ForgeExecutionCoordinatorShutdown, ForgeExecutionCoordinatorError> {
        self.accepting.store(false, Ordering::Release);
        self.verification_cancellation
            .store(true, Ordering::Release);
        let stop_result = self.stop_all_and_journal();
        let supervisor_result = self.supervisor.shutdown();
        self.drain_wait_cancellations();
        self.resolve_waiters_as_closed();
        self.resolve_queued_waiters_as_closed();
        match (stop_result, supervisor_result) {
            (Ok(cancelled), Ok(supervisor_report)) => {
                if !supervisor_report.events().is_empty()
                    || !supervisor_report.output_events().is_empty()
                {
                    Err(ForgeExecutionCoordinatorError::JournalFailed)
                } else {
                    Ok(ForgeExecutionCoordinatorShutdown {
                        cancelled,
                        terminal_records: self.terminal_records,
                    })
                }
            }
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error.into()),
        }
    }

    pub(super) fn receive_request(&self) -> CoordinatorReceive {
        if self.active.is_empty()
            && self.waiters.is_empty()
            && self.terminal_backlog.is_empty()
            && self.pending_output.is_none()
            && self.launch_failure.is_none()
            && self.pending_start.is_none()
        {
            return match self.receiver.recv() {
                Ok(request) => CoordinatorReceive::Request(request),
                Err(_) => CoordinatorReceive::Closed,
            };
        }
        match self.receiver.recv_timeout(self.next_receive_timeout()) {
            Ok(request) => CoordinatorReceive::Request(request),
            Err(RecvTimeoutError::Timeout) => CoordinatorReceive::Timeout,
            Err(RecvTimeoutError::Disconnected) => CoordinatorReceive::Closed,
        }
    }

    pub(super) fn handle_request(&mut self, request: CoordinatorRequest) {
        match request {
            CoordinatorRequest::Start { request, response } => {
                let result = self.start_execution(*request);
                let _ignored = response.send(result);
            }
            CoordinatorRequest::Cancel { id, response } => {
                let result = self.cancel_execution(id);
                let _ignored = response.send(result);
            }
            CoordinatorRequest::CancelAgent {
                authority,
                id,
                response,
            } => {
                let result = self.cancel_agent_execution(*authority, id);
                let _ignored = response.send(result);
            }
            CoordinatorRequest::StopWorkspace {
                workspace_id,
                response,
            } => {
                let result = self.stop_workspace_and_journal(workspace_id);
                let _ignored = response.send(result);
            }
            CoordinatorRequest::StopActivity {
                workspace_id,
                activity_id,
                response,
            } => {
                let result = self.stop_activity_and_journal(workspace_id, activity_id);
                let _ignored = response.send(result);
            }
            CoordinatorRequest::StopAll { response } => {
                let result = self.stop_all_and_journal();
                let _ignored = response.send(result);
            }
            CoordinatorRequest::WaitExecutionOutputAuthorizedAsync { request } => {
                self.handle_async_execution_wait(*request);
            }
            CoordinatorRequest::WaitCancellationWake | CoordinatorRequest::Shutdown => {}
        }
    }

    pub(super) fn drain_wait_cancellations(&mut self) {
        while let Ok(waiter_id) = self.cancellation_receiver.try_recv() {
            self.remove_waiter(waiter_id);
        }
    }

    pub(super) fn remove_waiter(&mut self, waiter_id: ExecutionWaiterId) {
        if self.waiters.is_empty() {
            return;
        }
        let mut retained = VecDeque::with_capacity(self.waiters.len());
        while let Some(waiter) = self.waiters.pop_front() {
            if waiter.waiter_id == waiter_id
                || waiter.state.load(Ordering::Acquire) != EXECUTION_WAIT_PENDING
            {
                continue;
            }
            retained.push_back(waiter);
        }
        self.waiters = retained;
    }

    pub(super) fn resolve_queued_waiters_as_closed(&mut self) {
        loop {
            let request = match self.receiver.try_recv() {
                Ok(request) => request,
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            };
            match request {
                CoordinatorRequest::WaitExecutionOutputAuthorizedAsync { request } => {
                    request
                        .completion
                        .complete(Err(ForgeExecutionCoordinatorError::Closed));
                }
                CoordinatorRequest::Start { .. }
                | CoordinatorRequest::Cancel { .. }
                | CoordinatorRequest::CancelAgent { .. }
                | CoordinatorRequest::StopWorkspace { .. }
                | CoordinatorRequest::StopActivity { .. }
                | CoordinatorRequest::StopAll { .. }
                | CoordinatorRequest::WaitCancellationWake
                | CoordinatorRequest::Shutdown => {}
            }
        }
    }

    pub(super) fn handle_execution_wait(&mut self, request: ExecutionWaitRequest) {
        let ExecutionWaitRequest {
            waiter_id,
            state,
            authority,
            id,
            cursor,
            max_bytes,
            max_events,
            deadline,
            completion,
        } = request;
        if state.load(Ordering::Acquire) != EXECUTION_WAIT_PENDING {
            return;
        }
        let observation = match self
            .read_execution_wait_observation(&authority, id, cursor, max_bytes, max_events)
        {
            Ok(observation) => observation,
            Err(error) => {
                completion.complete(Err(error));
                return;
            }
        };
        if state.load(Ordering::Acquire) != EXECUTION_WAIT_PENDING {
            return;
        }
        let changed = observation.changed_without_baseline();
        let timed_out = !changed && Instant::now() >= deadline;
        if changed || timed_out {
            completion.complete(Ok(observation.into_result(timed_out, changed)));
            return;
        }
        if self.waiters.len() >= MAX_EXECUTION_WAITERS {
            completion.complete(Err(ForgeExecutionCoordinatorError::QueueFull));
            return;
        }
        if state.load(Ordering::Acquire) != EXECUTION_WAIT_PENDING {
            return;
        }
        self.waiters.push_back(PendingExecutionWait {
            waiter_id,
            state,
            authority,
            id,
            cursor,
            max_bytes,
            max_events,
            deadline,
            baseline_state: observation.state,
            baseline_revision: observation.revision,
            completion,
        });
    }

    pub(super) fn handle_async_execution_wait(&mut self, request: AsyncExecutionWaitRequest) {
        let AsyncExecutionWaitRequest {
            waiter_id,
            state,
            authority,
            id,
            cursor,
            max_bytes,
            max_events,
            deadline,
            completion,
        } = request;
        self.handle_execution_wait(ExecutionWaitRequest {
            waiter_id,
            state,
            authority,
            id,
            cursor,
            max_bytes,
            max_events,
            deadline,
            completion,
        });
    }

    pub(super) fn read_execution_wait_observation(
        &self,
        authority: &AgentExecutionAuthorityRequest,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
    ) -> Result<ExecutionWaitObservation, ForgeExecutionCoordinatorError> {
        let snapshot = self.control.execution_read_authorized(
            authority.clone(),
            id,
            cursor,
            max_bytes,
            max_events,
        )?;
        let (record, output) = snapshot.into_parts();
        Ok(ExecutionWaitObservation {
            output,
            state: record.state(),
            revision: record.revision(),
        })
    }

    pub(super) fn service_waiters(&mut self, progress: &JournalProgress) {
        if self.waiters.is_empty() {
            return;
        }
        let mut pending = VecDeque::with_capacity(self.waiters.len());
        while let Some(waiter) = self.waiters.pop_front() {
            if waiter.state.load(Ordering::Acquire) != EXECUTION_WAIT_PENDING {
                continue;
            }
            let deadline_reached = Instant::now() >= waiter.deadline;
            if !progress.contains(waiter.id) && !deadline_reached {
                if waiter.state.load(Ordering::Acquire) == EXECUTION_WAIT_PENDING {
                    pending.push_back(waiter);
                }
                continue;
            }
            if waiter.state.load(Ordering::Acquire) != EXECUTION_WAIT_PENDING {
                continue;
            }
            let observation = self.read_execution_wait_observation(
                &waiter.authority,
                waiter.id,
                waiter.cursor,
                waiter.max_bytes,
                waiter.max_events,
            );
            match observation {
                Ok(observation) => {
                    let changed =
                        observation.changed_from(waiter.baseline_state, waiter.baseline_revision);
                    if changed || deadline_reached {
                        let timed_out = deadline_reached && !changed;
                        waiter
                            .completion
                            .complete(Ok(observation.into_result(timed_out, changed)));
                    } else if waiter.state.load(Ordering::Acquire) == EXECUTION_WAIT_PENDING {
                        pending.push_back(waiter);
                    }
                }
                Err(error) => {
                    waiter.completion.complete(Err(error));
                }
            }
        }
        self.waiters = pending;
    }

    pub(super) fn next_receive_timeout(&self) -> Duration {
        let now = Instant::now();
        let deadline = self
            .waiters
            .iter()
            .map(|waiter| waiter.deadline.saturating_duration_since(now))
            .min();
        match deadline {
            Some(deadline)
                if self.active.is_empty()
                    && self.terminal_backlog.is_empty()
                    && self.pending_output.is_none()
                    && self.launch_failure.is_none()
                    && self.pending_start.is_none() =>
            {
                deadline
            }
            Some(deadline) => POLL_INTERVAL.min(deadline),
            None => POLL_INTERVAL,
        }
    }

    pub(super) fn resolve_waiters_as_closed(&mut self) {
        for waiter in self.waiters.drain(..) {
            waiter
                .completion
                .complete(Err(ForgeExecutionCoordinatorError::Closed));
        }
    }

    pub(super) fn start_execution(
        &mut self,
        start: ExecutionCoordinatorStartRequest,
    ) -> Result<ExecutionStartResult, ForgeExecutionCoordinatorError> {
        if self.pending_start.is_some() {
            // A native Start with an unresolved or unacknowledged receipt owns
            // the coordinator's admission lane.  Returning the existing
            // journal error keeps callers fail-closed without inventing a
            // retry permission or a second durable intent.
            return Err(ForgeExecutionCoordinatorError::JournalFailed);
        }
        if self.journal_failed || self.launch_failure.is_some() {
            return Err(ForgeExecutionCoordinatorError::JournalFailed);
        }
        if let Some(authority) = start.origin.agent_authority() {
            self.control
                .verify_agent_execution_authority(authority.clone())
                .inspect_err(|error| {
                    start_diagnostic::control(
                        start.request.id(),
                        start_diagnostic::Stage::Authority,
                        error,
                    );
                })?;
        }
        let id = start.request.id();
        let identity = ExecutionStartIdentity::from_request(&start);
        if let Some(existing) = self.existing_execution_start(id, &identity)? {
            return Ok(existing);
        }
        let mut start = self
            .resolve_current_project_command(start)
            .inspect_err(|error| {
                start_diagnostic::coordinator(id, start_diagnostic::Stage::ResolveCommand, error);
            })?;
        validate_start_request(&start).inspect_err(|error| {
            start_diagnostic::coordinator(id, start_diagnostic::Stage::ValidateStart, error);
        })?;
        let launch_kind = derive_launch_kind_parts(
            start.authorization_request.action(),
            &start.request,
            &start.origin,
            self.rust_ci_mode.capability(),
        )
        .inspect_err(|error| {
            start_diagnostic::coordinator(id, start_diagnostic::Stage::LaunchKind, error);
        })?;
        let observed_at = current_timestamp_millis()?;
        self.ensure_verification_input(&mut start, launch_kind, id, observed_at)?;
        let begin = begin_execution_for_start(&start, id, observed_at).inspect_err(|error| {
            start_diagnostic::coordinator(id, start_diagnostic::Stage::Provenance, error);
        })?;
        let activity = ApprovalActivityScope {
            activity_id: start.activity_id,
            runtime_instance_id: start.runtime_instance_id,
            observed_at,
        };
        let AdmittedExecution {
            layout,
            begin_revision,
            status,
            state: existing_state,
            journal,
        } = self
            .consume_authorization(&start, activity, begin)
            .inspect_err(|error| {
                start_diagnostic::coordinator(
                    id,
                    start_diagnostic::Stage::ConsumeAuthorization,
                    error,
                );
            })?;
        if status == forge_persistence::BeginExecutionStatus::Existing {
            if existing_state.is_active() {
                return Err(ForgeExecutionCoordinatorError::RecoveryRequired(id));
            }
            return Ok(ExecutionStartResult::new(
                id,
                ExecutionStartDisposition::Existing,
            ));
        }
        self.launch_admitted_execution(
            start,
            identity,
            launch_kind,
            layout,
            begin_revision,
            journal,
        )
    }

    pub(super) fn launch_admitted_execution(
        &mut self,
        mut start: ExecutionCoordinatorStartRequest,
        identity: ExecutionStartIdentity,
        launch_kind: ExecutionLaunchKind,
        layout: forge_workspace::ExistingWorkspaceStateLayout,
        begin_revision: forge_domain::ExecutionRevision,
        journal: ExecutionJournalAuthority,
    ) -> Result<ExecutionStartResult, ForgeExecutionCoordinatorError> {
        let id = start.request.id();
        let running = self.control.execution_mark_running(
            start.scope.clone(),
            MarkExecutionRunning::new(id, begin_revision, current_timestamp_millis()?),
        )?;
        let native_identity = match SupervisorStartIdentity::capture(
            &layout,
            &start.request,
            launch_kind,
            start.origin.verification_input(),
        ) {
            Ok(identity) => identity,
            Err(error) => {
                pre_spawn_rejection::diagnose_native_start_error(
                    id,
                    pre_spawn_rejection::NativeStartErrorStage::IdentityCapture,
                    &error,
                );
                let owner = ActiveExecution {
                    workspace_id: start.scope.workspace_id(),
                    activity_id: start.activity_id,
                    running,
                    identity,
                    native_identity: None,
                    journal,
                    terminal_journaled: false,
                };
                let Some(failure_code) = supervisor_failure_code(&error) else {
                    return Err(error.into());
                };
                self.queue_launch_failure(&owner, failure_code)?;
                return if self.flush_launch_failure() {
                    Err(error.into())
                } else {
                    Err(ForgeExecutionCoordinatorError::JournalFailed)
                };
            }
        };
        let owner = ActiveExecution {
            workspace_id: start.scope.workspace_id(),
            activity_id: start.activity_id,
            running,
            identity,
            native_identity: Some(native_identity),
            journal,
            terminal_journaled: false,
        };
        let package_verification = start.origin.agent_authority().is_some_and(|authority| {
            is_exact_research_package_request(authority.command_id.as_str(), &start.request)
        });
        let verification_input = start.origin.take_verification_input();
        let capability = match launch_kind {
            ExecutionLaunchKind::Baseline => None,
            ExecutionLaunchKind::RustCi | ExecutionLaunchKind::RustCiGeneratedPackage => {
                let Some(capability) = self.rust_ci_mode.capability().cloned() else {
                    self.queue_launch_failure(&owner, ExecutionFailureCode::Admission)?;
                    return if self.flush_launch_failure() {
                        Err(ForgeExecutionCoordinatorError::RustCiCapabilityMissing)
                    } else {
                        Err(ForgeExecutionCoordinatorError::JournalFailed)
                    };
                };
                Some(capability)
            }
        };
        self.pending_start = Some(PendingStart::new(native_identity, owner));
        let supervisor = self.supervisor.client();
        let supervisor_result = if package_verification {
            match verification_input {
                Some(input) => supervisor.start_package_verification_with_identity(
                    native_identity,
                    layout,
                    start.request,
                    input,
                ),
                None => Err(forge_execution::ExecutionError::VerificationInputMismatch.into()),
            }
        } else {
            supervisor.start_execution_with_identity(
                native_identity,
                layout,
                start.request,
                launch_kind,
                capability,
                verification_input,
            )
        };
        self.process_supervisor_start_result(supervisor_result)?;
        Ok(ExecutionStartResult::new(
            id,
            ExecutionStartDisposition::Created,
        ))
    }

    /// Process the typed native Start result after the exact owner has been
    /// retained.  Keeping this seam separate from dispatch lets focused tests
    /// inject a genuine typed reply loss without adding a production flag or
    /// fabricating a supervisor state.
    pub(super) fn process_supervisor_start_result(
        &mut self,
        result: Result<ExecutionId, ExecutionSupervisorError>,
    ) -> Result<(), ForgeExecutionCoordinatorError> {
        let expected_id = self
            .pending_start
            .as_ref()
            .ok_or(ForgeExecutionCoordinatorError::JournalFailed)?
            .id();
        if let Err(error) = &result {
            pre_spawn_rejection::diagnose_native_start_error(
                expected_id,
                pre_spawn_rejection::NativeStartErrorStage::SupervisorStartResult,
                error,
            );
        }
        match result {
            Ok(actual_id) if actual_id == expected_id => {
                if let Some(pending) = self.pending_start.as_mut() {
                    pending.outcome = PendingStartOutcome::Accepted {
                        ack: PendingStartAckPhase::Ready,
                    };
                }
                self.progress_pending_start();
                Ok(())
            }
            Ok(_) => {
                // A native owner returned an ID different from the retained
                // key. Preserve the owner and stop normal journaling until an
                // exact readback can establish what happened.
                self.latch_journal_failure(JournalFailureStage::StartIdentity, None);
                Err(ForgeExecutionCoordinatorError::JournalFailed)
            }
            Err(error @ ExecutionSupervisorError::ReplyDropped) => {
                // The native owner may already have admitted the child. Keep
                // the exact owner and wait for its receipt; never synthesize a
                // terminal failure or replay the grant.
                Err(error.into())
            }
            Err(
                error @ (ExecutionSupervisorError::QueueFull | ExecutionSupervisorError::Closed),
            ) => {
                // These errors are returned before the native request enters
                // the supervisor queue, so there is no receipt to acknowledge.
                let Some(pending) = self.pending_start.take() else {
                    return Err(ForgeExecutionCoordinatorError::JournalFailed);
                };
                let Some(failure_code) = supervisor_failure_code(&error) else {
                    return Err(error.into());
                };
                self.queue_launch_failure(&pending.owner, failure_code)?;
                if self.flush_launch_failure() {
                    Err(error.into())
                } else {
                    Err(ForgeExecutionCoordinatorError::JournalFailed)
                }
            }
            Err(error) => {
                let Some(failure_code) = supervisor_failure_code(&error) else {
                    return Err(error.into());
                };
                if let Some(pending) = self.pending_start.as_mut() {
                    pending.outcome = PendingStartOutcome::Rejected {
                        failure_code,
                        journal_confirmed: false,
                        ack: PendingStartAckPhase::Ready,
                    };
                }
                self.queue_pending_start_failure()?;
                self.progress_pending_start();
                if self.pending_start.is_none() && self.launch_failure.is_none() {
                    Err(error.into())
                } else {
                    Err(ForgeExecutionCoordinatorError::JournalFailed)
                }
            }
        }
    }

    pub(super) fn queue_launch_failure(
        &mut self,
        owner: &ActiveExecution,
        failure_code: ExecutionFailureCode,
    ) -> Result<(), ForgeExecutionCoordinatorError> {
        self.queue_launch_failure_with_rejection(owner, failure_code, None)
    }

    pub(super) fn queue_launch_failure_with_rejection(
        &mut self,
        owner: &ActiveExecution,
        failure_code: ExecutionFailureCode,
        proof: Option<&forge_execution::NativePreSpawnRejection>,
    ) -> Result<(), ForgeExecutionCoordinatorError> {
        if self.launch_failure.is_some() {
            return Err(ForgeExecutionCoordinatorError::JournalFailed);
        }
        let failure = FailExecution::new(
            owner.running.id(),
            owner.running.revision(),
            current_timestamp_millis()?,
            failure_code,
        );
        let closure = proof
            .map(|proof| self.pre_spawn_rejection_fact(owner, &failure, proof))
            .transpose()?;
        let pending = PendingTerminal::launch_failure(
            owner.running.id(),
            owner.journal.clone(),
            owner.running.clone(),
            failure,
            closure,
        );
        self.launch_failure = Some(pending);
        Ok(())
    }

    pub(super) fn queue_pending_start_failure(
        &mut self,
    ) -> Result<(), ForgeExecutionCoordinatorError> {
        let Some(owner) = self
            .pending_start
            .as_ref()
            .map(|pending| pending.owner.clone())
        else {
            return Err(ForgeExecutionCoordinatorError::JournalFailed);
        };
        let failure_code = match self.pending_start.as_ref().map(|pending| pending.outcome) {
            Some(PendingStartOutcome::Rejected {
                failure_code,
                journal_confirmed: false,
                ..
            }) => failure_code,
            Some(
                PendingStartOutcome::Accepted { .. }
                | PendingStartOutcome::Rejected {
                    journal_confirmed: true,
                    ..
                }
                | PendingStartOutcome::Unknown,
            )
            | None => {
                return Err(ForgeExecutionCoordinatorError::JournalFailed);
            }
        };
        let identity = self
            .pending_start
            .as_ref()
            .ok_or(ForgeExecutionCoordinatorError::JournalFailed)?
            .native_identity;
        let proof = if identity.launch_kind() == ExecutionLaunchKind::Baseline {
            // A failed query is unknown. Keep this original pending Start and
            // query again before any generic failure write or receipt ACK.
            match self.supervisor.client().observe_native_rejection(&identity) {
                Ok(proof) => proof,
                Err(error) => {
                    if matches!(
                        error,
                        ExecutionSupervisorError::StartIdentityMismatch { .. }
                    ) {
                        self.latch_journal_failure(JournalFailureStage::StartIdentity, None);
                    }
                    return Err(error.into());
                }
            }
        } else {
            None
        };
        let result = self.queue_launch_failure_with_rejection(&owner, failure_code, proof.as_ref());
        if let Err(ForgeExecutionCoordinatorError::Control(error)) = &result {
            self.latch_journal_service_failure(JournalFailureStage::StartIdentity, error);
        }
        result
    }

    pub(super) fn install_pending_start_active(&mut self) {
        let Some(pending) = self.pending_start.as_ref() else {
            return;
        };
        let id = pending.id();
        if self.active.contains_key(&id) {
            return;
        }
        self.active.insert(id, pending.owner.clone());
    }

    pub(super) fn progress_pending_start(&mut self) {
        let Some(outcome) = self.pending_start.as_ref().map(|pending| pending.outcome) else {
            return;
        };
        if outcome == PendingStartOutcome::Unknown {
            let Some(identity) = self
                .pending_start
                .as_ref()
                .map(|pending| pending.native_identity)
            else {
                return;
            };
            let observed = self.supervisor.client().observe_start(&identity);
            match observed {
                Ok(Some(receipt)) => {
                    if receipt.identity() == identity {
                        self.apply_start_receipt(receipt);
                    } else {
                        self.latch_journal_failure(JournalFailureStage::StartIdentity, None);
                        return;
                    }
                }
                Ok(None)
                | Err(
                    ExecutionSupervisorError::QueueFull | ExecutionSupervisorError::ReplyDropped,
                ) => return,
                Err(_) => {
                    self.latch_journal_failure(JournalFailureStage::StartObservation, None);
                    return;
                }
            }
        }

        match self.pending_start.as_ref().map(|pending| pending.outcome) {
            Some(PendingStartOutcome::Unknown) | None => {}
            Some(PendingStartOutcome::Accepted { .. }) => {
                if self.ensure_pending_active_owner() {
                    self.ack_pending_start();
                }
            }
            Some(PendingStartOutcome::Rejected {
                journal_confirmed, ..
            }) => {
                if !journal_confirmed {
                    if self.launch_failure.is_none() && self.queue_pending_start_failure().is_err()
                    {
                        return;
                    }
                    if self.launch_failure.is_some() && !self.flush_launch_failure() {
                        return;
                    }
                    if let Some(pending) = self.pending_start.as_mut()
                        && let PendingStartOutcome::Rejected {
                            failure_code, ack, ..
                        } = pending.outcome
                    {
                        pending.outcome = PendingStartOutcome::Rejected {
                            failure_code,
                            journal_confirmed: true,
                            ack,
                        };
                    }
                }
                self.ack_pending_start();
            }
        }
    }

    pub(super) fn apply_start_receipt(&mut self, receipt: SupervisorStartReceipt) {
        let Some(pending) = self.pending_start.as_mut() else {
            return;
        };
        if pending.native_identity != receipt.identity() {
            return;
        }
        pending.outcome = match receipt.outcome() {
            SupervisorStartOutcome::Accepted => PendingStartOutcome::Accepted {
                ack: PendingStartAckPhase::Ready,
            },
            SupervisorStartOutcome::Rejected { failure_code } => PendingStartOutcome::Rejected {
                failure_code,
                journal_confirmed: false,
                ack: PendingStartAckPhase::Ready,
            },
        };
    }

    pub(super) fn ensure_pending_active_owner(&mut self) -> bool {
        let Some(pending) = self.pending_start.as_ref() else {
            return false;
        };
        let id = pending.id();
        let expected_identity = pending.owner.identity.clone();
        let expected_revision = pending.owner.running.revision();
        match self.active.get(&id) {
            None => {
                self.install_pending_start_active();
                true
            }
            Some(active)
                if active.identity == expected_identity
                    && active.running.revision() == expected_revision =>
            {
                true
            }
            Some(_) => {
                // An active entry for the same ID is not enough.  Preserve
                // the pending owner and fail closed on an exact-owner change.
                self.journal_failed = true;
                false
            }
        }
    }

    pub(super) fn ack_pending_start(&mut self) {
        let Some((identity, outcome, ack_phase)) =
            self.pending_start.as_ref().and_then(|pending| {
                let ack = match pending.outcome {
                    PendingStartOutcome::Unknown => return None,
                    PendingStartOutcome::Accepted { ack }
                    | PendingStartOutcome::Rejected { ack, .. } => ack,
                };
                Some((pending.native_identity, pending.outcome, ack))
            })
        else {
            return;
        };

        if matches!(outcome, PendingStartOutcome::Accepted { .. })
            && !self.ensure_pending_active_owner()
        {
            return;
        }

        if ack_phase == PendingStartAckPhase::Observe {
            match self.supervisor.client().observe_start(&identity) {
                Ok(Some(receipt))
                    if receipt.identity() == identity
                        && pending_start_receipt_matches(outcome, receipt.outcome()) =>
                {
                    self.set_pending_start_ack_phase(PendingStartAckPhase::Ready);
                    self.ack_pending_start();
                }
                Ok(None) => {
                    // Ownership is already known Accepted/Rejected; an
                    // absent receipt after a lost ACK therefore releases only
                    // this known owner, never an Unknown Start.
                    self.pending_start = None;
                }
                Ok(Some(_)) | Err(_) => {}
            }
            return;
        }

        let result = self.supervisor.client().acknowledge_start(&identity);
        self.process_pending_start_ack_result(&result);
    }

    pub(super) fn process_pending_start_ack_result(
        &mut self,
        result: &Result<bool, ExecutionSupervisorError>,
    ) {
        match result {
            Ok(_) => self.pending_start = None,
            Err(ExecutionSupervisorError::QueueFull) => {}
            Err(ExecutionSupervisorError::ReplyDropped | ExecutionSupervisorError::Closed) => {
                self.set_pending_start_ack_phase(PendingStartAckPhase::Observe);
            }
            Err(_) => self.set_pending_start_ack_phase(PendingStartAckPhase::Observe),
        }
    }

    pub(super) fn set_pending_start_ack_phase(&mut self, ack: PendingStartAckPhase) {
        let Some(pending) = self.pending_start.as_mut() else {
            return;
        };
        pending.outcome = match pending.outcome {
            PendingStartOutcome::Unknown => PendingStartOutcome::Unknown,
            PendingStartOutcome::Accepted { .. } => PendingStartOutcome::Accepted { ack },
            PendingStartOutcome::Rejected {
                failure_code,
                journal_confirmed,
                ..
            } => PendingStartOutcome::Rejected {
                failure_code,
                journal_confirmed,
                ack,
            },
        }
    }

    /// The approval wait may outlive a Makefile edit. Re-resolve the exact
    /// sealed catalog at the process-admission boundary, before a durable
    /// intent or child process can be created.
    pub(super) fn resolve_current_project_command(
        &self,
        mut start: ExecutionCoordinatorStartRequest,
    ) -> Result<ExecutionCoordinatorStartRequest, ForgeExecutionCoordinatorError> {
        let candidate_lookup = self
            .control
            .lookup_sealed_dag_node_candidate_for_execution(
                start.scope.clone(),
                start.activity_id,
                start
                    .origin
                    .goal()
                    .and_then(forge_domain::GoalWorkAttribution::node),
                start.request.id(),
                Arc::clone(&self.verification_cancellation),
            )?;
        let ExecutionStartOrigin::AgentProjectCommand {
            authority,
            project_command: expected,
            verification_input,
            ..
        } = &mut start.origin
        else {
            return match candidate_lookup {
                crate::DagNodeCandidateLookup::NotDeclared => Ok(start),
                crate::DagNodeCandidateLookup::Present(_)
                | crate::DagNodeCandidateLookup::DeclaredButMissing => {
                    Err(ForgeExecutionCoordinatorError::AttributionMismatch)
                }
            };
        };
        let expected = *expected;
        let prepared = match candidate_lookup {
            crate::DagNodeCandidateLookup::NotDeclared => {
                let command_id = ProjectCommandId::new(authority.command_id.as_str().to_owned())
                    .map_err(|_| ForgeExecutionCoordinatorError::AttributionMismatch)?;
                let observed_at = current_timestamp_millis()?;
                self.control.prepare_project_command_verification(
                    ProjectCommandListRequest {
                        scope: start.scope.clone(),
                        activity: FileActivityScope {
                            activity_id: start.activity_id,
                            runtime_instance_id: start.runtime_instance_id,
                            observed_at,
                        },
                    },
                    command_id,
                    expected.catalog_fingerprint(),
                    start.request.id(),
                    Arc::clone(&self.verification_cancellation),
                )?
            }
            crate::DagNodeCandidateLookup::Present(candidate_input) => {
                let candidate = candidate_input.candidate();
                if candidate.gate_command_id().as_str() != authority.command_id.as_str()
                    || *candidate.catalog_fingerprint() != expected.catalog_fingerprint()
                {
                    return Err(ForgeExecutionCoordinatorError::AttributionMismatch);
                }
                let observed_at = current_timestamp_millis()?;
                self.control
                    .prepare_sealed_node_project_command_verification(
                        start.scope.clone(),
                        FileActivityScope {
                            activity_id: start.activity_id,
                            runtime_instance_id: start.runtime_instance_id,
                            observed_at,
                        },
                        start.request.id(),
                        *candidate_input,
                        Arc::clone(&self.verification_cancellation),
                    )?
            }
            crate::DagNodeCandidateLookup::DeclaredButMissing => {
                return Err(ForgeExecutionCoordinatorError::AttributionMismatch);
            }
        };
        let (resolved, input) = prepared.into_parts();
        let evidence = ProjectCommandEvidence::new(resolved.class(), resolved.fingerprint());
        if evidence != expected || resolved.request() != &start.request {
            return Err(ForgeExecutionCoordinatorError::AttributionMismatch);
        }
        start.request = resolved.into_request();
        *verification_input = Some(Box::new(input));
        Ok(start)
    }

    pub(super) fn ensure_verification_input(
        &self,
        start: &mut ExecutionCoordinatorStartRequest,
        launch_kind: ExecutionLaunchKind,
        id: ExecutionId,
        observed_at: TimestampMillis,
    ) -> Result<(), ForgeExecutionCoordinatorError> {
        let ExecutionStartOrigin::AgentProjectCommand {
            authority,
            verification_input,
            ..
        } = &mut start.origin
        else {
            return Ok(());
        };
        let package_verification =
            is_exact_research_package_request(authority.command_id.as_str(), &start.request);
        if (launch_kind == ExecutionLaunchKind::RustCi || package_verification)
            && verification_input.is_none()
        {
            *verification_input = Some(Box::new(
                self.control.prepare_workspace_verification_input(
                    start.scope.clone(),
                    FileActivityScope {
                        activity_id: start.activity_id,
                        runtime_instance_id: start.runtime_instance_id,
                        observed_at,
                    },
                    forge_domain::VerificationInputId::from_uuid(id.into_uuid()),
                    Arc::clone(&self.verification_cancellation),
                )?,
            ));
        }
        Ok(())
    }

    pub(super) fn existing_execution_start(
        &self,
        id: ExecutionId,
        identity: &ExecutionStartIdentity,
    ) -> Result<Option<ExecutionStartResult>, ForgeExecutionCoordinatorError> {
        let Some(active) = self.active.get(&id) else {
            return Ok(None);
        };
        if &active.identity == identity {
            return Ok(Some(ExecutionStartResult::new(
                id,
                ExecutionStartDisposition::Existing,
            )));
        }
        Err(ForgeExecutionCoordinatorError::DuplicateExecution(id))
    }

    pub(super) fn consume_authorization(
        &self,
        start: &ExecutionCoordinatorStartRequest,
        activity: ApprovalActivityScope,
        begin: BeginExecution,
    ) -> Result<AdmittedExecution, ForgeExecutionCoordinatorError> {
        let verification = start
            .origin
            .verification_input()
            .map(|input| {
                forge_domain::VerificationInputEvidence::from_manifest(input.id(), input.manifest())
            })
            .transpose()
            .map_err(|_| ForgeExecutionCoordinatorError::AttributionMismatch)?;
        match start.authorization {
            CoordinatorAuthorization::Explicit {
                grant_id,
                grant_revision,
            } => {
                let origin = match &start.origin {
                    ExecutionStartOrigin::Direct { goal } => {
                        crate::ExecutionAdmissionOrigin::Direct { goal: *goal }
                    }
                    ExecutionStartOrigin::AgentProjectCommand {
                        goal,
                        authority,
                        project_command,
                        admission_envelope,
                        ..
                    } => crate::ExecutionAdmissionOrigin::AgentProjectCommand {
                        goal: *goal,
                        authority: authority.clone(),
                        project_command: *project_command,
                        verification,
                        admission_envelope: admission_envelope.clone(),
                    },
                };
                let admission =
                    self.control
                        .consume_execution_grant(ApprovalGrantConsumeRequest {
                            scope: start.scope.clone(),
                            activity,
                            grant_id,
                            expected_grant_revision: grant_revision,
                            request: start.authorization_request,
                            begin,
                            origin,
                        })?;
                Ok(AdmittedExecution {
                    layout: admission.layout().clone(),
                    begin_revision: admission.begin().record().revision(),
                    status: admission.begin().status(),
                    state: admission.begin().record().state(),
                    journal: admission.journal().clone(),
                })
            }
            CoordinatorAuthorization::Auto(authorization) => {
                let origin = match &start.origin {
                    ExecutionStartOrigin::Direct { goal } => {
                        crate::AutoApprovalOrigin::Direct { goal: *goal }
                    }
                    ExecutionStartOrigin::AgentProjectCommand {
                        goal,
                        authority,
                        project_command,
                        ..
                    } => crate::AutoApprovalOrigin::AgentProjectCommand {
                        goal: *goal,
                        authority: authority.clone(),
                        project_command: *project_command,
                        verification,
                    },
                };
                let admission = self
                    .control
                    .consume_auto_approval(AutoApprovalConsumeRequest {
                        scope: start.scope.clone(),
                        activity,
                        auto_scope_id: authorization.auto_scope_id,
                        expected_scope_revision: authorization.auto_scope_revision,
                        approval_id: authorization.approval_id,
                        grant_id: authorization.grant_id,
                        request: start.authorization_request,
                        begin,
                        origin,
                    })?;
                Ok(AdmittedExecution {
                    layout: admission.layout().clone(),
                    begin_revision: admission.record().begin().record().revision(),
                    status: admission.record().begin().status(),
                    state: admission.record().begin().record().state(),
                    journal: admission.journal().clone(),
                })
            }
        }
    }

    pub(super) fn cancel_execution(
        &mut self,
        id: ExecutionId,
    ) -> Result<bool, ForgeExecutionCoordinatorError> {
        let cancellation = self
            .supervisor
            .client()
            .cancel_execution(id)
            .map(usize::from);
        self.finish_stop_phases(cancellation, |active_id, _| active_id == id, |_| false)
            .map(|requested| requested != 0)
    }

    pub(super) fn cancel_agent_execution(
        &mut self,
        authority: AgentExecutionAuthorityRequest,
        id: ExecutionId,
    ) -> Result<bool, ForgeExecutionCoordinatorError> {
        // Cancellation is an effect: a stored provenance match alone cannot
        // authorize a closed or unavailable logical session. Resolve on this
        // owner thread after admission, outside the persistence transaction.
        let _session = self
            .control
            .agent_session_resolve(crate::AgentSessionResolveRequest {
                session_id: authority.session_id,
                principal: authority.principal,
            })?;
        // This read is the authorization linearization point. It must remain
        // directly adjacent to the supervisor request on this single owner
        // thread so external callers cannot perform a stale preflight/effect sequence.
        let _authorized = self.control.execution_get_authorized(authority, id)?;
        self.cancel_execution(id)
    }

    pub(super) fn finish_stop_phases(
        &mut self,
        cancellation: Result<usize, ExecutionSupervisorError>,
        keep_waiting: impl Fn(ExecutionId, &ActiveExecution) -> bool,
        keep_pending: impl Fn(&PendingTerminal) -> bool,
    ) -> Result<usize, ForgeExecutionCoordinatorError> {
        let (requested, cancellation_error) = match cancellation {
            Ok(requested) => (Some(requested), None),
            Err(error) => (None, Some(error)),
        };
        let journal_error = self.wait_for(keep_waiting, keep_pending).err();
        let execution_error = match (cancellation_error, journal_error) {
            (None, None) => None,
            (Some(cancellation), None) => {
                Some(ForgeExecutionCoordinatorError::Supervisor(cancellation))
            }
            (None, Some(journal)) => Some(journal),
            (Some(cancellation), Some(journal)) => {
                Some(ForgeExecutionCoordinatorError::CancellationAndJournal {
                    cancellation: Box::new(cancellation),
                    journal: Box::new(journal),
                })
            }
        };
        match (execution_error, requested) {
            (None, Some(requested)) => Ok(requested),
            (Some(execution), _) => Err(execution),
            (None, None) => Err(ForgeExecutionCoordinatorError::JournalFailed),
        }
    }

    pub(super) fn stop_workspace_and_journal(
        &mut self,
        workspace_id: WorkspaceId,
    ) -> Result<usize, ForgeExecutionCoordinatorError> {
        let cancellation = self.supervisor.client().cancel_workspace(workspace_id);
        self.finish_stop_phases(
            cancellation,
            |_, active| active.workspace_id == workspace_id,
            |pending| pending.belongs_to_workspace(workspace_id),
        )
    }

    pub(super) fn stop_activity_and_journal(
        &mut self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
    ) -> Result<usize, ForgeExecutionCoordinatorError> {
        let ids: Vec<_> = self
            .active
            .iter()
            .filter_map(|(id, active)| {
                (active.workspace_id == workspace_id && active.activity_id == activity_id)
                    .then_some(*id)
            })
            .collect();
        let mut ids = ids;
        if let Some(pending) = self.pending_start.as_ref()
            && pending.workspace_id() == workspace_id
            && pending.activity_id() == activity_id
            && !ids.contains(&pending.id())
        {
            ids.push(pending.id());
        }
        let mut requested = 0;
        let mut cancellation_error = None;
        for id in ids {
            match self.supervisor.client().cancel_execution(id) {
                Ok(cancelled) => requested += usize::from(cancelled),
                Err(error) if cancellation_error.is_none() => cancellation_error = Some(error),
                Err(_) => {}
            }
        }
        let cancellation = match cancellation_error {
            Some(error) => Err(error),
            None => Ok(requested),
        };
        self.finish_stop_phases(
            cancellation,
            |_, active| active.workspace_id == workspace_id && active.activity_id == activity_id,
            |pending| pending.belongs_to_activity(workspace_id, activity_id),
        )
    }

    pub(super) fn stop_all_and_journal(&mut self) -> Result<usize, ForgeExecutionCoordinatorError> {
        let cancellation = self.supervisor.client().stop_all();
        self.finish_stop_phases(cancellation, |_, _| true, |_| true)
    }

    pub(super) fn wait_for(
        &mut self,
        keep_waiting: impl Fn(ExecutionId, &ActiveExecution) -> bool,
        keep_launch_failure: impl Fn(&PendingTerminal) -> bool,
    ) -> Result<(), ForgeExecutionCoordinatorError> {
        if self.journal_failed {
            return Err(self.journal_failure_error());
        }
        let deadline = Instant::now() + STOP_DEADLINE;
        while self
            .active
            .iter()
            .any(|(id, active)| keep_waiting(*id, active))
            || self
                .launch_failure
                .as_ref()
                .is_some_and(&keep_launch_failure)
            || self.terminal_backlog.iter().any(&keep_launch_failure)
            || self
                .pending_start
                .as_ref()
                .is_some_and(|pending| keep_waiting(pending.id(), &pending.owner))
        {
            self.drain_wait_cancellations();
            let _progress = self.poll_and_journal();
            self.drain_wait_cancellations();
            if self.journal_failed {
                return Err(self.journal_failure_error());
            }
            if Instant::now() >= deadline {
                return Err(ForgeExecutionCoordinatorError::JournalTimeout);
            }
            thread::sleep(POLL_INTERVAL);
        }
        Ok(())
    }

    pub(super) fn poll_and_journal(&mut self) -> JournalProgress {
        let mut progress = JournalProgress::default();
        self.progress_pending_start();
        if self
            .pending_start
            .as_ref()
            .is_some_and(|pending| pending.outcome == PendingStartOutcome::Unknown)
        {
            // Output for an execution whose native admission is still
            // unknown cannot be attributed safely.  Keep the bounded native
            // ledger and apply backpressure until the exact receipt resolves.
            return progress;
        }
        self.poll_and_persist_output(&mut progress);
        if !self.journal_failed {
            let _ = self.flush_launch_failure();
        }
        if !self.journal_failed {
            self.drain_terminal_events();
            self.drive_terminal_backlog(&mut progress);
        }
        self.retire_terminal_executions();
        progress
    }

    pub(super) fn drain_terminal_events(&mut self) {
        if self.terminal_backlog.len() >= MAX_TERMINAL_BACKLOG {
            return;
        }
        let remaining = MAX_TERMINAL_BACKLOG - self.terminal_backlog.len();
        // Peek the full native bounded ledger. Earlier retained events may be
        // blocked on output or an ACK; limiting the native peek to `remaining`
        // could therefore starve an unrelated later event that is ready.
        let events = match self
            .supervisor
            .client()
            .peek_terminal_events(MAX_TERMINAL_BACKLOG)
        {
            Ok(events) => events,
            Err(ExecutionSupervisorError::QueueFull | ExecutionSupervisorError::ReplyDropped) => {
                return;
            }
            Err(_) => {
                // A non-destructive peek cannot lose a terminal event, but an
                // unavailable native owner still leaves attribution unknown.
                self.journal_failed = true;
                return;
            }
        };
        let mut admitted = 0;
        for event in events {
            if let Some(existing) = self
                .terminal_backlog
                .iter()
                .find(|pending| pending.has_event_key(&event.key()))
            {
                if !existing.matches_event(&event) {
                    self.journal_failed = true;
                    return;
                }
                continue;
            }
            if admitted >= remaining {
                break;
            }
            self.terminal_backlog.push_back(PendingTerminal::new(event));
            admitted += 1;
        }
    }

    pub(super) fn drive_terminal_backlog(&mut self, progress: &mut JournalProgress) {
        let terminal_passes = self.terminal_backlog.len();
        for _ in 0..terminal_passes {
            if self.journal_failed {
                break;
            }
            let Some(mut pending) = self.terminal_backlog.pop_front() else {
                break;
            };
            match self.advance_terminal(&mut pending, progress) {
                TerminalStep::Done => {}
                TerminalStep::Back => self.terminal_backlog.push_back(pending),
                TerminalStep::FrontAndStop => {
                    self.terminal_backlog.push_front(pending);
                    break;
                }
            }
        }
    }

    pub(super) fn advance_terminal(
        &mut self,
        pending: &mut PendingTerminal,
        progress: &mut JournalProgress,
    ) -> TerminalStep {
        let id = pending.execution_id();
        if pending.is_supervisor_event()
            && (self.pending_output_ack_unknown() || self.pending_output_for(id))
        {
            return TerminalStep::Back;
        }
        if pending.is_supervisor_event() {
            match self.supervisor.client().has_pending_output(id) {
                Ok(true)
                | Err(
                    ExecutionSupervisorError::QueueFull | ExecutionSupervisorError::ReplyDropped,
                ) => {
                    return TerminalStep::Back;
                }
                Err(_) => {
                    self.journal_failed = true;
                    return TerminalStep::FrontAndStop;
                }
                Ok(false) => {}
            }
        }
        if pending.resolved().is_none() {
            match self.prepare_terminal(pending) {
                Ok(()) => {}
                Err(ControlClientError::QueueFull | ControlClientError::ResponseDropped) => {
                    return TerminalStep::Back;
                }
                Err(_) => {
                    self.journal_failed = true;
                    return TerminalStep::FrontAndStop;
                }
            }
        }
        match pending.state {
            JournalWorkState::Write => match self.write_terminal(pending) {
                Ok(()) => {
                    pending.state = JournalWorkState::Confirmed;
                    self.mark_terminal_confirmed(pending, progress);
                    self.advance_terminal_ack(pending)
                }
                Err(ControlClientError::QueueFull) => TerminalStep::Back,
                Err(error) if control_error_requires_readback(&error) => {
                    pending.state = JournalWorkState::Readback;
                    TerminalStep::Back
                }
                Err(_) => {
                    self.journal_failed = true;
                    TerminalStep::FrontAndStop
                }
            },
            JournalWorkState::Readback => self.reconcile_terminal(pending, progress),
            JournalWorkState::Confirmed => {
                self.mark_terminal_confirmed(pending, progress);
                self.advance_terminal_ack(pending)
            }
        }
    }

    pub(super) fn advance_terminal_ack(&mut self, pending: &mut PendingTerminal) -> TerminalStep {
        let PendingTerminalKind::SupervisorEvent {
            key,
            native_identity: identity,
            event: expected_event,
            ack,
            ..
        } = &mut pending.kind
        else {
            // Launch-failure envelopes have no native terminal event and
            // therefore have no native ACK obligation.
            return TerminalStep::Done;
        };
        match *ack {
            TerminalAckPhase::Settled => TerminalStep::Done,
            TerminalAckPhase::Ready => {
                match self
                    .supervisor
                    .client()
                    .acknowledge_terminal_event(key, identity)
                {
                    Ok(true) => {
                        *ack = TerminalAckPhase::Settled;
                        TerminalStep::Done
                    }
                    Ok(false) | Err(ExecutionSupervisorError::ReplyDropped) => {
                        *ack = TerminalAckPhase::Observe;
                        TerminalStep::Back
                    }
                    Err(ExecutionSupervisorError::QueueFull) => TerminalStep::Back,
                    Err(ExecutionSupervisorError::TerminalEventIdentityMismatch { .. }) => {
                        self.journal_failed = true;
                        TerminalStep::FrontAndStop
                    }
                    Err(_) => {
                        // A closed or otherwise unobservable owner cannot
                        // prove that this exact native event was settled.
                        self.journal_failed = true;
                        TerminalStep::FrontAndStop
                    }
                }
            }
            TerminalAckPhase::Observe => {
                match self
                    .supervisor
                    .client()
                    .observe_terminal_event(key, identity)
                {
                    Ok(Some(event))
                        if *key == event.key()
                            && identity.as_ref() == &event.identity()
                            && expected_event.as_ref() == &event =>
                    {
                        *ack = TerminalAckPhase::Ready;
                        TerminalStep::Back
                    }
                    Ok(Some(_)) => {
                        self.journal_failed = true;
                        TerminalStep::FrontAndStop
                    }
                    Ok(None) => {
                        // The native owner has already checked this exact key
                        // and identity. After SQL confirmation, exact-owner
                        // absence proves the earlier ACK was settled.
                        *ack = TerminalAckPhase::Settled;
                        TerminalStep::Done
                    }
                    Err(error) => match error {
                        ExecutionSupervisorError::QueueFull
                        | ExecutionSupervisorError::ReplyDropped => TerminalStep::Back,
                        _ => {
                            self.journal_failed = true;
                            TerminalStep::FrontAndStop
                        }
                    },
                }
            }
        }
    }

    pub(super) fn reconcile_terminal(
        &mut self,
        pending: &mut PendingTerminal,
        progress: &mut JournalProgress,
    ) -> TerminalStep {
        let Some(resolved) = pending.resolved() else {
            self.journal_failed = true;
            return TerminalStep::FrontAndStop;
        };
        match self.control.execution_journal_reconcile_terminal(
            &resolved.journal,
            &resolved.before,
            &resolved.command,
            resolved.closure,
        ) {
            Ok(JournalReadback::Confirmed) => {
                pending.state = JournalWorkState::Confirmed;
                self.mark_terminal_confirmed(pending, progress);
                self.advance_terminal_ack(pending)
            }
            Ok(JournalReadback::Absent) => {
                pending.state = JournalWorkState::Write;
                TerminalStep::Back
            }
            Err(ControlClientError::QueueFull) => TerminalStep::Back,
            Ok(JournalReadback::Mismatch) | Err(_) => {
                self.journal_failed = true;
                TerminalStep::FrontAndStop
            }
        }
    }

    pub(super) fn poll_and_persist_output(&mut self, progress: &mut JournalProgress) {
        if self.journal_failed {
            return;
        }
        if self.pending_output.is_none() {
            let read = match self
                .supervisor
                .client()
                .read_output_events(forge_execution::MAX_OUTPUT_EVENT_BACKLOG)
            {
                Ok(read) => read,
                Err(
                    ExecutionSupervisorError::QueueFull | ExecutionSupervisorError::ReplyDropped,
                ) => return,
                Err(_) => {
                    self.latch_journal_failure(JournalFailureStage::OutputRead, None);
                    return;
                }
            };
            if read.events().is_empty() {
                return;
            }
            let Some(ack_key) = read.ack_key() else {
                self.latch_journal_failure(JournalFailureStage::OutputIdentity, None);
                return;
            };
            let mut groups = Vec::new();
            for event in read.events().iter().cloned() {
                let id = event.execution_id();
                let Some(active) = self.active.get(&id) else {
                    self.latch_journal_failure(JournalFailureStage::OutputIdentity, None);
                    return;
                };
                if active.journal.execution_id() != id {
                    self.latch_journal_failure(JournalFailureStage::OutputIdentity, None);
                    return;
                }
                if let Some(group) = groups
                    .iter_mut()
                    .find(|group: &&mut PendingOutputGroup| group.execution_id == id)
                {
                    group.events.push(event);
                } else {
                    groups.push(PendingOutputGroup {
                        execution_id: id,
                        events: vec![event],
                        before: active.running.clone(),
                        journal: active.journal.clone(),
                        state: JournalWorkState::Write,
                    });
                }
            }
            self.pending_output = Some(PendingOutput {
                events: read.events().to_vec(),
                ack_key,
                groups,
                ack_state: OutputAckState::Pending,
            });
        }
        self.drive_pending_output(progress);
    }

    pub(super) fn drive_pending_output(&mut self, progress: &mut JournalProgress) {
        if self.drive_pending_output_groups(progress) {
            self.advance_output_ack(progress);
        }
    }

    pub(super) fn drive_pending_output_groups(&mut self, progress: &mut JournalProgress) -> bool {
        let group_count = self
            .pending_output
            .as_ref()
            .map_or(0, |pending| pending.groups.len());
        for index in 0..group_count {
            let (execution_id, state, journal, before, events) = {
                let Some(pending) = self.pending_output.as_ref() else {
                    return false;
                };
                let group = &pending.groups[index];
                (
                    group.execution_id,
                    group.state,
                    group.journal.clone(),
                    group.before.clone(),
                    group.events.clone(),
                )
            };
            match state {
                JournalWorkState::Confirmed => {}
                JournalWorkState::Write => {
                    match self.control.execution_journal_output(&journal, events) {
                        Ok(()) => {
                            if let Some(pending) = self.pending_output.as_mut() {
                                pending.groups[index].state = JournalWorkState::Confirmed;
                            }
                            progress.record(execution_id);
                        }
                        Err(ControlClientError::QueueFull) => return false,
                        Err(error) if control_error_requires_readback(&error) => {
                            if let Some(pending) = self.pending_output.as_mut() {
                                pending.groups[index].state = JournalWorkState::Readback;
                            }
                            return false;
                        }
                        Err(error) => {
                            self.latch_journal_service_failure(
                                JournalFailureStage::OutputWrite,
                                &error,
                            );
                            return false;
                        }
                    }
                }
                JournalWorkState::Readback => {
                    match self
                        .control
                        .execution_journal_reconcile_output(&journal, &before, &events)
                    {
                        Ok(JournalReadback::Confirmed) => {
                            if let Some(pending) = self.pending_output.as_mut() {
                                pending.groups[index].state = JournalWorkState::Confirmed;
                            }
                            progress.record(execution_id);
                        }
                        Ok(JournalReadback::Absent) => {
                            if let Some(pending) = self.pending_output.as_mut() {
                                pending.groups[index].state = JournalWorkState::Write;
                            }
                            return false;
                        }
                        Err(ControlClientError::QueueFull) => return false,
                        Ok(JournalReadback::Mismatch) => {
                            self.latch_journal_failure(JournalFailureStage::OutputReadback, None);
                            return false;
                        }
                        Err(error) => {
                            self.latch_journal_service_failure(
                                JournalFailureStage::OutputReadback,
                                &error,
                            );
                            return false;
                        }
                    }
                }
            }
        }

        true
    }

    pub(super) fn advance_output_ack(&mut self, progress: &mut JournalProgress) {
        let Some(ack_state) = self
            .pending_output
            .as_ref()
            .map(|pending| pending.ack_state)
        else {
            return;
        };
        match ack_state {
            OutputAckState::Pending => {
                let Some(ack_key) = self.pending_output.as_ref().map(|pending| pending.ack_key)
                else {
                    self.latch_journal_failure(JournalFailureStage::OutputAcknowledgement, None);
                    return;
                };
                let event_count = self
                    .pending_output
                    .as_ref()
                    .map_or(0, |pending| pending.events.len());
                match self.supervisor.client().ack_output_events(ack_key) {
                    Ok(count) if count == event_count => {
                        self.confirm_output(progress);
                    }
                    Err(
                        ExecutionSupervisorError::Closed
                        | ExecutionSupervisorError::OutputReadInvalidated
                        | ExecutionSupervisorError::OutputAckWithoutRead
                        | ExecutionSupervisorError::OutputAckMismatch { .. },
                    ) => {
                        if let Some(pending) = self.pending_output.as_mut() {
                            pending.ack_state = OutputAckState::Readback;
                        }
                        self.latch_journal_failure(
                            JournalFailureStage::OutputAcknowledgement,
                            None,
                        );
                    }
                    Err(ExecutionSupervisorError::QueueFull) => {}
                    Ok(_) | Err(_) => {
                        if let Some(pending) = self.pending_output.as_mut() {
                            pending.ack_state = OutputAckState::Readback;
                        }
                    }
                }
            }
            OutputAckState::Readback => {
                let read = match self
                    .supervisor
                    .client()
                    .read_output_events(forge_execution::MAX_OUTPUT_EVENT_BACKLOG)
                {
                    Ok(read) => read,
                    Err(
                        ExecutionSupervisorError::QueueFull
                        | ExecutionSupervisorError::ReplyDropped,
                    ) => return,
                    Err(_) => {
                        self.latch_journal_failure(
                            JournalFailureStage::OutputAcknowledgement,
                            None,
                        );
                        return;
                    }
                };
                let Some(pending) = self.pending_output.as_ref() else {
                    return;
                };
                match classify_ack_readback(&pending.events, pending.ack_key, &read) {
                    AckReadback::Pending => {
                        if let Some(pending) = self.pending_output.as_mut() {
                            pending.ack_state = OutputAckState::Pending;
                        }
                    }
                    AckReadback::Confirmed => self.confirm_output(progress),
                    AckReadback::Mismatch => {
                        self.latch_journal_failure(
                            JournalFailureStage::OutputAcknowledgement,
                            None,
                        );
                    }
                }
            }
        }
    }

    pub(super) fn confirm_output(&mut self, progress: &mut JournalProgress) {
        let Some(pending) = self.pending_output.take() else {
            return;
        };
        for event in pending.events {
            progress.record(event.execution_id());
        }
    }

    pub(super) fn pending_output_for(&self, id: ExecutionId) -> bool {
        self.pending_output
            .as_ref()
            .is_some_and(|pending| pending.groups.iter().any(|group| group.execution_id == id))
    }

    pub(super) fn pending_output_ack_unknown(&self) -> bool {
        self.pending_output
            .as_ref()
            .is_some_and(|pending| pending.ack_state == OutputAckState::Readback)
    }

    pub(super) fn retire_terminal_executions(&mut self) {
        if self.journal_failed {
            return;
        }
        let ids: Vec<_> = self
            .active
            .iter()
            .filter_map(|(id, active)| active.terminal_journaled.then_some(*id))
            .collect();
        for id in ids {
            if self.pending_output_for(id) {
                continue;
            }
            if self
                .terminal_backlog
                .iter()
                .any(|pending| pending.execution_id() == id)
            {
                // The native terminal event remains the owner fence until
                // its exact key and identity have been acknowledged.
                continue;
            }
            if self.pending_start.as_ref().is_some_and(|pending| {
                pending.id() == id
                    && matches!(pending.outcome, PendingStartOutcome::Accepted { .. })
            }) {
                // Keep the exact active owner until the native receipt ACK is
                // resolved; a fast terminal must not make that owner vanish.
                continue;
            }
            match self.supervisor.client().has_pending_output(id) {
                Ok(false) => {
                    let _removed = self.active.remove(&id);
                }
                Ok(true)
                | Err(
                    ExecutionSupervisorError::QueueFull | ExecutionSupervisorError::ReplyDropped,
                ) => {}
                Err(_) => {
                    self.journal_failed = true;
                    return;
                }
            }
        }
    }

    pub(super) fn prepare_terminal(
        &mut self,
        pending: &mut PendingTerminal,
    ) -> Result<(), ControlClientError> {
        let id = pending.execution_id();
        let PendingTerminalKind::SupervisorEvent {
            key,
            native_identity: pending_identity,
            event,
            resolved,
            ..
        } = &mut pending.kind
        else {
            return Err(control_conflict());
        };
        let active = self.active.get(&id).ok_or_else(control_conflict)?;
        let Some(native_identity) = active.native_identity else {
            return Err(control_conflict());
        };
        if active.journal.execution_id() != id
            || event.key() != *key
            || event.identity() != **pending_identity
            || event.identity() != native_identity
            || event.execution_id() != active.running.id()
            || event.execution_id() != event.identity().execution_id()
            || event.workspace_id() != active.running.workspace_id()
            || event.workspace_id() != event.identity().workspace_id()
            || event.identity().activity_id() != active.running.activity_id()
            || event.identity().request_digest() != active.running.request_digest()
        {
            return Err(control_conflict());
        }
        let before = active.running.clone();
        let observed_at = current_timestamp_millis().map_err(|_| control_internal())?;
        let closure = self
            .supervisor
            .client()
            .observe_native_closure(event)
            .map_err(|error| match error {
                ExecutionSupervisorError::QueueFull => ControlClientError::QueueFull,
                ExecutionSupervisorError::ReplyDropped => ControlClientError::ResponseDropped,
                _ => control_conflict(),
            })?;
        let closure = closure
            .map(|proof| native_closure_fact(&before, observed_at, &proof))
            .transpose()?;
        let command = match (event.result(), event.generated_package()) {
            (Ok(outcome), Some(manifest)) => JournalTerminalCommand::Complete {
                command: CompleteExecution::new(before.revision(), observed_at, outcome.clone()),
                manifest: Some(manifest),
            },
            (Ok(outcome), None) => JournalTerminalCommand::Complete {
                command: CompleteExecution::new(before.revision(), observed_at, outcome.clone()),
                manifest: None,
            },
            (Err(failure), None) => JournalTerminalCommand::Fail {
                command: FailExecution::new(id, before.revision(), observed_at, *failure),
            },
            (Err(_), Some(_)) => return Err(control_conflict()),
        };
        *resolved = Some(Box::new(ResolvedTerminalJournal {
            journal: active.journal.clone(),
            before,
            command,
            closure,
        }));
        Ok(())
    }

    pub(super) fn write_terminal(
        &self,
        pending: &PendingTerminal,
    ) -> Result<(), ControlClientError> {
        let resolved = pending.resolved().ok_or_else(control_conflict)?;
        match &resolved.command {
            JournalTerminalCommand::Complete {
                command,
                manifest: Some(manifest),
            } => self
                .control
                .execution_journal_complete_generated(
                    &resolved.journal,
                    command.clone(),
                    *manifest,
                    resolved.closure,
                )
                .map(|_| ()),
            JournalTerminalCommand::Complete {
                command,
                manifest: None,
            } => self
                .control
                .execution_journal_complete(&resolved.journal, command.clone(), resolved.closure)
                .map(|_| ()),
            JournalTerminalCommand::Fail { command } => self
                .control
                .execution_journal_fail(&resolved.journal, *command, resolved.closure)
                .map(|_| ()),
        }
    }

    pub(super) fn mark_terminal_confirmed(
        &mut self,
        pending: &mut PendingTerminal,
        progress: &mut JournalProgress,
    ) {
        if pending.durable_recorded {
            return;
        }
        pending.durable_recorded = true;
        let id = pending.execution_id();
        if let Some(active) = self.active.get_mut(&id) {
            active.terminal_journaled = true;
        }
        progress.record(id);
        self.terminal_records += 1;
    }

    /// Advance the admitted launch-failure envelope once. The envelope is
    /// kept outside `active`: no active native owner was returned, but the
    /// durable running record and exact failure still need reconciliation.
    /// This alone does not prove process or runtime cleanup.
    pub(super) fn flush_launch_failure(&mut self) -> bool {
        let Some(mut pending) = self.launch_failure.take() else {
            return true;
        };
        if self.pending_output_ack_unknown() {
            self.launch_failure = Some(pending);
            return false;
        }
        let confirmed = match pending.state {
            JournalWorkState::Write => match self.write_terminal(&pending) {
                Ok(()) if pending.resolved().is_some_and(|r| r.closure.is_some()) => {
                    // Confirm the complete immutable native fact with the
                    // terminal snapshot before releasing the Start receipt.
                    pending.state = JournalWorkState::Readback;
                    false
                }
                Ok(()) => true,
                Err(ControlClientError::QueueFull) => false,
                Err(error) if control_error_requires_readback(&error) => {
                    pending.state = JournalWorkState::Readback;
                    false
                }
                Err(_) => {
                    self.journal_failed = true;
                    false
                }
            },
            JournalWorkState::Readback => {
                let Some(resolved) = pending.resolved() else {
                    self.journal_failed = true;
                    self.launch_failure = Some(pending);
                    return false;
                };
                match self.control.execution_journal_reconcile_terminal(
                    &resolved.journal,
                    &resolved.before,
                    &resolved.command,
                    resolved.closure,
                ) {
                    Ok(JournalReadback::Confirmed) => true,
                    Ok(JournalReadback::Absent) => {
                        pending.state = JournalWorkState::Write;
                        false
                    }
                    Err(ControlClientError::QueueFull) => false,
                    Err(error) if control_error_requires_readback(&error) => false,
                    Ok(JournalReadback::Mismatch) | Err(_) => {
                        self.journal_failed = true;
                        false
                    }
                }
            }
            JournalWorkState::Confirmed => true,
        };
        if confirmed {
            self.terminal_records += 1;
            true
        } else {
            self.launch_failure = Some(pending);
            false
        }
    }
}

pub(super) fn native_closure_fact(
    before: &RegisteredExecution,
    observed_at: TimestampMillis,
    proof: &forge_execution::NativeExecutionClosure,
) -> Result<forge_domain::ExecutionNativeClosureFact, ControlClientError> {
    use forge_domain::{
        NativeClosureLaunch as Launch, NativeClosureProcess as Process,
        NativeClosureRuntime as Runtime,
    };
    let identity = proof.identity();
    if identity.execution_id() != before.id()
        || identity.workspace_id() != before.workspace_id()
        || identity.activity_id() != before.activity_id()
        || identity.request_digest() != before.request_digest()
    {
        return Err(control_conflict());
    }
    let launch = match proof.identity().launch_kind() {
        ExecutionLaunchKind::Baseline => Launch::Baseline,
        ExecutionLaunchKind::RustCi => Launch::RustCi,
        ExecutionLaunchKind::RustCiGeneratedPackage => Launch::GeneratedPackage,
    };
    let process = match proof.process_disposition() {
        forge_execution::ProcessDisposition::NoChildSpawned => Process::NoChildSpawned,
        forge_execution::ProcessDisposition::ProcessGroupReaped => Process::ProcessGroupReaped,
    };
    let runtime = match proof.runtime_disposition() {
        forge_execution::RuntimeDisposition::NotApplicable => Runtime::NotApplicable,
        forge_execution::RuntimeDisposition::Cleaned => Runtime::Cleaned,
    };
    forge_domain::ExecutionNativeClosureFact::from_parts(
        forge_domain::ExecutionNativeClosureFactParts {
            attribution: forge_domain::ExecutionAttribution::new(
                before.id(),
                before.workspace_id(),
                before.activity_id(),
            ),
            request_digest: before.request_digest(),
            before_revision: before.revision(),
            after_revision: before
                .revision()
                .checked_next()
                .map_err(|_| control_conflict())?,
            output_cursor: proof.output_cursor(),
            launch,
            process,
            runtime,
            observed_at,
        },
    )
    .map_err(|_| control_conflict())
}

pub(super) fn control_conflict() -> ControlClientError {
    ControlClientError::Service(crate::ControlError::new(
        crate::ControlErrorCode::ExecutionConflict,
    ))
}

pub(super) fn control_internal() -> ControlClientError {
    ControlClientError::Service(crate::ControlError::new(crate::ControlErrorCode::Internal))
}

pub(super) fn control_error_requires_readback(error: &ControlClientError) -> bool {
    matches!(error, ControlClientError::ResponseDropped)
        || matches!(error, ControlClientError::Service(error) if error.is_committed())
        || matches!(error, ControlClientError::Service(error)
            if error.code() == crate::ControlErrorCode::PersistenceFailure)
}

pub(super) fn classify_ack_readback(
    expected_events: &[ExecutionOutputEvent],
    expected_ack_key: ExecutionOutputEventKey,
    read: &ExecutionOutputRead,
) -> AckReadback {
    if read.events() == expected_events && read.ack_key() == Some(expected_ack_key) {
        return AckReadback::Pending;
    }
    let overlaps_original_key = read.events().iter().any(|observed| {
        expected_events
            .iter()
            .any(|expected| expected.key() == observed.key())
    });
    if overlaps_original_key {
        AckReadback::Mismatch
    } else {
        AckReadback::Confirmed
    }
}

pub(super) fn current_timestamp_millis() -> Result<TimestampMillis, ForgeExecutionCoordinatorError>
{
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ForgeExecutionCoordinatorError::Clock)?;
    let millis =
        i64::try_from(elapsed.as_millis()).map_err(|_| ForgeExecutionCoordinatorError::Clock)?;
    TimestampMillis::new(millis).map_err(|_| ForgeExecutionCoordinatorError::Clock)
}

pub(super) fn invalid_wait_timeout() -> ForgeExecutionCoordinatorError {
    ForgeExecutionCoordinatorError::InvalidWaitTimeout
}

pub(super) fn pending_start_receipt_matches(
    outcome: PendingStartOutcome,
    receipt: SupervisorStartOutcome,
) -> bool {
    match (outcome, receipt) {
        (PendingStartOutcome::Accepted { .. }, SupervisorStartOutcome::Accepted) => true,
        (
            PendingStartOutcome::Rejected { failure_code, .. },
            SupervisorStartOutcome::Rejected {
                failure_code: actual,
            },
        ) => failure_code == actual,
        (PendingStartOutcome::Unknown, _)
        | (PendingStartOutcome::Accepted { .. }, SupervisorStartOutcome::Rejected { .. })
        | (PendingStartOutcome::Rejected { .. }, SupervisorStartOutcome::Accepted) => false,
    }
}

pub(super) fn supervisor_failure_code(
    error: &ExecutionSupervisorError,
) -> Option<ExecutionFailureCode> {
    Some(match error {
        ExecutionSupervisorError::Execution(error) => error.failure_code(),
        ExecutionSupervisorError::RustCiWorkspaceCapacity(_)
        | ExecutionSupervisorError::Draining
        | ExecutionSupervisorError::CompletionBacklog
        | ExecutionSupervisorError::DuplicateExecution(_)
        | ExecutionSupervisorError::StartReceiptCapacity
        | ExecutionSupervisorError::StartIdentityMismatch { .. }
        | ExecutionSupervisorError::TerminalEventGenerationExhausted { .. }
        | ExecutionSupervisorError::StartRejected {
            failure_code: ExecutionFailureCode::Admission,
        }
        | ExecutionSupervisorError::QueueFull => ExecutionFailureCode::Admission,
        ExecutionSupervisorError::StartRejected { failure_code } => *failure_code,
        ExecutionSupervisorError::ReplyDropped
        | ExecutionSupervisorError::InvalidWorkspaceIdentity
        | ExecutionSupervisorError::TerminalEventOwnerMismatch { .. }
        | ExecutionSupervisorError::NativeClosureOwnerMismatch { .. }
        | ExecutionSupervisorError::NativeClosureEventMismatch { .. } => return None,
        ExecutionSupervisorError::Closed
        | ExecutionSupervisorError::TerminalEventIdentityMismatch { .. }
        | ExecutionSupervisorError::InvalidTerminalEventLimit { .. }
        | ExecutionSupervisorError::InvalidOutputDrainLimit { .. }
        | ExecutionSupervisorError::OutputAckWithoutRead
        | ExecutionSupervisorError::OutputAckMismatch { .. }
        | ExecutionSupervisorError::OutputReadInvalidated
        | ExecutionSupervisorError::AlreadyShutdown
        | ExecutionSupervisorError::SpawnThread(_)
        | ExecutionSupervisorError::ThreadPanicked => ExecutionFailureCode::Supervision,
    })
}
