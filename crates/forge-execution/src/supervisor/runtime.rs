use super::{
    ExecutionCompletionResult, ExecutionError, ExecutionFailureCode, ExecutionId,
    ExecutionLaunchKind, ExecutionOutcome, ExecutionOutputEvent, ExecutionOutputEventKey,
    ExecutionOutputRead, ExecutionRequest, ExecutionRunner, ExecutionSupervisorError,
    ExecutionSupervisorEvent, ExecutionSupervisorShutdown, ExistingWorkspaceStateLayout,
    GeneratedPackageManifest, MAX_COMPLETION_BACKLOG, MAX_OUTPUT_EVENT_BACKLOG,
    MAX_RUST_CI_QUARANTINE, MAX_START_RECEIPTS, NativeExecutionClosure, NativePreSpawnRejection,
    NativeWorkspaceQuiescence, OUTPUT_POLL_QUANTUM, PackageVExecutableCapability,
    PreSpawnRejectionPhase, ProcessFinalization, Receiver, Response, RunningExecution,
    RustCiRuntimeFinalization, RustCiToolchainCapability, SupervisorOwnerToken, SupervisorReceive,
    SupervisorReceivePolicy, SupervisorRequest, SupervisorStartIdentity, SupervisorStartOutcome,
    SupervisorStartReceipt, SyncSender, TerminalEventKey, WorkspaceId,
    additional_quiescence_uncertainty, completion_backlog_count, is_exact_package_request,
    native_closure, rust_ci_completion_requires_quarantine, supervisor_receive_policy,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;

pub(super) struct ActiveExecution {
    pub(super) identity: SupervisorStartIdentity,
    pub(super) terminal_key: TerminalEventKey,
    pub(super) receipt_pending: bool,
    pub(super) workspace_id: WorkspaceId,
    pub(super) handle: RunningExecution,
    pub(super) terminal: bool,
    pub(super) terminal_event_acknowledged: bool,
    pub(super) launch_kind: ExecutionLaunchKind,
}

pub(super) struct StopWaiter {
    pub(super) cancelled: usize,
    pub(super) response: Response<usize>,
}

#[derive(Debug)]
pub(super) struct PendingOutputRead {
    pub(super) keys: Vec<ExecutionOutputEventKey>,
    pub(super) ack_key: ExecutionOutputEventKey,
}

pub(super) struct SupervisorRuntime {
    pub(super) runner: ExecutionRunner,
    pub(super) receiver: Receiver<SupervisorRequest>,
    pub(super) accepting: Arc<AtomicBool>,
    pub(super) owner: SupervisorOwnerToken,
    pub(super) active: HashMap<ExecutionId, ActiveExecution>,
    pub(super) start_receipts: HashMap<ExecutionId, SupervisorStartReceipt>,
    pub(super) active_rust_ci_workspaces: HashSet<WorkspaceId>,
    pub(super) quarantined_rust_ci_workspaces: HashSet<WorkspaceId>,
    pub(super) rust_ci_quarantine_saturated: bool,
    pub(super) next_terminal_generation: u64,
    pub(super) events: VecDeque<ExecutionSupervisorEvent>,
    pub(super) output_events: VecDeque<ExecutionOutputEvent>,
    pub(super) output_poll_cursor: Option<ExecutionId>,
    pub(super) pending_output_read: Option<PendingOutputRead>,
    pub(super) stop_waiters: Vec<StopWaiter>,
    pub(super) shutdown: Option<(usize, Option<SyncSender<ExecutionSupervisorShutdown>>)>,
}

impl SupervisorRuntime {
    pub(super) fn new(
        runner: ExecutionRunner,
        receiver: Receiver<SupervisorRequest>,
        accepting: Arc<AtomicBool>,
    ) -> Self {
        let owner = SupervisorOwnerToken::new(Arc::clone(&accepting));
        Self {
            runner,
            receiver,
            accepting,
            owner,
            active: HashMap::new(),
            start_receipts: HashMap::new(),
            active_rust_ci_workspaces: HashSet::new(),
            quarantined_rust_ci_workspaces: HashSet::new(),
            rust_ci_quarantine_saturated: false,
            next_terminal_generation: 0,
            events: VecDeque::new(),
            output_events: VecDeque::new(),
            output_poll_cursor: None,
            pending_output_read: None,
            stop_waiters: Vec::new(),
            shutdown: None,
        }
    }

    pub(super) fn run(mut self) {
        loop {
            self.poll_completions();
            self.finish_drains();
            if self.shutdown.is_some() && !self.has_live_processes() {
                self.finish_shutdown();
                break;
            }
            match self.receive_request() {
                SupervisorReceive::Request(request) => self.handle_request(*request),
                SupervisorReceive::Timeout => {}
                SupervisorReceive::Disconnected => {
                    self.accepting.store(false, Ordering::Release);
                    self.begin_shutdown(None);
                }
            }
        }
        self.accepting.store(false, Ordering::Release);
    }

    pub(super) fn receive_request(&self) -> SupervisorReceive {
        match self.receive_policy() {
            SupervisorReceivePolicy::BlockUntilRequest => self
                .receiver
                .recv()
                .map_or(SupervisorReceive::Disconnected, |request| {
                    SupervisorReceive::Request(Box::new(request))
                }),
            SupervisorReceivePolicy::Poll(interval) => match self.receiver.recv_timeout(interval) {
                Ok(request) => SupervisorReceive::Request(Box::new(request)),
                Err(RecvTimeoutError::Timeout) => SupervisorReceive::Timeout,
                Err(RecvTimeoutError::Disconnected) => SupervisorReceive::Disconnected,
            },
        }
    }

    pub(super) fn receive_policy(&self) -> SupervisorReceivePolicy {
        supervisor_receive_policy(!self.active.is_empty(), self.shutdown.is_some())
    }

    pub(super) fn handle_request(&mut self, request: SupervisorRequest) {
        match request {
            SupervisorRequest::ObserveWorkspaceQuiescence {
                workspace_id,
                response,
            } => {
                let proof = self.observe_workspace_quiescence(workspace_id);
                let _ignored = response.send(Ok(proof));
            }
            SupervisorRequest::ObserveNativeRejection { identity, response } => {
                let proof = self.observe_native_rejection(*identity);
                let _ignored = response.send(proof);
            }
            SupervisorRequest::Start {
                identity,
                layout,
                request,
                launch_kind,
                rust_ci_capability,
                package_verification,
                verification_input,
                response,
            } => {
                let result = self.start_execution(
                    &layout,
                    *identity,
                    *request,
                    launch_kind,
                    rust_ci_capability.as_deref(),
                    package_verification,
                    verification_input.map(|input| *input),
                );
                let _ignored = response.send(result);
            }
            SupervisorRequest::ObserveStart { identity, response } => {
                let result = self.observe_start(*identity);
                let _ignored = response.send(result);
            }
            SupervisorRequest::AcknowledgeStart { identity, response } => {
                let result = self.acknowledge_start(*identity);
                let _ignored = response.send(result);
            }
            SupervisorRequest::Cancel { id, response } => {
                let result = self.cancel_one(id);
                let _ignored = response.send(result);
            }
            SupervisorRequest::CancelWorkspace {
                workspace_id,
                response,
            } => {
                let result = self.cancel_matching(|active| active.workspace_id == workspace_id);
                let _ignored = response.send(result);
            }
            SupervisorRequest::StopAll { response } => {
                let cancelled = self.cancel_matching(|_| true).unwrap_or(0);
                self.stop_waiters.push(StopWaiter {
                    cancelled,
                    response,
                });
                self.finish_drains();
            }
            SupervisorRequest::PeekTerminalEvents { maximum, response } => {
                let events = self.events.iter().take(maximum).cloned().collect();
                let _ignored = response.send(Ok(events));
            }
            SupervisorRequest::ObserveTerminalEvent {
                key,
                identity,
                response,
            } => {
                let event = self.observe_terminal_event(&key, identity);
                let _ignored = response.send(event);
            }
            SupervisorRequest::ObserveNativeClosure { event, response } => {
                let closure = self.observe_native_closure(*event);
                let _ignored = response.send(closure);
            }
            SupervisorRequest::AcknowledgeTerminalEvent {
                key,
                identity,
                response,
            } => {
                let acknowledged = self.acknowledge_terminal_event(&key, identity);
                let _ignored = response.send(acknowledged);
            }
            SupervisorRequest::ReadOutputEvents { maximum, response } => {
                let result = self.read_output_events(maximum);
                let _ignored = response.send(Ok(result));
            }
            SupervisorRequest::AckOutputEvents { key, response } => {
                let result = self.ack_output_events(key);
                let _ignored = response.send(result);
            }
            SupervisorRequest::HasPendingOutput { id, response } => {
                let _ignored = response.send(Ok(self.has_pending_output(id)));
            }
            SupervisorRequest::Shutdown { response } => {
                self.accepting.store(false, Ordering::Release);
                self.begin_shutdown(Some(response));
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn start_execution(
        &mut self,
        layout: &ExistingWorkspaceStateLayout,
        identity: SupervisorStartIdentity,
        request: ExecutionRequest,
        launch_kind: ExecutionLaunchKind,
        rust_ci_capability: Option<&RustCiToolchainCapability>,
        package_verification: bool,
        verification_input: Option<forge_workspace::PublishedVerificationInput>,
    ) -> Result<ExecutionId, ExecutionSupervisorError> {
        if package_verification {
            let Some(input) = verification_input.as_ref() else {
                return Err(ExecutionError::VerificationInputMismatch.into());
            };
            let capability = PackageVExecutableCapability::prepare_current()
                .map_err(ExecutionError::PackageVExecutable)?;
            capability
                .revalidate()
                .map_err(ExecutionError::PackageVExecutable)?;
            if launch_kind != ExecutionLaunchKind::Baseline
                || !is_exact_package_request(&request, &capability)
            {
                return Err(ExecutionError::VerificationInputMismatch.into());
            }
            input
                .validate()
                .map_err(ExecutionError::VerificationInput)?;
        }
        identity.validate_semantic_against(&request, launch_kind, verification_input.as_ref())?;
        let id = identity.execution_id();
        if let Some(receipt) = self.start_receipts.get(&id) {
            return converge_start_receipt(identity, *receipt);
        }
        if let Some(active_identity) = self.active.get(&id).map(|active| active.identity) {
            if active_identity == identity {
                if let Some(active) = self.active.get_mut(&id) {
                    active.receipt_pending = true;
                }
                return Ok(id);
            }
            return Err(ExecutionSupervisorError::StartIdentityMismatch { id });
        }
        if self.start_receipts.len() >= MAX_START_RECEIPTS {
            return Err(ExecutionSupervisorError::StartReceiptCapacity);
        }
        if let Some((error, phase)) = self.pre_runner_rejection(layout, identity) {
            return self.reject_pre_spawn_baseline(identity, error, phase);
        }
        let workspace_id = request.workspace_id();
        if launch_uses_rust_ci(launch_kind)
            && let Err(error) = self.ensure_rust_ci_workspace_available(workspace_id)
        {
            return self.reject_start(identity, error);
        }
        let terminal_key = match self.allocate_terminal_key(id) {
            Ok(key) => key,
            Err(error) => {
                return self.reject_pre_spawn_baseline(
                    identity,
                    error,
                    PreSpawnRejectionPhase::TerminalGenerationExhaustion,
                );
            }
        };
        let handle_result = match verification_input {
            Some(input) => {
                if package_verification {
                    self.runner
                        .spawn_package_verification(layout, request, input)
                } else {
                    let Some(capability) = rust_ci_capability else {
                        return self.reject_start(
                            identity,
                            ExecutionError::RustCiCapabilityRequired.into(),
                        );
                    };
                    self.runner.spawn_verification_with_launch_kind(
                        layout,
                        request,
                        launch_kind,
                        capability,
                        input,
                    )
                }
            }
            None => {
                self.runner
                    .spawn_with_launch_kind(layout, request, launch_kind, rust_ci_capability)
            }
        };
        let handle = match self.finish_spawn_admission(workspace_id, launch_kind, handle_result) {
            Ok(handle) => handle,
            Err(error) => return self.reject_start(identity, error),
        };
        self.active.insert(
            id,
            ActiveExecution {
                identity,
                terminal_key,
                receipt_pending: false,
                workspace_id,
                handle,
                terminal: false,
                terminal_event_acknowledged: false,
                launch_kind,
            },
        );
        if launch_uses_rust_ci(launch_kind) {
            self.active_rust_ci_workspaces.insert(workspace_id);
        }
        let _previous = self
            .start_receipts
            .insert(id, SupervisorStartReceipt::accepted(identity));
        Ok(id)
    }

    pub(super) fn pre_runner_rejection(
        &self,
        layout: &ExistingWorkspaceStateLayout,
        identity: SupervisorStartIdentity,
    ) -> Option<(ExecutionSupervisorError, PreSpawnRejectionPhase)> {
        if let Err(error) = identity.validate_root_against(layout) {
            return Some((error, PreSpawnRejectionPhase::RootValidation));
        }
        if self.shutdown.is_some() || !self.stop_waiters.is_empty() {
            return Some((
                ExecutionSupervisorError::Draining,
                PreSpawnRejectionPhase::Draining,
            ));
        }
        let backlog = completion_backlog_count(
            self.active.len(),
            self.events
                .iter()
                .map(ExecutionSupervisorEvent::execution_id),
            |id| self.active.contains_key(&id),
        );
        if backlog >= MAX_COMPLETION_BACKLOG {
            return Some((
                ExecutionSupervisorError::CompletionBacklog,
                PreSpawnRejectionPhase::CompletionBacklog,
            ));
        }
        None
    }

    pub(super) fn allocate_terminal_key(
        &mut self,
        execution_id: ExecutionId,
    ) -> Result<TerminalEventKey, ExecutionSupervisorError> {
        let generation = self
            .next_terminal_generation
            .checked_add(1)
            .ok_or(ExecutionSupervisorError::TerminalEventGenerationExhausted { execution_id })?;
        self.next_terminal_generation = generation;
        Ok(TerminalEventKey::new(
            self.owner.clone(),
            execution_id,
            generation,
        ))
    }

    pub(super) fn reject_start(
        &mut self,
        identity: SupervisorStartIdentity,
        error: ExecutionSupervisorError,
    ) -> Result<ExecutionId, ExecutionSupervisorError> {
        self.reject_start_with_phase(identity, error, None)
    }

    pub(super) fn reject_pre_spawn_baseline(
        &mut self,
        identity: SupervisorStartIdentity,
        error: ExecutionSupervisorError,
        phase: PreSpawnRejectionPhase,
    ) -> Result<ExecutionId, ExecutionSupervisorError> {
        if identity.launch_kind() == ExecutionLaunchKind::Baseline {
            self.reject_start_with_phase(identity, error, Some(phase))
        } else {
            self.reject_start(identity, error)
        }
    }

    pub(super) fn reject_start_with_phase(
        &mut self,
        identity: SupervisorStartIdentity,
        error: ExecutionSupervisorError,
        pre_spawn_rejection: Option<PreSpawnRejectionPhase>,
    ) -> Result<ExecutionId, ExecutionSupervisorError> {
        let failure_code = start_failure_code(&error);
        let _previous = self.start_receipts.insert(
            identity.execution_id(),
            SupervisorStartReceipt::rejected(identity, failure_code, pre_spawn_rejection),
        );
        Err(error)
    }

    pub(super) fn observe_start(
        &self,
        identity: SupervisorStartIdentity,
    ) -> Result<Option<SupervisorStartReceipt>, ExecutionSupervisorError> {
        if let Some(receipt) = self.start_receipts.get(&identity.execution_id()) {
            if receipt.identity() != identity {
                return Err(ExecutionSupervisorError::StartIdentityMismatch {
                    id: identity.execution_id(),
                });
            }
            return Ok(Some(*receipt));
        }
        let Some(active) = self.active.get(&identity.execution_id()) else {
            return Ok(None);
        };
        if active.identity != identity {
            return Err(ExecutionSupervisorError::StartIdentityMismatch {
                id: identity.execution_id(),
            });
        }
        if active.receipt_pending {
            return Ok(Some(SupervisorStartReceipt::accepted(identity)));
        }
        Ok(None)
    }

    pub(super) fn observe_native_rejection(
        &self,
        identity: SupervisorStartIdentity,
    ) -> Result<Option<NativePreSpawnRejection>, ExecutionSupervisorError> {
        let Some(receipt) = self.start_receipts.get(&identity.execution_id()) else {
            return Ok(None);
        };
        if receipt.identity() != identity {
            return Err(ExecutionSupervisorError::StartIdentityMismatch {
                id: identity.execution_id(),
            });
        }
        if identity.launch_kind() != ExecutionLaunchKind::Baseline
            || receipt.pre_spawn_rejection.is_none()
            || self.active.contains_key(&identity.execution_id())
        {
            return Ok(None);
        }
        let SupervisorStartOutcome::Rejected { failure_code } = receipt.outcome() else {
            return Ok(None);
        };
        Ok(Some(NativePreSpawnRejection::new(
            identity,
            failure_code,
            self.owner.clone(),
        )))
    }

    pub(super) fn acknowledge_start(
        &mut self,
        identity: SupervisorStartIdentity,
    ) -> Result<bool, ExecutionSupervisorError> {
        if let Some(receipt) = self.start_receipts.get(&identity.execution_id()).copied() {
            if receipt.identity() != identity {
                return Err(ExecutionSupervisorError::StartIdentityMismatch {
                    id: identity.execution_id(),
                });
            }
            let _removed = self.start_receipts.remove(&identity.execution_id());
            return Ok(true);
        }
        let Some(active) = self.active.get_mut(&identity.execution_id()) else {
            return Ok(false);
        };
        if active.identity != identity {
            return Err(ExecutionSupervisorError::StartIdentityMismatch {
                id: identity.execution_id(),
            });
        }
        if !active.receipt_pending {
            return Ok(false);
        }
        active.receipt_pending = false;
        Ok(true)
    }

    pub(super) fn finish_spawn_admission(
        &mut self,
        workspace_id: WorkspaceId,
        launch_kind: ExecutionLaunchKind,
        result: Result<RunningExecution, ExecutionError>,
    ) -> Result<RunningExecution, ExecutionSupervisorError> {
        match result {
            Ok(handle) => Ok(handle),
            Err(error) => {
                // Preparation can fail after creating owned runtime files.
                // A failed cleanup has no RunningExecution finalization event;
                // fence the Workspace here instead of losing that evidence.
                if launch_uses_rust_ci(launch_kind)
                    && matches!(&error, ExecutionError::RustCiCleanup(_))
                {
                    let _ignored = self.quarantine_rust_ci_workspace(workspace_id);
                }
                Err(error.into())
            }
        }
    }

    pub(super) fn ensure_rust_ci_workspace_available(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<(), ExecutionSupervisorError> {
        if self.rust_ci_quarantine_saturated
            || self.quarantined_rust_ci_workspaces.contains(&workspace_id)
            || self.active_rust_ci_workspaces.contains(&workspace_id)
        {
            return Err(ExecutionSupervisorError::RustCiWorkspaceCapacity(
                workspace_id,
            ));
        }
        Ok(())
    }

    pub(super) fn quarantine_rust_ci_workspace(
        &mut self,
        workspace_id: WorkspaceId,
    ) -> Result<(), ExecutionSupervisorError> {
        if self.quarantined_rust_ci_workspaces.contains(&workspace_id) {
            return Ok(());
        }
        if self.rust_ci_quarantine_saturated
            || self.quarantined_rust_ci_workspaces.len() >= MAX_RUST_CI_QUARANTINE
        {
            self.rust_ci_quarantine_saturated = true;
            return Err(ExecutionSupervisorError::RustCiWorkspaceCapacity(
                workspace_id,
            ));
        }
        self.quarantined_rust_ci_workspaces.insert(workspace_id);
        Ok(())
    }

    pub(super) fn finalize_rust_ci_workspace(
        &mut self,
        workspace_id: WorkspaceId,
        process_finalization: Option<ProcessFinalization>,
        runtime_finalization: Option<RustCiRuntimeFinalization>,
    ) {
        self.active_rust_ci_workspaces.remove(&workspace_id);
        if rust_ci_completion_requires_quarantine(process_finalization, runtime_finalization) {
            let _ignored = self.quarantine_rust_ci_workspace(workspace_id);
        }
    }

    pub(super) fn read_output_events(&mut self, maximum: usize) -> ExecutionOutputRead {
        if let Some(pending) = &self.pending_output_read {
            let events: Vec<_> = self
                .output_events
                .iter()
                .take(pending.keys.len())
                .cloned()
                .collect();
            return ExecutionOutputRead::new(events);
        }
        self.poll_output_events();
        let events: Vec<_> = self.output_events.iter().take(maximum).cloned().collect();
        let Some(ack_key) = events.last().map(ExecutionOutputEvent::key) else {
            return ExecutionOutputRead::empty();
        };
        self.pending_output_read = Some(PendingOutputRead {
            keys: events.iter().map(ExecutionOutputEvent::key).collect(),
            ack_key,
        });
        ExecutionOutputRead::new(events)
    }

    pub(super) fn ack_output_events(
        &mut self,
        key: ExecutionOutputEventKey,
    ) -> Result<usize, ExecutionSupervisorError> {
        let Some(pending) = &self.pending_output_read else {
            return Err(ExecutionSupervisorError::OutputAckWithoutRead);
        };
        if pending.ack_key != key {
            return Err(ExecutionSupervisorError::OutputAckMismatch {
                expected: pending.ack_key,
                actual: key,
            });
        }
        for (index, expected_key) in pending.keys.iter().enumerate() {
            let Some(actual) = self.output_events.get(index) else {
                return Err(ExecutionSupervisorError::OutputReadInvalidated);
            };
            if actual.key() != *expected_key {
                return Err(ExecutionSupervisorError::OutputReadInvalidated);
            }
        }
        let count = pending.keys.len();
        let _acknowledged: Vec<_> = self.output_events.drain(..count).collect();
        self.pending_output_read = None;
        self.poll_output_events();
        Ok(count)
    }

    pub(super) fn observe_terminal_event(
        &self,
        key: &TerminalEventKey,
        identity: SupervisorStartIdentity,
    ) -> Result<Option<ExecutionSupervisorEvent>, ExecutionSupervisorError> {
        if !key.has_owner(&self.owner) {
            return Err(ExecutionSupervisorError::TerminalEventOwnerMismatch {
                execution_id: key.execution_id,
            });
        }
        let Some(event) = self.events.iter().find(|event| &event.key == key) else {
            return Ok(None);
        };
        if event.identity != identity {
            return Err(ExecutionSupervisorError::TerminalEventIdentityMismatch {
                execution_id: key.execution_id,
            });
        }
        Ok(Some(event.clone()))
    }

    pub(super) fn observe_native_closure(
        &self,
        event: ExecutionSupervisorEvent,
    ) -> Result<Option<NativeExecutionClosure>, ExecutionSupervisorError> {
        if !event.has_owner(&self.owner) {
            return Err(ExecutionSupervisorError::NativeClosureOwnerMismatch {
                execution_id: event.execution_id,
            });
        }
        let Some(retained) = self
            .events
            .iter()
            .find(|retained| retained.key == event.key)
        else {
            return Ok(None);
        };
        if retained.identity != event.identity {
            return Err(ExecutionSupervisorError::TerminalEventIdentityMismatch {
                execution_id: event.execution_id,
            });
        }
        if retained != &event {
            return Err(ExecutionSupervisorError::NativeClosureEventMismatch {
                execution_id: event.execution_id,
            });
        }
        let Some(active) = self.active.get(&event.execution_id) else {
            return Ok(None);
        };
        if active.terminal_key != event.key
            || active.identity != event.identity
            || !active.terminal
            || active.terminal_event_acknowledged
        {
            return Ok(None);
        }
        let Some((process, runtime)) = native_closure::dispositions(
            active.handle.process_finalization(),
            active.handle.rust_ci_runtime_finalization(),
            active.launch_kind,
        ) else {
            return Ok(None);
        };
        if active.launch_kind == ExecutionLaunchKind::RustCiGeneratedPackage
            && (event.result.is_err() || event.generated_package.is_none())
        {
            return Ok(None);
        }
        if !active.handle.output_events_complete()
            || self
                .output_events
                .iter()
                .any(|output| output.execution_id() == event.execution_id)
            || self.pending_output_read.as_ref().is_some_and(|pending| {
                pending
                    .keys
                    .iter()
                    .any(|key| key.execution_id() == event.execution_id)
            })
        {
            return Ok(None);
        }
        let Some(output_cursor) = active.handle.sealed_output_cursor() else {
            return Ok(None);
        };
        Ok(Some(NativeExecutionClosure::from_parts(
            event,
            output_cursor,
            process,
            runtime,
        )))
    }

    pub(super) fn acknowledge_terminal_event(
        &mut self,
        key: &TerminalEventKey,
        identity: SupervisorStartIdentity,
    ) -> Result<bool, ExecutionSupervisorError> {
        if !key.has_owner(&self.owner) {
            return Err(ExecutionSupervisorError::TerminalEventOwnerMismatch {
                execution_id: key.execution_id,
            });
        }
        let Some(index) = self.events.iter().position(|event| &event.key == key) else {
            return Ok(false);
        };
        if self.events[index].identity != identity {
            return Err(ExecutionSupervisorError::TerminalEventIdentityMismatch {
                execution_id: key.execution_id,
            });
        }
        let _removed = self.events.remove(index);
        if let Some(active) = self.active.get_mut(&key.execution_id)
            && &active.terminal_key == key
            && active.identity == identity
        {
            active.terminal_event_acknowledged = true;
        }
        Ok(true)
    }

    pub(super) fn observe_workspace_quiescence(
        &self,
        workspace_id: WorkspaceId,
    ) -> Option<NativeWorkspaceQuiescence> {
        if self
            .active
            .values()
            .any(|active| active.workspace_id == workspace_id)
            || self
                .events
                .iter()
                .any(|event| event.workspace_id == workspace_id)
            || self
                .start_receipts
                .values()
                .any(|receipt| receipt.identity().workspace_id() == workspace_id)
            || self.active_rust_ci_workspaces.contains(&workspace_id)
            || self.quarantined_rust_ci_workspaces.contains(&workspace_id)
            || self.rust_ci_quarantine_saturated
        {
            return None;
        }
        Some(NativeWorkspaceQuiescence::new(
            workspace_id,
            self.owner.clone(),
        ))
    }

    pub(super) fn has_pending_output(&self, id: ExecutionId) -> bool {
        self.output_events
            .iter()
            .any(|event| event.execution_id() == id)
            || self
                .active
                .get(&id)
                .is_some_and(|active| !active.handle.output_events_complete())
    }

    pub(super) fn cancel_one(&mut self, id: ExecutionId) -> Result<bool, ExecutionSupervisorError> {
        let Some(active) = self.active.get(&id) else {
            return Ok(false);
        };
        if active.terminal {
            return Ok(false);
        }
        active.handle.cancel()?;
        Ok(true)
    }

    pub(super) fn cancel_matching(
        &mut self,
        predicate: impl Fn(&ActiveExecution) -> bool,
    ) -> Result<usize, ExecutionSupervisorError> {
        let mut cancelled = 0;
        for active in self
            .active
            .values()
            .filter(|active| !active.terminal && predicate(active))
        {
            active.handle.cancel()?;
            cancelled += 1;
        }
        Ok(cancelled)
    }

    pub(super) fn poll_completions(&mut self) {
        self.poll_output_events();
        let ids: Vec<_> = self.active.keys().copied().collect();
        for id in ids {
            let Some(active) = self.active.get_mut(&id) else {
                continue;
            };
            if active.terminal {
                continue;
            }
            let completion = active
                .handle
                .try_wait_completion()
                .map_err(|error| error.failure_code());
            let terminal = match completion {
                Ok(Some(completion)) => Some(Ok(completion)),
                Ok(None) => None,
                Err(failure) => Some(Err(failure)),
            };
            let Some(completion) = terminal else {
                continue;
            };
            let process_finalization = active.handle.process_finalization();
            let runtime_finalization = active.handle.rust_ci_runtime_finalization();
            let identity = active.identity;
            let terminal_key = active.terminal_key.clone();
            let workspace_id = active.workspace_id;
            let launch_kind = active.launch_kind;
            active.terminal = true;
            if launch_uses_rust_ci(launch_kind) {
                self.finalize_rust_ci_workspace(
                    workspace_id,
                    process_finalization,
                    runtime_finalization,
                );
            }
            let (result, generated_package) = match completion {
                Ok(completion) => completion_event_parts(completion),
                Err(failure) => (Err(failure), None),
            };
            if additional_quiescence_uncertainty(
                launch_kind,
                process_finalization,
                result.is_err(),
                generated_package.is_some(),
            ) {
                // The existing bounded quarantine also fences quiescence when
                // process or generated-output cleanup cannot be established.
                let _quarantined = self.quarantine_rust_ci_workspace(workspace_id);
            }
            self.events.push_back(ExecutionSupervisorEvent {
                identity,
                key: terminal_key,
                workspace_id,
                execution_id: id,
                result,
                generated_package,
            });
        }
        self.poll_output_events();
        let completed_ids: Vec<_> = self
            .active
            .iter()
            .filter_map(|(id, active)| {
                (active.terminal
                    && active.terminal_event_acknowledged
                    && active.handle.output_events_complete()
                    && !self.has_pending_output(*id)
                    && !self.pending_output_read.as_ref().is_some_and(|pending| {
                        pending.keys.iter().any(|key| key.execution_id() == *id)
                    })
                    && !active.receipt_pending)
                    .then_some(*id)
            })
            .collect();
        for id in completed_ids {
            if let Some(active) = self.active.get(&id)
                && active.handle.sealed_output_cursor().is_none()
            {
                let workspace_id = active.workspace_id;
                let _quarantined = self.quarantine_rust_ci_workspace(workspace_id);
            }
            let _removed = self.active.remove(&id);
        }
    }

    pub(super) fn finish_drains(&mut self) {
        if self.has_live_processes() {
            return;
        }
        for waiter in self.stop_waiters.drain(..) {
            let _ignored = waiter.response.send(Ok(waiter.cancelled));
        }
    }

    pub(super) fn begin_shutdown(
        &mut self,
        response: Option<SyncSender<ExecutionSupervisorShutdown>>,
    ) {
        if self.shutdown.is_some() {
            return;
        }
        let cancelled = self.cancel_matching(|_| true).unwrap_or(0);
        self.shutdown = Some((cancelled, response));
    }

    pub(super) fn finish_shutdown(&mut self) {
        let Some((active_cancelled, response)) = self.shutdown.take() else {
            return;
        };
        self.poll_output_events();
        let mut output_events: Vec<_> = self.output_events.drain(..).collect();
        for active in self.active.values_mut() {
            output_events.extend(active.handle.drain_output_events(MAX_OUTPUT_EVENT_BACKLOG));
        }
        self.active.clear();
        self.active_rust_ci_workspaces.clear();
        let report = ExecutionSupervisorShutdown {
            active_cancelled,
            events: self.events.drain(..).collect(),
            output_events,
        };
        if let Some(response) = response {
            let _ignored = response.send(report);
        }
    }

    pub(super) fn has_live_processes(&self) -> bool {
        self.active.values().any(|active| !active.terminal)
    }

    pub(super) fn poll_output_events(&mut self) {
        if self.output_events.len() >= MAX_OUTPUT_EVENT_BACKLOG {
            return;
        }
        let mut ids: Vec<_> = self.active.keys().copied().collect();
        ids.sort_unstable();
        if ids.is_empty() {
            return;
        }
        let start = self
            .output_poll_cursor
            .and_then(|cursor| ids.iter().position(|id| *id == cursor))
            .map_or(0, |index| (index + 1) % ids.len());
        for offset in 0..ids.len() {
            let remaining = MAX_OUTPUT_EVENT_BACKLOG.saturating_sub(self.output_events.len());
            if remaining == 0 {
                break;
            }
            let id = ids[(start + offset) % ids.len()];
            let Some(active) = self.active.get_mut(&id) else {
                continue;
            };
            let quantum = remaining.min(OUTPUT_POLL_QUANTUM);
            self.output_events
                .extend(active.handle.drain_output_events(quantum));
            self.output_poll_cursor = Some(id);
        }
    }
}

pub(super) const fn launch_uses_rust_ci(launch_kind: ExecutionLaunchKind) -> bool {
    matches!(
        launch_kind,
        ExecutionLaunchKind::RustCi | ExecutionLaunchKind::RustCiGeneratedPackage
    )
}

pub(super) fn converge_start_receipt(
    identity: SupervisorStartIdentity,
    receipt: SupervisorStartReceipt,
) -> Result<ExecutionId, ExecutionSupervisorError> {
    if receipt.identity() != identity {
        return Err(ExecutionSupervisorError::StartIdentityMismatch {
            id: identity.execution_id(),
        });
    }
    match receipt.outcome() {
        SupervisorStartOutcome::Accepted => Ok(identity.execution_id()),
        SupervisorStartOutcome::Rejected { failure_code } => {
            Err(ExecutionSupervisorError::StartRejected { failure_code })
        }
    }
}

pub(super) fn start_failure_code(error: &ExecutionSupervisorError) -> ExecutionFailureCode {
    match error {
        ExecutionSupervisorError::Execution(error) => error.failure_code(),
        ExecutionSupervisorError::Draining
        | ExecutionSupervisorError::CompletionBacklog
        | ExecutionSupervisorError::DuplicateExecution(_)
        | ExecutionSupervisorError::RustCiWorkspaceCapacity(_)
        | ExecutionSupervisorError::StartReceiptCapacity
        | ExecutionSupervisorError::TerminalEventGenerationExhausted { .. }
        | ExecutionSupervisorError::StartIdentityMismatch { .. } => ExecutionFailureCode::Admission,
        ExecutionSupervisorError::StartRejected { failure_code } => *failure_code,
        _ => ExecutionFailureCode::Supervision,
    }
}

pub(super) fn completion_event_parts(
    completion: ExecutionCompletionResult,
) -> (
    Result<ExecutionOutcome, ExecutionFailureCode>,
    Option<GeneratedPackageManifest>,
) {
    let generated_package = completion.generated_package();
    (Ok(completion.into_outcome()), generated_package)
}
