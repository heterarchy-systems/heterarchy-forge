use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use forge_domain::{
    ActivityId, ExecutionFailureCode, ExecutionId, ExecutionOutcome, ExecutionOutputEvent,
    ExecutionOutputEventKey, ExecutionOutputRead, ExecutionRequest, ExecutionRequestDigest,
    GeneratedPackageManifest, VerificationInputEvidence, WorkspaceId, WorkspaceRootFingerprint,
};
use forge_workspace::ExistingWorkspaceStateLayout;
use thiserror::Error;

use crate::package_v::{PackageVExecutableCapability, is_exact_package_request};
use crate::runner::{ProcessFinalization, RustCiRuntimeFinalization};
use crate::{
    ExecutionCompletionResult, ExecutionError, ExecutionRunner, MAX_OUTPUT_EVENT_BACKLOG,
    RunningExecution,
};
use crate::{ExecutionLaunchKind, RustCiToolchainCapability};

mod native_closure;
mod pre_spawn_rejection;
mod runtime;
use runtime::{SupervisorRuntime, launch_uses_rust_ci};

use native_closure::SupervisorOwnerToken;
pub use native_closure::{
    NativeExecutionClosure, NativeWorkspaceQuiescence, ProcessDisposition, RuntimeDisposition,
};
pub use pre_spawn_rejection::NativePreSpawnRejection;
use pre_spawn_rejection::PreSpawnRejectionPhase;

const SUPERVISOR_QUEUE_CAPACITY: usize = 32;
const MAX_COMPLETION_BACKLOG: usize = 64;
const MAX_START_RECEIPTS: usize = 64;
const MAX_RUST_CI_QUARANTINE: usize = 64;
const OUTPUT_POLL_QUANTUM: usize = 8;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const THREAD_NAME: &str = "heterarchy-forge-execution-supervisor";

fn rust_ci_completion_requires_quarantine(
    process_finalization: Option<ProcessFinalization>,
    runtime_finalization: Option<RustCiRuntimeFinalization>,
) -> bool {
    let process_uncertain =
        process_finalization.is_none_or(ProcessFinalization::requires_rust_ci_quarantine);
    let runtime_uncertain = runtime_finalization.is_none_or(|finalization| {
        finalization.requires_rust_ci_quarantine()
            || matches!(finalization, RustCiRuntimeFinalization::NotApplicable)
    });
    process_uncertain || runtime_uncertain
}

fn additional_quiescence_uncertainty(
    launch_kind: ExecutionLaunchKind,
    process: Option<ProcessFinalization>,
    failed: bool,
    has_manifest: bool,
) -> bool {
    (!launch_uses_rust_ci(launch_kind)
        && process.is_none_or(ProcessFinalization::requires_rust_ci_quarantine))
        || (launch_kind == ExecutionLaunchKind::RustCiGeneratedPackage && (failed || !has_manifest))
}

fn completion_backlog_count<I, F>(active_count: usize, event_ids: I, active_contains: F) -> usize
where
    I: IntoIterator<Item = ExecutionId>,
    F: Fn(ExecutionId) -> bool,
{
    let event_ids: HashSet<_> = event_ids.into_iter().collect();
    let retained_terminal_owners = event_ids
        .iter()
        .filter(|execution_id| active_contains(**execution_id))
        .count();
    active_count
        .saturating_add(event_ids.len())
        .saturating_sub(retained_terminal_owners)
}

type Response<T> = SyncSender<Result<T, ExecutionSupervisorError>>;

/// Exact non-serializable identity of one native supervisor Start.
///
/// The identity carries only bounded semantic and physical binding evidence;
/// it never carries a path or request payload.  Its redacted Debug output is
/// suitable for local diagnostics without exposing digest or root bytes.
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SupervisorStartIdentity {
    execution_id: ExecutionId,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    request_digest: ExecutionRequestDigest,
    launch_kind: ExecutionLaunchKind,
    root_fingerprint: WorkspaceRootFingerprint,
    verification_input: Option<VerificationInputEvidence>,
}

impl std::fmt::Debug for SupervisorStartIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SupervisorStartIdentity")
            .field("execution_id", &self.execution_id)
            .field("workspace_id", &self.workspace_id)
            .field("activity_id", &self.activity_id)
            .field("launch_kind", &self.launch_kind)
            .field(
                "verification_input_present",
                &self.verification_input.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl SupervisorStartIdentity {
    /// Capture the exact identity before the Start request crosses the native
    /// supervisor channel or any owned value is moved.
    pub fn capture(
        layout: &ExistingWorkspaceStateLayout,
        request: &ExecutionRequest,
        launch_kind: ExecutionLaunchKind,
        verification_input: Option<&forge_workspace::PublishedVerificationInput>,
    ) -> Result<Self, ExecutionSupervisorError> {
        let root_fingerprint = layout
            .root_fingerprint()
            .map_err(ExecutionError::InspectRootFingerprint)?;
        let verification_input = verification_input
            .map(|input| {
                VerificationInputEvidence::new(input.id(), input.manifest())
                    .map_err(|_| ExecutionError::VerificationInputMismatch)
            })
            .transpose()?;
        Ok(Self {
            execution_id: request.id(),
            workspace_id: request.workspace_id(),
            activity_id: request.activity_id(),
            request_digest: crate::execution_request_digest(request),
            launch_kind,
            root_fingerprint,
            verification_input,
        })
    }

    pub const fn execution_id(self) -> ExecutionId {
        self.execution_id
    }

    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }

    pub const fn request_digest(self) -> ExecutionRequestDigest {
        self.request_digest
    }

    pub const fn launch_kind(self) -> ExecutionLaunchKind {
        self.launch_kind
    }

    pub const fn root_fingerprint(self) -> WorkspaceRootFingerprint {
        self.root_fingerprint
    }

    pub const fn verification_input(self) -> Option<VerificationInputEvidence> {
        self.verification_input
    }

    fn validate_semantic_against(
        self,
        request: &ExecutionRequest,
        launch_kind: ExecutionLaunchKind,
        verification_input: Option<&forge_workspace::PublishedVerificationInput>,
    ) -> Result<(), ExecutionSupervisorError> {
        let expected_verification_input = verification_input
            .map(|input| VerificationInputEvidence::new(input.id(), input.manifest()))
            .transpose()
            .map_err(|_| ExecutionSupervisorError::StartIdentityMismatch {
                id: self.execution_id,
            })?;
        if self.execution_id == request.id()
            && self.workspace_id == request.workspace_id()
            && self.activity_id == request.activity_id()
            && self.request_digest == crate::execution_request_digest(request)
            && self.launch_kind == launch_kind
            && self.verification_input == expected_verification_input
        {
            Ok(())
        } else {
            Err(ExecutionSupervisorError::StartIdentityMismatch {
                id: self.execution_id,
            })
        }
    }

    fn validate_root_against(
        self,
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<(), ExecutionSupervisorError> {
        let observed = layout
            .root_fingerprint()
            .map_err(ExecutionError::InspectRootFingerprint)?;
        if observed == self.root_fingerprint {
            Ok(())
        } else {
            Err(ExecutionError::InvalidCwd.into())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupervisorStartOutcome {
    Accepted,
    Rejected { failure_code: ExecutionFailureCode },
}

#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SupervisorStartReceipt {
    identity: SupervisorStartIdentity,
    outcome: SupervisorStartOutcome,
    pre_spawn_rejection: Option<PreSpawnRejectionPhase>,
}

impl std::fmt::Debug for SupervisorStartReceipt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SupervisorStartReceipt")
            .field("identity", &self.identity)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

impl SupervisorStartReceipt {
    const fn accepted(identity: SupervisorStartIdentity) -> Self {
        Self {
            identity,
            outcome: SupervisorStartOutcome::Accepted,
            pre_spawn_rejection: None,
        }
    }

    const fn rejected(
        identity: SupervisorStartIdentity,
        failure_code: ExecutionFailureCode,
        pre_spawn_rejection: Option<PreSpawnRejectionPhase>,
    ) -> Self {
        Self {
            identity,
            outcome: SupervisorStartOutcome::Rejected { failure_code },
            pre_spawn_rejection,
        }
    }

    pub const fn identity(&self) -> SupervisorStartIdentity {
        self.identity
    }

    pub const fn outcome(&self) -> SupervisorStartOutcome {
        self.outcome
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SupervisorReceivePolicy {
    BlockUntilRequest,
    Poll(Duration),
}

fn supervisor_receive_policy(
    has_active_work: bool,
    is_draining_shutdown: bool,
) -> SupervisorReceivePolicy {
    if has_active_work || is_draining_shutdown {
        SupervisorReceivePolicy::Poll(POLL_INTERVAL)
    } else {
        SupervisorReceivePolicy::BlockUntilRequest
    }
}

enum SupervisorReceive {
    Request(Box<SupervisorRequest>),
    Timeout,
    Disconnected,
}

#[derive(Debug)]
enum SupervisorRequest {
    ObserveWorkspaceQuiescence {
        workspace_id: WorkspaceId,
        response: Response<Option<NativeWorkspaceQuiescence>>,
    },
    ObserveNativeRejection {
        identity: Box<SupervisorStartIdentity>,
        response: Response<Option<NativePreSpawnRejection>>,
    },
    Start {
        identity: Box<SupervisorStartIdentity>,
        layout: ExistingWorkspaceStateLayout,
        request: Box<ExecutionRequest>,
        launch_kind: ExecutionLaunchKind,
        rust_ci_capability: Option<Box<RustCiToolchainCapability>>,
        package_verification: bool,
        verification_input: Option<Box<forge_workspace::PublishedVerificationInput>>,
        response: Response<ExecutionId>,
    },
    Cancel {
        id: ExecutionId,
        response: Response<bool>,
    },
    CancelWorkspace {
        workspace_id: WorkspaceId,
        response: Response<usize>,
    },
    StopAll {
        response: Response<usize>,
    },
    PeekTerminalEvents {
        maximum: usize,
        response: Response<Vec<ExecutionSupervisorEvent>>,
    },
    ObserveTerminalEvent {
        key: TerminalEventKey,
        identity: SupervisorStartIdentity,
        response: Response<Option<ExecutionSupervisorEvent>>,
    },
    ObserveNativeClosure {
        event: Box<ExecutionSupervisorEvent>,
        response: Response<Option<NativeExecutionClosure>>,
    },
    AcknowledgeTerminalEvent {
        key: TerminalEventKey,
        identity: SupervisorStartIdentity,
        response: Response<bool>,
    },
    ReadOutputEvents {
        maximum: usize,
        response: Response<ExecutionOutputRead>,
    },
    ObserveStart {
        identity: Box<SupervisorStartIdentity>,
        response: Response<Option<SupervisorStartReceipt>>,
    },
    AcknowledgeStart {
        identity: Box<SupervisorStartIdentity>,
        response: Response<bool>,
    },
    AckOutputEvents {
        key: ExecutionOutputEventKey,
        response: Response<usize>,
    },
    HasPendingOutput {
        id: ExecutionId,
        response: Response<bool>,
    },
    Shutdown {
        response: SyncSender<ExecutionSupervisorShutdown>,
    },
}

/// Opaque identity for one terminal event retained by one supervisor owner.
///
/// Keys are deliberately non-serializable capability values. They are valid
/// only when sent back through the same live supervisor owner that created
/// them. The generation is redacted from diagnostics so a key remains a
/// bounded handoff token rather than a durable identity.
#[must_use]
#[derive(Clone, PartialEq, Eq)]
pub struct TerminalEventKey {
    owner: SupervisorOwnerToken,
    execution_id: ExecutionId,
    generation: u64,
}

impl std::fmt::Debug for TerminalEventKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TerminalEventKey")
            .field("execution_id", &self.execution_id)
            .field("generation", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl TerminalEventKey {
    fn new(owner: SupervisorOwnerToken, execution_id: ExecutionId, generation: u64) -> Self {
        Self {
            owner,
            execution_id,
            generation,
        }
    }

    fn has_owner(&self, owner: &SupervisorOwnerToken) -> bool {
        self.owner.same_owner(owner)
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionSupervisorEvent {
    identity: SupervisorStartIdentity,
    key: TerminalEventKey,
    workspace_id: WorkspaceId,
    execution_id: ExecutionId,
    result: Result<ExecutionOutcome, ExecutionFailureCode>,
    generated_package: Option<GeneratedPackageManifest>,
}

impl ExecutionSupervisorEvent {
    pub const fn identity(&self) -> SupervisorStartIdentity {
        self.identity
    }

    pub fn key(&self) -> TerminalEventKey {
        self.key.clone()
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    pub const fn result(&self) -> &Result<ExecutionOutcome, ExecutionFailureCode> {
        &self.result
    }

    pub fn into_result(self) -> Result<ExecutionOutcome, ExecutionFailureCode> {
        self.result
    }

    pub const fn generated_package(&self) -> Option<GeneratedPackageManifest> {
        self.generated_package
    }

    pub fn into_parts(
        self,
    ) -> (
        Result<ExecutionOutcome, ExecutionFailureCode>,
        Option<GeneratedPackageManifest>,
    ) {
        (self.result, self.generated_package)
    }

    fn has_owner(&self, owner: &SupervisorOwnerToken) -> bool {
        self.key.has_owner(owner)
    }
}

#[must_use]
#[derive(Debug)]
pub struct ExecutionSupervisorShutdown {
    active_cancelled: usize,
    events: Vec<ExecutionSupervisorEvent>,
    output_events: Vec<ExecutionOutputEvent>,
}

impl ExecutionSupervisorShutdown {
    pub const fn active_cancelled(&self) -> usize {
        self.active_cancelled
    }

    pub fn events(&self) -> &[ExecutionSupervisorEvent] {
        &self.events
    }

    pub fn output_events(&self) -> &[ExecutionOutputEvent] {
        &self.output_events
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionSupervisorClient {
    sender: SyncSender<SupervisorRequest>,
    accepting: Arc<AtomicBool>,
}

impl ExecutionSupervisorClient {
    /// Observe this owner's empty Workspace lifecycle under the caller's fence.
    pub fn observe_workspace_quiescence(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Option<NativeWorkspaceQuiescence>, ExecutionSupervisorError> {
        if workspace_id.into_uuid().is_nil() {
            return Err(ExecutionSupervisorError::InvalidWorkspaceIdentity);
        }
        self.submit(|response| SupervisorRequest::ObserveWorkspaceQuiescence {
            workspace_id,
            response,
        })
    }

    /// Check only allocation ownership; this does not refresh a stale observation.
    pub fn owns_workspace_quiescence(&self, proof: &NativeWorkspaceQuiescence) -> bool {
        self.accepting.load(Ordering::Acquire)
            && proof.has_owner(&SupervisorOwnerToken::new(Arc::clone(&self.accepting)))
    }

    /// Observe one exact retained Baseline rejection that happened before any
    /// runner preparation. The receipt remains pending until its normal Start
    /// acknowledgement, so a dropped reply is retried with the same identity.
    pub fn observe_native_rejection(
        &self,
        identity: &SupervisorStartIdentity,
    ) -> Result<Option<NativePreSpawnRejection>, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::ObserveNativeRejection {
            identity: Box::new(*identity),
            response,
        })
    }

    /// Check only allocation ownership; this does not refresh a stale proof.
    pub fn owns_native_rejection(&self, proof: &NativePreSpawnRejection) -> bool {
        self.accepting.load(Ordering::Acquire)
            && proof.has_owner(&SupervisorOwnerToken::new(Arc::clone(&self.accepting)))
    }

    pub fn start_execution(
        &self,
        layout: ExistingWorkspaceStateLayout,
        request: ExecutionRequest,
    ) -> Result<ExecutionId, ExecutionSupervisorError> {
        let identity = SupervisorStartIdentity::capture(
            &layout,
            &request,
            ExecutionLaunchKind::Baseline,
            None,
        )?;
        self.start_execution_with_identity(
            identity,
            layout,
            request,
            ExecutionLaunchKind::Baseline,
            None,
            None,
        )
    }

    /// Start an execution with an explicit launch policy. Rust CI starts
    /// require the discovered capability and one healthy process lifecycle per
    /// Workspace; an uncertain lifecycle quarantines that Workspace until the
    /// supervisor is restarted.
    pub fn start_execution_with_launch_kind(
        &self,
        layout: ExistingWorkspaceStateLayout,
        request: ExecutionRequest,
        launch_kind: ExecutionLaunchKind,
        rust_ci_capability: Option<RustCiToolchainCapability>,
    ) -> Result<ExecutionId, ExecutionSupervisorError> {
        let identity = SupervisorStartIdentity::capture(&layout, &request, launch_kind, None)?;
        self.start_execution_with_identity(
            identity,
            layout,
            request,
            launch_kind,
            rust_ci_capability,
            None,
        )
    }

    /// Submit a Start with the exact identity captured by the trusted caller.
    /// The identity is validated again by the native owner before any runner
    /// admission or process effect.
    pub fn start_execution_with_identity(
        &self,
        identity: SupervisorStartIdentity,
        layout: ExistingWorkspaceStateLayout,
        request: ExecutionRequest,
        launch_kind: ExecutionLaunchKind,
        rust_ci_capability: Option<RustCiToolchainCapability>,
        verification_input: Option<forge_workspace::PublishedVerificationInput>,
    ) -> Result<ExecutionId, ExecutionSupervisorError> {
        if launch_kind == ExecutionLaunchKind::Baseline && verification_input.is_some() {
            return Err(ExecutionError::VerificationInputMismatch.into());
        }
        identity.validate_semantic_against(&request, launch_kind, verification_input.as_ref())?;
        self.submit(|response| SupervisorRequest::Start {
            identity: Box::new(identity),
            layout,
            request: Box::new(request),
            launch_kind,
            rust_ci_capability: rust_ci_capability.map(Box::new),
            package_verification: false,
            verification_input: verification_input.map(Box::new),
            response,
        })
    }

    /// Start the one server-owned `PackageV` command against a published V1
    /// snapshot. Generic Baseline callers cannot pass a verification input;
    /// this dedicated seam revalidates the current executable and exact argv
    /// before the request crosses the native owner boundary.
    pub fn start_package_verification_with_identity(
        &self,
        identity: SupervisorStartIdentity,
        layout: ExistingWorkspaceStateLayout,
        request: ExecutionRequest,
        input: forge_workspace::PublishedVerificationInput,
    ) -> Result<ExecutionId, ExecutionSupervisorError> {
        if identity.launch_kind() != ExecutionLaunchKind::Baseline {
            return Err(ExecutionError::VerificationInputMismatch.into());
        }
        let capability = PackageVExecutableCapability::prepare_current()
            .map_err(ExecutionError::PackageVExecutable)?;
        capability
            .revalidate()
            .map_err(ExecutionError::PackageVExecutable)?;
        if !is_exact_package_request(&request, &capability) {
            return Err(ExecutionError::VerificationInputMismatch.into());
        }
        identity.validate_semantic_against(
            &request,
            ExecutionLaunchKind::Baseline,
            Some(&input),
        )?;
        self.submit(|response| SupervisorRequest::Start {
            identity: Box::new(identity),
            layout,
            request: Box::new(request),
            launch_kind: ExecutionLaunchKind::Baseline,
            rust_ci_capability: None,
            package_verification: true,
            verification_input: Some(Box::new(input)),
            response,
        })
    }

    pub fn observe_start(
        &self,
        identity: &SupervisorStartIdentity,
    ) -> Result<Option<SupervisorStartReceipt>, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::ObserveStart {
            identity: Box::new(*identity),
            response,
        })
    }

    /// Release one exact receipt after its owner has taken responsibility for
    /// the accepted or rejected Start outcome.  `false` means the receipt was
    /// already released or is unavailable; it never proves non-admission.
    pub fn acknowledge_start(
        &self,
        identity: &SupervisorStartIdentity,
    ) -> Result<bool, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::AcknowledgeStart {
            identity: Box::new(*identity),
            response,
        })
    }

    pub fn cancel_execution(&self, id: ExecutionId) -> Result<bool, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::Cancel { id, response })
    }

    pub fn cancel_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<usize, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::CancelWorkspace {
            workspace_id,
            response,
        })
    }

    /// Cancel every active process group and wait until each owned handle has
    /// reported terminal cleanup. New starts are rejected while draining.
    pub fn stop_all(&self) -> Result<usize, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::StopAll { response })
    }

    pub fn peek_terminal_events(
        &self,
        maximum: usize,
    ) -> Result<Vec<ExecutionSupervisorEvent>, ExecutionSupervisorError> {
        if maximum == 0 || maximum > MAX_COMPLETION_BACKLOG {
            return Err(ExecutionSupervisorError::InvalidTerminalEventLimit {
                actual: maximum,
                maximum: MAX_COMPLETION_BACKLOG,
            });
        }
        self.submit(|response| SupervisorRequest::PeekTerminalEvents { maximum, response })
    }

    pub fn observe_terminal_event(
        &self,
        key: &TerminalEventKey,
        identity: &SupervisorStartIdentity,
    ) -> Result<Option<ExecutionSupervisorEvent>, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::ObserveTerminalEvent {
            key: key.clone(),
            identity: *identity,
            response,
        })
    }

    /// Observe a stronger native closure proof without changing terminal-event
    /// acknowledgement. The event remains retained until the existing ACK.
    pub fn observe_native_closure(
        &self,
        event: &ExecutionSupervisorEvent,
    ) -> Result<Option<NativeExecutionClosure>, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::ObserveNativeClosure {
            event: Box::new(event.clone()),
            response,
        })
    }

    pub fn acknowledge_terminal_event(
        &self,
        key: &TerminalEventKey,
        identity: &SupervisorStartIdentity,
    ) -> Result<bool, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::AcknowledgeTerminalEvent {
            key: key.clone(),
            identity: *identity,
            response,
        })
    }

    pub fn read_output_events(
        &self,
        maximum: usize,
    ) -> Result<ExecutionOutputRead, ExecutionSupervisorError> {
        if maximum == 0 || maximum > MAX_OUTPUT_EVENT_BACKLOG {
            return Err(ExecutionSupervisorError::InvalidOutputDrainLimit {
                actual: maximum,
                maximum: MAX_OUTPUT_EVENT_BACKLOG,
            });
        }
        self.submit(|response| SupervisorRequest::ReadOutputEvents { maximum, response })
    }

    pub fn ack_output_events(
        &self,
        key: ExecutionOutputEventKey,
    ) -> Result<usize, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::AckOutputEvents { key, response })
    }

    /// Return whether output for an execution is still retained by the
    /// supervisor or by its owned runner handle.
    pub fn has_pending_output(&self, id: ExecutionId) -> Result<bool, ExecutionSupervisorError> {
        self.submit(|response| SupervisorRequest::HasPendingOutput { id, response })
    }

    fn submit<T>(
        &self,
        build: impl FnOnce(Response<T>) -> SupervisorRequest,
    ) -> Result<T, ExecutionSupervisorError> {
        if !self.accepting.load(Ordering::Acquire) {
            return Err(ExecutionSupervisorError::Closed);
        }
        let (response_sender, response_receiver) = mpsc::sync_channel(0);
        match self.sender.try_send(build(response_sender)) {
            Ok(()) => response_receiver
                .recv()
                .map_err(|_| ExecutionSupervisorError::ReplyDropped)?,
            Err(TrySendError::Full(_)) => Err(ExecutionSupervisorError::QueueFull),
            Err(TrySendError::Disconnected(_)) => Err(ExecutionSupervisorError::Closed),
        }
    }
}

#[derive(Debug)]
pub struct ExecutionSupervisor {
    client: ExecutionSupervisorClient,
    thread: Option<JoinHandle<()>>,
}

impl ExecutionSupervisor {
    pub fn start(maximum: usize) -> Result<Self, ExecutionSupervisorError> {
        let runner = ExecutionRunner::new(maximum)?;
        let (sender, receiver) = mpsc::sync_channel(SUPERVISOR_QUEUE_CAPACITY);
        let accepting = Arc::new(AtomicBool::new(true));
        let runtime_accepting = Arc::clone(&accepting);
        let thread = thread::Builder::new()
            .name(THREAD_NAME.to_owned())
            .spawn(move || SupervisorRuntime::new(runner, receiver, runtime_accepting).run())
            .map_err(ExecutionSupervisorError::SpawnThread)?;
        Ok(Self {
            client: ExecutionSupervisorClient { sender, accepting },
            thread: Some(thread),
        })
    }

    pub fn client(&self) -> ExecutionSupervisorClient {
        self.client.clone()
    }

    pub fn shutdown(&mut self) -> Result<ExecutionSupervisorShutdown, ExecutionSupervisorError> {
        self.client.accepting.store(false, Ordering::Release);
        let Some(thread) = self.thread.take() else {
            return Err(ExecutionSupervisorError::AlreadyShutdown);
        };
        let (response_sender, response_receiver) = mpsc::sync_channel(0);
        if self
            .client
            .sender
            .send(SupervisorRequest::Shutdown {
                response: response_sender,
            })
            .is_err()
        {
            return match thread.join() {
                Ok(()) => Err(ExecutionSupervisorError::Closed),
                Err(_) => Err(ExecutionSupervisorError::ThreadPanicked),
            };
        }
        let report = response_receiver.recv();
        let joined = thread.join();
        if joined.is_err() {
            return Err(ExecutionSupervisorError::ThreadPanicked);
        }
        report.map_err(|_| ExecutionSupervisorError::Closed)
    }
}

impl Drop for ExecutionSupervisor {
    fn drop(&mut self) {
        if self.thread.is_some() {
            let _ignored = self.shutdown();
        }
    }
}

#[derive(Debug, Error)]
pub enum ExecutionSupervisorError {
    #[error("workspace quiescence requires a non-nil Workspace identity")]
    InvalidWorkspaceIdentity,
    #[error("execution supervisor queue is full")]
    QueueFull,
    #[error("execution supervisor is closed")]
    Closed,
    #[error("execution supervisor reply dropped after admission")]
    ReplyDropped,
    #[error("execution supervisor is draining")]
    Draining,
    #[error("execution completion backlog is full")]
    CompletionBacklog,
    #[error("Execution {0} is already active")]
    DuplicateExecution(ExecutionId),
    #[error("execution supervisor start receipt capacity is full")]
    StartReceiptCapacity,
    #[error("execution {id} start identity does not match the retained owner")]
    StartIdentityMismatch { id: ExecutionId },
    #[error(
        "terminal event identity does not match the retained owner for execution {execution_id}"
    )]
    TerminalEventIdentityMismatch { execution_id: ExecutionId },
    #[error("terminal event key belongs to another supervisor owner for execution {execution_id}")]
    TerminalEventOwnerMismatch { execution_id: ExecutionId },
    #[error("native closure event belongs to another live supervisor for execution {execution_id}")]
    NativeClosureOwnerMismatch { execution_id: ExecutionId },
    #[error(
        "native closure event does not match the retained terminal event for execution {execution_id}"
    )]
    NativeClosureEventMismatch { execution_id: ExecutionId },
    #[error("execution {execution_id} terminal event generation is exhausted")]
    TerminalEventGenerationExhausted { execution_id: ExecutionId },
    #[error("execution start was already rejected with {failure_code:?}")]
    StartRejected { failure_code: ExecutionFailureCode },
    #[error("Rust CI is unavailable for Workspace {0}")]
    RustCiWorkspaceCapacity(WorkspaceId),
    #[error("terminal event peek limit {actual} is outside 1..={maximum}")]
    InvalidTerminalEventLimit { actual: usize, maximum: usize },
    #[error("execution output event drain limit {actual} is outside 1..={maximum}")]
    InvalidOutputDrainLimit { actual: usize, maximum: usize },
    #[error("execution output acknowledgement has no pending read")]
    OutputAckWithoutRead,
    #[error("execution output acknowledgement does not match the exact pending prefix")]
    OutputAckMismatch {
        expected: ExecutionOutputEventKey,
        actual: ExecutionOutputEventKey,
    },
    #[error("execution output read prefix changed before acknowledgement")]
    OutputReadInvalidated,
    #[error("execution supervisor is already shut down")]
    AlreadyShutdown,
    #[error("failed to spawn execution supervisor thread")]
    SpawnThread(#[source] std::io::Error),
    #[error("execution supervisor thread panicked")]
    ThreadPanicked,
    #[error(transparent)]
    Execution(#[from] ExecutionError),
}

#[cfg(test)]
mod tests;
