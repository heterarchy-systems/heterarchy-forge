use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forge_domain::{
    ActivityId, ApprovalRequestId, AutoApprovalScopeId, AutoApprovalScopeRevision, BeginExecution,
    CompleteExecution, ExecutionActionClass, ExecutionAuthorizationRequest, ExecutionFailureCode,
    ExecutionGrantId, ExecutionGrantRevision, ExecutionId, ExecutionKind, ExecutionOutputCursor,
    ExecutionOutputEvent, ExecutionOutputEventKey, ExecutionOutputRead, ExecutionRequest,
    ExecutionRevision, ExecutionState, FailExecution, GoalWorkAttribution, MarkExecutionRunning,
    ProjectCommandClass, ProjectCommandEvidence, RegisteredExecution,
    RequestedExecutionPermissions, RuntimeInstanceId, TimestampMillis, WorkspaceId,
};
use forge_execution::{
    ExecutionLaunchKind, ExecutionSupervisor, ExecutionSupervisorError, ExecutionSupervisorEvent,
    PackageVExecutableCapability, RustCiDiscoveryError, RustCiToolchainCapability,
    SupervisorStartIdentity, SupervisorStartOutcome, SupervisorStartReceipt, TerminalEventKey,
    execution_request_digest,
};
use forge_workspace::PublishedVerificationInput;
use thiserror::Error;

mod journal_failure;
pub use journal_failure::{JournalFailure, JournalFailureStage, JournalPersistenceFailure};
mod origin;
mod pre_spawn_rejection;
mod runtime;
mod start_diagnostic;
mod wait;

pub use origin::{ApprovedAgentExecutionRequest, ExecutionStartDisposition, ExecutionStartResult};
pub(crate) use origin::{
    AutoCoordinatorAuthorization, ExecutionCoordinatorStartRequest, ExecutionOrigin,
    ExecutionStartOrigin,
};
use origin::{
    CoordinatorAuthorization, ExecutionStartIdentity, begin_execution_for_start,
    derive_launch_kind_parts, validate_start_request,
};
#[cfg(test)]
use origin::{ExecutionStartOriginIdentity, StartAuthorizationReplayIdentity};
#[cfg(test)]
use runtime::{
    AckReadback, CoordinatorReceive, JournalWorkState, OutputAckState, PendingOutput, PendingStart,
    PendingStartAckPhase, PendingStartOutcome, PendingTerminal, PendingTerminalKind,
    TerminalAckPhase, TerminalStep, classify_ack_readback,
};
use runtime::{ActiveExecution, CoordinatorRuntime, control_conflict, invalid_wait_timeout};
use wait::{
    AsyncExecutionWaitRequest, EXECUTION_WAIT_PENDING, ExecutionWaitCancellation,
    ExecutionWaitCompletionBridge, ExecutionWaitObservation, ExecutionWaitRequest, JournalProgress,
    PendingExecutionWait,
};
#[cfg(test)]
use wait::{EXECUTION_WAIT_CANCELLED, EXECUTION_WAIT_COMPLETED};
pub use wait::{
    ExecutionWaitHandle, ExecutionWaitParameters, ExecutionWaitResult, ExecutionWaiterId,
};

use crate::command::{
    ProjectCommandId, ProjectCommandListRequest, is_exact_project_verify_request,
    is_exact_research_package_request, is_exact_rust_generated_package_request,
};
use crate::execution_journal::{
    ExecutionJournalAuthority, JournalReadback, JournalTerminalCommand,
};
use crate::{
    AgentExecutionAuthorityRequest, ApprovalActivityScope, ApprovalGrantConsumeRequest,
    AutoApprovalConsumeRequest, ControlClientError, FileActivityScope, ForgeControlClient,
    ResolvedWorkspaceScope,
};

const COORDINATOR_QUEUE_CAPACITY: usize = 16;
const MAX_TERMINAL_BACKLOG: usize = 64;
/// Maximum number of durable execution waits retained by the coordinator.
///
/// A wait occupies one response slot until it observes a journaled change or
/// its deadline.  Keeping this separate from the request queue prevents a
/// burst of long polls from becoming hidden, unbounded coordinator state.
pub(crate) const MAX_EXECUTION_WAITERS: usize = 16;
/// Cancellation messages have their own bounded lane so a saturated request
/// queue cannot delay a caller's best-effort cancellation signal.
const EXECUTION_WAIT_CANCELLATION_CAPACITY: usize = 32;
/// Long-poll budget accepted by the execution coordinator.
pub(crate) const MAX_EXECUTION_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const STOP_DEADLINE: Duration = Duration::from_secs(2);
const THREAD_NAME: &str = "heterarchy-forge-execution-coordinator";

type Response<T> = SyncSender<Result<T, ForgeExecutionCoordinatorError>>;

#[derive(Debug)]
enum CoordinatorRequest {
    Start {
        request: Box<ExecutionCoordinatorStartRequest>,
        response: Response<ExecutionStartResult>,
    },
    Cancel {
        id: ExecutionId,
        response: Response<bool>,
    },
    CancelAgent {
        authority: Box<AgentExecutionAuthorityRequest>,
        id: ExecutionId,
        response: Response<bool>,
    },
    StopWorkspace {
        workspace_id: WorkspaceId,
        response: Response<usize>,
    },
    StopActivity {
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        response: Response<usize>,
    },
    StopAll {
        response: Response<usize>,
    },
    WaitExecutionOutputAuthorizedAsync {
        request: Box<AsyncExecutionWaitRequest>,
    },
    /// Wakes the coordinator's otherwise blocking idle receive after a wait
    /// handle is cancelled.  The cancellation itself is carried by the
    /// dedicated cancellation channel and the bridge's atomic state.
    WaitCancellationWake,
    Shutdown,
}

#[derive(Debug, Clone)]
pub struct ForgeExecutionCoordinatorClient {
    sender: SyncSender<CoordinatorRequest>,
    cancellation_sender: SyncSender<ExecutionWaitCancellation>,
    accepting: Arc<AtomicBool>,
    verification_cancellation: Arc<AtomicBool>,
    next_waiter_id: Arc<AtomicU64>,
    rust_ci_available: bool,
}

impl ForgeExecutionCoordinatorClient {
    pub(crate) fn start_execution(
        &self,
        request: ExecutionCoordinatorStartRequest,
    ) -> Result<ExecutionStartResult, ForgeExecutionCoordinatorError> {
        self.submit(|response| CoordinatorRequest::Start {
            request: Box::new(request),
            response,
        })
    }

    /// Start one Agent execution through the coordinator's complete durable
    /// approval, admission, supervision, and journaling path.
    pub fn start_approved_agent_execution(
        &self,
        request: ApprovedAgentExecutionRequest,
    ) -> Result<ExecutionStartResult, ForgeExecutionCoordinatorError> {
        self.start_execution(request.into_start_request()?)
    }

    pub fn cancel_execution(
        &self,
        id: ExecutionId,
    ) -> Result<bool, ForgeExecutionCoordinatorError> {
        self.submit(|response| CoordinatorRequest::Cancel { id, response })
    }

    /// Cancel one Agent-originated execution after the coordinator's runtime
    /// thread resolves the current session and performs the authority-scoped
    /// persistence read immediately before signaling the process.
    pub fn cancel_agent_execution(
        &self,
        authority: AgentExecutionAuthorityRequest,
        id: ExecutionId,
    ) -> Result<bool, ForgeExecutionCoordinatorError> {
        self.submit(|response| CoordinatorRequest::CancelAgent {
            authority: Box::new(authority),
            id,
            response,
        })
    }

    pub fn stop_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<usize, ForgeExecutionCoordinatorError> {
        self.submit(|response| CoordinatorRequest::StopWorkspace {
            workspace_id,
            response,
        })
    }

    pub fn stop_activity(
        &self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
    ) -> Result<usize, ForgeExecutionCoordinatorError> {
        self.submit(|response| CoordinatorRequest::StopActivity {
            workspace_id,
            activity_id,
            response,
        })
    }

    pub fn stop_all(&self) -> Result<usize, ForgeExecutionCoordinatorError> {
        self.submit(|response| CoordinatorRequest::StopAll { response })
    }

    /// Wait for an Agent-owned execution's durable output or lifecycle to
    /// change.  The coordinator performs an authorization-scoped durable read
    /// before retaining the request; no waiter is created when the requested
    /// observation is already available.
    pub fn execution_wait_authorized(
        &self,
        authority: AgentExecutionAuthorityRequest,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
        timeout: Duration,
    ) -> Result<ExecutionWaitResult, ForgeExecutionCoordinatorError> {
        // Keep the non-Clone handle alive until its Condvar-backed completion
        // slot has delivered the result.  This preserves the established
        // synchronous API while sharing the Future completion implementation.
        let handle = self.begin_execution_wait_authorized(ExecutionWaitParameters::new(
            authority, id, cursor, max_bytes, max_events, timeout,
        ))?;
        handle.wait()
    }

    /// Begin an authorization-scoped execution wait without blocking the
    /// caller's thread.  Completion is delivered exactly once when the
    /// returned handle is polled or waited synchronously, unless it is
    /// cancelled or dropped first.
    pub fn begin_execution_wait_authorized(
        &self,
        request: ExecutionWaitParameters,
    ) -> Result<ExecutionWaitHandle, ForgeExecutionCoordinatorError> {
        let ExecutionWaitParameters {
            authority,
            id,
            cursor,
            max_bytes,
            max_events,
            timeout,
        } = request;
        if timeout > MAX_EXECUTION_WAIT_TIMEOUT {
            return Err(invalid_wait_timeout());
        }
        if !self.accepting.load(Ordering::Acquire) {
            return Err(ForgeExecutionCoordinatorError::Closed);
        }
        let waiter_id = self.allocate_waiter_id()?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let completion = Arc::new(ExecutionWaitCompletionBridge::new());
        let request = CoordinatorRequest::WaitExecutionOutputAuthorizedAsync {
            request: Box::new(AsyncExecutionWaitRequest {
                waiter_id,
                state: Arc::clone(&completion.state),
                authority,
                id,
                cursor,
                max_bytes,
                max_events,
                deadline,
                completion: Arc::clone(&completion),
            }),
        };
        match self.sender.try_send(request) {
            Ok(()) => Ok(ExecutionWaitHandle {
                waiter_id,
                completion,
                cancellation_sender: self.cancellation_sender.clone(),
                wake_sender: self.sender.clone(),
            }),
            Err(TrySendError::Full(_)) => {
                let _ = completion.cancel();
                Err(ForgeExecutionCoordinatorError::QueueFull)
            }
            Err(TrySendError::Disconnected(_)) => {
                let _ = completion.cancel();
                Err(ForgeExecutionCoordinatorError::Closed)
            }
        }
    }

    fn allocate_waiter_id(&self) -> Result<ExecutionWaiterId, ForgeExecutionCoordinatorError> {
        let raw = self
            .next_waiter_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| ForgeExecutionCoordinatorError::WaiterIdExhausted)?;
        ExecutionWaiterId::new(raw).ok_or(ForgeExecutionCoordinatorError::WaiterIdExhausted)
    }

    /// Whether the application prepared a Rust CI capability at startup.
    ///
    /// This is intentionally only a redacted availability bit.  Capability
    /// paths and discovery failures remain inside the coordinator boundary.
    pub const fn rust_ci_available(&self) -> bool {
        self.rust_ci_available
    }

    fn submit<T>(
        &self,
        build: impl FnOnce(Response<T>) -> CoordinatorRequest,
    ) -> Result<T, ForgeExecutionCoordinatorError> {
        if !self.accepting.load(Ordering::Acquire) {
            return Err(ForgeExecutionCoordinatorError::Closed);
        }
        let (response_sender, response_receiver) = mpsc::sync_channel(0);
        match self.sender.try_send(build(response_sender)) {
            Ok(()) => response_receiver
                .recv()
                .map_err(|_| ForgeExecutionCoordinatorError::ResponseDropped)?,
            Err(TrySendError::Full(_)) => Err(ForgeExecutionCoordinatorError::QueueFull),
            Err(TrySendError::Disconnected(_)) => Err(ForgeExecutionCoordinatorError::Closed),
        }
    }
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgeExecutionCoordinatorShutdown {
    cancelled: usize,
    terminal_records: usize,
}

impl ForgeExecutionCoordinatorShutdown {
    pub const fn cancelled(self) -> usize {
        self.cancelled
    }

    pub const fn terminal_records(self) -> usize {
        self.terminal_records
    }
}

/// Explicit Rust CI runtime mode passed to [`ForgeExecutionCoordinator`].
#[must_use]
#[derive(Debug, Clone)]
pub enum RustCiRuntimeMode {
    Enabled(Box<RustCiToolchainCapability>),
    Disabled,
}

impl RustCiRuntimeMode {
    pub fn enabled(capability: RustCiToolchainCapability) -> Self {
        Self::Enabled(Box::new(capability))
    }

    pub(crate) const fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled(_))
    }

    pub(crate) const fn capability(&self) -> Option<&RustCiToolchainCapability> {
        match self {
            Self::Enabled(capability) => Some(capability),
            Self::Disabled => None,
        }
    }
}

#[derive(Debug)]
pub struct ForgeExecutionCoordinator {
    client: ForgeExecutionCoordinatorClient,
    thread: Option<
        JoinHandle<Result<ForgeExecutionCoordinatorShutdown, ForgeExecutionCoordinatorError>>,
    >,
}

impl ForgeExecutionCoordinator {
    #[cfg(any(test, feature = "test-support"))]
    pub fn start(
        control: ForgeControlClient,
        maximum: usize,
    ) -> Result<Self, ForgeExecutionCoordinatorError> {
        Self::start_with_rust_ci_capability(control, maximum, RustCiRuntimeMode::Disabled)
    }

    /// Start the execution coordinator with one explicit immutable Rust CI
    /// runtime mode.  The capability is owned by the coordinator runtime and
    /// is never refreshed or replaced during a run.
    pub fn start_with_rust_ci_capability(
        control: ForgeControlClient,
        maximum: usize,
        rust_ci_mode: RustCiRuntimeMode,
    ) -> Result<Self, ForgeExecutionCoordinatorError> {
        let supervisor = ExecutionSupervisor::start(maximum)?;
        let (sender, receiver) = mpsc::sync_channel(COORDINATOR_QUEUE_CAPACITY);
        let (cancellation_sender, cancellation_receiver) =
            mpsc::sync_channel(EXECUTION_WAIT_CANCELLATION_CAPACITY);
        let accepting = Arc::new(AtomicBool::new(true));
        let runtime_accepting = Arc::clone(&accepting);
        let verification_cancellation = Arc::new(AtomicBool::new(false));
        let runtime_verification_cancellation = Arc::clone(&verification_cancellation);
        let rust_ci_available = rust_ci_mode.is_enabled();
        let thread = thread::Builder::new()
            .name(THREAD_NAME.to_owned())
            .spawn(move || {
                CoordinatorRuntime::new(
                    control,
                    supervisor,
                    receiver,
                    cancellation_receiver,
                    runtime_accepting,
                    runtime_verification_cancellation,
                    rust_ci_mode,
                )
                .run()
            })
            .map_err(ForgeExecutionCoordinatorError::SpawnThread)?;
        Ok(Self {
            client: ForgeExecutionCoordinatorClient {
                sender,
                cancellation_sender,
                accepting,
                verification_cancellation,
                next_waiter_id: Arc::new(AtomicU64::new(1)),
                rust_ci_available,
            },
            thread: Some(thread),
        })
    }

    pub fn client(&self) -> ForgeExecutionCoordinatorClient {
        self.client.clone()
    }

    pub fn shutdown(
        &mut self,
    ) -> Result<ForgeExecutionCoordinatorShutdown, ForgeExecutionCoordinatorError> {
        self.client.accepting.store(false, Ordering::Release);
        self.client
            .verification_cancellation
            .store(true, Ordering::Release);
        let Some(thread) = self.thread.take() else {
            return Err(ForgeExecutionCoordinatorError::AlreadyShutdown);
        };
        let _marker_delivery = self.client.sender.send(CoordinatorRequest::Shutdown);
        thread
            .join()
            .map_err(|_| ForgeExecutionCoordinatorError::ThreadPanicked)?
    }
}

impl Drop for ForgeExecutionCoordinator {
    fn drop(&mut self) {
        if self.thread.is_some() {
            let _ignored = self.shutdown();
        }
    }
}

#[derive(Debug, Error)]
pub enum ForgeExecutionCoordinatorError {
    #[error("execution coordinator queue is full")]
    QueueFull,
    #[error("execution coordinator reply was dropped after admission")]
    ResponseDropped,
    #[error("execution wait timeout exceeds the coordinator limit")]
    InvalidWaitTimeout,
    #[error("execution wait identifier allocator is exhausted")]
    WaiterIdExhausted,
    #[error("execution coordinator is closed")]
    Closed,
    #[error("execution coordinator is already shut down")]
    AlreadyShutdown,
    #[error("failed to spawn execution coordinator thread")]
    SpawnThread(#[source] std::io::Error),
    #[error("execution coordinator thread panicked")]
    ThreadPanicked,
    #[error("Execution {0} is already active")]
    DuplicateExecution(ExecutionId),
    #[error("Execution {0} requires recovery and will not be replayed")]
    RecoveryRequired(ExecutionId),
    #[error("execution attribution does not match its Workspace or Activity")]
    AttributionMismatch,
    #[error("discovered command is not the exact Rust CI command")]
    RustCiCommandMismatch,
    #[error("PackageV executable capability is unavailable or changed")]
    PackageVExecutableUnavailable(#[source] forge_execution::PackageVExecutableError),
    #[error("Rust CI capability was not prepared")]
    RustCiCapabilityMissing,
    #[error("Rust CI toolchain capability is unavailable")]
    RustCiToolchainUnavailable(#[source] RustCiDiscoveryError),
    #[error("execution terminal journal failed")]
    JournalFailed,
    #[error("execution journal failed: {0:?}")]
    JournalFailure(JournalFailure),
    #[error("execution terminal journal did not complete within its bound")]
    JournalTimeout,
    #[error("native cancellation and durable journal wait both failed")]
    CancellationAndJournal {
        cancellation: Box<ExecutionSupervisorError>,
        journal: Box<ForgeExecutionCoordinatorError>,
    },
    #[error("execution authority clock is unavailable")]
    Clock,
    #[error(transparent)]
    Control(#[from] ControlClientError),
    #[error(transparent)]
    Supervisor(#[from] ExecutionSupervisorError),
}

impl ForgeExecutionCoordinatorError {
    /// Preserve admission uncertainty when presenting coordinator failures.
    pub fn view(&self) -> crate::ControlErrorView {
        use crate::{ControlErrorCode as Code, ControlErrorView as View};
        match self {
            Self::Control(error) => error.view().after_admission(),
            Self::QueueFull => View::retryable_admission(),
            Self::InvalidWaitTimeout => View::not_admitted(Code::InvalidInput),
            // An exhausted allocator needs diagnosis, not repeated requests.
            Self::WaiterIdExhausted => View::unknown(Code::CapacityExceeded),
            Self::ResponseDropped => View::unknown(Code::WorkerClosed),
            Self::Closed | Self::AlreadyShutdown | Self::ThreadPanicked => {
                View::unknown(Code::WorkerClosed)
            }
            Self::RustCiCapabilityMissing | Self::RustCiToolchainUnavailable(_) => {
                View::unknown(Code::RustCiToolchainUnavailable)
            }
            Self::AttributionMismatch => View::unknown(Code::ExecutionProvenanceConflict),
            Self::DuplicateExecution(id) | Self::RecoveryRequired(id) => View::unknown(
                Code::ExecutionConflict,
            )
            .with_details(crate::error::ControlErrorDetails::ExecutionTarget { execution_id: *id }),
            Self::PackageVExecutableUnavailable(_)
            | Self::RustCiCommandMismatch
            | Self::JournalFailed
            | Self::JournalFailure(_)
            | Self::JournalTimeout
            | Self::CancellationAndJournal { .. }
            | Self::Clock
            | Self::SpawnThread(_)
            | Self::Supervisor(_) => View::unknown(Code::ExecutionConflict),
        }
    }
}

#[cfg(test)]
mod tests;
