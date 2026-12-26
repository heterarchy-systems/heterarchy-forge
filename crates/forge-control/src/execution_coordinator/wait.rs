use super::{
    AgentExecutionAuthorityRequest, Arc, AtomicU8, Condvar, Context, CoordinatorRequest, Duration,
    ExecutionId, ExecutionOutputCursor, ExecutionOutputRead, ExecutionRevision, ExecutionState,
    ForgeExecutionCoordinatorError, Future, Instant, Mutex, MutexGuard, NonZeroU64, Ordering, Pin,
    Poll, SyncSender, Waker, fmt,
};

pub(super) const EXECUTION_WAIT_PENDING: u8 = 0;
pub(super) const EXECUTION_WAIT_CANCELLED: u8 = 1;
pub(super) const EXECUTION_WAIT_COMPLETED: u8 = 2;

/// Non-zero identity for one admitted execution wait.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExecutionWaiterId(pub(super) NonZeroU64);

impl ExecutionWaiterId {
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Fully typed parameters for one authorization-scoped execution wait.
#[must_use]
#[derive(Debug, Clone)]
pub struct ExecutionWaitParameters {
    pub(super) authority: AgentExecutionAuthorityRequest,
    pub(super) id: ExecutionId,
    pub(super) cursor: ExecutionOutputCursor,
    pub(super) max_bytes: u64,
    pub(super) max_events: usize,
    pub(super) timeout: Duration,
}

impl ExecutionWaitParameters {
    pub fn new(
        authority: AgentExecutionAuthorityRequest,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
        timeout: Duration,
    ) -> Self {
        Self {
            authority,
            id,
            cursor,
            max_bytes,
            max_events,
            timeout,
        }
    }
}

pub(super) type ExecutionWaitCancellation = ExecutionWaiterId;

/// Shared completion state for an execution wait.
///
/// The state transition is the linearization point for cancellation and
/// completion.  Completion is stored in one bounded slot and delivered to a
/// Future poll or a synchronous Condvar wait; the coordinator never invokes
/// caller-supplied code and never blocks while publishing a result.
pub(super) struct ExecutionWaitCompletionBridge {
    pub(super) state: Arc<AtomicU8>,
    pub(super) slot: Mutex<ExecutionWaitCompletionSlot>,
    pub(super) condvar: Condvar,
}

pub(super) struct ExecutionWaitCompletionSlot {
    pub(super) result: Option<Result<ExecutionWaitResult, ForgeExecutionCoordinatorError>>,
    pub(super) waker: Option<Waker>,
}

impl fmt::Debug for ExecutionWaitCompletionBridge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExecutionWaitCompletionBridge")
            .field("state", &self.state.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl ExecutionWaitCompletionBridge {
    pub(super) fn new() -> Self {
        Self {
            state: Arc::new(AtomicU8::new(EXECUTION_WAIT_PENDING)),
            slot: Mutex::new(ExecutionWaitCompletionSlot {
                result: None,
                waker: None,
            }),
            condvar: Condvar::new(),
        }
    }

    pub(super) fn complete(
        &self,
        result: Result<ExecutionWaitResult, ForgeExecutionCoordinatorError>,
    ) {
        if self
            .state
            .compare_exchange(
                EXECUTION_WAIT_PENDING,
                EXECUTION_WAIT_COMPLETED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        let waker = {
            let mut slot = self.lock_slot();
            slot.result = Some(result);
            slot.waker.take()
        };
        self.condvar.notify_all();
        wake_without_panicking(waker);
    }

    pub(super) fn cancel(&self) -> bool {
        let cancelled = self
            .state
            .compare_exchange(
                EXECUTION_WAIT_PENDING,
                EXECUTION_WAIT_CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        if !cancelled {
            return false;
        }
        let _waker = self.lock_slot().waker.take();
        self.condvar.notify_all();
        true
    }

    pub(super) fn wait(&self) -> Result<ExecutionWaitResult, ForgeExecutionCoordinatorError> {
        let mut slot = self.lock_slot();
        loop {
            if let Some(result) = slot.result.take() {
                return result;
            }
            if self.state.load(Ordering::Acquire) == EXECUTION_WAIT_CANCELLED {
                return Err(ForgeExecutionCoordinatorError::Closed);
            }
            slot = match self.condvar.wait(slot) {
                Ok(slot) => slot,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }

    pub(super) fn poll(
        &self,
        context: &mut Context<'_>,
    ) -> Poll<Result<ExecutionWaitResult, ForgeExecutionCoordinatorError>> {
        let mut slot = self.lock_slot();
        if let Some(result) = slot.result.take() {
            return Poll::Ready(result);
        }
        if self.state.load(Ordering::Acquire) == EXECUTION_WAIT_CANCELLED {
            return Poll::Ready(Err(ForgeExecutionCoordinatorError::Closed));
        }
        let replace_waker = match slot.waker.as_ref() {
            Some(waker) => !waker.will_wake(context.waker()),
            None => true,
        };
        if replace_waker {
            slot.waker = Some(context.waker().clone());
        }
        Poll::Pending
    }

    pub(super) fn lock_slot(&self) -> MutexGuard<'_, ExecutionWaitCompletionSlot> {
        match self.slot.lock() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

pub(super) fn wake_without_panicking(waker: Option<Waker>) {
    let Some(waker) = waker else {
        return;
    };
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waker.wake())).is_err() {
        tracing::warn!("execution wait completion waker panicked");
    }
}

/// Owns one asynchronous execution wait's cancellation capability.
///
/// Dropping the handle is a non-blocking cancellation request.  The
/// coordinator may already have completed the wait; an atomic state transition
/// ensures that cancellation and completion delivery are mutually exclusive.
#[must_use = "dropping an execution wait handle cancels the wait"]
#[derive(Debug)]
pub struct ExecutionWaitHandle {
    pub(super) waiter_id: ExecutionWaiterId,
    pub(super) completion: Arc<ExecutionWaitCompletionBridge>,
    pub(super) cancellation_sender: SyncSender<ExecutionWaitCancellation>,
    pub(super) wake_sender: SyncSender<CoordinatorRequest>,
}

impl ExecutionWaitHandle {
    pub const fn waiter_id(&self) -> ExecutionWaiterId {
        self.waiter_id
    }

    pub const fn id(&self) -> ExecutionWaiterId {
        self.waiter_id()
    }

    pub fn wait(self) -> Result<ExecutionWaitResult, ForgeExecutionCoordinatorError> {
        self.completion.wait()
    }

    pub(super) fn request_cancellation(&self) {
        if !self.completion.cancel() {
            return;
        }
        // Both lanes are deliberately best-effort.  The state transition above
        // is the safety boundary when either bounded queue is saturated or
        // already disconnected; the coordinator also checks state while
        // servicing retained waiters.
        let _ignored = self.cancellation_sender.try_send(self.waiter_id);
        let _ignored = self
            .wake_sender
            .try_send(CoordinatorRequest::WaitCancellationWake);
    }
}

impl Future for ExecutionWaitHandle {
    type Output = Result<ExecutionWaitResult, ForgeExecutionCoordinatorError>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        self.as_ref().get_ref().completion.poll(context)
    }
}

impl Drop for ExecutionWaitHandle {
    fn drop(&mut self) {
        self.request_cancellation();
    }
}

/// Result of one bounded execution long-poll.
///
/// The output is the existing non-destructive durable read.  `state` and
/// `revision` are read through the same authorization-scoped control boundary,
/// while `changed` tells the caller whether output or lifecycle advanced
/// relative to the observation that opened the wait.  A timeout is reported as
/// a normal, typed result and is always preceded by one final durable read.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionWaitResult {
    pub(super) output: ExecutionOutputRead,
    pub(super) state: ExecutionState,
    pub(super) revision: ExecutionRevision,
    pub(super) timed_out: bool,
    pub(super) changed: bool,
}

impl ExecutionWaitResult {
    pub(super) fn new(
        output: ExecutionOutputRead,
        state: ExecutionState,
        revision: ExecutionRevision,
        timed_out: bool,
        changed: bool,
    ) -> Self {
        Self {
            output,
            state,
            revision,
            timed_out,
            changed,
        }
    }

    pub const fn output(&self) -> &ExecutionOutputRead {
        &self.output
    }

    pub const fn state(&self) -> ExecutionState {
        self.state
    }

    pub const fn revision(&self) -> ExecutionRevision {
        self.revision
    }

    pub const fn timed_out(&self) -> bool {
        self.timed_out
    }

    pub const fn changed(&self) -> bool {
        self.changed
    }
}

#[derive(Debug)]
pub(super) struct PendingExecutionWait {
    pub(super) waiter_id: ExecutionWaiterId,
    pub(super) state: Arc<AtomicU8>,
    pub(super) authority: AgentExecutionAuthorityRequest,
    pub(super) id: ExecutionId,
    pub(super) cursor: ExecutionOutputCursor,
    pub(super) max_bytes: u64,
    pub(super) max_events: usize,
    pub(super) deadline: Instant,
    pub(super) baseline_state: ExecutionState,
    pub(super) baseline_revision: ExecutionRevision,
    pub(super) completion: Arc<ExecutionWaitCompletionBridge>,
}

pub(super) struct ExecutionWaitRequest {
    pub(super) waiter_id: ExecutionWaiterId,
    pub(super) state: Arc<AtomicU8>,
    pub(super) authority: AgentExecutionAuthorityRequest,
    pub(super) id: ExecutionId,
    pub(super) cursor: ExecutionOutputCursor,
    pub(super) max_bytes: u64,
    pub(super) max_events: usize,
    pub(super) deadline: Instant,
    pub(super) completion: Arc<ExecutionWaitCompletionBridge>,
}

impl fmt::Debug for ExecutionWaitRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExecutionWaitRequest")
            .field("waiter_id", &self.waiter_id)
            .field("state", &self.state.load(Ordering::Acquire))
            .field("authority", &self.authority)
            .field("id", &self.id)
            .field("cursor", &self.cursor)
            .field("max_bytes", &self.max_bytes)
            .field("max_events", &self.max_events)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

pub(super) struct AsyncExecutionWaitRequest {
    pub(super) waiter_id: ExecutionWaiterId,
    pub(super) state: Arc<AtomicU8>,
    pub(super) authority: AgentExecutionAuthorityRequest,
    pub(super) id: ExecutionId,
    pub(super) cursor: ExecutionOutputCursor,
    pub(super) max_bytes: u64,
    pub(super) max_events: usize,
    pub(super) deadline: Instant,
    pub(super) completion: Arc<ExecutionWaitCompletionBridge>,
}

impl fmt::Debug for AsyncExecutionWaitRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AsyncExecutionWaitRequest")
            .field("waiter_id", &self.waiter_id)
            .field("state", &self.state.load(Ordering::Acquire))
            .field("authority", &self.authority)
            .field("id", &self.id)
            .field("cursor", &self.cursor)
            .field("max_bytes", &self.max_bytes)
            .field("max_events", &self.max_events)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
pub(super) struct JournalProgress {
    pub(super) execution_ids: Vec<ExecutionId>,
}

impl JournalProgress {
    pub(super) fn record(&mut self, id: ExecutionId) {
        if !self.execution_ids.contains(&id) {
            self.execution_ids.push(id);
        }
    }

    pub(super) fn contains(&self, id: ExecutionId) -> bool {
        self.execution_ids.contains(&id)
    }
}

#[derive(Debug)]
pub(super) struct ExecutionWaitObservation {
    pub(super) output: ExecutionOutputRead,
    pub(super) state: ExecutionState,
    pub(super) revision: ExecutionRevision,
}

impl ExecutionWaitObservation {
    pub(super) fn changed_from(
        &self,
        baseline_state: ExecutionState,
        baseline_revision: ExecutionRevision,
    ) -> bool {
        !self.output.events().is_empty()
            || self.output.terminal_state().is_some()
            || self.state != baseline_state
            || self.revision != baseline_revision
    }

    pub(super) fn changed_without_baseline(&self) -> bool {
        !self.output.events().is_empty()
            || self.output.terminal_state().is_some()
            || self.state.is_terminal()
    }

    pub(super) fn into_result(self, timed_out: bool, changed: bool) -> ExecutionWaitResult {
        ExecutionWaitResult::new(self.output, self.state, self.revision, timed_out, changed)
    }
}
