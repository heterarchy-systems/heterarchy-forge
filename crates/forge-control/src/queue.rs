//! Bounded five-lane control mailbox.
//!
//! The mailbox owns only queue storage and short synchronization. Request
//! classification, effects, persistence, and worker execution remain with the
//! control worker. The packaged Orchestration policy owns admission and class
//! dispatch decisions; this adapter preserves FIFO order within each class.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};

use forge_domain::{LocationId, WorkspaceId};
use heterarchy_orchestration_policy::{
    QueueAdmissionInput, QueueCapacity, QueueDepths, QueueDispatchInput, QueueDispatchOutcome,
    QueueHeads, ServiceClass, TimestampMicros, evaluate_queue_admission, evaluate_queue_dispatch,
};

const QUEUE_OPERATION: &str = "forge_control.queue";
const MAX_QUEUE_PARTITIONS: usize = 64;
const GLOBAL_QUEUE_CAPACITY: QueueCapacity = QueueCapacity::C256;

/// Server-owned queue attribution. UI selection is never consulted here.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum QueueAttribution {
    Global,
    Location(LocationId),
    Workspace(WorkspaceId),
}

/// Typed admission failures from the bounded mailbox.
#[derive(Debug)]
pub(crate) enum QueueEnqueueError {
    Closed,
    PartitionLimit,
    Rejected,
    Policy,
    Poisoned,
}

/// Typed dequeue/runtime failures. `Empty` is a normal nonblocking result.
#[derive(Debug)]
pub(crate) enum QueueDequeue<T> {
    Empty,
    Item { item: T },
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum QueueRuntimeError {
    Policy(heterarchy_orchestration_policy::ErrorCode),
    Poisoned,
}

struct QueueEntry<T> {
    item: T,
    enqueued_at: TimestampMicros,
}

struct QueueState<T> {
    lanes: [VecDeque<QueueEntry<T>>; 5],
    capacity: QueueCapacity,
}

impl<T> QueueState<T> {
    fn new(capacity: QueueCapacity) -> Self {
        Self {
            lanes: std::array::from_fn(|_| VecDeque::new()),
            capacity,
        }
    }

    fn depths(&self) -> QueueDepths {
        QueueDepths::new(
            bounded_depth(self.lanes[0].len()),
            bounded_depth(self.lanes[1].len()),
            bounded_depth(self.lanes[2].len()),
            bounded_depth(self.lanes[3].len()),
            bounded_depth(self.lanes[4].len()),
        )
    }

    fn heads(&self) -> QueueHeads {
        QueueHeads::new(
            self.lanes[0].front().map(|entry| entry.enqueued_at),
            self.lanes[1].front().map(|entry| entry.enqueued_at),
            self.lanes[2].front().map(|entry| entry.enqueued_at),
            self.lanes[3].front().map(|entry| entry.enqueued_at),
            self.lanes[4].front().map(|entry| entry.enqueued_at),
        )
    }
}

struct QueuePartition<T> {
    attribution: QueueAttribution,
    state: QueueState<T>,
}

struct QueueManagerState<T> {
    partitions: Vec<QueuePartition<T>>,
    schedule_cursor: u8,
    dispatch_count: u64,
    bucket_cursors: [usize; 5],
    closed: bool,
    inflight_partition: Option<usize>,
    last_observed_at: TimestampMicros,
}

impl<T> QueueManagerState<T> {
    fn new() -> Self {
        Self {
            partitions: vec![QueuePartition {
                attribution: QueueAttribution::Global,
                state: QueueState::new(GLOBAL_QUEUE_CAPACITY),
            }],
            schedule_cursor: 0,
            dispatch_count: 0,
            bucket_cursors: [0; 5],
            closed: false,
            inflight_partition: None,
            last_observed_at: TimestampMicros(0),
        }
    }

    fn total_depths(&self) -> QueueDepths {
        let mut depths = QueueDepths::default();
        for partition in &self.partitions {
            let current = partition.state.depths();
            depths.liveness = depths.liveness.saturating_add(current.liveness);
            depths.authority_control = depths
                .authority_control
                .saturating_add(current.authority_control);
            depths.interactive = depths.interactive.saturating_add(current.interactive);
            depths.work = depths.work.saturating_add(current.work);
            depths.background = depths.background.saturating_add(current.background);
        }
        depths
    }

    fn partition_index(&self, attribution: QueueAttribution) -> Option<usize> {
        self.partitions
            .iter()
            .position(|partition| partition.attribution == attribution)
    }

    fn ensure_partition(
        &mut self,
        attribution: QueueAttribution,
    ) -> Result<usize, QueueEnqueueError> {
        if let Some(index) = self.partition_index(attribution) {
            return Ok(index);
        }
        if self.partitions.len() >= MAX_QUEUE_PARTITIONS {
            if let Some((index, _)) =
                self.partitions
                    .iter()
                    .enumerate()
                    .find(|(index, partition)| {
                        partition.attribution != QueueAttribution::Global
                            && partition.state.depths().total() == 0
                            && self.inflight_partition != Some(*index)
                    })
            {
                let old_last = self.partitions.len() - 1;
                self.partitions.swap_remove(index);
                let new_len = self.partitions.len();
                if let Some(inflight) = self.inflight_partition
                    && inflight == old_last
                {
                    self.inflight_partition = Some(index);
                }
                for cursor in &mut self.bucket_cursors {
                    if *cursor == old_last {
                        *cursor = index % new_len;
                    }
                }
            } else {
                return Err(QueueEnqueueError::PartitionLimit);
            }
        }
        let capacity = match attribution {
            QueueAttribution::Global => GLOBAL_QUEUE_CAPACITY,
            QueueAttribution::Location(_) | QueueAttribution::Workspace(_) => QueueCapacity::C32,
        };
        self.partitions.push(QueuePartition {
            attribution,
            state: QueueState::new(capacity),
        });
        Ok(self.partitions.len() - 1)
    }
}

struct QueueInner<T> {
    state: Mutex<QueueManagerState<T>>,
    available: Condvar,
}

/// Cloneable bounded mailbox handle used by the control worker and producers.
pub(crate) struct QueueMailbox<T> {
    inner: Arc<QueueInner<T>>,
}

impl<T> std::fmt::Debug for QueueMailbox<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QueueMailbox")
            .finish_non_exhaustive()
    }
}

impl<T> Clone for QueueMailbox<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> QueueMailbox<T> {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(QueueInner {
                state: Mutex::new(QueueManagerState::new()),
                available: Condvar::new(),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn try_enqueue(
        &self,
        class: ServiceClass,
        item: T,
        enqueued_at: TimestampMicros,
    ) -> Result<(), QueueEnqueueError> {
        self.try_enqueue_attribution(QueueAttribution::Global, class, item, enqueued_at)
    }

    pub(crate) fn try_enqueue_attribution(
        &self,
        attribution: QueueAttribution,
        class: ServiceClass,
        item: T,
        enqueued_at: TimestampMicros,
    ) -> Result<(), QueueEnqueueError> {
        let Ok(mut state) = self.inner.state.lock() else {
            return Err(QueueEnqueueError::Poisoned);
        };
        if state.closed {
            return Err(QueueEnqueueError::Closed);
        }
        let partition_index = state.ensure_partition(attribution)?;
        let global = QueueAdmissionInput::new(
            state.total_depths(),
            GLOBAL_QUEUE_CAPACITY,
            GLOBAL_QUEUE_CAPACITY.slots(),
        );
        admit(class, global)?;
        let enqueued_at = state.last_observed_at.max(enqueued_at);
        state.last_observed_at = enqueued_at;
        let partition = &mut state.partitions[partition_index].state;
        admit(
            class,
            QueueAdmissionInput::new(
                partition.depths(),
                partition.capacity,
                partition.capacity.slots(),
            ),
        )?;
        partition.lanes[class_index(class)].push_back(QueueEntry { item, enqueued_at });
        drop(state);
        self.inner.available.notify_one();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn try_dequeue(
        &self,
        observed_at: TimestampMicros,
    ) -> Result<QueueDequeue<T>, QueueRuntimeError> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| QueueRuntimeError::Poisoned)?;
        let observed_at = state.last_observed_at.max(observed_at);
        state.last_observed_at = observed_at;
        dequeue_locked(&mut state, observed_at)
    }

    pub(crate) fn wait_dequeue(
        &self,
        observed_at: TimestampMicros,
    ) -> Result<QueueDequeue<T>, QueueRuntimeError> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| QueueRuntimeError::Poisoned)?;
        let observed_at = state.last_observed_at.max(observed_at);
        state.last_observed_at = observed_at;
        match dequeue_locked(&mut state, observed_at)? {
            QueueDequeue::Empty => {
                let _state = self
                    .inner
                    .available
                    .wait(state)
                    .map_err(|_| QueueRuntimeError::Poisoned)?;
                Ok(QueueDequeue::Empty)
            }
            result => Ok(result),
        }
    }

    #[cfg(test)]
    fn wait_dequeue_poison_probe(
        &self,
        barrier: &std::sync::Barrier,
    ) -> Result<QueueDequeue<T>, QueueRuntimeError> {
        let state = self
            .inner
            .state
            .lock()
            .map_err(|_| QueueRuntimeError::Poisoned)?;
        if state.total_depths().total() != 0 {
            drop(state);
            return self.try_dequeue(TimestampMicros(1));
        }
        barrier.wait();
        match self.inner.available.wait(state) {
            Ok(_) => Ok(QueueDequeue::Empty),
            Err(_) => Err(QueueRuntimeError::Poisoned),
        }
    }

    pub(crate) fn close(&self) -> Result<(), QueueRuntimeError> {
        let mut state = match self.inner.state.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                state.closed = true;
                drop(state);
                self.inner.available.notify_all();
                return Err(QueueRuntimeError::Poisoned);
            }
        };
        state.closed = true;
        drop(state);
        self.inner.available.notify_all();
        Ok(())
    }

    /// Close the mailbox and hand every queued item to the caller. This also
    /// works after a poisoned lock or a failed dispatch policy.
    pub(crate) fn close_and_take(&self) -> Vec<T> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed = true;
        let items = state
            .partitions
            .iter_mut()
            .flat_map(|partition| &mut partition.state.lanes)
            .flat_map(std::mem::take)
            .map(|entry| entry.item)
            .collect();
        drop(state);
        self.inner.available.notify_all();
        items
    }

    /// Poison the lock the way a panic inside the mailbox would.
    #[cfg(test)]
    pub(crate) fn poison(&self) {
        let _panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _state = self.inner.state.lock();
            std::panic::resume_unwind(Box::new("intentional queue poison"));
        }));
    }

    pub(crate) fn finish_dispatch(&self) -> Result<(), QueueRuntimeError> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| QueueRuntimeError::Poisoned)?;
        state.inflight_partition = None;
        Ok(())
    }

    /// Raise a resolved Workspace from the conservative first-contact capacity
    /// to the default capacity.
    pub(crate) fn admit_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<(), QueueEnqueueError> {
        let Ok(mut state) = self.inner.state.lock() else {
            return Err(QueueEnqueueError::Poisoned);
        };
        if state.closed {
            return Err(QueueEnqueueError::Closed);
        }
        let index = state.ensure_partition(QueueAttribution::Workspace(workspace_id))?;
        state.partitions[index].state.capacity = QueueCapacity::default();
        Ok(())
    }
}

fn admit(class: ServiceClass, input: QueueAdmissionInput) -> Result<(), QueueEnqueueError> {
    let decision = evaluate_queue_admission(QUEUE_OPERATION, class, input)
        .map_err(|_| QueueEnqueueError::Policy)?;
    if decision.admitted() {
        Ok(())
    } else {
        Err(QueueEnqueueError::Rejected)
    }
}

fn bounded_depth(length: usize) -> u16 {
    u16::try_from(length).unwrap_or(u16::MAX)
}

fn aggregate_heads<T>(state: &QueueManagerState<T>) -> QueueHeads {
    let mut heads = QueueHeads::default();
    for partition in &state.partitions {
        let current = partition.state.heads();
        for class in ServiceClass::ORDER {
            let candidate = current.get(class);
            let selected = heads.get(class);
            let Some(candidate) = candidate else {
                continue;
            };
            if selected.is_none_or(|selected| candidate.0 < selected.0) {
                match class {
                    ServiceClass::Liveness => heads.liveness = Some(candidate),
                    ServiceClass::AuthorityControl => heads.authority_control = Some(candidate),
                    ServiceClass::Interactive => heads.interactive = Some(candidate),
                    ServiceClass::Work => heads.work = Some(candidate),
                    ServiceClass::Background => heads.background = Some(candidate),
                }
            }
        }
    }
    heads
}

fn dequeue_locked<T>(
    state: &mut QueueManagerState<T>,
    observed_at: TimestampMicros,
) -> Result<QueueDequeue<T>, QueueRuntimeError> {
    if state.total_depths().total() == 0 {
        return if state.closed {
            Ok(QueueDequeue::Closed)
        } else {
            Ok(QueueDequeue::Empty)
        };
    }
    let decision = evaluate_queue_dispatch(
        QUEUE_OPERATION,
        QueueDispatchInput {
            heads: aggregate_heads(state),
            observed_at,
            schedule_cursor: state.schedule_cursor,
            dispatch_count: state.dispatch_count,
        },
    )
    .map_err(|error| QueueRuntimeError::Policy(error.code))?;
    let QueueDispatchOutcome::Selected { class } = decision.outcome else {
        return Err(QueueRuntimeError::Policy(
            heterarchy_orchestration_policy::ErrorCode::QueueInvalidSnapshot,
        ));
    };
    let class_index = class_index(class);
    let partition_index = if decision.aging_activated {
        state
            .partitions
            .iter()
            .enumerate()
            .filter_map(|(index, partition)| {
                partition.state.heads().get(class).map(|head| (index, head))
            })
            .min_by_key(|(_, head)| head.0)
            .map(|(index, _)| index)
    } else {
        let start = state.bucket_cursors[class_index] % state.partitions.len();
        (0..state.partitions.len())
            .map(|offset| (start + offset) % state.partitions.len())
            .find(|index| state.partitions[*index].state.heads().get(class).is_some())
    }
    .ok_or(QueueRuntimeError::Policy(
        heterarchy_orchestration_policy::ErrorCode::QueueInvalidSnapshot,
    ))?;
    state.schedule_cursor = decision.next_schedule_cursor;
    state.dispatch_count = decision.next_dispatch_count;
    if !decision.aging_activated {
        state.bucket_cursors[class_index] = (partition_index + 1) % state.partitions.len();
    }
    let lane = &mut state.partitions[partition_index].state.lanes[class_index];
    let entry = lane.pop_front().ok_or(QueueRuntimeError::Policy(
        heterarchy_orchestration_policy::ErrorCode::QueueInvalidSnapshot,
    ))?;
    if lane.is_empty() {
        *lane = VecDeque::new();
    }
    state.inflight_partition = Some(partition_index);
    Ok(QueueDequeue::Item { item: entry.item })
}

const fn class_index(class: ServiceClass) -> usize {
    match class {
        ServiceClass::Liveness => 0,
        ServiceClass::AuthorityControl => 1,
        ServiceClass::Interactive => 2,
        ServiceClass::Work => 3,
        ServiceClass::Background => 4,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier, mpsc};
    use std::thread;

    use uuid::Uuid;

    use super::*;

    fn at(value: u64) -> TimestampMicros {
        TimestampMicros(value)
    }

    fn queue_result<T, E: std::fmt::Debug>(
        result: Result<T, E>,
        operation: &str,
    ) -> Result<T, String> {
        result.map_err(|error| format!("{operation}: {error:?}"))
    }

    fn joined<T>(result: thread::Result<T>, operation: &str) -> Result<T, String> {
        result.map_err(|_| operation.to_owned())
    }

    fn workspace(value: u128) -> WorkspaceId {
        WorkspaceId::from_uuid(Uuid::from_u128(value))
    }

    #[test]
    fn liveness_reservation_survives_noncritical_saturation() {
        let queue = QueueMailbox::<u64>::new();
        for index in 0..240 {
            assert!(
                queue
                    .try_enqueue(ServiceClass::Work, index, at(index))
                    .is_ok()
            );
        }
        for index in 240..248 {
            assert!(
                queue
                    .try_enqueue(ServiceClass::Background, index, at(index))
                    .is_ok()
            );
        }
        assert!(
            queue
                .try_enqueue(ServiceClass::Liveness, 248, at(248))
                .is_ok()
        );
        assert!(
            queue
                .try_enqueue(ServiceClass::AuthorityControl, 249, at(249))
                .is_ok()
        );
        assert!(matches!(
            queue.try_enqueue(ServiceClass::Work, 250, at(250)),
            Err(QueueEnqueueError::Rejected)
        ));
    }

    #[test]
    fn shutdown_closes_admission_but_drains_admitted_items() -> Result<(), String> {
        let queue = QueueMailbox::new();
        assert!(queue.try_enqueue(ServiceClass::Liveness, 1, at(0)).is_ok());
        assert!(queue.close().is_ok());
        assert!(matches!(
            queue.try_enqueue(ServiceClass::Work, 2, at(1)),
            Err(QueueEnqueueError::Closed)
        ));
        assert!(matches!(
            queue_result(queue.try_dequeue(at(10)), "drain admitted item")?,
            QueueDequeue::Item { item: 1 }
        ));
        assert!(matches!(
            queue_result(queue.try_dequeue(at(10)), "closed queue")?,
            QueueDequeue::Closed
        ));
        Ok(())
    }

    #[test]
    fn aged_background_item_is_dispatched_before_newer_classes() -> Result<(), String> {
        let queue = QueueMailbox::new();
        assert!(
            queue
                .try_enqueue(ServiceClass::Background, 1, at(0))
                .is_ok()
        );
        assert!(queue.try_enqueue(ServiceClass::Liveness, 2, at(1)).is_ok());
        assert!(
            queue
                .try_enqueue(ServiceClass::Interactive, 3, at(2))
                .is_ok()
        );
        let mut state = queue_result(queue.inner.state.lock(), "queue state")?;
        state.dispatch_count = 3;
        drop(state);
        let first = queue_result(queue.try_dequeue(at(1_000_001)), "dispatch")?;
        assert!(matches!(first, QueueDequeue::Item { item: 1 }));
        Ok(())
    }

    #[test]
    fn sustained_class_heads_follow_bounded_weighted_service() -> Result<(), String> {
        let queue = QueueMailbox::new();
        for class in ServiceClass::ORDER {
            assert!(queue.try_enqueue(class, class, at(10)).is_ok());
        }
        let mut counts = [0_u8; 5];
        for _ in 0..19 {
            let item = queue_result(queue.try_dequeue(at(10)), "dispatch")?;
            let QueueDequeue::Item { item: class } = item else {
                return Err("continuous workload unexpectedly became empty".to_owned());
            };
            counts[class_index(class)] += 1;
            assert!(queue.try_enqueue(class, class, at(10)).is_ok());
        }
        assert_eq!(counts, [8, 4, 4, 2, 1]);
        Ok(())
    }

    #[test]
    fn waiting_dispatch_resamples_after_a_later_timestamp_wakes_it() -> Result<(), String> {
        let queue = QueueMailbox::new();
        let barrier = Arc::new(Barrier::new(2));
        let (ready_sender, ready_receiver) = mpsc::sync_channel(0);
        let worker_queue = queue.clone();
        let worker_barrier = Arc::clone(&barrier);
        let worker = thread::spawn(move || -> Result<u8, String> {
            ready_sender
                .send(())
                .map_err(|_| "test worker ready send failed".to_owned())?;
            worker_barrier.wait();
            let first = queue_result(
                worker_queue.wait_dequeue(at(1)),
                "initial wait should not fail",
            )?;
            match first {
                QueueDequeue::Item { item } => Ok(item),
                QueueDequeue::Empty => {
                    let result = queue_result(
                        worker_queue.try_dequeue(at(10)),
                        "resampled dispatch should not fail",
                    )?;
                    match result {
                        QueueDequeue::Item { item } => Ok(item),
                        QueueDequeue::Empty => Err("queue remained empty after wake".to_owned()),
                        QueueDequeue::Closed => Err("queue closed after wake".to_owned()),
                    }
                }
                QueueDequeue::Closed => Err("queue closed before wake".to_owned()),
            }
        });
        ready_receiver
            .recv()
            .map_err(|_| "worker reached barrier".to_owned())?;
        barrier.wait();
        assert!(
            queue
                .try_enqueue(ServiceClass::Liveness, 42_u8, at(10))
                .is_ok()
        );
        let result = joined(worker.join(), "worker joined")??;
        assert_eq!(result, 42);
        Ok(())
    }

    #[test]
    fn poisoned_close_notifies_waiters_and_fails_closed() -> Result<(), String> {
        let queue = QueueMailbox::<u8>::new();
        let barrier = Arc::new(Barrier::new(2));
        let waiter_queue = queue.clone();
        let waiter_barrier = Arc::clone(&barrier);
        let waiter = thread::spawn(move || waiter_queue.wait_dequeue_poison_probe(&waiter_barrier));
        barrier.wait();

        let poison_queue = queue.clone();
        let poisoner = thread::spawn(move || {
            let Ok(_guard) = poison_queue.inner.state.lock() else {
                return;
            };
            std::panic::resume_unwind(Box::new("intentional queue poison"));
        });
        assert!(poisoner.join().is_err());
        assert_eq!(queue.close(), Err(QueueRuntimeError::Poisoned));
        assert!(matches!(
            joined(waiter.join(), "poison waiter joined")?,
            Err(QueueRuntimeError::Poisoned)
        ));
        Ok(())
    }

    fn fill_work(
        queue: &QueueMailbox<u64>,
        attribution: QueueAttribution,
        admitted: u64,
    ) -> Result<(), String> {
        for index in 0..admitted {
            queue_result(
                queue.try_enqueue_attribution(attribution, ServiceClass::Work, index, at(index)),
                "work enqueue",
            )?;
        }
        Ok(())
    }

    fn work_is_rejected(queue: &QueueMailbox<u64>, attribution: QueueAttribution) -> bool {
        matches!(
            queue.try_enqueue_attribution(attribution, ServiceClass::Work, 999, at(999)),
            Err(QueueEnqueueError::Rejected)
        )
    }

    #[test]
    fn workspace_is_conservatively_bounded_until_it_is_resolved() -> Result<(), String> {
        let queue = QueueMailbox::new();
        let id = workspace(1);
        fill_work(&queue, QueueAttribution::Workspace(id), 24)?;
        assert!(work_is_rejected(&queue, QueueAttribution::Workspace(id)));
        queue_result(queue.admit_workspace(id), "admit workspace")?;
        fill_work(&queue, QueueAttribution::Workspace(id), 96)?;
        assert!(work_is_rejected(&queue, QueueAttribution::Workspace(id)));
        Ok(())
    }

    #[test]
    fn global_c256_preserves_four_plus_four_critical_reservations() -> Result<(), String> {
        let queue = QueueMailbox::<u16>::new();
        for index in 0..240_u16 {
            queue_result(
                queue.try_enqueue(ServiceClass::Work, index, at(u64::from(index))),
                "global work enqueue",
            )?;
        }
        for index in 240..248_u16 {
            queue_result(
                queue.try_enqueue(ServiceClass::Background, index, at(u64::from(index))),
                "global background enqueue",
            )?;
        }
        for index in 0..4_u16 {
            queue_result(
                queue.try_enqueue(
                    ServiceClass::AuthorityControl,
                    index,
                    at(300 + u64::from(index)),
                ),
                "global authority enqueue",
            )?;
        }
        for index in 0..4_u16 {
            queue_result(
                queue.try_enqueue(ServiceClass::Liveness, index, at(400 + u64::from(index))),
                "global liveness enqueue",
            )?;
        }
        assert_eq!(
            queue_result(queue.inner.state.lock(), "queue state")?
                .total_depths()
                .total(),
            256
        );
        assert!(matches!(
            queue.try_enqueue(ServiceClass::Work, 999, at(2_000)),
            Err(QueueEnqueueError::Rejected)
        ));
        Ok(())
    }

    #[test]
    fn location_bucket_is_fixed_c32() -> Result<(), String> {
        let queue = QueueMailbox::new();
        let location = QueueAttribution::Location(LocationId::from_uuid(Uuid::from_u128(88)));
        fill_work(&queue, location, 24)?;
        assert!(work_is_rejected(&queue, location));
        Ok(())
    }

    #[test]
    fn workspaces_have_independent_caps_but_share_the_global_hard_bound() -> Result<(), String> {
        let queue = QueueMailbox::new();
        let [first, second, third] = [workspace(2), workspace(3), workspace(4)];
        for id in [first, second, third] {
            queue_result(queue.admit_workspace(id), "admit workspace")?;
        }
        fill_work(&queue, QueueAttribution::Workspace(first), 120)?;
        assert!(work_is_rejected(&queue, QueueAttribution::Workspace(first)));
        fill_work(&queue, QueueAttribution::Workspace(second), 120)?;
        fill_work(&queue, QueueAttribution::Workspace(third), 8)?;
        assert!(work_is_rejected(&queue, QueueAttribution::Workspace(third)));
        Ok(())
    }

    #[test]
    fn same_class_workspace_buckets_round_robin_and_preserve_fifo() -> Result<(), String> {
        let queue = QueueMailbox::new();
        let first = workspace(4);
        let second = workspace(5);
        for index in 0..3 {
            queue_result(
                queue.try_enqueue_attribution(
                    QueueAttribution::Workspace(first),
                    ServiceClass::Liveness,
                    (first, index),
                    at(index),
                ),
                "first enqueue",
            )?;
            queue_result(
                queue.try_enqueue_attribution(
                    QueueAttribution::Workspace(second),
                    ServiceClass::Liveness,
                    (second, index),
                    at(index),
                ),
                "second enqueue",
            )?;
        }
        for index in 0..3 {
            let first_item = queue_result(queue.try_dequeue(at(100)), "first dequeue")?;
            let second_item = queue_result(queue.try_dequeue(at(100)), "second dequeue")?;
            assert!(
                matches!(first_item, QueueDequeue::Item { item: (id, value) } if id == first && value == index)
            );
            assert!(
                matches!(second_item, QueueDequeue::Item { item: (id, value) } if id == second && value == index)
            );
        }
        Ok(())
    }

    #[test]
    fn global_and_location_buckets_are_explicitly_separate() -> Result<(), String> {
        let queue = QueueMailbox::new();
        let location = LocationId::from_uuid(Uuid::from_u128(77));
        queue_result(
            queue.try_enqueue_attribution(
                QueueAttribution::Global,
                ServiceClass::Interactive,
                1_u8,
                at(1),
            ),
            "global enqueue",
        )?;
        queue_result(
            queue.try_enqueue_attribution(
                QueueAttribution::Location(location),
                ServiceClass::Interactive,
                2_u8,
                at(2),
            ),
            "location enqueue",
        )?;
        assert!(matches!(
            queue_result(queue.try_dequeue(at(100)), "global dequeue")?,
            QueueDequeue::Item { item: 1 }
        ));
        assert!(matches!(
            queue_result(queue.try_dequeue(at(100)), "location dequeue")?,
            QueueDequeue::Item { item: 2 }
        ));
        Ok(())
    }

    #[test]
    fn sixty_four_partition_interleaving_and_swap_remove_remap_are_bounded() -> Result<(), String> {
        let queue = QueueMailbox::<(WorkspaceId, u8)>::new();
        for value in 0..60_u128 {
            let id = workspace(10_000 + value);
            let timestamp = u64::try_from(value).map_err(|_| "timestamp overflow".to_owned())?;
            queue_result(
                queue.try_enqueue_attribution(
                    QueueAttribution::Workspace(id),
                    ServiceClass::Interactive,
                    (
                        id,
                        u8::try_from(value).map_err(|_| "value overflow".to_owned())?,
                    ),
                    at(timestamp),
                ),
                "partition enqueue",
            )?;
        }
        let empty_a = workspace(20_000);
        let empty_b = workspace(20_001);
        let empty_c = workspace(20_002);
        queue_result(queue.admit_workspace(empty_a), "empty partition A")?;
        queue_result(queue.admit_workspace(empty_b), "empty partition B")?;
        queue_result(queue.admit_workspace(empty_c), "empty partition C")?;

        {
            let mut state = queue_result(queue.inner.state.lock(), "queue manager state")?;
            assert_eq!(state.partitions.len(), MAX_QUEUE_PARTITIONS);
            state.inflight_partition = Some(MAX_QUEUE_PARTITIONS - 1);
            state.bucket_cursors[class_index(ServiceClass::Interactive)] = MAX_QUEUE_PARTITIONS - 1;
        }
        let replacement = workspace(20_003);
        queue_result(queue.admit_workspace(replacement), "replacement partition")?;
        {
            let state = queue_result(queue.inner.state.lock(), "queue manager state")?;
            assert!(
                state
                    .inflight_partition
                    .is_some_and(|index| index < state.partitions.len())
            );
            assert!(
                state.bucket_cursors[class_index(ServiceClass::Interactive)]
                    < state.partitions.len()
            );
        }

        let mut observed = Vec::new();
        for _ in 0..60 {
            let QueueDequeue::Item { item: (_, value) } =
                queue_result(queue.try_dequeue(at(10_000)), "partition dequeue")?
            else {
                return Err("partition queue became empty".to_owned());
            };
            observed.push(value);
        }
        observed.sort_unstable();
        assert_eq!(observed, (0_u8..60).collect::<Vec<_>>());
        Ok(())
    }

    #[test]
    fn partition_limit_rejects_without_unbounded_scope_allocation() -> Result<(), String> {
        let queue = QueueMailbox::new();
        for value in 0..63_u128 {
            fill_work(
                &queue,
                QueueAttribution::Workspace(workspace(100 + value)),
                1,
            )?;
        }
        assert!(matches!(
            queue.admit_workspace(workspace(999)),
            Err(QueueEnqueueError::PartitionLimit)
        ));
        Ok(())
    }
}
