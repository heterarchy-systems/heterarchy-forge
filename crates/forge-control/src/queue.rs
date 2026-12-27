//! FIFO mailbox between the control clients and the one control worker.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

// No capacity limit: every producer blocks until its reply, and the producers are
// two bridge threads and one readiness read, so at most three requests exist.
#[derive(Debug)]
pub(crate) struct QueueMailbox<T> {
    state: Mutex<QueueState<T>>,
    changed: Condvar,
}

#[derive(Debug)]
struct QueueState<T> {
    items: VecDeque<T>,
    closed: bool,
}

impl<T> QueueMailbox<T> {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new(QueueState {
                items: VecDeque::new(),
                closed: false,
            }),
            changed: Condvar::new(),
        }
    }

    /// Queue one item. `false` means that the mailbox is closed.
    #[must_use]
    pub(crate) fn push(&self, item: T) -> bool {
        let mut state = self.lock();
        if state.closed {
            return false;
        }
        state.items.push_back(item);
        drop(state);
        self.changed.notify_one();
        true
    }

    /// Wait for the oldest item. `None` means that the mailbox is closed.
    pub(crate) fn next(&self) -> Option<T> {
        self.changed
            .wait_while(self.lock(), |state| state.items.is_empty() && !state.closed)
            .unwrap_or_else(PoisonError::into_inner)
            .items
            .pop_front()
    }

    /// Close the mailbox and hand over every item that `next` did not take.
    #[must_use]
    pub(crate) fn close(&self) -> VecDeque<T> {
        let mut state = self.lock();
        state.closed = true;
        let items = std::mem::take(&mut state.items);
        drop(state);
        self.changed.notify_all();
        items
    }

    /// Only push, pop and take run under the lock, so a poisoned state is still valid.
    fn lock(&self) -> MutexGuard<'_, QueueState<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
