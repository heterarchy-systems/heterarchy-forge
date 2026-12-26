//! Bounded, ordered output event queue of one running execution.

use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use forge_domain::{
    ExecutionId, ExecutionOutputChunk, ExecutionOutputCursor, ExecutionOutputEvent,
    ExecutionOutputGap, ExecutionOutputGapCause, ExecutionOutputGapParts, ExecutionOutputSequence,
    ExecutionOutputStream,
};

use super::{ExecutionError, MAX_OUTPUT_EVENT_BACKLOG};

#[derive(Debug)]
pub(super) struct OutputEventSink {
    execution_id: ExecutionId,
    sender: SyncSender<ExecutionOutputEvent>,
    state: Mutex<OutputEventSinkState>,
}

#[derive(Debug)]
struct OutputEventSinkState {
    next_sequence: ExecutionOutputSequence,
    queued_events: usize,
    pending_gap: Option<PendingOutputGap>,
    /// A gap materialized at producer finish that did not fit the full channel.
    ///
    /// Keeping the event makes the terminal path non-fallible after `finish`:
    /// the receiver only performs a bounded send.
    pending_terminal_gap: Option<ExecutionOutputEvent>,
    finished: bool,
    closed: bool,
}

#[derive(Debug, Clone, Copy)]
struct PendingOutputGap {
    first_missing: ExecutionOutputSequence,
    last_missing: ExecutionOutputSequence,
    stream: Option<ExecutionOutputStream>,
    omitted_bytes: u64,
    omitted_chunks: u64,
    cause: ExecutionOutputGapCause,
}

/// The receiver side of one execution-local bounded output queue.
#[derive(Debug)]
pub(super) struct ExecutionOutputReceiver {
    receiver: Receiver<ExecutionOutputEvent>,
    sink: Arc<OutputEventSink>,
}

impl OutputEventSink {
    pub(super) fn new(execution_id: ExecutionId) -> (Arc<Self>, ExecutionOutputReceiver) {
        let (sender, receiver) = mpsc::sync_channel(MAX_OUTPUT_EVENT_BACKLOG);
        let sink = Arc::new(Self {
            execution_id,
            sender,
            state: Mutex::new(OutputEventSinkState {
                next_sequence: ExecutionOutputSequence::INITIAL,
                queued_events: 0,
                pending_gap: None,
                pending_terminal_gap: None,
                finished: false,
                closed: false,
            }),
        });
        let output_receiver = ExecutionOutputReceiver {
            receiver,
            sink: Arc::clone(&sink),
        };
        (sink, output_receiver)
    }

    fn lock_state(&self) -> MutexGuard<'_, OutputEventSinkState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn next_sequence(
        state: &mut OutputEventSinkState,
    ) -> Result<ExecutionOutputSequence, ExecutionError> {
        let sequence = state.next_sequence;
        state.next_sequence = sequence
            .checked_next()
            .map_err(ExecutionError::OutputSequence)?;
        Ok(sequence)
    }

    pub(super) fn publish_chunk(
        &self,
        stream: ExecutionOutputStream,
        bytes: &[u8],
    ) -> Result<(), ExecutionError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let mut state = self.lock_state();
        if state.closed || state.finished {
            return Ok(());
        }
        if state.pending_gap.is_some() {
            let _ = self.flush_pending_gap(&mut state, false)?;
        }
        let sequence = Self::next_sequence(&mut state)?;
        if state.queued_events >= MAX_OUTPUT_EVENT_BACKLOG.saturating_sub(1) {
            Self::record_gap(
                &mut state,
                sequence,
                stream,
                bytes.len(),
                ExecutionOutputGapCause::Backpressure,
            );
            return Ok(());
        }
        let event = ExecutionOutputEvent::Chunk(
            ExecutionOutputChunk::new(self.execution_id, sequence, stream, bytes)
                .map_err(ExecutionError::OutputChunk)?,
        );
        match self.sender.try_send(event) {
            Ok(()) => {
                state.queued_events += 1;
            }
            Err(TrySendError::Full(_)) => {
                Self::record_gap(
                    &mut state,
                    sequence,
                    stream,
                    bytes.len(),
                    ExecutionOutputGapCause::Backpressure,
                );
            }
            Err(TrySendError::Disconnected(_)) => {
                state.closed = true;
                state.pending_gap = None;
            }
        }
        Ok(())
    }

    pub(super) fn record_omitted(
        &self,
        stream: ExecutionOutputStream,
        bytes: usize,
        cause: ExecutionOutputGapCause,
    ) -> Result<(), ExecutionError> {
        if bytes == 0 {
            return Ok(());
        }
        let mut state = self.lock_state();
        if state.closed || state.finished {
            return Ok(());
        }
        let sequence = Self::next_sequence(&mut state)?;
        Self::record_gap(&mut state, sequence, stream, bytes, cause);
        Ok(())
    }

    fn record_gap(
        state: &mut OutputEventSinkState,
        sequence: ExecutionOutputSequence,
        stream: ExecutionOutputStream,
        bytes: usize,
        cause: ExecutionOutputGapCause,
    ) {
        let omitted_bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let Some(pending) = state.pending_gap.as_mut() else {
            state.pending_gap = Some(PendingOutputGap {
                first_missing: sequence,
                last_missing: sequence,
                stream: Some(stream),
                omitted_bytes,
                omitted_chunks: 1,
                cause,
            });
            return;
        };
        pending.last_missing = sequence;
        pending.stream = (pending.stream == Some(stream)).then_some(stream);
        pending.omitted_bytes = pending.omitted_bytes.saturating_add(omitted_bytes);
        pending.omitted_chunks = pending.omitted_chunks.saturating_add(1);
        pending.cause = combine_gap_causes(pending.cause, cause);
    }

    fn flush_pending_gap(
        &self,
        state: &mut OutputEventSinkState,
        allow_reserved_slot: bool,
    ) -> Result<bool, ExecutionError> {
        let Some(pending) = state.pending_gap else {
            return Ok(true);
        };
        let capacity = if allow_reserved_slot {
            MAX_OUTPUT_EVENT_BACKLOG
        } else {
            MAX_OUTPUT_EVENT_BACKLOG.saturating_sub(1)
        };
        if state.queued_events >= capacity {
            return Ok(false);
        }
        let marker = Self::next_sequence(state)?;
        let event = ExecutionOutputEvent::Gap(
            ExecutionOutputGap::new(
                self.execution_id,
                marker,
                ExecutionOutputGapParts::new(
                    pending.first_missing,
                    pending.last_missing,
                    pending.stream,
                    pending.omitted_bytes,
                    pending.omitted_chunks,
                    pending.cause,
                ),
            )
            .map_err(ExecutionError::OutputGap)?,
        );
        match self.sender.try_send(event) {
            Ok(()) => {
                state.pending_gap = None;
                state.queued_events += 1;
                Ok(true)
            }
            Err(TrySendError::Full(_)) => {
                state.next_sequence = marker;
                Ok(false)
            }
            Err(TrySendError::Disconnected(_)) => {
                state.closed = true;
                state.pending_gap = None;
                Ok(false)
            }
        }
    }

    fn prepare_terminal_gap(&self, state: &mut OutputEventSinkState) -> Result<(), ExecutionError> {
        if state.pending_terminal_gap.is_some() {
            return Ok(());
        }
        let Some(pending) = state.pending_gap else {
            return Ok(());
        };
        let marker = Self::next_sequence(state)?;
        let event = ExecutionOutputEvent::Gap(
            ExecutionOutputGap::new(
                self.execution_id,
                marker,
                ExecutionOutputGapParts::new(
                    pending.first_missing,
                    pending.last_missing,
                    pending.stream,
                    pending.omitted_bytes,
                    pending.omitted_chunks,
                    pending.cause,
                ),
            )
            .map_err(ExecutionError::OutputGap)?,
        );
        state.pending_terminal_gap = Some(event);
        Ok(())
    }

    /// Enqueue the one terminal gap after a receiver frees a channel slot.
    ///
    /// The event was validated and sequence-numbered by `finish`, so this
    /// operation cannot fail except for the bounded channel being full or the
    /// receiver having gone away.  A full channel keeps the event for the
    /// next dequeue and therefore never loses the explicit omission evidence.
    fn enqueue_terminal_gap(&self, state: &mut OutputEventSinkState) {
        let Some(event) = state.pending_terminal_gap.take() else {
            return;
        };
        match self.sender.try_send(event) {
            Ok(()) => {
                state.pending_gap = None;
                state.queued_events += 1;
            }
            Err(TrySendError::Full(event)) => {
                state.pending_terminal_gap = Some(event);
            }
            Err(TrySendError::Disconnected(_)) => {
                state.closed = true;
                state.pending_gap = None;
            }
        }
    }

    pub(super) fn finish(&self) -> Result<(), ExecutionError> {
        let mut state = self.lock_state();
        if state.finished {
            return Ok(());
        }
        if !state.closed && state.pending_gap.is_some() {
            let flushed = self.flush_pending_gap(&mut state, true)?;
            if !flushed && !state.closed {
                self.prepare_terminal_gap(&mut state)?;
            }
        }
        state.finished = true;
        Ok(())
    }

    fn receive(
        &self,
        receiver: &Receiver<ExecutionOutputEvent>,
    ) -> Result<ExecutionOutputEvent, TryRecvError> {
        let mut state = self.lock_state();
        let event = receiver.try_recv()?;
        state.queued_events = state.queued_events.saturating_sub(1);
        if state.finished && !state.closed && state.pending_terminal_gap.is_some() {
            self.enqueue_terminal_gap(&mut state);
        }
        Ok(event)
    }

    pub(super) fn is_complete(&self) -> bool {
        let state = self.lock_state();
        state.finished
            && state.queued_events == 0
            && state.pending_gap.is_none()
            && state.pending_terminal_gap.is_none()
    }

    pub(super) fn sealed_output_cursor(&self) -> Option<ExecutionOutputCursor> {
        let state = self.lock_state();
        if !state.finished
            || state.queued_events != 0
            || state.pending_gap.is_some()
            || state.pending_terminal_gap.is_some()
            || state.closed
        {
            return None;
        }
        let after_sequence = state.next_sequence.get().checked_sub(1)?;
        if after_sequence == 0 {
            return Some(ExecutionOutputCursor::initial(self.execution_id));
        }
        let sequence = ExecutionOutputSequence::new(after_sequence).ok()?;
        Some(ExecutionOutputCursor::from_sequence(
            self.execution_id,
            sequence,
        ))
    }
}

impl ExecutionOutputReceiver {
    pub(super) fn drain(&mut self, maximum: usize) -> Vec<ExecutionOutputEvent> {
        let mut events = Vec::with_capacity(maximum);
        for _ in 0..maximum {
            match self.sink.receive(&self.receiver) {
                Ok(event) => events.push(event),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        events
    }

    pub(super) fn is_complete(&self) -> bool {
        self.sink.is_complete()
    }

    pub(super) fn sealed_output_cursor(&self) -> Option<ExecutionOutputCursor> {
        self.sink.sealed_output_cursor()
    }
}

pub(super) struct OutputEventFinishGuard {
    sink: Arc<OutputEventSink>,
}

impl OutputEventFinishGuard {
    pub(super) const fn new(sink: Arc<OutputEventSink>) -> Self {
        Self { sink }
    }
}

impl Drop for OutputEventFinishGuard {
    fn drop(&mut self) {
        let _ignored = self.sink.finish();
    }
}

fn combine_gap_causes(
    first: ExecutionOutputGapCause,
    second: ExecutionOutputGapCause,
) -> ExecutionOutputGapCause {
    match (first, second) {
        (ExecutionOutputGapCause::Backpressure, ExecutionOutputGapCause::Backpressure)
        | (ExecutionOutputGapCause::OutputLimit, ExecutionOutputGapCause::OutputLimit) => first,
        _ => ExecutionOutputGapCause::BackpressureAndOutputLimit,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use forge_domain::EXECUTION_OUTPUT_CHUNK_BYTES;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn output_events_share_one_ordered_sequence_and_fixed_chunk_bound()
    -> Result<(), Box<dyn std::error::Error>> {
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(5_000));
        let (sink, mut receiver) = OutputEventSink::new(execution_id);
        let stdout = vec![b'o'; EXECUTION_OUTPUT_CHUNK_BYTES];
        let stderr = vec![b'e'; EXECUTION_OUTPUT_CHUNK_BYTES - 1];
        sink.publish_chunk(ExecutionOutputStream::Stdout, &stdout)?;
        sink.publish_chunk(ExecutionOutputStream::Stderr, &stderr)?;
        sink.finish()?;

        let events = receiver.drain(MAX_OUTPUT_EVENT_BACKLOG);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].sequence().get(), 1);
        assert_eq!(events[1].sequence().get(), 2);
        assert!(matches!(
            &events[0],
            ExecutionOutputEvent::Chunk(chunk)
                if chunk.stream() == ExecutionOutputStream::Stdout
                    && chunk.bytes().len() == EXECUTION_OUTPUT_CHUNK_BYTES
        ));
        assert!(matches!(
            &events[1],
            ExecutionOutputEvent::Chunk(chunk)
                if chunk.stream() == ExecutionOutputStream::Stderr
                    && chunk.bytes().len() < EXECUTION_OUTPUT_CHUNK_BYTES
        ));
        assert!(receiver.is_complete());
        Ok(())
    }

    #[test]
    fn sealed_output_cursor_requires_finished_drained_open_gap_free_sink()
    -> Result<(), Box<dyn std::error::Error>> {
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(5_010));
        let (unfinished, _receiver) = OutputEventSink::new(execution_id);
        assert_eq!(unfinished.sealed_output_cursor(), None);

        let (empty, _empty_receiver) = OutputEventSink::new(execution_id);
        empty.finish()?;
        assert_eq!(
            empty.sealed_output_cursor(),
            Some(ExecutionOutputCursor::initial(execution_id))
        );

        let (sink, mut receiver) = OutputEventSink::new(execution_id);
        sink.publish_chunk(ExecutionOutputStream::Stdout, b"sealed")?;
        sink.finish()?;
        assert_eq!(sink.sealed_output_cursor(), None);
        let events = receiver.drain(MAX_OUTPUT_EVENT_BACKLOG);
        let last = events.last().ok_or("sealed output event missing")?;
        assert_eq!(
            sink.sealed_output_cursor(),
            Some(ExecutionOutputCursor::from_sequence(
                execution_id,
                last.sequence(),
            ))
        );

        let (closed, closed_receiver) = OutputEventSink::new(execution_id);
        drop(closed_receiver);
        closed.publish_chunk(ExecutionOutputStream::Stdout, b"closed")?;
        closed.finish()?;
        assert_eq!(closed.sealed_output_cursor(), None);
        Ok(())
    }

    #[test]
    fn output_backpressure_is_reported_as_an_explicit_gap() -> Result<(), Box<dyn std::error::Error>>
    {
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(5_001));
        let (sink, mut receiver) = OutputEventSink::new(execution_id);
        for _ in 0..MAX_OUTPUT_EVENT_BACKLOG.saturating_sub(1) {
            sink.publish_chunk(ExecutionOutputStream::Stdout, b"x")?;
        }
        sink.publish_chunk(ExecutionOutputStream::Stdout, b"dropped")?;
        sink.finish()?;

        let events = receiver.drain(MAX_OUTPUT_EVENT_BACKLOG);
        assert_eq!(events.len(), MAX_OUTPUT_EVENT_BACKLOG);
        let Some(ExecutionOutputEvent::Gap(gap)) = events.last() else {
            return Err("missing backpressure gap".into());
        };
        assert_eq!(gap.first_missing().get(), MAX_OUTPUT_EVENT_BACKLOG as u64);
        assert_eq!(gap.last_missing().get(), MAX_OUTPUT_EVENT_BACKLOG as u64);
        assert_eq!(gap.omitted_bytes(), 7);
        assert_eq!(gap.cause(), ExecutionOutputGapCause::Backpressure);
        assert!(receiver.is_complete());
        assert_eq!(
            sink.sealed_output_cursor(),
            Some(ExecutionOutputCursor::from_sequence(
                execution_id,
                gap.sequence(),
            ))
        );
        Ok(())
    }

    #[test]
    fn output_finish_retries_terminal_gap_after_full_queue_drains()
    -> Result<(), Box<dyn std::error::Error>> {
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(5_006));
        let (sink, mut receiver) = OutputEventSink::new(execution_id);
        for _ in 0..MAX_OUTPUT_EVENT_BACKLOG.saturating_sub(1) {
            sink.publish_chunk(ExecutionOutputStream::Stdout, b"x")?;
        }

        // The producer normally reserves one slot for a pending gap.  Model
        // the audited state explicitly so this regression remains deterministic
        // even if that admission policy changes: the queue is full, the next
        // output sequence is still ordered, and then one omission is recorded.
        let final_chunk_sequence =
            ExecutionOutputSequence::new(u64::try_from(MAX_OUTPUT_EVENT_BACKLOG)?)?;
        let final_chunk = ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
            execution_id,
            final_chunk_sequence,
            ExecutionOutputStream::Stdout,
            b"x",
        )?);
        if sink.sender.try_send(final_chunk).is_err() {
            return Err("queue unexpectedly closed".into());
        }
        {
            let mut state = sink.lock_state();
            assert_eq!(state.next_sequence, final_chunk_sequence);
            state.next_sequence = final_chunk_sequence.checked_next()?;
            state.queued_events += 1;
        }
        sink.record_omitted(
            ExecutionOutputStream::Stdout,
            7,
            ExecutionOutputGapCause::Backpressure,
        )?;
        sink.finish()?;
        assert!(!receiver.is_complete());
        assert_eq!(sink.sealed_output_cursor(), None);

        let mut events = Vec::new();
        for _ in 0..=MAX_OUTPUT_EVENT_BACKLOG {
            if receiver.is_complete() {
                break;
            }
            let drained = receiver.drain(1);
            assert_eq!(drained.len(), 1, "a non-empty queue must make progress");
            events.extend(drained);
        }

        assert!(receiver.is_complete());
        assert_eq!(events.len(), MAX_OUTPUT_EVENT_BACKLOG + 1);
        assert!(
            events
                .iter()
                .take(MAX_OUTPUT_EVENT_BACKLOG)
                .enumerate()
                .all(|(index, event)| event.sequence().get() == (index as u64) + 1)
        );
        let Some(ExecutionOutputEvent::Gap(gap)) = events.last() else {
            return Err("missing terminal backpressure gap".into());
        };
        assert_eq!(
            gap.first_missing().get(),
            (MAX_OUTPUT_EVENT_BACKLOG + 1) as u64
        );
        assert_eq!(
            gap.last_missing().get(),
            (MAX_OUTPUT_EVENT_BACKLOG + 1) as u64
        );
        assert_eq!(gap.sequence().get(), (MAX_OUTPUT_EVENT_BACKLOG + 2) as u64);
        assert_eq!(gap.omitted_bytes(), 7);
        assert_eq!(gap.cause(), ExecutionOutputGapCause::Backpressure);
        assert_eq!(
            sink.sealed_output_cursor(),
            Some(ExecutionOutputCursor::from_sequence(
                execution_id,
                events
                    .last()
                    .ok_or("missing final output event")?
                    .sequence(),
            ))
        );
        Ok(())
    }

    #[test]
    fn output_limit_is_reported_as_an_explicit_gap() -> Result<(), Box<dyn std::error::Error>> {
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(5_002));
        let (sink, mut receiver) = OutputEventSink::new(execution_id);
        sink.record_omitted(
            ExecutionOutputStream::Stderr,
            11,
            ExecutionOutputGapCause::OutputLimit,
        )?;
        sink.record_omitted(
            ExecutionOutputStream::Stderr,
            13,
            ExecutionOutputGapCause::OutputLimit,
        )?;
        sink.finish()?;

        let events = receiver.drain(MAX_OUTPUT_EVENT_BACKLOG);
        assert_eq!(events.len(), 1);
        let Some(ExecutionOutputEvent::Gap(gap)) = events.first() else {
            return Err("missing output-limit gap".into());
        };
        assert_eq!(gap.first_missing().get(), 1);
        assert_eq!(gap.last_missing().get(), 2);
        assert_eq!(gap.stream(), Some(ExecutionOutputStream::Stderr));
        assert_eq!(gap.omitted_bytes(), 24);
        assert_eq!(gap.omitted_chunks(), 2);
        assert_eq!(gap.cause(), ExecutionOutputGapCause::OutputLimit);
        assert!(receiver.is_complete());
        Ok(())
    }

    #[test]
    fn output_receiver_dequeue_releases_capacity_without_a_false_gap()
    -> Result<(), Box<dyn std::error::Error>> {
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(5_003));
        let (sink, mut receiver) = OutputEventSink::new(execution_id);
        for _ in 0..MAX_OUTPUT_EVENT_BACKLOG.saturating_sub(1) {
            sink.publish_chunk(ExecutionOutputStream::Stdout, b"x")?;
        }
        let first = receiver.drain(1);
        assert_eq!(first.len(), 1);
        sink.publish_chunk(ExecutionOutputStream::Stdout, b"after-dequeue")?;
        sink.finish()?;

        let mut events = first;
        events.extend(receiver.drain(MAX_OUTPUT_EVENT_BACKLOG));
        assert_eq!(events.len(), MAX_OUTPUT_EVENT_BACKLOG);
        assert!(
            events
                .iter()
                .all(|event| matches!(event, ExecutionOutputEvent::Chunk(_)))
        );
        assert!(receiver.is_complete());
        Ok(())
    }

    #[test]
    fn output_receiver_and_producer_interleave_without_false_gap()
    -> Result<(), Box<dyn std::error::Error>> {
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(5_005));
        let (sink, receiver) = OutputEventSink::new(execution_id);
        for _ in 0..MAX_OUTPUT_EVENT_BACKLOG.saturating_sub(1) {
            sink.publish_chunk(ExecutionOutputStream::Stdout, b"x")?;
        }
        let barrier = Arc::new(Barrier::new(2));
        let receiver_finished = Arc::new(AtomicBool::new(false));
        let receiver_barrier = Arc::clone(&barrier);
        let receiver_finished_flag = Arc::clone(&receiver_finished);
        let receiver_thread = thread::spawn(move || {
            receiver_barrier.wait();
            let mut receiver = receiver;
            let first = receiver.drain(1);
            receiver_finished_flag.store(true, Ordering::Release);
            (receiver, first)
        });
        barrier.wait();
        while !receiver_finished.load(Ordering::Acquire) {
            thread::yield_now();
        }
        sink.publish_chunk(ExecutionOutputStream::Stdout, b"after-interleave")?;
        let (mut receiver, first) = receiver_thread
            .join()
            .map_err(|_| "output receiver thread panicked")?;
        sink.finish()?;

        let mut events = first;
        events.extend(receiver.drain(MAX_OUTPUT_EVENT_BACKLOG));
        assert_eq!(events.len(), MAX_OUTPUT_EVENT_BACKLOG);
        assert!(
            events
                .iter()
                .all(|event| matches!(event, ExecutionOutputEvent::Chunk(_)))
        );
        assert!(receiver.is_complete());
        Ok(())
    }

    #[test]
    fn output_finish_guard_marks_a_panicking_producer_complete() {
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(5_004));
        let (sink, receiver) = OutputEventSink::new(execution_id);
        let guard = OutputEventFinishGuard::new(Arc::clone(&sink));
        let join = thread::spawn(move || {
            let _guard = guard;
            assert_eq!(std::hint::black_box(1), 2);
        });
        assert!(join.join().is_err());
        assert!(receiver.is_complete());
    }
}
