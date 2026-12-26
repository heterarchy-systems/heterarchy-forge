use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_domain::TimestampMillis;
use heterarchy_orchestration_policy::TimestampMicros;

use crate::error::{ControlError, ControlErrorCode};
use crate::queue::{QueueDequeue, QueueMailbox, QueueRuntimeError};
use crate::service::ForgeControl;

mod client;
mod requests;

pub use client::ForgeControlClient;
use requests::ForgeControlRequest;
pub use requests::{ControlClientError, ControlWorkerError};

const WORKER_THREAD_NAME: &str = "heterarchy-forge-control";

/// Owner of one control service thread and its bounded queue.
#[derive(Debug)]
pub struct ForgeControlWorker {
    queue: QueueMailbox<ForgeControlRequest>,
    accepting: Arc<AtomicBool>,
    join: Option<JoinHandle<Result<(), QueueRuntimeError>>>,
}

impl ForgeControlWorker {
    /// Start a single-owner worker with a bounded queue.
    pub fn start(
        mut control: ForgeControl,
    ) -> Result<(ForgeControlClient, Self), ControlWorkerError> {
        let queue = QueueMailbox::new();
        let accepting = Arc::new(AtomicBool::new(true));
        let worker_accepting = Arc::clone(&accepting);
        let worker_queue = queue.clone();
        let join = thread::Builder::new()
            .name(WORKER_THREAD_NAME.to_owned())
            .spawn(move || run_worker(&mut control, &worker_queue, &worker_accepting))
            .map_err(|_| ControlWorkerError::WorkerClosed)?;
        let client = ForgeControlClient::new(queue.clone(), Arc::clone(&accepting));
        Ok((
            client,
            Self {
                queue,
                accepting,
                join: Some(join),
            },
        ))
    }

    /// Stop admission, reject queued work, and join the owned thread.
    pub fn shutdown(&mut self) -> Result<(), ControlWorkerError> {
        self.accepting.store(false, Ordering::Release);
        let Some(join) = self.join.take() else {
            return Err(ControlWorkerError::AlreadyShutdown);
        };
        // The worker reports a poisoned queue through its own result.
        let _ = self.queue.close();
        match join.join() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(ControlWorkerError::WorkerClosed),
            Err(_) => Err(ControlWorkerError::JoinFailed),
        }
    }
}

impl Drop for ForgeControlWorker {
    fn drop(&mut self) {
        // Drop cannot report a lifecycle error, but it must not detach the thread.
        let _ = self.shutdown();
    }
}

/// Rejects admitted requests however the worker thread ends. Clients share
/// the mailbox, so a worker that stops on an error or a panic would otherwise
/// leave them waiting for replies that never arrive.
struct WorkerExit<'a> {
    queue: &'a QueueMailbox<ForgeControlRequest>,
    accepting: &'a AtomicBool,
}

impl Drop for WorkerExit<'_> {
    fn drop(&mut self) {
        self.accepting.store(false, Ordering::Release);
        for request in self.queue.close_and_take() {
            request.reject();
        }
    }
}

fn run_worker(
    control: &mut ForgeControl,
    queue: &QueueMailbox<ForgeControlRequest>,
    accepting: &AtomicBool,
) -> Result<(), QueueRuntimeError> {
    let _exit = WorkerExit { queue, accepting };
    while accepting.load(Ordering::Acquire) {
        match queue.wait_dequeue(queue_timestamp_micros())? {
            QueueDequeue::Item { item } => {
                dispatch(control, item);
                queue.finish_dispatch()?;
            }
            QueueDequeue::Empty => {}
            QueueDequeue::Closed => break,
        }
    }
    Ok(())
}

fn dispatch(control: &mut ForgeControl, request: ForgeControlRequest) {
    // A failed send means the caller stopped waiting; its effect stays durable.
    match request {
        ForgeControlRequest::LocationList { response } => {
            let _ = response.send(control.location_list());
        }
        ForgeControlRequest::LocationRemove {
            id,
            expected_revision,
            response,
        } => {
            let result = runtime_timestamp_millis().and_then(|observed_at| {
                control.location_remove(id, expected_revision, observed_at)
            });
            let _ = response.send(result);
        }
        ForgeControlRequest::RegisterLocation { request, response } => {
            let _ = response.send(control.register_location(request));
        }
        ForgeControlRequest::RegisterWorkspace { request, response } => {
            let _ = response.send(control.register_workspace(&request));
        }
        ForgeControlRequest::ProbeWorkspaceRegistration { locator, response } => {
            let _ = response.send(control.probe_workspace_registration(&locator));
        }
        ForgeControlRequest::WorkspaceInventory {
            location_id,
            expected_revision,
            response,
        } => {
            let _ = response
                .send(control.registered_workspace_inventory(location_id, expected_revision));
        }
        ForgeControlRequest::FindWorkspace {
            workspace_id,
            response,
        } => {
            let _ = response.send(control.find_registered_workspace(workspace_id));
        }
        ForgeControlRequest::ResolveWorkspace {
            location_id,
            expected_revision,
            locator,
            response,
        } => {
            let _ =
                response.send(control.resolve_workspace(location_id, expected_revision, &locator));
        }
    }
}

fn runtime_timestamp_millis() -> Result<TimestampMillis, ControlError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| ControlError::with_source(ControlErrorCode::Internal, error))?;
    let millis = i64::try_from(duration.as_millis())
        .map_err(|error| ControlError::with_source(ControlErrorCode::Internal, error))?;
    TimestampMillis::new(millis)
        .map_err(|error| ControlError::with_source(ControlErrorCode::Internal, error))
}

fn queue_timestamp_micros() -> TimestampMicros {
    let micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_micros());
    TimestampMicros(u64::try_from(micros).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests;
