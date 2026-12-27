use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_domain::TimestampMillis;

use crate::queue::QueueMailbox;
use crate::service::ForgeControl;
use crate::{ControlError, ControlErrorCode};

mod client;
mod requests;

pub use client::ForgeControlClient;
use requests::ForgeControlRequest;
pub use requests::{ControlClientError, ControlWorkerError};

const WORKER_THREAD_NAME: &str = "heterarchy-forge-control";

/// Owner of one control service thread and its queue.
#[derive(Debug)]
pub struct ForgeControlWorker {
    queue: Arc<QueueMailbox<ForgeControlRequest>>,
    join: Option<JoinHandle<()>>,
}

impl ForgeControlWorker {
    /// Start the single worker that owns the control service.
    pub fn start(
        mut control: ForgeControl,
    ) -> Result<(ForgeControlClient, Self), ControlWorkerError> {
        let queue = Arc::new(QueueMailbox::new());
        let worker_queue = Arc::clone(&queue);
        let join = thread::Builder::new()
            .name(WORKER_THREAD_NAME.to_owned())
            .spawn(move || run_worker(&worker_queue, |request| dispatch(&mut control, request)))
            .map_err(|_| ControlWorkerError::WorkerClosed)?;
        Ok((
            ForgeControlClient::new(Arc::clone(&queue)),
            Self {
                queue,
                join: Some(join),
            },
        ))
    }

    /// Stop admission, reject queued work, and join the owned thread.
    pub fn shutdown(&mut self) -> Result<(), ControlWorkerError> {
        let Some(join) = self.join.take() else {
            return Err(ControlWorkerError::AlreadyShutdown);
        };
        close_and_reject(&self.queue);
        join.join().map_err(|_| ControlWorkerError::JoinFailed)
    }
}

impl Drop for ForgeControlWorker {
    fn drop(&mut self) {
        // Drop cannot report a lifecycle error, but it must not detach the thread.
        let _ = self.shutdown();
    }
}

fn close_and_reject(queue: &QueueMailbox<ForgeControlRequest>) {
    for request in queue.close() {
        request.reject();
    }
}

/// Rejects queued requests however the worker thread ends. Clients share the
/// mailbox, so a worker that panics would otherwise leave them waiting for
/// replies that never arrive.
struct WorkerExit<'a>(&'a QueueMailbox<ForgeControlRequest>);

impl Drop for WorkerExit<'_> {
    fn drop(&mut self) {
        close_and_reject(self.0);
    }
}

fn run_worker(
    queue: &QueueMailbox<ForgeControlRequest>,
    mut serve: impl FnMut(ForgeControlRequest),
) {
    let _exit = WorkerExit(queue);
    while let Some(request) = queue.next() {
        serve(request);
    }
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

#[cfg(test)]
mod tests;
