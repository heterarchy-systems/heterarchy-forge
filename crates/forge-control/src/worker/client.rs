use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use forge_domain::{LocationId, LocationRevision, RegisteredLocation, WorkspaceId};
use forge_wire::ResolvedWorkspaceScope;
use forge_workspace::WorkspaceLocator;

use super::queue_timestamp_micros;
use super::requests::{ControlClientError, ForgeControlRequest, Response};
use crate::error::{ControlError, ControlErrorCode};
use crate::queue::{QueueEnqueueError, QueueMailbox};
use crate::service::RegisterLocationRequest;
use crate::{
    WorkspaceInventory, WorkspaceRegistrationOutcome, WorkspaceRegistrationProbe,
    WorkspaceRegistrationRequest,
};

/// Cloneable bounded request handle. Clones share the queue and an admission
/// flag, never mutable application state.
#[derive(Debug, Clone)]
pub struct ForgeControlClient {
    queue: QueueMailbox<ForgeControlRequest>,
    accepting: Arc<AtomicBool>,
}

impl ForgeControlClient {
    pub(super) const fn new(
        queue: QueueMailbox<ForgeControlRequest>,
        accepting: Arc<AtomicBool>,
    ) -> Self {
        Self { queue, accepting }
    }

    pub fn location_list(&self) -> Result<Vec<RegisteredLocation>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::LocationList { response })
    }

    pub fn location_remove(
        &self,
        id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<RegisteredLocation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::LocationRemove {
            id,
            expected_revision,
            response,
        })
    }

    pub fn register_location(
        &self,
        request: RegisterLocationRequest,
    ) -> Result<RegisteredLocation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RegisterLocation { request, response })
    }

    pub fn register_workspace(
        &self,
        request: WorkspaceRegistrationRequest,
    ) -> Result<WorkspaceRegistrationOutcome, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RegisterWorkspace { request, response })
    }

    pub fn probe_workspace_registration(
        &self,
        locator: WorkspaceLocator,
    ) -> Result<WorkspaceRegistrationProbe, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ProbeWorkspaceRegistration {
            locator,
            response,
        })
    }

    pub fn workspace_inventory(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<WorkspaceInventory, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WorkspaceInventory {
            location_id,
            expected_revision,
            response,
        })
    }

    pub fn find_workspace(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<WorkspaceInventory, ControlClientError> {
        self.submit(|response| ForgeControlRequest::FindWorkspace {
            workspace_id,
            response,
        })
    }

    pub fn resolve_workspace(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: WorkspaceLocator,
    ) -> Result<ResolvedWorkspaceScope, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ResolveWorkspace {
            location_id,
            expected_revision,
            locator,
            response,
        })
    }

    fn submit<T>(
        &self,
        build: impl FnOnce(Response<T>) -> ForgeControlRequest,
    ) -> Result<T, ControlClientError> {
        if !self.accepting.load(Ordering::Acquire) {
            return Err(ControlClientError::WorkerShuttingDown);
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let request = build(sender);
        let class = request.service_class();
        let attribution = request.attribution();
        self.queue
            .try_enqueue_attribution(attribution, class, request, queue_timestamp_micros())
            .map_err(|error| map_queue_enqueue_error(&error))?;
        // An admitted request whose reply is lost has an unknown outcome.
        receiver
            .recv()
            .map_err(|_| ControlClientError::ResponseDropped)?
            .map_err(ControlClientError::Service)
    }
}

fn map_queue_enqueue_error(error: &QueueEnqueueError) -> ControlClientError {
    match error {
        QueueEnqueueError::Rejected | QueueEnqueueError::PartitionLimit => {
            ControlClientError::QueueFull
        }
        QueueEnqueueError::Policy => {
            ControlClientError::Service(ControlError::new(ControlErrorCode::InvalidInput))
        }
        QueueEnqueueError::Closed | QueueEnqueueError::Poisoned => ControlClientError::WorkerClosed,
    }
}
