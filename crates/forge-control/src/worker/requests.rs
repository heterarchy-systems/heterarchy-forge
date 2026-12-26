use std::sync::mpsc::SyncSender;

use forge_domain::{LocationId, LocationRevision, RegisteredLocation, WorkspaceId};
use forge_wire::ResolvedWorkspaceScope;
use forge_workspace::WorkspaceLocator;
use heterarchy_orchestration_policy::ServiceClass;

use crate::error::{ControlError, ControlErrorCode};
use crate::queue::QueueAttribution;
use crate::service::RegisterLocationRequest;
use crate::{
    WorkspaceInventory, WorkspaceRegistrationOutcome, WorkspaceRegistrationProbe,
    WorkspaceRegistrationRequest,
};

pub(super) type Response<T> = SyncSender<Result<T, ControlError>>;

#[derive(Debug)]
pub(super) enum ForgeControlRequest {
    LocationList {
        response: Response<Vec<RegisteredLocation>>,
    },
    LocationRemove {
        id: LocationId,
        expected_revision: LocationRevision,
        response: Response<RegisteredLocation>,
    },
    RegisterLocation {
        request: RegisterLocationRequest,
        response: Response<RegisteredLocation>,
    },
    RegisterWorkspace {
        request: WorkspaceRegistrationRequest,
        response: Response<WorkspaceRegistrationOutcome>,
    },
    ProbeWorkspaceRegistration {
        locator: WorkspaceLocator,
        response: Response<WorkspaceRegistrationProbe>,
    },
    WorkspaceInventory {
        location_id: LocationId,
        expected_revision: LocationRevision,
        response: Response<WorkspaceInventory>,
    },
    FindWorkspace {
        workspace_id: WorkspaceId,
        response: Response<WorkspaceInventory>,
    },
    ResolveWorkspace {
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: WorkspaceLocator,
        response: Response<ResolvedWorkspaceScope>,
    },
}

impl ForgeControlRequest {
    /// Queue partition of the request, derived only from its own identity.
    pub(super) const fn attribution(&self) -> QueueAttribution {
        match self {
            Self::LocationList { .. }
            | Self::RegisterLocation { .. }
            | Self::FindWorkspace { .. } => QueueAttribution::Global,
            Self::LocationRemove { id, .. } => QueueAttribution::Location(*id),
            Self::RegisterWorkspace { request, .. } => {
                QueueAttribution::Location(request.locator().location_id())
            }
            Self::ProbeWorkspaceRegistration { locator, .. } => {
                QueueAttribution::Location(locator.location_id())
            }
            Self::WorkspaceInventory { location_id, .. }
            | Self::ResolveWorkspace { location_id, .. } => {
                QueueAttribution::Location(*location_id)
            }
        }
    }

    /// Exhaustive, so a new request forces a queue-policy decision.
    pub(super) const fn service_class(&self) -> ServiceClass {
        match self {
            Self::LocationRemove { .. } => ServiceClass::Work,
            Self::LocationList { .. }
            | Self::RegisterLocation { .. }
            | Self::RegisterWorkspace { .. }
            | Self::ProbeWorkspaceRegistration { .. }
            | Self::WorkspaceInventory { .. }
            | Self::FindWorkspace { .. }
            | Self::ResolveWorkspace { .. } => ServiceClass::Interactive,
        }
    }

    /// Answer a request that was admitted but will not run.
    pub(super) fn reject(self) {
        match self {
            Self::LocationList { response } => send_shutting_down(&response),
            Self::LocationRemove { response, .. } | Self::RegisterLocation { response, .. } => {
                send_shutting_down(&response);
            }
            Self::RegisterWorkspace { response, .. } => send_shutting_down(&response),
            Self::ProbeWorkspaceRegistration { response, .. } => send_shutting_down(&response),
            Self::WorkspaceInventory { response, .. } | Self::FindWorkspace { response, .. } => {
                send_shutting_down(&response);
            }
            Self::ResolveWorkspace { response, .. } => send_shutting_down(&response),
        }
    }
}

fn send_shutting_down<T>(response: &Response<T>) {
    let _ = response.send(Err(ControlError::new(ControlErrorCode::WorkerShuttingDown)));
}

/// Client-side admission/response error for the bounded worker.
#[derive(Debug)]
pub enum ControlClientError {
    QueueFull,
    WorkerClosed,
    WorkerShuttingDown,
    ResponseDropped,
    Service(ControlError),
}

impl ControlClientError {
    pub const fn code(&self) -> ControlErrorCode {
        match self {
            Self::QueueFull => ControlErrorCode::CapacityExceeded,
            Self::WorkerClosed | Self::ResponseDropped => ControlErrorCode::WorkerClosed,
            Self::WorkerShuttingDown => ControlErrorCode::WorkerShuttingDown,
            Self::Service(error) => error.code(),
        }
    }
}

impl std::fmt::Display for ControlClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code().summary())
    }
}

impl std::error::Error for ControlClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Service(error) => Some(error),
            Self::QueueFull
            | Self::WorkerClosed
            | Self::WorkerShuttingDown
            | Self::ResponseDropped => None,
        }
    }
}

/// Worker lifecycle/join errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlWorkerError {
    AlreadyShutdown,
    WorkerClosed,
    JoinFailed,
}

impl std::fmt::Display for ControlWorkerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::AlreadyShutdown => "control worker is already shut down",
            Self::WorkerClosed => "control worker is closed",
            Self::JoinFailed => "control worker failed to join",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for ControlWorkerError {}
