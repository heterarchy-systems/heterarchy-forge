use std::sync::mpsc::SyncSender;

use forge_domain::{LocationId, LocationRevision, RegisteredLocation, WorkspaceId};
use forge_wire::{ResolvedWorkspaceScope, WorkspaceLocator};

use crate::service::RegisterLocationRequest;
use crate::{ControlError, ControlErrorCode};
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

/// Client-side admission/response error for the worker.
#[derive(Debug)]
pub enum ControlClientError {
    WorkerShuttingDown,
    ResponseDropped,
    Service(ControlError),
}

impl ControlClientError {
    pub const fn code(&self) -> ControlErrorCode {
        match self {
            Self::ResponseDropped => ControlErrorCode::WorkerClosed,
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
            Self::WorkerShuttingDown | Self::ResponseDropped => None,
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
