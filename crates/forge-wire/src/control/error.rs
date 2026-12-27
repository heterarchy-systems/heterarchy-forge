use std::error::Error;
use std::fmt;

/// Stable machine-readable application-control error category.
///
/// Detailed codes and their derived guidance are remote-safe. Underlying
/// adapter errors are retained as a private source for local diagnostics, but
/// are never included in [`std::fmt::Display`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlErrorCode {
    InvalidInput,
    LocationNotFound,
    LocationRevisionConflict,
    LocationUnavailable,
    WorkspaceStateUnavailable,
    WorkspaceIdentityConflict,
    WorkspaceRootConflict,
    WorkspaceSchemaOutdated,
    WorkspaceSchemaTooNew,
    WorkspaceNotRegistered,
    PersistenceFailure,
    OutcomeUnknown,
    CapacityExceeded,
    WorkerClosed,
    WorkerShuttingDown,
    Internal,
}

impl ControlErrorCode {
    /// Stable wire/log label for this category.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "CONTROL_INVALID_INPUT",
            Self::LocationNotFound => "CONTROL_LOCATION_NOT_FOUND",
            Self::LocationRevisionConflict => "CONTROL_LOCATION_REVISION_CONFLICT",
            Self::LocationUnavailable => "CONTROL_LOCATION_UNAVAILABLE",
            Self::WorkspaceStateUnavailable => "CONTROL_WORKSPACE_STATE_UNAVAILABLE",
            Self::WorkspaceIdentityConflict => "CONTROL_WORKSPACE_IDENTITY_CONFLICT",
            Self::WorkspaceRootConflict => "CONTROL_WORKSPACE_ROOT_CONFLICT",
            Self::WorkspaceSchemaOutdated => "CONTROL_WORKSPACE_SCHEMA_OUTDATED",
            Self::WorkspaceSchemaTooNew => "CONTROL_WORKSPACE_SCHEMA_TOO_NEW",
            Self::WorkspaceNotRegistered => "CONTROL_WORKSPACE_NOT_REGISTERED",
            Self::PersistenceFailure => "CONTROL_PERSISTENCE_FAILURE",
            Self::OutcomeUnknown => "CONTROL_OUTCOME_UNKNOWN",
            Self::CapacityExceeded => "CONTROL_CAPACITY_EXCEEDED",
            Self::WorkerClosed => "CONTROL_WORKER_CLOSED",
            Self::WorkerShuttingDown => "CONTROL_WORKER_SHUTTING_DOWN",
            Self::Internal => "CONTROL_INTERNAL",
        }
    }

    /// Redacted, stable human-readable summary.  It intentionally contains no
    /// path, SQL, UUID, or adapter-provided text.
    pub const fn summary(self) -> &'static str {
        match self {
            Self::InvalidInput => "control input was invalid",
            Self::LocationNotFound => "the requested Location was not found",
            Self::LocationRevisionConflict => "the Location revision is stale",
            Self::LocationUnavailable => "the Location is unavailable",
            Self::WorkspaceStateUnavailable => "the Workspace state is unavailable",
            Self::WorkspaceIdentityConflict => "the durable Workspace identity conflicts",
            Self::WorkspaceRootConflict => "the Workspace root no longer matches",
            Self::WorkspaceSchemaOutdated => "the Workspace schema is outdated and unsupported",
            Self::WorkspaceSchemaTooNew => "the Workspace schema is newer than this Forge supports",
            Self::WorkspaceNotRegistered => "the Workspace is not registered",
            Self::PersistenceFailure => "durable persistence failed",
            Self::OutcomeUnknown => "the outcome is unknown; the change may have committed",
            Self::CapacityExceeded => "the control queue is at capacity",
            Self::WorkerClosed => "the control worker is closed",
            Self::WorkerShuttingDown => "the control worker is shutting down",
            Self::Internal => "the control service encountered an internal failure",
        }
    }
}

/// Coarse semantic classification; detailed control codes remain stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlErrorCategory {
    InputValidation,
    WorkspaceState,
    RevisionConflict,
    Capacity,
    RuntimeAvailability,
    RecoveryRequired,
    Internal,
}

impl ControlErrorCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputValidation => "input_validation",
            Self::WorkspaceState => "workspace_state",
            Self::RevisionConflict => "revision_conflict",
            Self::Capacity => "capacity",
            Self::RuntimeAvailability => "runtime_availability",
            Self::RecoveryRequired => "recovery_required",
            Self::Internal => "internal",
        }
    }
}

/// A safe next step, not authorization to perform an effect or retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlRecoveryAction {
    CorrectInput,
    RefreshWorkspace,
    InspectWorkspace,
    ReadBack,
}

impl ControlRecoveryAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CorrectInput => "correct_input",
            Self::RefreshWorkspace => "refresh_workspace",
            Self::InspectWorkspace => "inspect_workspace",
            Self::ReadBack => "read_back",
        }
    }
}

impl ControlErrorCode {
    pub const fn category(self) -> ControlErrorCategory {
        match self {
            Self::InvalidInput => ControlErrorCategory::InputValidation,
            Self::LocationNotFound
            | Self::LocationUnavailable
            | Self::WorkspaceStateUnavailable
            | Self::WorkspaceIdentityConflict
            | Self::WorkspaceRootConflict
            | Self::WorkspaceSchemaOutdated
            | Self::WorkspaceSchemaTooNew
            | Self::WorkspaceNotRegistered => ControlErrorCategory::WorkspaceState,
            Self::LocationRevisionConflict => ControlErrorCategory::RevisionConflict,
            Self::CapacityExceeded => ControlErrorCategory::Capacity,
            Self::WorkerClosed | Self::WorkerShuttingDown => {
                ControlErrorCategory::RuntimeAvailability
            }
            Self::PersistenceFailure | Self::OutcomeUnknown => {
                ControlErrorCategory::RecoveryRequired
            }
            Self::Internal => ControlErrorCategory::Internal,
        }
    }

    const fn recovery_action(self) -> ControlRecoveryAction {
        match self {
            Self::InvalidInput => ControlRecoveryAction::CorrectInput,
            Self::LocationNotFound
            | Self::LocationRevisionConflict
            | Self::WorkspaceNotRegistered => ControlRecoveryAction::RefreshWorkspace,
            Self::LocationUnavailable
            | Self::WorkspaceStateUnavailable
            | Self::WorkspaceIdentityConflict
            | Self::WorkspaceRootConflict
            | Self::WorkspaceSchemaOutdated
            | Self::WorkspaceSchemaTooNew
            // Raised before any commit; `OutcomeUnknown` covers the rest.
            | Self::PersistenceFailure => ControlRecoveryAction::InspectWorkspace,
            // None of these prove that the operation had no effect.
            Self::OutcomeUnknown
            | Self::CapacityExceeded
            | Self::WorkerClosed
            | Self::WorkerShuttingDown
            | Self::Internal => ControlRecoveryAction::ReadBack,
        }
    }
}

/// Typed control-plane error with a stable redacted projection.
///
/// `source` is private and never rendered: every other accessor is safe for
/// remote responses.
#[must_use]
pub struct ControlError {
    code: ControlErrorCode,
    source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

impl ControlError {
    pub fn new(code: ControlErrorCode) -> Self {
        Self { code, source: None }
    }

    pub fn with_source<E>(code: ControlErrorCode, source: E) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        Self {
            source: Some(Box::new(source)),
            ..Self::new(code)
        }
    }

    pub const fn code(&self) -> ControlErrorCode {
        self.code
    }

    pub const fn recovery_action(&self) -> ControlRecoveryAction {
        self.code.recovery_action()
    }
}

impl fmt::Debug for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlError")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.summary())
    }
}

impl Error for ControlError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn Error + 'static))
    }
}
