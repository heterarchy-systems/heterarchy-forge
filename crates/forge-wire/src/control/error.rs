use std::error::Error;
use std::fmt;

/// Stable machine-readable application-control error category.
///
/// Detailed codes and their derived guidance are remote-safe. Underlying
/// adapter errors are retained as a private source for
/// local diagnostics, but are never included in [`std::fmt::Display`] or the redacted
/// view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ControlErrorCode {
    InvalidInput = 1000,
    LocationNotFound = 1001,
    LocationRevisionConflict = 1002,
    LocationUnavailable = 1003,
    WorkspaceNotInitialized = 1101,
    WorkspaceStateUnavailable = 1102,
    WorkspaceIdentityConflict = 1103,
    WorkspaceRevisionConflict = 1104,
    WorkspaceRootConflict = 1105,
    WorkspaceSchemaOutdated = 1106,
    WorkspaceSchemaTooNew = 1107,
    WorkspaceNotRegistered = 1108,
    PersistenceFailure = 1300,
    CommittedButUnconfirmed = 1301,
    CapacityExceeded = 1400,
    WorkerClosed = 1401,
    WorkerShuttingDown = 1402,
    Internal = 1900,
}

impl ControlErrorCode {
    /// Stable wire/log label for this category.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "CONTROL_INVALID_INPUT",
            Self::LocationNotFound => "CONTROL_LOCATION_NOT_FOUND",
            Self::LocationRevisionConflict => "CONTROL_LOCATION_REVISION_CONFLICT",
            Self::LocationUnavailable => "CONTROL_LOCATION_UNAVAILABLE",
            Self::WorkspaceNotInitialized => "CONTROL_WORKSPACE_NOT_INITIALIZED",
            Self::WorkspaceStateUnavailable => "CONTROL_WORKSPACE_STATE_UNAVAILABLE",
            Self::WorkspaceIdentityConflict => "CONTROL_WORKSPACE_IDENTITY_CONFLICT",
            Self::WorkspaceRevisionConflict => "CONTROL_WORKSPACE_REVISION_CONFLICT",
            Self::WorkspaceRootConflict => "CONTROL_WORKSPACE_ROOT_CONFLICT",
            Self::WorkspaceSchemaOutdated => "CONTROL_WORKSPACE_SCHEMA_OUTDATED",
            Self::WorkspaceSchemaTooNew => "CONTROL_WORKSPACE_SCHEMA_TOO_NEW",
            Self::WorkspaceNotRegistered => "CONTROL_WORKSPACE_NOT_REGISTERED",
            Self::PersistenceFailure => "CONTROL_PERSISTENCE_FAILURE",
            Self::CommittedButUnconfirmed => "CONTROL_COMMITTED_BUT_UNCONFIRMED",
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
            Self::WorkspaceNotInitialized => "the Workspace state is not initialized",
            Self::WorkspaceStateUnavailable => "the Workspace state is unavailable",
            Self::WorkspaceIdentityConflict => "the durable Workspace identity conflicts",
            Self::WorkspaceRevisionConflict => "the Workspace revision is stale",
            Self::WorkspaceRootConflict => "the Workspace root no longer matches",
            Self::WorkspaceSchemaOutdated => "the Workspace schema is outdated and unsupported",
            Self::WorkspaceSchemaTooNew => "the Workspace schema is newer than this Forge supports",
            Self::WorkspaceNotRegistered => "the Workspace is not registered",
            Self::PersistenceFailure => "durable persistence failed",
            Self::CommittedButUnconfirmed => {
                "durable commit completed but could not be revalidated"
            }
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
    WaitForCapacity,
    Reconnect,
    RefreshWorkspace,
    InspectWorkspace,
    ReadBack,
}

impl ControlRecoveryAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CorrectInput => "correct_input",
            Self::WaitForCapacity => "wait_for_capacity",
            Self::Reconnect => "reconnect",
            Self::RefreshWorkspace => "refresh_workspace",
            Self::InspectWorkspace => "inspect_workspace",
            Self::ReadBack => "read_back",
        }
    }
}

impl ControlRecoveryAction {
    /// Static redacted guidance; never derives text from private adapter errors.
    pub const fn hint(self) -> &'static str {
        match self {
            Self::CorrectInput => {
                "Correct the input within the current authorized scope; do not bypass validation."
            }
            Self::WaitForCapacity => {
                "Wait for admission capacity and inspect current state before deciding on a new request."
            }
            Self::Reconnect => {
                "Reconnect to the control service and refresh the exact workspace and work state."
            }
            Self::RefreshWorkspace => {
                "Refresh the registered Location and resolve the exact Workspace with current revisions."
            }
            Self::InspectWorkspace => {
                "Inspect the registered Workspace and its database; do not delete or reinitialize state."
            }
            Self::ReadBack => {
                "Read back durable state and inspect recovery status before any further write; the previous outcome is not confirmed."
            }
        }
    }
}

/// What this error proves about the requested operation's admission and outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlOperationOutcome {
    Unknown,
    CommittedButUnconfirmed,
}

/// Redacted, machine-readable context for an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlErrorDetails {
    None,
    /// The registration commit was attempted and its result is not known.
    WorkspaceRegistrationUnknown,
}

impl ControlOperationOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::CommittedButUnconfirmed => "committed_but_unconfirmed",
        }
    }
}

impl ControlErrorCode {
    pub const fn category(self) -> ControlErrorCategory {
        match self {
            Self::InvalidInput => ControlErrorCategory::InputValidation,
            Self::LocationNotFound
            | Self::LocationUnavailable
            | Self::WorkspaceNotInitialized
            | Self::WorkspaceStateUnavailable
            | Self::WorkspaceIdentityConflict
            | Self::WorkspaceRootConflict
            | Self::WorkspaceSchemaOutdated
            | Self::WorkspaceSchemaTooNew
            | Self::WorkspaceNotRegistered => ControlErrorCategory::WorkspaceState,
            Self::LocationRevisionConflict | Self::WorkspaceRevisionConflict => {
                ControlErrorCategory::RevisionConflict
            }
            Self::CapacityExceeded => ControlErrorCategory::Capacity,
            Self::WorkerClosed | Self::WorkerShuttingDown => {
                ControlErrorCategory::RuntimeAvailability
            }
            Self::PersistenceFailure | Self::CommittedButUnconfirmed => {
                ControlErrorCategory::RecoveryRequired
            }
            Self::Internal => ControlErrorCategory::Internal,
        }
    }

    pub const fn recovery_action(self) -> ControlRecoveryAction {
        match self {
            Self::InvalidInput => ControlRecoveryAction::CorrectInput,
            Self::CapacityExceeded => ControlRecoveryAction::WaitForCapacity,
            Self::WorkerClosed | Self::WorkerShuttingDown => ControlRecoveryAction::Reconnect,
            Self::LocationNotFound
            | Self::LocationRevisionConflict
            | Self::WorkspaceRevisionConflict
            | Self::WorkspaceNotRegistered => ControlRecoveryAction::RefreshWorkspace,
            Self::LocationUnavailable
            | Self::WorkspaceNotInitialized
            | Self::WorkspaceStateUnavailable
            | Self::WorkspaceIdentityConflict
            | Self::WorkspaceRootConflict
            | Self::WorkspaceSchemaOutdated
            | Self::WorkspaceSchemaTooNew => ControlRecoveryAction::InspectWorkspace,
            Self::PersistenceFailure | Self::CommittedButUnconfirmed | Self::Internal => {
                ControlRecoveryAction::ReadBack
            }
        }
    }
}

impl fmt::Display for ControlErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Redacted remote-safe error projection with no owned strings or private context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlErrorView {
    code: ControlErrorCode,
    committed: bool,
    outcome: ControlOperationOutcome,
    details: ControlErrorDetails,
}

impl ControlErrorView {
    /// An ordinary service error does not prove that no effect occurred.
    pub const fn from_service(code: ControlErrorCode, committed: bool) -> Self {
        let committed = committed || matches!(code, ControlErrorCode::CommittedButUnconfirmed);
        Self {
            code,
            committed,
            outcome: if committed {
                ControlOperationOutcome::CommittedButUnconfirmed
            } else {
                ControlOperationOutcome::Unknown
            },
            details: ControlErrorDetails::None,
        }
    }

    #[must_use]
    pub const fn with_details(mut self, details: ControlErrorDetails) -> Self {
        self.details = details;
        self
    }

    pub const fn code(self) -> ControlErrorCode {
        self.code
    }
    pub const fn committed(self) -> bool {
        self.committed
    }
    pub const fn category(self) -> ControlErrorCategory {
        self.code.category()
    }
    pub const fn outcome(self) -> ControlOperationOutcome {
        self.outcome
    }
    pub const fn details(self) -> ControlErrorDetails {
        self.details
    }
    pub const fn summary(self) -> &'static str {
        self.code.summary()
    }

    pub const fn recovery_action(self) -> ControlRecoveryAction {
        if self.committed
            || (matches!(self.outcome, ControlOperationOutcome::Unknown)
                && matches!(
                    self.code,
                    ControlErrorCode::WorkerClosed
                        | ControlErrorCode::WorkerShuttingDown
                        | ControlErrorCode::CapacityExceeded
                ))
        {
            ControlRecoveryAction::ReadBack
        } else {
            match self.details {
                ControlErrorDetails::WorkspaceRegistrationUnknown => {
                    ControlRecoveryAction::ReadBack
                }
                ControlErrorDetails::None => self.code.recovery_action(),
            }
        }
    }

    pub const fn recovery_hint(self) -> &'static str {
        self.recovery_action().hint()
    }
}

/// Typed control-plane error with a stable redacted projection.
///
/// `source` is deliberately private and its `Debug` representation is
/// redacted.  Adapters must use [`Self::view`] or [`Self::code`] for remote
/// responses rather than forwarding the source.
#[must_use]
pub struct ControlError {
    code: ControlErrorCode,
    committed: bool,
    details: ControlErrorDetails,
    source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

impl ControlError {
    #[doc(hidden)]
    pub fn new(code: ControlErrorCode) -> Self {
        Self {
            code,
            committed: false,
            details: ControlErrorDetails::None,
            source: None,
        }
    }

    #[doc(hidden)]
    pub fn with_source<E>(code: ControlErrorCode, source: E) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        Self {
            code,
            committed: false,
            details: ControlErrorDetails::None,
            source: Some(Box::new(source)),
        }
    }

    #[doc(hidden)]
    pub const fn committed() -> Self {
        Self {
            code: ControlErrorCode::CommittedButUnconfirmed,
            committed: true,
            details: ControlErrorDetails::None,
            source: None,
        }
    }

    #[doc(hidden)]
    pub const fn with_details(mut self, details: ControlErrorDetails) -> Self {
        self.details = details;
        self
    }

    pub const fn code(&self) -> ControlErrorCode {
        self.code
    }

    pub const fn is_committed(&self) -> bool {
        self.committed
    }

    pub const fn view(&self) -> ControlErrorView {
        ControlErrorView::from_service(self.code, self.committed).with_details(self.details)
    }

    pub const fn details(&self) -> ControlErrorDetails {
        self.details
    }
}

impl fmt::Debug for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlError")
            .field("code", &self.code)
            .field("committed", &self.committed)
            .field("details", &self.details)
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
