//! Typed error envelope mapping.
//!
//! Unmapped control failures collapse to `FORGE_UNAVAILABLE` with the internal
//! category; they never panic and never expose adapter internals.

use forge_control::{ControlClientError, ControlErrorCode, ControlErrorView};
use serde::Serialize;
use uuid::Uuid;

/// Fixed wire error codes carried by failure envelopes.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    ForgeUnavailable,
    AuthFailed,
    WorkspaceRootConflict,
    WorkspaceIdentityConflict,
    WorkspaceNotRegistered,
    StaleRevision,
    UnknownOutcome,
    InvalidInput,
    CapacityExceeded,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForgeUnavailable => "FORGE_UNAVAILABLE",
            Self::AuthFailed => "AUTH_FAILED",
            Self::WorkspaceRootConflict => "WORKSPACE_ROOT_CONFLICT",
            Self::WorkspaceIdentityConflict => "WORKSPACE_IDENTITY_CONFLICT",
            Self::WorkspaceNotRegistered => "WORKSPACE_NOT_REGISTERED",
            Self::StaleRevision => "STALE_REVISION",
            Self::UnknownOutcome => "UNKNOWN_OUTCOME",
            Self::InvalidInput => "INVALID_INPUT",
            Self::CapacityExceeded => "CAPACITY_EXCEEDED",
        }
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Redacted failure body. `message` is always a stable, server-owned summary;
/// adapter, filesystem, SQL, or secret details never cross this boundary.
#[must_use]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ForgeError {
    code: ErrorCode,
    message: String,
    category: String,
    retryable: bool,
    recovery_action: String,
    recovery_hint: String,
    readback: Option<Box<ReadbackHint>>,
}

/// Readback guidance pointing at one validated durable identity.
#[must_use]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadbackHint {
    LocationRemoval {
        location_id: Uuid,
        expected_revision: i64,
        mode: LocationRemovalReadbackMode,
        /// Always null: kept so the published hint shape does not change.
        expected_root_fingerprint: Option<String>,
        /// Always null: kept so the published hint shape does not change.
        expected_state: Option<String>,
    },
    WorkspaceRegistration {
        locator: String,
        proposed_workspace_id: Uuid,
        expected_root_fingerprint: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LocationRemovalReadbackMode {
    ListOnly,
}

impl ForgeError {
    fn new(
        code: ErrorCode,
        message: impl Into<String>,
        category: &str,
        retryable: bool,
        recovery_action: &str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            category: category.to_owned(),
            retryable,
            recovery_action: recovery_action.to_owned(),
            recovery_hint: String::new(),
            readback: None,
        }
    }

    /// Typed invalid-input rejection raised before admission.
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::InvalidInput,
            message,
            "input_validation",
            false,
            "correct_input",
        )
    }

    /// Typed bearer authentication failure. Fail-closed.
    pub fn auth_failed() -> Self {
        Self::new(
            ErrorCode::AuthFailed,
            "authentication failed",
            "authentication",
            false,
            "authenticate",
        )
    }

    /// Typed capacity rejection raised before admission; retry with backoff.
    pub fn capacity_exceeded(bound: &str) -> Self {
        let mut error = Self::new(
            ErrorCode::CapacityExceeded,
            "the requested boundary is at capacity",
            "capacity",
            true,
            "wait_for_capacity",
        );
        error.recovery_hint =
            format!("the {bound} bound is saturated; retry after bounded backoff");
        error
    }

    /// Unknown outcome: the command was admitted to the bridge but the caller
    /// deadline (or connection) elapsed before a result was observed. The
    /// durable effect may exist; read back by the supplied durable identity,
    /// never blind retry.
    pub fn unknown_outcome(readback: Option<ReadbackHint>) -> Self {
        let mut error = Self::new(
            ErrorCode::UnknownOutcome,
            "the command outcome is unknown; the admitted effect may have committed",
            "unknown_outcome",
            false,
            "read_back",
        );
        error.readback = readback.map(Box::new);
        error
    }

    /// Unknown or unmapped internal failure; never a panic, never details.
    pub fn internal() -> Self {
        Self::new(
            ErrorCode::ForgeUnavailable,
            "the control service encountered an internal failure",
            "internal",
            false,
            "read_back",
        )
    }

    /// Map one live control error view into the typed envelope table.
    pub fn from_control_view(view: &ControlErrorView) -> Self {
        if matches!(
            view.details(),
            forge_control::ControlErrorDetails::WorkspaceRegistrationUnknown
        ) {
            return Self::unknown_outcome(None);
        }
        let code = match view.code() {
            ControlErrorCode::InvalidInput => ErrorCode::InvalidInput,
            ControlErrorCode::WorkspaceRootConflict => ErrorCode::WorkspaceRootConflict,
            ControlErrorCode::WorkspaceIdentityConflict => ErrorCode::WorkspaceIdentityConflict,
            ControlErrorCode::WorkspaceNotRegistered => ErrorCode::WorkspaceNotRegistered,
            ControlErrorCode::LocationRevisionConflict
            | ControlErrorCode::WorkspaceRevisionConflict => ErrorCode::StaleRevision,
            ControlErrorCode::CapacityExceeded => ErrorCode::CapacityExceeded,
            ControlErrorCode::CommittedButUnconfirmed => ErrorCode::UnknownOutcome,
            // Every remaining control family lands on the unavailable bucket
            // with the control category preserved as the coarse reason.
            _ => ErrorCode::ForgeUnavailable,
        };
        Self::new(
            code,
            view.summary(),
            view.category().as_str(),
            false,
            view.recovery_action().as_str(),
        )
    }

    /// Map one bridge transport failure (queue/closed/dropped response).
    pub fn from_control_client_error(error: &ControlClientError) -> Self {
        match error {
            ControlClientError::QueueFull => Self::capacity_exceeded("control worker queue"),
            ControlClientError::WorkerShuttingDown => Self::new(
                ErrorCode::ForgeUnavailable,
                ControlErrorCode::WorkerShuttingDown.summary(),
                "runtime_availability",
                false,
                "reconnect",
            ),
            ControlClientError::WorkerClosed => Self::new(
                ErrorCode::ForgeUnavailable,
                ControlErrorCode::WorkerClosed.summary(),
                "runtime_availability",
                false,
                "reconnect",
            ),
            ControlClientError::ResponseDropped => {
                let mut mapped = Self::unknown_outcome(None);
                mapped.message = "the admitted command response was lost before delivery".into();
                mapped
            }
            ControlClientError::Service(service) => Self::from_control_view(&service.view()),
        }
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    pub const fn retryable(&self) -> bool {
        self.retryable
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn readback(&self) -> Option<&ReadbackHint> {
        self.readback.as_deref()
    }

    /// Attach the command's validated durable identity readback hint.
    pub fn with_readback(mut self, readback: Option<ReadbackHint>) -> Self {
        self.readback = readback.map(Box::new);
        self
    }
}

impl std::fmt::Display for ForgeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message.as_str())
    }
}

impl std::error::Error for ForgeError {}
