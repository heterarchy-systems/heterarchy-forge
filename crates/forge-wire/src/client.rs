//! Redacted failure types for a Forge HTTP command client. Orchestration owns
//! the client itself.

use thiserror::Error;

/// Client configuration failures.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum ForgeHttpClientConfigError {
    #[error("Forge HTTP authority must be loopback")]
    NonLoopbackAuthority,
    #[error("Forge HTTP authority port must be nonzero")]
    MissingAuthorityPort,
    #[error("Forge HTTP service bearer is empty")]
    EmptyServiceBearer,
    #[error("Forge HTTP service bearer is invalid")]
    InvalidServiceBearer,
}

/// Transport and service failures without response body, path or bearer text.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum ForgeHttpClientError {
    #[error("Forge HTTP client capacity is unavailable")]
    Capacity,
    #[error("Forge HTTP transport failed")]
    Transport,
    #[error("Forge HTTP call deadline elapsed")]
    Timeout,
    #[error("Forge HTTP request could not be constructed")]
    Request,
    #[error("Forge HTTP request exceeded its bounded body size")]
    RequestTooLarge,
    #[error("Forge HTTP response exceeded its bounded body size")]
    ResponseTooLarge,
    #[error("Forge HTTP authentication failed")]
    Authentication,
    #[error("Forge HTTP response protocol was invalid")]
    Protocol,
    #[error("Forge HTTP service rejected the request")]
    Service {
        status: u16,
        code: ForgeHttpServiceCode,
    },
}

/// Stable service-code subset retained without forwarding server text.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum ForgeHttpServiceCode {
    #[error("invalid input")]
    InvalidInput,
    #[error("capacity exceeded")]
    CapacityExceeded,
    #[error("unknown outcome")]
    UnknownOutcome,
    #[error("authentication failed")]
    AuthFailed,
    #[error("workspace confinement denied")]
    WorkspaceConfinementDenied,
    #[error("workspace not registered")]
    WorkspaceNotRegistered,
    #[error("stale revision")]
    StaleRevision,
    #[error("source conflict")]
    SourceConflict,
    #[error("resync required")]
    ResyncRequired,
    #[error("Forge unavailable")]
    ForgeUnavailable,
    #[error("unknown service code")]
    Unknown,
}

impl ForgeHttpServiceCode {
    /// Decode the closed backend error contract without retaining server text.
    /// Distinct rejection families require distinct caller recovery actions.
    #[must_use]
    pub fn from_wire_code(value: &str) -> Self {
        match value {
            "INVALID_INPUT" => Self::InvalidInput,
            "CAPACITY_EXCEEDED" => Self::CapacityExceeded,
            "UNKNOWN_OUTCOME" => Self::UnknownOutcome,
            "AUTH_FAILED" => Self::AuthFailed,
            "WORKSPACE_CONFINEMENT_DENIED" => Self::WorkspaceConfinementDenied,
            "WORKSPACE_NOT_REGISTERED" => Self::WorkspaceNotRegistered,
            "STALE_REVISION" => Self::StaleRevision,
            "SOURCE_CONFLICT" => Self::SourceConflict,
            "RESYNC_REQUIRED" => Self::ResyncRequired,
            "FORGE_UNAVAILABLE" => Self::ForgeUnavailable,
            _ => Self::Unknown,
        }
    }

    /// Stable diagnostic identity; unknown peer text is never reflected.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::CapacityExceeded => "CAPACITY_EXCEEDED",
            Self::UnknownOutcome => "UNKNOWN_OUTCOME",
            Self::AuthFailed => "AUTH_FAILED",
            Self::WorkspaceConfinementDenied => "WORKSPACE_CONFINEMENT_DENIED",
            Self::WorkspaceNotRegistered => "WORKSPACE_NOT_REGISTERED",
            Self::StaleRevision => "STALE_REVISION",
            Self::SourceConflict => "SOURCE_CONFLICT",
            Self::ResyncRequired => "RESYNC_REQUIRED",
            Self::ForgeUnavailable => "FORGE_UNAVAILABLE",
            Self::Unknown => "UNKNOWN_SERVICE_CODE",
        }
    }
}
