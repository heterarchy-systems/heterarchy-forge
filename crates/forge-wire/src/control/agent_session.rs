//! Application-owned authority port and request types for Agent sessions.

use forge_domain::{
    AgentSessionId, AgentSessionOpenOutcome, AuthenticatedPrincipal, OpenAgentSession,
    RegisteredAgentSession,
};

use super::error::{ControlError, ControlErrorCode};

#[derive(Debug, Clone, Copy)]
pub struct AgentSessionResolveRequest {
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
}

/// Redacted failure categories that an external Agent session authority may
/// return without gaining access to control's private error constructors or
/// adapter diagnostics.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentSessionAuthorityFailure {
    NotFound,
    Conflict,
    Unavailable,
}

impl AgentSessionAuthorityFailure {
    /// Convert an external provider failure into the stable control error
    /// projection owned by Forge.
    pub fn into_control_error(self) -> ControlError {
        let code = match self {
            Self::NotFound => ControlErrorCode::AgentSessionNotFound,
            Self::Conflict => ControlErrorCode::AgentSessionConflict,
            Self::Unavailable => ControlErrorCode::AgentSessionAuthorityUnavailable,
        };
        ControlError::new(code)
    }
}

/// Application-owned authority for logical Agent session admission and lookup.
///
/// The control worker owns this port and invokes it synchronously. Only
/// `Send` is required because the worker is the sole caller; the authority is
/// never shared through a process-global lock or a `Sync` object.
pub trait AgentSessionAuthority: Send {
    /// Open or idempotently replay one logical Agent session.
    fn open(&self, request: &OpenAgentSession) -> Result<AgentSessionOpenOutcome, ControlError>;

    /// Resolve one session for the exact authenticated principal.
    fn resolve(
        &self,
        request: AgentSessionResolveRequest,
    ) -> Result<Option<RegisteredAgentSession>, ControlError>;
}
