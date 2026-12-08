//! Pure delegated Agent departure reconciliation DTOs.

use forge_domain::{
    ActivityCoordinatorRevision, ActivityId, AgentHandoff, AgentInstanceId, AgentInstanceRevision,
    AgentSessionId, AuthenticatedPrincipal, DetachAgent, TimestampMillis, WorkspaceId,
};
use thiserror::Error;
use uuid::Uuid;

const DIGEST_BYTES: usize = 32;

/// Pure validation failure when constructing a departure reconciliation request or receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AgentDepartureValidationError {
    #[error("Agent departure reconciliation request identity is nil")]
    InvalidRequestId,
    #[error("Agent departure reconciliation identity digest must be non-zero")]
    ZeroIdentityDigest,
    #[error("Agent departure reconciliation caller does not match the handoff source session")]
    CallerMismatch,
    #[error("Agent departure reconciliation receipt is corrupt: {0}")]
    CorruptRecord(&'static str),
}

/// Which departure a journal row records. `Detach` is a plain session-bound
/// detach; `Handoff` is the atomic Coordinator handoff detach.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentDepartureKind {
    Detach,
    Handoff,
}

impl AgentDepartureKind {
    #[doc(hidden)]
    pub const fn encode_tag(self) -> i64 {
        match self {
            Self::Detach => 0,
            Self::Handoff => 1,
        }
    }

    #[doc(hidden)]
    pub fn decode_tag(value: i64) -> Result<Self, AgentDepartureValidationError> {
        match value {
            0 => Ok(Self::Detach),
            1 => Ok(Self::Handoff),
            _ => Err(AgentDepartureValidationError::CorruptRecord(
                "departure kind",
            )),
        }
    }
}

/// The exact departure command carried by one reconciliation request. Both
/// variants reuse the existing Forge domain commands; the authenticated caller
/// identity and the immutable identity digest travel with the request.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentDepartureCommand {
    Detach(DetachAgent),
    Handoff(Box<AgentHandoff>),
}

impl AgentDepartureCommand {
    pub const fn kind(&self) -> AgentDepartureKind {
        match self {
            Self::Detach(_) => AgentDepartureKind::Detach,
            Self::Handoff(_) => AgentDepartureKind::Handoff,
        }
    }

    pub const fn detach(&self) -> Option<&DetachAgent> {
        match self {
            Self::Detach(command) => Some(command),
            Self::Handoff(_) => None,
        }
    }

    pub fn handoff(&self) -> Option<&AgentHandoff> {
        match self {
            Self::Detach(_) => None,
            Self::Handoff(command) => Some(command),
        }
    }

    #[doc(hidden)]
    pub fn activity_id(&self) -> ActivityId {
        match self {
            Self::Detach(command) => command.activity_id(),
            Self::Handoff(command) => command.actor().activity_id(),
        }
    }

    #[doc(hidden)]
    pub fn agent_id(&self) -> AgentInstanceId {
        match self {
            Self::Detach(command) => command.agent_id(),
            Self::Handoff(command) => command.actor().agent_id(),
        }
    }

    #[doc(hidden)]
    pub fn expected_agent_revision(&self) -> AgentInstanceRevision {
        match self {
            Self::Detach(command) => command.expected_revision(),
            Self::Handoff(command) => command.expected_source_agent_revision(),
        }
    }

    #[doc(hidden)]
    pub fn observed_at(&self) -> TimestampMillis {
        match self {
            Self::Detach(command) => command.observed_at(),
            Self::Handoff(command) => command.observed_at(),
        }
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDepartureReconciliationRequest {
    request_id: Uuid,
    command: AgentDepartureCommand,
    session_id: AgentSessionId,
    principal: AuthenticatedPrincipal,
    identity_digest: [u8; DIGEST_BYTES],
}

impl AgentDepartureReconciliationRequest {
    /// Build a checked departure reconciliation request. The session and
    /// principal are the authenticated caller identity: for a detach this is
    /// the departing Agent's own session; for a handoff it must exactly match
    /// the handoff source Coordinator session. The identity digest is recorded
    /// immutably and must be reproduced exactly on replay.
    pub fn new(
        request_id: Uuid,
        command: AgentDepartureCommand,
        session_id: AgentSessionId,
        principal: AuthenticatedPrincipal,
        identity_digest: [u8; DIGEST_BYTES],
    ) -> Result<Self, AgentDepartureValidationError> {
        if request_id.is_nil() {
            return Err(AgentDepartureValidationError::InvalidRequestId);
        }
        if identity_digest == [0_u8; DIGEST_BYTES] {
            return Err(AgentDepartureValidationError::ZeroIdentityDigest);
        }
        if let AgentDepartureCommand::Handoff(handoff) = &command
            && (handoff.actor().session_id() != session_id
                || handoff.actor().principal() != principal)
        {
            return Err(AgentDepartureValidationError::CallerMismatch);
        }
        Ok(Self {
            request_id,
            command,
            session_id,
            principal,
            identity_digest,
        })
    }

    pub const fn request_id(&self) -> Uuid {
        self.request_id
    }

    pub const fn command(&self) -> &AgentDepartureCommand {
        &self.command
    }

    pub const fn session_id(&self) -> AgentSessionId {
        self.session_id
    }

    pub const fn principal(&self) -> AuthenticatedPrincipal {
        self.principal
    }

    pub const fn identity_digest(&self) -> [u8; DIGEST_BYTES] {
        self.identity_digest
    }
}

/// Parameters for reconstructing a persisted [`AgentDepartureReconciliation`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentDepartureReconciliationParts {
    pub request_id: Uuid,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub activity_id: ActivityId,
    pub kind: AgentDepartureKind,
    pub agent_id: AgentInstanceId,
    pub session_id: AgentSessionId,
    pub expected_agent_revision: AgentInstanceRevision,
    pub result_agent_revision: AgentInstanceRevision,
    pub target_agent_id: Option<AgentInstanceId>,
    pub target_session_id: Option<AgentSessionId>,
    pub result_coordinator_revision: Option<ActivityCoordinatorRevision>,
    pub identity_digest: [u8; DIGEST_BYTES],
    pub reconciled_at: TimestampMillis,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentDepartureReconciliation {
    request_id: Uuid,
    migration_id: Uuid,
    destination_id: Uuid,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    kind: AgentDepartureKind,
    agent_id: AgentInstanceId,
    session_id: AgentSessionId,
    expected_agent_revision: AgentInstanceRevision,
    result_agent_revision: AgentInstanceRevision,
    target_agent_id: Option<AgentInstanceId>,
    target_session_id: Option<AgentSessionId>,
    result_coordinator_revision: Option<ActivityCoordinatorRevision>,
    identity_digest: [u8; DIGEST_BYTES],
    reconciled_at: TimestampMillis,
}

impl AgentDepartureReconciliation {
    #[doc(hidden)]
    pub fn from_persisted_parts(
        parts: AgentDepartureReconciliationParts,
    ) -> Result<Self, AgentDepartureValidationError> {
        if parts.request_id.is_nil()
            || parts.migration_id.is_nil()
            || parts.destination_id.is_nil()
            || parts.workspace_id.into_uuid().is_nil()
            || parts.activity_id.into_uuid().is_nil()
            || parts.agent_id.into_uuid().is_nil()
            || parts.session_id.into_uuid().is_nil()
        {
            return Err(AgentDepartureValidationError::CorruptRecord("identity"));
        }
        if parts.identity_digest == [0_u8; DIGEST_BYTES] {
            return Err(AgentDepartureValidationError::ZeroIdentityDigest);
        }
        if parts.expected_agent_revision.checked_next().ok() != Some(parts.result_agent_revision) {
            return Err(AgentDepartureValidationError::CorruptRecord(
                "revision transition",
            ));
        }
        match parts.kind {
            AgentDepartureKind::Detach => {
                if parts.target_agent_id.is_some()
                    || parts.target_session_id.is_some()
                    || parts.result_coordinator_revision.is_some()
                {
                    return Err(AgentDepartureValidationError::CorruptRecord(
                        "detach target",
                    ));
                }
            }
            AgentDepartureKind::Handoff => {
                if parts
                    .target_agent_id
                    .is_none_or(|id| id.into_uuid().is_nil())
                    || parts
                        .target_session_id
                        .is_none_or(|id| id.into_uuid().is_nil())
                    || parts.result_coordinator_revision.is_none()
                {
                    return Err(AgentDepartureValidationError::CorruptRecord(
                        "handoff target",
                    ));
                }
            }
        }
        Ok(Self {
            request_id: parts.request_id,
            migration_id: parts.migration_id,
            destination_id: parts.destination_id,
            workspace_id: parts.workspace_id,
            activity_id: parts.activity_id,
            kind: parts.kind,
            agent_id: parts.agent_id,
            session_id: parts.session_id,
            expected_agent_revision: parts.expected_agent_revision,
            result_agent_revision: parts.result_agent_revision,
            target_agent_id: parts.target_agent_id,
            target_session_id: parts.target_session_id,
            result_coordinator_revision: parts.result_coordinator_revision,
            identity_digest: parts.identity_digest,
            reconciled_at: parts.reconciled_at,
        })
    }

    pub const fn request_id(self) -> Uuid {
        self.request_id
    }
    pub const fn migration_id(self) -> Uuid {
        self.migration_id
    }
    pub const fn destination_id(self) -> Uuid {
        self.destination_id
    }
    pub const fn workspace_id(self) -> WorkspaceId {
        self.workspace_id
    }
    pub const fn activity_id(self) -> ActivityId {
        self.activity_id
    }
    pub const fn kind(self) -> AgentDepartureKind {
        self.kind
    }
    pub const fn agent_id(self) -> AgentInstanceId {
        self.agent_id
    }
    pub const fn session_id(self) -> AgentSessionId {
        self.session_id
    }
    pub const fn expected_agent_revision(self) -> AgentInstanceRevision {
        self.expected_agent_revision
    }
    pub const fn result_agent_revision(self) -> AgentInstanceRevision {
        self.result_agent_revision
    }
    pub const fn target_agent_id(self) -> Option<AgentInstanceId> {
        self.target_agent_id
    }
    pub const fn target_session_id(self) -> Option<AgentSessionId> {
        self.target_session_id
    }
    pub const fn result_coordinator_revision(self) -> Option<ActivityCoordinatorRevision> {
        self.result_coordinator_revision
    }
    pub const fn identity_digest(self) -> [u8; DIGEST_BYTES] {
        self.identity_digest
    }
    pub const fn reconciled_at(self) -> TimestampMillis {
        self.reconciled_at
    }
}
