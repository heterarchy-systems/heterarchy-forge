//! Pure Agent binding reservation, activation, rejection, and delegation DTOs.

use forge_domain::{
    ActivityId, AgentBindingRejectionReceipt, AgentBindingRejectionRequest, AgentDeclaredRole,
    AgentDisplayName, AgentInstanceId, AgentSessionId, AgentTransportKind, AuthenticatedPrincipal,
    TimestampMillis, WorkspaceId,
};
use thiserror::Error;
use uuid::Uuid;

use super::agent_migration::AgentOperationsFreeze;

const DIGEST_BYTES: usize = 32;

/// Pure validation failure when constructing a reservation request or readback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AgentBindingReservationValidationError {
    #[error("Agent binding reservation request identity is nil")]
    InvalidRequestId,
    #[error("Agent binding reservation Activity identity is nil")]
    InvalidActivityId,
    #[error("Agent binding reservation Agent identity is nil")]
    InvalidAgentId,
    #[error("Agent binding reservation session identity is nil")]
    InvalidSessionId,
    #[error("Agent binding reservation authenticated credential identity is nil")]
    InvalidPrincipalId,
    #[error("Agent binding reservation persisted record is corrupt: {0}")]
    CorruptRecord(&'static str),
}

/// Pure validation failure when constructing an activation request or receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AgentBindingActivationValidationError {
    #[error("Agent binding activation request identity is nil")]
    InvalidRequestId,
    #[error("Agent binding activation membership digest must not be zero")]
    ZeroMembershipDigest,
    #[error("Agent binding activation persisted record is corrupt: {0}")]
    CorruptRecord(&'static str),
}

/// Pure validation failure when constructing a source delegation seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AgentOperationsDelegationValidationError {
    #[error("Agent operations delegation manifest digest must not be zero")]
    ZeroManifestDigest,
    #[error("delegated_at_ms must be at least the source freeze timestamp")]
    TimestampOrder,
}

fn validate_principal(
    principal: AuthenticatedPrincipal,
) -> Result<(), AgentBindingReservationValidationError> {
    match principal {
        AuthenticatedPrincipal::TrustedStdio => Ok(()),
        AuthenticatedPrincipal::DirectToken(id) if !id.into_uuid().is_nil() => Ok(()),
        AuthenticatedPrincipal::OAuthGrant(id) if !id.into_uuid().is_nil() => Ok(()),
        AuthenticatedPrincipal::DirectToken(_) | AuthenticatedPrincipal::OAuthGrant(_) => {
            Err(AgentBindingReservationValidationError::InvalidPrincipalId)
        }
    }
}

/// Checked request for reserving one future effect binding.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBindingReservationRequest {
    request_id: Uuid,
    activity_id: ActivityId,
    agent_id: AgentInstanceId,
    session_id: AgentSessionId,
    principal: AuthenticatedPrincipal,
    requested_at: TimestampMillis,
}

impl AgentBindingReservationRequest {
    /// Construct a request whose identities are safe to persist.
    pub fn new(
        request_id: Uuid,
        activity_id: ActivityId,
        agent_id: AgentInstanceId,
        session_id: AgentSessionId,
        principal: AuthenticatedPrincipal,
        requested_at: TimestampMillis,
    ) -> Result<Self, AgentBindingReservationValidationError> {
        if request_id.is_nil() {
            return Err(AgentBindingReservationValidationError::InvalidRequestId);
        }
        if activity_id.into_uuid().is_nil() {
            return Err(AgentBindingReservationValidationError::InvalidActivityId);
        }
        if agent_id.into_uuid().is_nil() {
            return Err(AgentBindingReservationValidationError::InvalidAgentId);
        }
        if session_id.into_uuid().is_nil() {
            return Err(AgentBindingReservationValidationError::InvalidSessionId);
        }
        validate_principal(principal)?;
        Ok(Self {
            request_id,
            activity_id,
            agent_id,
            session_id,
            principal,
            requested_at,
        })
    }

    pub const fn request_id(&self) -> Uuid {
        self.request_id
    }

    pub const fn activity_id(&self) -> ActivityId {
        self.activity_id
    }

    pub const fn agent_id(&self) -> AgentInstanceId {
        self.agent_id
    }

    pub const fn session_id(&self) -> AgentSessionId {
        self.session_id
    }

    pub const fn principal(&self) -> AuthenticatedPrincipal {
        self.principal
    }

    pub const fn requested_at(&self) -> TimestampMillis {
        self.requested_at
    }
}

/// Durable reservation readback. This is not an active Agent binding and
/// carries no public Agent metadata or effect capability.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBindingReservation {
    migration_id: Uuid,
    destination_id: Uuid,
    workspace_id: WorkspaceId,
    freeze_revision: u64,
    request: AgentBindingReservationRequest,
    reserved_at: TimestampMillis,
}

impl AgentBindingReservation {
    #[doc(hidden)]
    pub fn from_persisted_parts(
        migration_id: Uuid,
        destination_id: Uuid,
        workspace_id: WorkspaceId,
        freeze_revision: u64,
        request: AgentBindingReservationRequest,
        reserved_at: TimestampMillis,
    ) -> Result<Self, AgentBindingReservationValidationError> {
        if migration_id.is_nil() {
            return Err(AgentBindingReservationValidationError::CorruptRecord(
                "migration_id",
            ));
        }
        if destination_id.is_nil() {
            return Err(AgentBindingReservationValidationError::CorruptRecord(
                "destination_id",
            ));
        }
        if freeze_revision == 0 || i64::try_from(freeze_revision).is_err() {
            return Err(AgentBindingReservationValidationError::CorruptRecord(
                "freeze_revision",
            ));
        }
        Ok(Self {
            migration_id,
            destination_id,
            workspace_id,
            freeze_revision,
            request,
            reserved_at,
        })
    }

    pub const fn migration_id(&self) -> Uuid {
        self.migration_id
    }

    pub const fn destination_id(&self) -> Uuid {
        self.destination_id
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn freeze_revision(&self) -> u64 {
        self.freeze_revision
    }

    pub const fn request(&self) -> &AgentBindingReservationRequest {
        &self.request
    }

    pub const fn reserved_at(&self) -> TimestampMillis {
        self.reserved_at
    }
}

/// Checked internal request to activate one reserved Agent binding.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBindingActivationRequest {
    request_id: Uuid,
    membership_digest: [u8; DIGEST_BYTES],
    display_name: AgentDisplayName,
    declared_role: AgentDeclaredRole,
    transport: AgentTransportKind,
}

impl AgentBindingActivationRequest {
    /// Construct the trusted composition input. The request contains no
    /// caller-supplied committed flag or activation authority.
    pub fn new(
        request_id: Uuid,
        membership_digest: [u8; DIGEST_BYTES],
        display_name: AgentDisplayName,
        declared_role: AgentDeclaredRole,
        transport: AgentTransportKind,
    ) -> Result<Self, AgentBindingActivationValidationError> {
        if request_id.is_nil() {
            return Err(AgentBindingActivationValidationError::InvalidRequestId);
        }
        if membership_digest.iter().all(|byte| *byte == 0) {
            return Err(AgentBindingActivationValidationError::ZeroMembershipDigest);
        }
        Ok(Self {
            request_id,
            membership_digest,
            display_name,
            declared_role,
            transport,
        })
    }

    pub const fn request_id(&self) -> Uuid {
        self.request_id
    }

    pub const fn membership_digest(&self) -> [u8; DIGEST_BYTES] {
        self.membership_digest
    }

    pub const fn display_name(&self) -> &AgentDisplayName {
        &self.display_name
    }

    pub const fn declared_role(&self) -> &AgentDeclaredRole {
        &self.declared_role
    }

    pub const fn transport(&self) -> AgentTransportKind {
        self.transport
    }
}

/// Immutable activation receipt for one reserved binding.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBindingActivation {
    reservation: AgentBindingReservation,
    membership_digest: [u8; DIGEST_BYTES],
    display_name: AgentDisplayName,
    declared_role: AgentDeclaredRole,
    transport: AgentTransportKind,
    activated_at: TimestampMillis,
}

impl AgentBindingActivation {
    #[doc(hidden)]
    pub fn from_persisted_parts(
        reservation: AgentBindingReservation,
        membership_digest: [u8; DIGEST_BYTES],
        display_name: AgentDisplayName,
        declared_role: AgentDeclaredRole,
        transport: AgentTransportKind,
        activated_at: TimestampMillis,
    ) -> Result<Self, AgentBindingActivationValidationError> {
        if membership_digest.iter().all(|byte| *byte == 0) {
            return Err(AgentBindingActivationValidationError::ZeroMembershipDigest);
        }
        if activated_at.get() < reservation.reserved_at().get() {
            return Err(AgentBindingActivationValidationError::CorruptRecord(
                "activated_at_ms",
            ));
        }
        Ok(Self {
            reservation,
            membership_digest,
            display_name,
            declared_role,
            transport,
            activated_at,
        })
    }

    pub const fn reservation(&self) -> &AgentBindingReservation {
        &self.reservation
    }

    pub const fn membership_digest(&self) -> [u8; DIGEST_BYTES] {
        self.membership_digest
    }

    pub const fn display_name(&self) -> &AgentDisplayName {
        &self.display_name
    }

    pub const fn declared_role(&self) -> &AgentDeclaredRole {
        &self.declared_role
    }

    pub const fn transport(&self) -> AgentTransportKind {
        self.transport
    }

    pub const fn activated_at(&self) -> TimestampMillis {
        self.activated_at
    }

    pub const fn request_id(&self) -> Uuid {
        self.reservation.request().request_id()
    }

    pub const fn agent_id(&self) -> AgentInstanceId {
        self.reservation.request().agent_id()
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.reservation.workspace_id()
    }
}

/// Result of recording or replaying a terminal binding rejection receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentBindingRejectionOperation {
    Recorded(AgentBindingRejectionReceipt),
    Replay(AgentBindingRejectionReceipt),
}

pub use forge_domain::{
    AgentBindingRejectionReceipt as DomainAgentBindingRejectionReceipt,
    AgentBindingRejectionRequest as DomainAgentBindingRejectionRequest,
};

/// Durable readback of one immutable source delegation seal.
///
/// The source freeze is read from its authoritative migration row. Callers
/// cannot construct a delegation directly or supply an unverified flag.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOperationsDelegation {
    freeze: AgentOperationsFreeze,
    manifest_digest: [u8; DIGEST_BYTES],
    delegated_at: TimestampMillis,
}

impl AgentOperationsDelegation {
    #[doc(hidden)]
    pub fn from_persisted_parts(
        freeze: AgentOperationsFreeze,
        manifest_digest: [u8; DIGEST_BYTES],
        delegated_at: TimestampMillis,
    ) -> Result<Self, AgentOperationsDelegationValidationError> {
        if manifest_digest.iter().all(|byte| *byte == 0) {
            return Err(AgentOperationsDelegationValidationError::ZeroManifestDigest);
        }
        if delegated_at.get() < freeze.updated_at().get() {
            return Err(AgentOperationsDelegationValidationError::TimestampOrder);
        }
        Ok(Self {
            freeze,
            manifest_digest,
            delegated_at,
        })
    }

    pub const fn freeze(&self) -> &AgentOperationsFreeze {
        &self.freeze
    }

    pub const fn migration_id(&self) -> Uuid {
        self.freeze.migration_id()
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.freeze.workspace_id()
    }

    pub const fn destination_id(&self) -> Uuid {
        self.freeze.destination_id()
    }

    pub const fn manifest_digest(&self) -> [u8; DIGEST_BYTES] {
        self.manifest_digest
    }

    pub const fn delegated_at(&self) -> TimestampMillis {
        self.delegated_at
    }
}

/// Re-export domain rejection types directly alongside the operation enum.
pub type RejectionReceipt = AgentBindingRejectionReceipt;
pub type RejectionRequest = AgentBindingRejectionRequest;
