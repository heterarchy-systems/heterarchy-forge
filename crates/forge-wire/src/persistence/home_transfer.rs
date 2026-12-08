//! Pure immutable Home-transfer source observation DTOs and canonical byte codecs.
//!
//! These codecs validate typed and canonical consistency only; they never open
//! a Workspace, access SQLite, or establish issuer/source authority.

use forge_domain::{HomeTransferSourceRequest, OrchestrationIssuerId, TimestampMillis};
use thiserror::Error;
use uuid::Uuid;

#[doc(hidden)]
pub mod inventory;
#[doc(hidden)]
pub mod inventory_codec;
#[doc(hidden)]
pub mod record;
#[doc(hidden)]
pub mod record_codec;
#[doc(hidden)]
pub mod request_codec;

/// Maximum canonical Home-transfer source request byte length.
pub const MAX_REQUEST_BYTES: usize = 131_072;

pub use inventory::HomeTransferSourceInventoryCodecError;
pub use record::HomeTransferSourceRecordParts;

/// Pure codec and consistency validation error for Home-transfer source records and requests.
#[derive(Debug, Error)]
pub enum HomeTransferSourceCodecError {
    #[error(transparent)]
    Domain(#[from] forge_domain::HomeTransferSourceError),
    #[error(transparent)]
    Inventory(#[from] Box<HomeTransferSourceInventoryCodecError>),
    #[error("Home source bounds exceeded: {0}")]
    Bounds(&'static str),
    #[error("Home source stored record is corrupt: {0}")]
    Corrupt(&'static str),
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeTransferSourceState {
    Prepared,
    AbortedUnstarted,
}

/// Immutable original source outcome. A capsule is present only for Prepared.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeTransferSourceRecord {
    request: HomeTransferSourceRequest,
    issuer: OrchestrationIssuerId,
    state: HomeTransferSourceState,
    observed_at: TimestampMillis,
    grant_issued_at: TimestampMillis,
    grant_expires_at: TimestampMillis,
    migration_id: Uuid,
    freeze_revision: u64,
    delegation_digest: [u8; 32],
    inventory_payload: Option<Vec<u8>>,
    inventory_digest: Option<[u8; 32]>,
    outcome_digest: [u8; 32],
}

impl HomeTransferSourceRecord {
    pub const fn request(&self) -> &HomeTransferSourceRequest {
        &self.request
    }
    pub const fn issuer(&self) -> OrchestrationIssuerId {
        self.issuer
    }
    pub const fn state(&self) -> HomeTransferSourceState {
        self.state
    }
    pub const fn observed_at(&self) -> TimestampMillis {
        self.observed_at
    }
    pub const fn grant_issued_at(&self) -> TimestampMillis {
        self.grant_issued_at
    }
    pub const fn grant_expires_at(&self) -> TimestampMillis {
        self.grant_expires_at
    }
    pub const fn migration_id(&self) -> Uuid {
        self.migration_id
    }
    pub const fn freeze_revision(&self) -> u64 {
        self.freeze_revision
    }
    pub const fn delegation_digest(&self) -> &[u8; 32] {
        &self.delegation_digest
    }
    pub fn inventory_payload(&self) -> Option<&[u8]> {
        self.inventory_payload.as_deref()
    }
    pub const fn inventory_digest(&self) -> Option<&[u8; 32]> {
        self.inventory_digest.as_ref()
    }
    pub const fn outcome_digest(&self) -> &[u8; 32] {
        &self.outcome_digest
    }

    /// Encode this immutable record as bounded, versioned snapshot bytes.
    /// This is a consistency-checked data snapshot, not proof of issuer
    /// authentication or current Source authority.
    pub fn to_snapshot_bytes(&self) -> Result<Vec<u8>, HomeTransferSourceCodecError> {
        record_codec::encode(self)
    }

    /// Reconstruct and validate one immutable record snapshot without opening
    /// a Workspace or checking current Source authority.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, HomeTransferSourceCodecError> {
        record_codec::decode(bytes)
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeTransferSourceOutcome {
    Created(HomeTransferSourceRecord),
    Existing(HomeTransferSourceRecord),
}

impl HomeTransferSourceOutcome {
    pub const fn record(&self) -> &HomeTransferSourceRecord {
        match self {
            Self::Created(record) | Self::Existing(record) => record,
        }
    }
}

/// Encode the canonical FHTR v1 Operations request envelope. This validates
/// only the typed request contents; it does not authenticate an issuer or grant.
pub fn encode_home_transfer_source_request(
    request: &HomeTransferSourceRequest,
) -> Result<Vec<u8>, HomeTransferSourceCodecError> {
    request_codec::encode(request)
}

/// Decode one canonical FHTR v1 Operations request envelope without opening a
/// Workspace or checking current Source authority.
pub fn decode_home_transfer_source_request(
    bytes: &[u8],
) -> Result<HomeTransferSourceRequest, HomeTransferSourceCodecError> {
    request_codec::decode(bytes)
}
