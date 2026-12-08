//! Source-owned Home-transfer preparation and abort-before-create journal.
//!
//! A Prepared record holds admission fences. It is not a settlement, a transfer
//! of work, or permission to change Home membership. The host authenticates the
//! service before invoking this owner; typed request/grant values are not credentials.

use thiserror::Error;
use uuid::Uuid;

pub(crate) mod guards;
mod inventory;
mod repository;
pub(crate) mod schema;

pub(crate) use forge_wire::persistence::home_transfer::{inventory_codec, record, request_codec};
pub use forge_wire::{
    HomeTransferSourceOutcome, HomeTransferSourceRecord, HomeTransferSourceRecordParts,
    HomeTransferSourceState, decode_home_transfer_source_request,
    encode_home_transfer_source_request,
};
pub use inventory::HomeTransferSourceInventoryError;
pub(crate) use repository::{apply, get};

#[derive(Debug, Error)]
pub enum HomeTransferStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Domain(#[from] forge_domain::HomeTransferSourceError),
    #[error(transparent)]
    Inventory(#[from] Box<HomeTransferSourceInventoryError>),
    #[error(transparent)]
    Migration(#[from] Box<crate::AgentOperationsMigrationError>),
    #[error("Home source bounds exceeded: {0}")]
    Bounds(&'static str),
    #[error("Home source conflict: {0}")]
    Conflict(&'static str),
    #[error("Home source stored record is corrupt: {0}")]
    Corrupt(&'static str),
    #[error("Home source clock could not establish admission time")]
    Clock,
    #[error("Home source preparation {preparation_id} fences fresh work")]
    Fenced { preparation_id: Uuid },
    #[error(
        "Home source preparation {preparation_id} outcome is unknown; read that exact identity"
    )]
    CommitUnconfirmed {
        preparation_id: Uuid,
        #[source]
        source: Box<rusqlite::Error>,
    },
}

impl From<forge_wire::HomeTransferSourceCodecError> for HomeTransferStoreError {
    fn from(value: forge_wire::HomeTransferSourceCodecError) -> Self {
        match value {
            forge_wire::HomeTransferSourceCodecError::Domain(error) => Self::Domain(error),
            forge_wire::HomeTransferSourceCodecError::Inventory(error) => {
                Self::Inventory(Box::new((*error).into()))
            }
            forge_wire::HomeTransferSourceCodecError::Bounds(label) => Self::Bounds(label),
            forge_wire::HomeTransferSourceCodecError::Corrupt(label) => Self::Corrupt(label),
        }
    }
}
