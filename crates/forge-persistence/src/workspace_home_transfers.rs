//! Schema of the retired Home-transfer source journal.
//!
//! Opening a Workspace database validates the exact object set, so the tables
//! stay although nothing reads or writes them.

use thiserror::Error;

pub(crate) mod schema;

#[derive(Debug, Error)]
pub enum HomeTransferStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("Home source stored record is corrupt: {0}")]
    Corrupt(&'static str),
}
