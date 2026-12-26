//! Schema of the retired evaluation source evidence.
//!
//! Opening a Workspace database validates the exact object set, so the tables
//! stay although nothing reads or writes them.

use thiserror::Error;

mod schema;

pub(crate) use schema::{create_schema, schema_objects, validate_schema};

#[derive(Debug, Error)]
pub(crate) enum EvaluationEvidenceStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("persisted evaluation source record is damaged: {0}")]
    CorruptRecord(&'static str),
}
