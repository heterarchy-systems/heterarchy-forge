//! Bounded read access to the immutable evidence attributed to one DAG node.

use thiserror::Error;

pub use forge_wire::DagNodeEvidenceScope;

#[derive(Debug, Error)]
pub enum DagNodeEvidenceError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Goal(#[from] crate::GoalStoreError),
}
