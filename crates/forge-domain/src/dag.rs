//! Revision of a DAG, owned by Orchestration.

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DagRevisionNumber(i64);

impl DagRevisionNumber {
    pub const INITIAL: Self = Self(1);

    pub const fn new(value: i64) -> Result<Self, DagRevisionNumberError> {
        if value < 1 {
            Err(DagRevisionNumberError::Invalid(value))
        } else {
            Ok(Self(value))
        }
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DagRevisionNumberError {
    #[error("revision must be at least 1, got {0}")]
    Invalid(i64),
}
