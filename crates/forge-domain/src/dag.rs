//! Identities of a DAG node and revision, owned by Orchestration.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DagNodeId(Uuid);

impl DagNodeId {
    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for DagNodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for DagNodeId {
    type Err = DagNodeIdParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value)
            .map(Self)
            .map_err(DagNodeIdParseError::InvalidUuid)
    }
}

#[derive(Debug, Error)]
pub enum DagNodeIdParseError {
    #[error("invalid DAG node UUID")]
    InvalidUuid(#[source] uuid::Error),
}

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

    pub const fn checked_next(self) -> Result<Self, DagRevisionNumberError> {
        match self.0.checked_add(1) {
            Some(value) => Ok(Self(value)),
            None => Err(DagRevisionNumberError::Overflow(self.0)),
        }
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DagRevisionNumberError {
    #[error("revision must be at least 1, got {0}")]
    Invalid(i64),
    #[error("revision overflowed at {0}")]
    Overflow(i64),
}
