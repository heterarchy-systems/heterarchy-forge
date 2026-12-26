//! Identity of an Agent assignment, owned by Orchestration.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AgentAssignmentId(Uuid);

impl AgentAssignmentId {
    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for AgentAssignmentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for AgentAssignmentId {
    type Err = AgentAssignmentIdParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value)
            .map(Self)
            .map_err(AgentAssignmentIdParseError::InvalidUuid)
    }
}

#[derive(Debug, Error)]
pub enum AgentAssignmentIdParseError {
    #[error("invalid Agent assignment UUID")]
    InvalidUuid(#[source] uuid::Error),
}
