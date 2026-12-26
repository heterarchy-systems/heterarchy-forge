use std::fmt;
use std::str::FromStr;

use thiserror::Error;
use uuid::Uuid;

/// Identity of an approval row written by an older Forge. Stored Goal evidence
/// may still name one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ApprovalRequestId(Uuid);

impl ApprovalRequestId {
    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for ApprovalRequestId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for ApprovalRequestId {
    type Err = ApprovalRequestIdParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value)
            .map(Self)
            .map_err(ApprovalRequestIdParseError::InvalidUuid)
    }
}

#[derive(Debug, Error)]
pub enum ApprovalRequestIdParseError {
    #[error("invalid ApprovalRequest UUID")]
    InvalidUuid(#[source] uuid::Error),
}
