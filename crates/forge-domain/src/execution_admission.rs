//! Identities of the Orchestration issuer and the Forge backend authority.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;
use uuid::Uuid;

macro_rules! uuid_identity {
    ($(#[$meta:meta])* $name:ident, $parse_error:ident, $error_message:literal) => {
        $(#[$meta])*
        #[must_use]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(Uuid);

        impl $name {
            pub const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            pub const fn into_uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }

        impl FromStr for $name {
            type Err = $parse_error;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(value)
                    .map(Self)
                    .map_err($parse_error::InvalidUuid)
            }
        }

        #[derive(Debug, Error)]
        pub enum $parse_error {
            #[error($error_message)]
            InvalidUuid(#[source] uuid::Error),
        }
    };
}

uuid_identity!(
    /// Opaque identity of the Orchestration issuer for one admission grant.
    ///
    /// This identity is not a credential and does not authenticate a caller.
    OrchestrationIssuerId,
    OrchestrationIssuerIdParseError,
    "invalid Orchestration issuer UUID"
);

uuid_identity!(
    /// Stable identity of the Forge backend authority receiving one grant.
    ///
    /// This identifies backend authority, not a URL, process, or runtime
    /// instance identity.
    ForgeBackendId,
    ForgeBackendIdParseError,
    "invalid Forge backend UUID"
);
