//! Closed command operation set and the scope DTOs shared with Orchestration.

use std::fmt;

use forge_domain::TimestampMillis;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Pure wire decode failure with a redacted static or bounded message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireDecodeError {
    message: String,
}

impl WireDecodeError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for WireDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for WireDecodeError {}

/// One source for the closed operation names, parser and capability ordering.
macro_rules! define_command_ops {
    ($( $variant:ident => $name:literal, )+) => {
        /// Closed operation set over existing Forge control capabilities.
        #[must_use]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum CommandOp {
            $( $variant, )+
        }

        impl CommandOp {
            /// Canonical operation string in the envelope and capability document.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            pub fn parse(value: &str) -> Option<Self> {
                match value {
                    $( $name => Some(Self::$variant), )+
                    _ => None,
                }
            }

            /// All supported operations in capability-document order.
            pub const ALL: [Self; [$( stringify!($variant), )+].len()] = [
                $( Self::$variant, )+
            ];
        }
    };
}

define_command_ops! {
    LocationRemove => "location.remove",
    LocationList => "location.list",
    WorkspaceResolve => "workspace.resolve",
    WorkspaceRegister => "workspace.register",
    WorkspaceRegistrationProbe => "workspace.registration_probe",
    WorkspaceInventory => "workspace.inventory",
    WorkspaceFind => "workspace.find",
    LocationRegister => "location.register",
}

/// Workspace scope as Orchestration stores it: correlation data that Forge
/// revalidates on every request.
#[must_use]
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeDto {
    pub workspace_id: Uuid,
    pub workspace_revision: i64,
    pub locator: LocatorDto,
}

#[must_use]
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LocatorDto {
    pub location_id: Uuid,
    pub expected_revision: i64,
    pub relative_root: String,
}

pub fn decode_timestamp(value: i64) -> Result<TimestampMillis, WireDecodeError> {
    TimestampMillis::new(value).map_err(|_| WireDecodeError::new("timestamp is invalid"))
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

pub fn decode_hex(value: &str) -> Result<Vec<u8>, WireDecodeError> {
    let bytes = value.as_bytes();
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(WireDecodeError::new("hex encoding must have even length"));
    }
    let mut decoded = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let Some(high) = hex_nibble(pair[0]) else {
            return Err(WireDecodeError::new("hex encoding is invalid"));
        };
        let Some(low) = hex_nibble(pair[1]) else {
            return Err(WireDecodeError::new("hex encoding is invalid"));
        };
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

const fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}
