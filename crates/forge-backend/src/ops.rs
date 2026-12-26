//! Closed command enum: payload parsing, classification and control dispatch.
//!
//! Each op forwards its parsed request to exactly one forge-control call and
//! projects the typed result into a bounded JSON readback.

use forge_control::{
    ForgeControlClient, RegisterLocationRequest, WorkspaceLocator, WorkspaceRegistrationRequest,
};
use forge_domain::{
    LocationId, LocationRevision, LocationState, RegisteredLocation, TimestampMillis, WorkspaceId,
    WorkspaceRootFingerprint,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{ForgeError, ReadbackHint};

mod location_removal;
mod registry;
mod workspace_catalog;

pub use forge_wire::ops::CommandOp;

/// One typed command ready for the bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    LocationList {
        request_id: Uuid,
    },
    LocationRegister {
        request_id: Uuid,
        request: RegisterLocationRequest,
    },
    LocationRemove {
        request_id: Uuid,
        location_id: LocationId,
        expected_revision: LocationRevision,
    },
    WorkspaceInventory {
        request_id: Uuid,
        location_id: LocationId,
        expected_revision: LocationRevision,
    },
    WorkspaceFind {
        request_id: Uuid,
        workspace_id: WorkspaceId,
    },
    WorkspaceRegister {
        request_id: Uuid,
        request: WorkspaceRegistrationRequest,
    },
    WorkspaceRegistrationProbe {
        request_id: Uuid,
        locator: WorkspaceLocator,
    },
    WorkspaceResolve {
        request_id: Uuid,
        location_id: Uuid,
        expected_revision: i64,
        relative_root: String,
    },
}

impl Command {
    pub const fn request_id(&self) -> Uuid {
        match self {
            Self::LocationList { request_id }
            | Self::LocationRegister { request_id, .. }
            | Self::LocationRemove { request_id, .. }
            | Self::WorkspaceInventory { request_id, .. }
            | Self::WorkspaceFind { request_id, .. }
            | Self::WorkspaceRegister { request_id, .. }
            | Self::WorkspaceRegistrationProbe { request_id, .. }
            | Self::WorkspaceResolve { request_id, .. } => *request_id,
        }
    }

    /// Durable identity retained from this validated request across a lost reply.
    pub fn readback_hint(&self) -> Option<ReadbackHint> {
        match self {
            Self::LocationRemove {
                location_id,
                expected_revision,
                ..
            } => Some(location_removal::readback_hint(
                *location_id,
                *expected_revision,
            )),
            Self::WorkspaceRegister { request, .. } => {
                Some(registry::workspace_registration_readback_hint(request))
            }
            Self::LocationList { .. }
            | Self::LocationRegister { .. }
            | Self::WorkspaceInventory { .. }
            | Self::WorkspaceFind { .. }
            | Self::WorkspaceRegistrationProbe { .. }
            | Self::WorkspaceResolve { .. } => None,
        }
    }
}

pub type ParseResult = Result<Command, ForgeError>;

/// Parse one typed command from the envelope op + payload.
pub fn parse_command(op: CommandOp, request_id: Uuid, payload: &Value) -> ParseResult {
    match op {
        CommandOp::LocationRemove => location_removal::parse(request_id, payload),
        CommandOp::WorkspaceInventory => registry::parse_workspace_inventory(request_id, payload),
        CommandOp::WorkspaceFind => registry::parse_workspace_find(request_id, payload),
        CommandOp::WorkspaceRegister => registry::parse_workspace_register(request_id, payload),
        CommandOp::WorkspaceRegistrationProbe => {
            registry::parse_workspace_registration_probe(request_id, payload)
        }
        CommandOp::LocationList => workspace_catalog::parse_location_list(request_id, payload),
        CommandOp::WorkspaceResolve => {
            workspace_catalog::parse_workspace_resolve(request_id, payload)
        }
        CommandOp::LocationRegister => registry::parse_location_register(request_id, payload),
    }
}

/// One command -> one forge-control call. Runs on bridge worker threads.
pub(crate) fn execute_on_bridge(
    client: &ForgeControlClient,
    command: Command,
) -> Result<Value, ForgeError> {
    match command {
        Command::LocationList { .. } => workspace_catalog::execute_location_list(client),
        Command::LocationRegister { request, .. } => {
            registry::execute_location_register(client, request)
        }
        Command::LocationRemove {
            location_id,
            expected_revision,
            ..
        } => location_removal::execute(client, location_id, expected_revision),
        Command::WorkspaceInventory {
            location_id,
            expected_revision,
            ..
        } => registry::execute_workspace_inventory(client, location_id, expected_revision),
        Command::WorkspaceFind { workspace_id, .. } => {
            registry::execute_workspace_find(client, workspace_id)
        }
        Command::WorkspaceRegister { request, .. } => {
            registry::execute_workspace_register(client, request)
        }
        Command::WorkspaceRegistrationProbe { locator, .. } => {
            registry::execute_workspace_registration_probe(client, locator)
        }
        Command::WorkspaceResolve {
            location_id,
            expected_revision,
            relative_root,
            ..
        } => workspace_catalog::execute_workspace_resolve(
            client,
            location_id,
            expected_revision,
            &relative_root,
        ),
    }
}

fn parse_body<T: for<'de> Deserialize<'de>>(
    payload: &Value,
    message: &'static str,
) -> Result<T, ForgeError> {
    T::deserialize(payload).map_err(|_| ForgeError::invalid_input(message))
}

fn location_json(location: &RegisteredLocation) -> Value {
    json!({
        "location_id": location.id().into_uuid(),
        "display_name": location.name().as_str(),
        "revision": location.revision().get(),
        "state": location_state_name(location.state()),
    })
}

const fn location_state_name(state: LocationState) -> &'static str {
    match state {
        LocationState::Enabled => "enabled",
        LocationState::Disabled => "disabled",
    }
}

fn decode_location_revision(value: i64) -> Result<LocationRevision, ForgeError> {
    LocationRevision::new(value)
        .map_err(|_| ForgeError::invalid_input("Location revision is invalid"))
}

fn decode_timestamp(value: i64) -> Result<TimestampMillis, ForgeError> {
    TimestampMillis::new(value).map_err(|_| ForgeError::invalid_input("timestamp is invalid"))
}

fn encode_fingerprint(fingerprint: WorkspaceRootFingerprint) -> String {
    format!("{:032x}", u128::from_be_bytes(fingerprint.into_bytes()))
}

fn decode_fingerprint(value: &str) -> Result<WorkspaceRootFingerprint, ForgeError> {
    if value.len() != 32 {
        return Err(ForgeError::invalid_input(
            "root fingerprint must be 32 hex characters",
        ));
    }
    // `from_str_radix` alone would accept a leading plus sign.
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ForgeError::invalid_input("hex encoding is invalid"));
    }
    u128::from_str_radix(value, 16)
        .map(|bits| WorkspaceRootFingerprint::from_bytes(bits.to_be_bytes()))
        .map_err(|_| ForgeError::invalid_input("hex encoding is invalid"))
}
