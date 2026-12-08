use serde_json::Value;

use forge_control::HomeTransferSourceCommand;
use forge_wire::ops::home_transfers::wire as wire_impl;

use crate::error::ForgeError;

use super::super::CommandOp;

fn map_wire_error(error: wire_impl::HomeTransferWireError) -> ForgeError {
    match error {
        wire_impl::HomeTransferWireError::AuthFailed => ForgeError::auth_failed(),
        wire_impl::HomeTransferWireError::InvalidInput(message) => {
            ForgeError::invalid_input(message)
        }
    }
}

pub(super) fn parse(
    operation: CommandOp,
    payload: &Value,
) -> Result<HomeTransferSourceCommand, ForgeError> {
    wire_impl::parse(operation, payload).map_err(map_wire_error)
}
