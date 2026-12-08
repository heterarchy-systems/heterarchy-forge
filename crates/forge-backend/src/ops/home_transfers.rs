//! Typed HTTP boundary for the Forge-owned Home-transfer source journal.

#[cfg(test)]
mod tests;
pub(crate) mod wire;

use serde_json::{Value, json};
use uuid::Uuid;

use forge_control::{
    HomeTransferSourceCommand, HomeTransferSourceOperation, HomeTransferSourceResponse,
};
use forge_persistence::HomeTransferSourceRecord;

use crate::error::{ErrorCode, ForgeError, ReadbackHint};

use super::{BridgeClients, CommandOp};

#[cfg(test)]
use forge_wire::ops::home_transfers::{inventory_fields, principal_json, request_json};
pub(crate) use forge_wire::ops::home_transfers::{operation_op, record_json};

pub(super) fn parse(
    operation: CommandOp,
    payload: &Value,
) -> Result<HomeTransferSourceCommand, ForgeError> {
    wire::parse(operation, payload)
}

pub(super) fn execute(
    clients: &BridgeClients,
    command: &HomeTransferSourceCommand,
) -> Result<Value, ForgeError> {
    validate_configured_authority(clients, command)?;
    let readback_hint = readback_hint(command);
    let response = clients
        .control
        .home_transfer_source(command.clone())
        .map_err(|error| map_control_error(&error, readback_hint.clone()))?;
    project_response(clients, command, response)
}

fn validate_configured_authority(
    clients: &BridgeClients,
    command: &HomeTransferSourceCommand,
) -> Result<(), ForgeError> {
    let service = command.service;
    if !service_matches_configuration(
        service,
        clients.issuer,
        clients.backend_id,
        clients.destination_id,
    ) {
        return Err(ForgeError::auth_failed());
    }

    let request = match &command.operation {
        HomeTransferSourceOperation::Prepare { request, .. }
        | HomeTransferSourceOperation::AbortUnstarted { request, .. } => Some(request),
        HomeTransferSourceOperation::Get { .. } => None,
    };
    if request.is_some_and(|request| {
        !request_matches_configured_scope(
            request,
            command.scope.workspace_id(),
            clients.backend_id,
            clients.destination_id,
        )
    }) {
        return Err(ForgeError::auth_failed());
    }
    Ok(())
}

fn service_matches_configuration(
    service: forge_control::HomeTransferSourceService,
    issuer: forge_domain::OrchestrationIssuerId,
    backend_id: forge_domain::ForgeBackendId,
    destination_id: Uuid,
) -> bool {
    service.issuer == issuer
        && service.backend_id == backend_id
        && service.destination_id == destination_id
}

fn request_matches_configured_scope(
    request: &forge_domain::HomeTransferSourceRequest,
    workspace_id: forge_domain::WorkspaceId,
    backend_id: forge_domain::ForgeBackendId,
    destination_id: Uuid,
) -> bool {
    request.scope().workspace_id() == workspace_id
        && request.scope().backend_id() == backend_id
        && request.scope().destination_id() == destination_id
}

fn project_response(
    clients: &BridgeClients,
    command: &HomeTransferSourceCommand,
    response: HomeTransferSourceResponse,
) -> Result<Value, ForgeError> {
    match (&command.operation, response) {
        (
            HomeTransferSourceOperation::Prepare { request, .. }
            | HomeTransferSourceOperation::AbortUnstarted { request, .. },
            HomeTransferSourceResponse::Outcome(record),
        ) => {
            validate_record_service(clients, command.scope.workspace_id().into_uuid(), &record)?;
            if record.request() != request {
                return Err(ForgeError::resync_required(
                    "Home source response did not preserve the exact request",
                ));
            }
            Ok(json!({"record": record_json(&record)}))
        }
        (
            HomeTransferSourceOperation::Get {
                preparation_id,
                request_digest,
            },
            HomeTransferSourceResponse::Record(record),
        ) => {
            if let Some(record) = &record {
                validate_record_service(clients, command.scope.workspace_id().into_uuid(), record)?;
                if record.request().witness().preparation_id() != *preparation_id
                    || record.request().request_digest() != *request_digest
                {
                    return Err(ForgeError::resync_required(
                        "Home source response did not match the requested readback identity",
                    ));
                }
            }
            Ok(json!({"record": record.as_ref().map(record_json)}))
        }
        _ => Err(ForgeError::internal()),
    }
}

fn validate_record_service(
    clients: &BridgeClients,
    workspace_id: Uuid,
    record: &HomeTransferSourceRecord,
) -> Result<(), ForgeError> {
    let request = record.request();
    if record.issuer() != clients.issuer
        || request.scope().workspace_id().into_uuid() != workspace_id
        || request.scope().backend_id() != clients.backend_id
        || request.scope().destination_id() != clients.destination_id
    {
        return Err(ForgeError::resync_required(
            "Home source history did not match the configured service scope",
        ));
    }
    Ok(())
}

pub(super) fn readback_hint(command: &HomeTransferSourceCommand) -> Option<ReadbackHint> {
    match &command.operation {
        HomeTransferSourceOperation::Prepare { request, .. }
        | HomeTransferSourceOperation::AbortUnstarted { request, .. } => {
            Some(ReadbackHint::HomeTransferSource {
                workspace_id: request.scope().workspace_id().into_uuid(),
                preparation_id: request.witness().preparation_id(),
                request_digest: super::encode_hex(request.request_digest().as_bytes()),
            })
        }
        HomeTransferSourceOperation::Get { .. } => None,
    }
}

fn map_control_error(
    error: &forge_control::ControlClientError,
    readback_hint: Option<ReadbackHint>,
) -> ForgeError {
    let mapped = super::forge_error_of_client(error);
    if mapped.code() == ErrorCode::UnknownOutcome
        && let Some(readback_hint) = readback_hint
    {
        return mapped.with_readback(Some(readback_hint));
    }
    mapped
}
