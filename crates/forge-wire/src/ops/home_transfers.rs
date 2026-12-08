//! Pure wire codecs and JSON projections for Home-transfer source operations.

use base64::Engine as _;
use forge_domain::{AuthenticatedPrincipal, HomeTransferSourceRequest};
use serde_json::{Value, json};

use crate::control::{HomeTransferSourceCommand, HomeTransferSourceOperation};
use crate::ops::{CommandOp, encode_hex};
use crate::persistence::{HomeTransferSourceRecord, HomeTransferSourceState};

pub mod wire;

pub use wire::{HomeTransferWireError, decode_digest, decode_request_json, encode_digest, parse};

pub const fn operation_op(command: &HomeTransferSourceCommand) -> CommandOp {
    match &command.operation {
        HomeTransferSourceOperation::Prepare { .. } => CommandOp::HomeTransferSourcePrepare,
        HomeTransferSourceOperation::AbortUnstarted { .. } => {
            CommandOp::HomeTransferSourceAbortUnstarted
        }
        HomeTransferSourceOperation::Get { .. } => CommandOp::HomeTransferSourceGet,
    }
}

pub fn record_json(record: &HomeTransferSourceRecord) -> Value {
    let (inventory_payload, inventory_digest) =
        inventory_fields(record.inventory_payload(), record.inventory_digest());
    json!({
        "request": request_json(record.request()),
        "request_digest": encode_hex(record.request().request_digest().as_bytes()),
        "issuer": record.issuer().into_uuid(),
        "state": match record.state() {
            HomeTransferSourceState::Prepared => "prepared",
            HomeTransferSourceState::AbortedUnstarted => "aborted_unstarted",
        },
        "observed_at_ms": record.observed_at().get(),
        "grant_issued_at_ms": record.grant_issued_at().get(),
        "grant_expires_at_ms": record.grant_expires_at().get(),
        "delegation_witness": {
            "migration_id": record.migration_id(),
            "freeze_revision": record.freeze_revision(),
            "delegation_digest": encode_hex(record.delegation_digest()),
        },
        "inventory_payload_base64": inventory_payload,
        "inventory_digest": inventory_digest,
        "outcome_digest": encode_hex(record.outcome_digest()),
    })
}

pub fn inventory_fields(
    payload: Option<&[u8]>,
    digest: Option<&[u8; 32]>,
) -> (Option<String>, Option<String>) {
    (
        payload.map(|payload| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)),
        digest.map(|digest| encode_hex(digest)),
    )
}

pub fn request_json(request: &HomeTransferSourceRequest) -> Value {
    let witness = request.witness();
    let scope = request.scope();
    let subject = request.subject();
    json!({
        "witness": {
            "preparation_id": witness.preparation_id(),
            "intent_digest": encode_hex(witness.intent_digest()),
            "preparation_digest": encode_hex(witness.preparation_digest()),
        },
        "scope": {
            "workspace_id": scope.workspace_id().into_uuid(),
            "workspace_revision": scope.workspace_revision().get(),
            "backend_id": scope.backend_id().into_uuid(),
            "destination_id": scope.destination_id(),
        },
        "subject": {
            "transfer_id": subject.transfer_id(),
            "transfer_generation": subject.transfer_generation(),
            "target_profile_id": subject.target_profile_id(),
            "target_participation_id": subject.target_participation_id(),
            "source_team_id": subject.source_team_id(),
            "destination_team_id": subject.destination_team_id(),
            "source_membership_revision": subject.source_membership_revision(),
            "participation_revision": subject.participation_revision(),
        },
        "sessions": request.sessions().iter().map(|session| session.into_uuid()).collect::<Vec<_>>(),
        "bindings": request.bindings().iter().map(|binding| json!({
            "activity_id": binding.activity_id().into_uuid(),
            "agent_id": binding.agent_id().into_uuid(),
            "session_id": binding.session_id().into_uuid(),
            "principal": principal_json(binding.principal()),
        })).collect::<Vec<_>>(),
        "request_digest": encode_hex(request.request_digest().as_bytes()),
    })
}

pub fn principal_json(principal: AuthenticatedPrincipal) -> Value {
    match principal {
        AuthenticatedPrincipal::TrustedStdio => json!({
            "kind": "trusted_stdio",
            "token_id": null,
            "grant_id": null,
        }),
        AuthenticatedPrincipal::DirectToken(token) => json!({
            "kind": "direct_token",
            "token_id": token.into_uuid(),
            "grant_id": null,
        }),
        AuthenticatedPrincipal::OAuthGrant(grant) => json!({
            "kind": "oauth_grant",
            "token_id": null,
            "grant_id": grant.into_uuid(),
        }),
    }
}
