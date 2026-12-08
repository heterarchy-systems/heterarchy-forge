//! Closed JSON wire parser for Home-transfer source operations.

use forge_domain::{
    ActivityId, AgentInstanceId, AgentSessionId, ForgeBackendId, HomeTransferSourceAction,
    HomeTransferSourceBinding, HomeTransferSourceGrant, HomeTransferSourceRequest,
    HomeTransferSourceRequestDigest, HomeTransferSourceScope, HomeTransferSourceSubject,
    HomeTransferSourceWitness, OrchestrationIssuerId, TimestampMillis, WorkspaceId,
    WorkspaceRevision,
};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::control::{
    HomeTransferSourceCommand, HomeTransferSourceOperation, HomeTransferSourceService,
};
use crate::ops::{
    CommandOp, PrincipalDto, ScopeDto, WireDecodeError, decode_hex, decode_principal, decode_scope,
    encode_hex,
};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HomeTransferWireError {
    #[error("{0}")]
    InvalidInput(String),
    #[error("authentication failed")]
    AuthFailed,
}

impl HomeTransferWireError {
    fn invalid_input(message: impl Into<String>) -> Self {
        Self::InvalidInput(message.into())
    }
}

impl From<WireDecodeError> for HomeTransferWireError {
    fn from(value: WireDecodeError) -> Self {
        Self::InvalidInput(value.message().to_owned())
    }
}

fn parse_body<T: for<'de> Deserialize<'de>>(
    payload: &Value,
    message: &'static str,
) -> Result<T, HomeTransferWireError> {
    T::deserialize(payload).map_err(|_| HomeTransferWireError::invalid_input(message))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrepareBody {
    scope: ScopeDto,
    service: ServiceBody,
    request: RequestBody,
    grant: GrantBody,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetBody {
    scope: ScopeDto,
    service: ServiceBody,
    preparation_id: Uuid,
    request_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceBody {
    issuer: Uuid,
    backend_id: Uuid,
    destination_id: Uuid,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestBody {
    witness: WitnessBody,
    scope: SourceScopeBody,
    subject: SubjectBody,
    sessions: Vec<Uuid>,
    bindings: Vec<BindingBody>,
    request_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessBody {
    preparation_id: Uuid,
    intent_digest: String,
    preparation_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceScopeBody {
    workspace_id: Uuid,
    workspace_revision: i64,
    backend_id: Uuid,
    destination_id: Uuid,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubjectBody {
    transfer_id: Uuid,
    transfer_generation: u64,
    target_profile_id: Uuid,
    target_participation_id: Uuid,
    source_team_id: Uuid,
    destination_team_id: Uuid,
    source_membership_revision: u64,
    participation_revision: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingBody {
    activity_id: Uuid,
    agent_id: Uuid,
    session_id: Uuid,
    principal: PrincipalDto,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantBody {
    issuer: Uuid,
    action: GrantActionBody,
    request_digest: String,
    issued_at_ms: i64,
    expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum GrantActionBody {
    Prepare,
    AbortUnstarted,
}

pub fn parse(
    operation: CommandOp,
    payload: &Value,
) -> Result<HomeTransferSourceCommand, HomeTransferWireError> {
    match operation {
        CommandOp::HomeTransferSourcePrepare => {
            let body: PrepareBody =
                parse_body(payload, "home_transfer.source_prepare payload is invalid")?;
            decode_prepare(body, HomeTransferSourceAction::Prepare)
        }
        CommandOp::HomeTransferSourceAbortUnstarted => {
            let body: PrepareBody = parse_body(
                payload,
                "home_transfer.source_abort_unstarted payload is invalid",
            )?;
            decode_prepare(body, HomeTransferSourceAction::AbortUnstarted)
        }
        CommandOp::HomeTransferSourceGet => {
            let body: GetBody = parse_body(payload, "home_transfer.source_get payload is invalid")?;
            let scope = decode_scope(&body.scope)?;
            let service = decode_service(&body.service)?;
            if body.preparation_id.is_nil() {
                return Err(HomeTransferWireError::invalid_input(
                    "Home source preparation id must not be nil",
                ));
            }
            let request_digest = HomeTransferSourceRequestDigest::from_bytes(decode_digest(
                &body.request_digest,
                "request_digest",
            )?);
            Ok(HomeTransferSourceCommand {
                scope,
                service,
                operation: HomeTransferSourceOperation::Get {
                    preparation_id: body.preparation_id,
                    request_digest,
                },
            })
        }
        _ => Err(HomeTransferWireError::invalid_input(
            "operation is not a Home-transfer source operation",
        )),
    }
}

/// Decode only the canonical request envelope used inside Home source records.
pub fn decode_request_json(
    payload: &Value,
) -> Result<HomeTransferSourceRequest, HomeTransferWireError> {
    let body: RequestBody = parse_body(payload, "Home source record request is invalid")?;
    decode_request(body)
}

fn decode_prepare(
    body: PrepareBody,
    expected_action: HomeTransferSourceAction,
) -> Result<HomeTransferSourceCommand, HomeTransferWireError> {
    let scope = decode_scope(&body.scope)?;
    let service = decode_service(&body.service)?;
    let request = decode_request(body.request)?;
    let grant = decode_grant(&body.grant, expected_action)?;
    if grant.issuer() != service.issuer || grant.request_digest() != request.request_digest() {
        return Err(HomeTransferWireError::AuthFailed);
    }
    Ok(HomeTransferSourceCommand {
        scope,
        service,
        operation: match expected_action {
            HomeTransferSourceAction::Prepare => {
                HomeTransferSourceOperation::Prepare { request, grant }
            }
            HomeTransferSourceAction::AbortUnstarted => {
                HomeTransferSourceOperation::AbortUnstarted { request, grant }
            }
        },
    })
}

fn decode_service(body: &ServiceBody) -> Result<HomeTransferSourceService, HomeTransferWireError> {
    Ok(HomeTransferSourceService {
        issuer: OrchestrationIssuerId::from_uuid(require_non_nil(body.issuer, "issuer")?),
        backend_id: ForgeBackendId::from_uuid(require_non_nil(body.backend_id, "backend_id")?),
        destination_id: require_non_nil(body.destination_id, "destination_id")?,
    })
}

fn decode_request(body: RequestBody) -> Result<HomeTransferSourceRequest, HomeTransferWireError> {
    if body.sessions.len() > forge_domain::MAX_HOME_TRANSFER_SOURCE_SESSIONS
        || body.bindings.len() > forge_domain::MAX_HOME_TRANSFER_SOURCE_BINDINGS
    {
        return Err(HomeTransferWireError::invalid_input(
            "Home source request exceeds its session or binding bounds",
        ));
    }

    let witness = HomeTransferSourceWitness::new(
        body.witness.preparation_id,
        decode_digest(&body.witness.intent_digest, "intent_digest")?,
        decode_digest(&body.witness.preparation_digest, "preparation_digest")?,
    )
    .map_err(|_| HomeTransferWireError::invalid_input("Home source witness is invalid"))?;
    let source_scope = HomeTransferSourceScope::new(
        WorkspaceId::from_uuid(require_non_nil(
            body.scope.workspace_id,
            "request workspace_id",
        )?),
        WorkspaceRevision::new(body.scope.workspace_revision).map_err(|_| {
            HomeTransferWireError::invalid_input("Home source workspace revision is invalid")
        })?,
        ForgeBackendId::from_uuid(require_non_nil(
            body.scope.backend_id,
            "request backend_id",
        )?),
        require_non_nil(body.scope.destination_id, "request destination_id")?,
    )
    .map_err(|_| HomeTransferWireError::invalid_input("Home source scope is invalid"))?;
    let subject = HomeTransferSourceSubject::new(
        body.subject.transfer_id,
        body.subject.transfer_generation,
        body.subject.target_profile_id,
        body.subject.target_participation_id,
        body.subject.source_team_id,
        body.subject.destination_team_id,
        body.subject.source_membership_revision,
        body.subject.participation_revision,
    )
    .map_err(|_| HomeTransferWireError::invalid_input("Home source subject is invalid"))?;

    let sessions = body
        .sessions
        .into_iter()
        .map(AgentSessionId::from_uuid)
        .collect();
    let bindings = body
        .bindings
        .into_iter()
        .map(|binding| {
            HomeTransferSourceBinding::new(
                ActivityId::from_uuid(binding.activity_id),
                AgentInstanceId::from_uuid(binding.agent_id),
                AgentSessionId::from_uuid(binding.session_id),
                decode_principal(&binding.principal)?,
            )
            .map_err(|_| HomeTransferWireError::invalid_input("Home source binding is invalid"))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let request =
        HomeTransferSourceRequest::new(witness, source_scope, subject, sessions, bindings)
            .map_err(|_| HomeTransferWireError::invalid_input("Home source request is invalid"))?;
    let expected_digest = decode_digest(&body.request_digest, "request_digest")?;
    if request.request_digest().as_bytes() != &expected_digest {
        return Err(HomeTransferWireError::invalid_input(
            "Home source request digest does not match its canonical fields",
        ));
    }
    Ok(request)
}

fn decode_grant(
    body: &GrantBody,
    expected_action: HomeTransferSourceAction,
) -> Result<HomeTransferSourceGrant, HomeTransferWireError> {
    let action = match body.action {
        GrantActionBody::Prepare => HomeTransferSourceAction::Prepare,
        GrantActionBody::AbortUnstarted => HomeTransferSourceAction::AbortUnstarted,
    };
    if action != expected_action {
        return Err(HomeTransferWireError::invalid_input(
            "Home source grant action does not match the operation",
        ));
    }
    let issued_at = decode_timestamp(body.issued_at_ms)?;
    let expires_at = decode_timestamp(body.expires_at_ms)?;
    HomeTransferSourceGrant::new(
        OrchestrationIssuerId::from_uuid(require_non_nil(body.issuer, "grant issuer")?),
        action,
        HomeTransferSourceRequestDigest::from_bytes(decode_digest(
            &body.request_digest,
            "grant request_digest",
        )?),
        issued_at,
        expires_at,
    )
    .map_err(|_| HomeTransferWireError::invalid_input("Home source grant is invalid"))
}

fn decode_timestamp(value: i64) -> Result<TimestampMillis, HomeTransferWireError> {
    TimestampMillis::new(value)
        .map_err(|_| HomeTransferWireError::invalid_input("timestamp is invalid"))
}

pub fn decode_digest(value: &str, label: &'static str) -> Result<[u8; 32], HomeTransferWireError> {
    if value.len() != 64 {
        return Err(HomeTransferWireError::invalid_input(format!(
            "Home source {label} must be 64 lowercase hexadecimal characters"
        )));
    }
    let bytes = decode_hex(value)?;
    let digest: [u8; 32] = bytes.try_into().map_err(|_| {
        HomeTransferWireError::invalid_input(format!("Home source {label} is invalid"))
    })?;
    if digest == [0; 32] {
        return Err(HomeTransferWireError::invalid_input(format!(
            "Home source {label} must be nonzero"
        )));
    }
    Ok(digest)
}

pub fn encode_digest(bytes: &[u8; 32]) -> String {
    encode_hex(bytes)
}

fn require_non_nil(value: Uuid, label: &'static str) -> Result<Uuid, HomeTransferWireError> {
    if value.is_nil() {
        return Err(HomeTransferWireError::invalid_input(format!(
            "Home source {label} must not be nil"
        )));
    }
    Ok(value)
}
