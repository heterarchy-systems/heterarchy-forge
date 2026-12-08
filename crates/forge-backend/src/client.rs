//! Bounded asynchronous client for the Forge HTTP command boundary.
//!
//! All pure wire/HTTP client types and methods live in `forge_wire::client`
//! and are re-exported here for 100% backward compatibility.

pub use forge_wire::client::{
    ForgeHttpClient, ForgeHttpClientConfigError, ForgeHttpClientError,
    ForgeHttpEvaluationEvidenceError, ForgeHttpHomeTransferSourceError, ForgeHttpMutationError,
    ForgeHttpMutationRequest, ForgeHttpServiceCode, MAX_CLIENT_RESPONSE_BYTES,
    PreparedHomeTransferSourceCommand, ReservedHomeTransferSourceSend,
};

#[cfg(test)]
#[path = "client/dag_run.rs"]
mod dag_run;
#[cfg(test)]
mod home_transfer;

#[cfg(test)]
use crate::config::FORGE_API_VERSION;
#[cfg(test)]
use hyper::StatusCode;
#[cfg(test)]
use hyper::header::CONTENT_TYPE;
#[cfg(test)]
use serde_json::json;
#[cfg(test)]
use std::{net::SocketAddr, time::Duration};
#[cfg(test)]
use uuid::Uuid;
#[cfg(test)]
const MAX_REQUEST_BYTES: usize = 64 * 1024;
#[cfg(test)]
const EFFECT_FACT_OUTBOX_PATH: &str = "/api/v1/commands/effect_fact.outbox";

#[cfg(test)]
mod tests {
    use std::{
        error::Error,
        path::Path,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use axum::{
        Router,
        body::{Body, to_bytes},
        extract::State,
        http::{Request, header::HeaderValue},
        response::Response,
        routing::post,
    };
    use forge_control::{
        AgentOperationsFreezeRequest, EffectFactOutboxReadRequest, ResolvedWorkspaceScope,
        WorkspaceLocator,
    };
    use forge_domain::{
        ForgeBackendId, LocationId, LocationRevision, TimestampMillis, WorkspaceId,
        WorkspaceRevision,
    };
    use serde_json::Value;
    use tokio::sync::oneshot;

    use super::*;

    #[derive(Debug, Clone, Copy)]
    enum HostileResponse {
        WrongRequestId,
        WrongVersion,
        WrongBackend,
        WrongScope,
        WrongSequence,
        AcceptedWithoutOutput,
        IncompleteSourceReferences,
        UppercaseHash,
        MalformedFailure,
        ValidZeroSourceReferences,
        LegacySourceReferencesUnknown,
        RecoveryRequiredWithoutOutput,
        MissingSourceReferenceField,
        Oversized,
    }

    struct HostState {
        request: EffectFactOutboxReadRequest,
        backend_id: Uuid,
        modes: Vec<HostileResponse>,
        next_mode: Mutex<usize>,
    }

    struct HostHandle {
        address: SocketAddr,
        stop: oneshot::Sender<()>,
        join: tokio::task::JoinHandle<Result<(), std::io::Error>>,
    }

    fn request(after: u64) -> Result<EffectFactOutboxReadRequest, Box<dyn Error>> {
        let workspace = WorkspaceId::from_uuid(Uuid::from_u128(0x101));
        let locator = WorkspaceLocator::new(
            LocationId::from_uuid(Uuid::from_u128(0x102)),
            LocationRevision::INITIAL,
            Path::new("."),
        )?;
        Ok(EffectFactOutboxReadRequest {
            scope: ResolvedWorkspaceScope::from_observation(
                workspace,
                WorkspaceRevision::INITIAL,
                locator,
            ),
            migration_id: Uuid::from_u128(0x103),
            destination_id: Uuid::from_u128(0x104),
            after,
            limit: 1,
        })
    }

    fn scope_dto(scope: &ResolvedWorkspaceScope) -> crate::ops::ScopeDto {
        crate::ops::ScopeDto {
            workspace_id: scope.workspace_id().into_uuid(),
            workspace_revision: scope.workspace_revision().get(),
            locator: crate::ops::LocatorDto {
                location_id: scope.locator().location_id().into_uuid(),
                expected_revision: scope.locator().expected_revision().get(),
                relative_root: ".".to_owned(),
            },
        }
    }

    fn valid_page(
        request: &EffectFactOutboxReadRequest,
        backend_id: Uuid,
    ) -> crate::ops::effect_facts::wire::EffectFactOutboxResponse {
        crate::ops::effect_facts::wire::EffectFactOutboxResponse {
            scope: scope_dto(&request.scope),
            backend_id,
            migration_id: request.migration_id,
            destination_id: request.destination_id,
            after: request.after,
            entries: vec![crate::ops::effect_facts::wire::EffectFactOutboxEntryWire {
                sequence: request.after.saturating_add(1),
                migration_id: request.migration_id,
                destination_id: request.destination_id,
                workspace_id: request.scope.workspace_id().into_uuid(),
                fact: crate::ops::effect_facts::wire::EffectFactWire::AssignmentOffered {
                    assignment_id: Uuid::from_u128(0x105),
                    workspace_id: request.scope.workspace_id().into_uuid(),
                    activity_id: Uuid::from_u128(0x106),
                    goal_id: Uuid::from_u128(0x107),
                    node_id: Uuid::from_u128(0x108),
                    target_agent_id: Uuid::from_u128(0x109),
                    target_session_id: None,
                    credit_budget: Some(crate::ops::effect_facts::wire::WorkCreditBudgetWire::One),
                    offered_at_ms: 1,
                },
                submitted_source_refs: None,
            }],
        }
    }

    fn execution_fact(
        disposition: crate::ops::effect_facts::wire::VerificationRunDispositionWire,
    ) -> crate::ops::effect_facts::wire::EffectFactWire {
        crate::ops::effect_facts::wire::EffectFactWire::ExecutionTerminal {
            execution_id: Uuid::from_u128(0x105),
            activity_id: Uuid::from_u128(0x106),
            execution_revision: 2,
            state: crate::ops::effect_facts::wire::ExecutionStateWire::Completed,
            observed_at_ms: 1,
            agent_id: Uuid::from_u128(0x107),
            agent_revision: 2,
            session_id: None,
            goal_id: Uuid::from_u128(0x108),
            goal_revision: 1,
            dag_revision: 1,
            node_id: Uuid::from_u128(0x109),
            node_revision: 1,
            verification: Some(crate::ops::effect_facts::wire::VerificationEvidenceWire {
                input_id: Uuid::from_u128(0x10A),
                input_fingerprint: "aa".repeat(32),
                disposition,
                output_integrity: None,
                output_fingerprint: None,
            }),
        }
    }

    fn submitted_fact(
        request: &EffectFactOutboxReadRequest,
        source_digests: String,
    ) -> crate::ops::effect_facts::wire::EffectFactWire {
        crate::ops::effect_facts::wire::EffectFactWire::AssignmentSubmitted {
            assignment_id: Uuid::from_u128(0x105),
            workspace_id: request.scope.workspace_id().into_uuid(),
            activity_id: Uuid::from_u128(0x106),
            goal_id: Uuid::from_u128(0x107),
            node_id: Uuid::from_u128(0x108),
            target_agent_id: Uuid::from_u128(0x109),
            target_session_id: None,
            source_count: 1,
            source_digests: Some(source_digests),
            source_kinds: Some(vec![
                crate::ops::effect_facts::wire::SourceKindWire::Provenance,
            ]),
            result_digest: Some("11".repeat(32)),
            submitted_at_ms: 1,
        }
    }

    fn zero_source_fact(
        request: &EffectFactOutboxReadRequest,
    ) -> crate::ops::effect_facts::wire::EffectFactWire {
        crate::ops::effect_facts::wire::EffectFactWire::AssignmentSubmitted {
            assignment_id: Uuid::from_u128(0x105),
            workspace_id: request.scope.workspace_id().into_uuid(),
            activity_id: Uuid::from_u128(0x106),
            goal_id: Uuid::from_u128(0x107),
            node_id: Uuid::from_u128(0x108),
            target_agent_id: Uuid::from_u128(0x109),
            target_session_id: None,
            source_count: 0,
            source_digests: None,
            source_kinds: None,
            result_digest: None,
            submitted_at_ms: 1,
        }
    }

    async fn hostile_response(
        State(state): State<Arc<HostState>>,
        request: Request<Body>,
    ) -> Response {
        let body = to_bytes(request.into_body(), MAX_REQUEST_BYTES)
            .await
            .unwrap_or_default();
        let request_id = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .get("request_id")
                    .and_then(Value::as_str)
                    .and_then(|value| Uuid::parse_str(value).ok())
            })
            .unwrap_or_else(Uuid::nil);
        let mode = state
            .next_mode
            .lock()
            .map_or(HostileResponse::Oversized, |mut index| {
                let mode = state
                    .modes
                    .get(*index)
                    .copied()
                    .unwrap_or(HostileResponse::Oversized);
                *index = index.saturating_add(1);
                mode
            });
        hostile_response_for_mode(&state, mode, request_id)
    }

    fn hostile_response_for_mode(
        state: &HostState,
        mode: HostileResponse,
        mut response_id: Uuid,
    ) -> Response {
        if matches!(mode, HostileResponse::Oversized) {
            return json_response(
                StatusCode::OK,
                vec![b'x'; MAX_CLIENT_RESPONSE_BYTES.saturating_add(1)],
            );
        }
        let mut page = valid_page(&state.request, state.backend_id);
        let mut version = FORGE_API_VERSION;
        match mode {
            HostileResponse::WrongRequestId => response_id = Uuid::from_u128(0x201),
            HostileResponse::WrongVersion => version = FORGE_API_VERSION.saturating_add(1),
            HostileResponse::WrongBackend => page.backend_id = Uuid::from_u128(0x202),
            HostileResponse::WrongScope => page.scope.workspace_id = Uuid::from_u128(0x203),
            HostileResponse::WrongSequence => page.entries[0].sequence = state.request.after,
            HostileResponse::AcceptedWithoutOutput => {
                page.entries[0].fact = execution_fact(
                    crate::ops::effect_facts::wire::VerificationRunDispositionWire::Accepted,
                );
            }
            HostileResponse::IncompleteSourceReferences => {
                page.entries[0].fact = submitted_fact(&state.request, "00".repeat(32));
                page.entries[0].submitted_source_refs = Some(vec![
                    crate::ops::effect_facts::wire::AssignmentSubmittedSourceRefWire {
                        ordinal: 1,
                        evidence: crate::ops::effect_facts::wire::GoalEvidenceWire {
                            kind: crate::ops::effect_facts::wire::GoalEvidenceKindWire::Execution,
                            id: Uuid::from_u128(0x10A),
                        },
                    },
                ]);
            }
            HostileResponse::UppercaseHash => {
                page.entries[0].fact = submitted_fact(&state.request, "AA".repeat(32));
            }
            HostileResponse::MalformedFailure => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    serde_json::to_vec(&serde_json::json!({
                        "forge_api": FORGE_API_VERSION,
                        "request_id": response_id,
                        "ok": false,
                        "error": {"code": "AUTH_FAILED"},
                    }))
                    .unwrap_or_default(),
                );
            }
            HostileResponse::ValidZeroSourceReferences => {
                page.entries[0].fact = zero_source_fact(&state.request);
                page.entries[0].submitted_source_refs = Some(Vec::new());
            }
            HostileResponse::LegacySourceReferencesUnknown => {
                page.entries[0].fact = submitted_fact(&state.request, "00".repeat(32));
            }
            HostileResponse::RecoveryRequiredWithoutOutput => {
                page.entries[0].fact = execution_fact(
                    crate::ops::effect_facts::wire::VerificationRunDispositionWire::RecoveryRequired,
                );
            }
            HostileResponse::MissingSourceReferenceField => {}
            HostileResponse::Oversized => {
                return json_response(
                    StatusCode::OK,
                    vec![b'x'; MAX_CLIENT_RESPONSE_BYTES.saturating_add(1)],
                );
            }
        }
        let mut result = serde_json::to_value(page).unwrap_or_default();
        if matches!(mode, HostileResponse::MissingSourceReferenceField)
            && let Some(entry) = result
                .get_mut("entries")
                .and_then(Value::as_array_mut)
                .and_then(|entries| entries.get_mut(0))
                .and_then(Value::as_object_mut)
        {
            entry.remove("submitted_source_refs");
        }
        json_response(
            StatusCode::OK,
            serde_json::to_vec(&serde_json::json!({
                "forge_api": version,
                "request_id": response_id,
                "ok": true,
                "result": result,
            }))
            .unwrap_or_default(),
        )
    }

    fn json_response(status: StatusCode, body: Vec<u8>) -> Response {
        let mut response = Response::new(Body::from(body));
        *response.status_mut() = status;
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response
    }

    async fn start_host(state: Arc<HostState>) -> Result<HostHandle, Box<dyn Error>> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = oneshot::channel();
        let router = Router::new()
            .route(EFFECT_FACT_OUTBOX_PATH, post(hostile_response))
            .with_state(state);
        let join = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = stopped.await;
                })
                .await
        });
        Ok(HostHandle {
            address,
            stop,
            join,
        })
    }

    #[derive(Debug, Clone)]
    struct MigrationHostState {
        result: Value,
        calls: Arc<AtomicUsize>,
    }

    async fn migration_response(
        State(state): State<Arc<MigrationHostState>>,
        request: Request<Body>,
    ) -> Response {
        state.calls.fetch_add(1, Ordering::AcqRel);
        let body = to_bytes(request.into_body(), MAX_REQUEST_BYTES)
            .await
            .unwrap_or_default();
        let request_id = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|value| value.get("request_id").cloned())
            .unwrap_or(Value::Null);
        json_response(
            StatusCode::OK,
            serde_json::to_vec(&json!({
                "forge_api": FORGE_API_VERSION,
                "request_id": request_id,
                "ok": true,
                "result": state.result,
            }))
            .unwrap_or_default(),
        )
    }

    async fn start_migration_host(
        result: Value,
    ) -> Result<(HostHandle, Arc<AtomicUsize>), Box<dyn Error>> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = oneshot::channel();
        let calls = Arc::new(AtomicUsize::new(0));
        let state = Arc::new(MigrationHostState {
            result,
            calls: Arc::clone(&calls),
        });
        let router = Router::new()
            .route(
                "/api/v1/commands/agent.operations.freeze",
                post(migration_response),
            )
            .with_state(state);
        let join = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = stopped.await;
                })
                .await
        });
        Ok((
            HostHandle {
                address,
                stop,
                join,
            },
            calls,
        ))
    }

    fn migration_request() -> Result<AgentOperationsFreezeRequest, Box<dyn Error>> {
        let source = request(0)?;
        Ok(AgentOperationsFreezeRequest {
            scope: source.scope,
            migration_id: Uuid::from_u128(0x301),
            destination_id: Uuid::from_u128(0x302),
            observed_at: TimestampMillis::new(10)?,
        })
    }

    fn migration_result(
        request: &AgentOperationsFreezeRequest,
        state: &str,
        revision: u64,
        created_at_ms: i64,
        updated_at_ms: i64,
    ) -> Value {
        json!({
            "scope": scope_dto(&request.scope),
            "backend_id": Uuid::from_u128(0x303),
            "workspace_id": request.scope.workspace_id().into_uuid(),
            "migration_id": request.migration_id,
            "destination_id": request.destination_id,
            "revision": revision,
            "state": state,
            "created_at_ms": created_at_ms,
            "updated_at_ms": updated_at_ms,
        })
    }

    #[tokio::test]
    async fn mutation_success_identity_mismatch_is_unknown_with_one_exchange()
    -> Result<(), Box<dyn Error>> {
        let request = migration_request()?;
        for (state, revision, created_at_ms, updated_at_ms) in [
            ("frozen", 1, 11, 11),
            ("frozen", 2, 10, 10),
            ("released", 1, 10, 10),
        ] {
            let (host, calls) = start_migration_host(migration_result(
                &request,
                state,
                revision,
                created_at_ms,
                updated_at_ms,
            ))
            .await?;
            let client = ForgeHttpClient::new(
                host.address,
                "test-service-secret",
                ForgeBackendId::from_uuid(Uuid::from_u128(0x303)),
                request.destination_id,
                Duration::from_secs(1),
            )?;
            let result = client.agent_operations_freeze(&request).await;
            assert!(matches!(
                result,
                Err(ForgeHttpMutationError::UnknownOutcome { .. })
            ));
            assert_eq!(calls.load(Ordering::Acquire), 1);
            host.stop
                .send(())
                .map_err(|()| "host did not accept shutdown")?;
            host.join.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn hostile_response_contract_is_bounded_and_fenced() -> Result<(), Box<dyn Error>> {
        let request = request(0)?;
        let backend_id = Uuid::from_u128(0x200);
        let state = Arc::new(HostState {
            request: request.clone(),
            backend_id,
            modes: vec![
                HostileResponse::WrongRequestId,
                HostileResponse::WrongVersion,
                HostileResponse::WrongBackend,
                HostileResponse::WrongScope,
                HostileResponse::WrongSequence,
                HostileResponse::AcceptedWithoutOutput,
                HostileResponse::IncompleteSourceReferences,
                HostileResponse::UppercaseHash,
                HostileResponse::MalformedFailure,
                HostileResponse::ValidZeroSourceReferences,
                HostileResponse::LegacySourceReferencesUnknown,
                HostileResponse::RecoveryRequiredWithoutOutput,
                HostileResponse::MissingSourceReferenceField,
                HostileResponse::Oversized,
            ],
            next_mode: Mutex::new(0),
        });
        let HostHandle {
            address,
            stop,
            join,
        } = start_host(state).await?;
        let client = ForgeHttpClient::new(
            address,
            "test-service-secret",
            ForgeBackendId::from_uuid(backend_id),
            request.destination_id,
            Duration::from_secs(1),
        )?;
        for _ in 0..9 {
            match client.effect_fact_outbox(&request).await {
                Err(error) => assert_eq!(error, ForgeHttpClientError::Protocol),
                Ok(_) => return Err("hostile response was accepted".into()),
            }
        }
        if client.effect_fact_outbox(&request).await.is_err() {
            return Err("zero-source Some([]) was rejected".into());
        }
        if client.effect_fact_outbox(&request).await.is_err() {
            return Err("legacy source-reference absence was rejected".into());
        }
        if client.effect_fact_outbox(&request).await.is_err() {
            return Err("RecoveryRequired without output was rejected".into());
        }
        match client.effect_fact_outbox(&request).await {
            Err(error) => assert_eq!(error, ForgeHttpClientError::Protocol),
            Ok(_) => return Err("missing submitted-source field was accepted".into()),
        }
        match client.effect_fact_outbox(&request).await {
            Err(error) => assert_eq!(error, ForgeHttpClientError::ResponseTooLarge),
            Ok(_) => return Err("oversized response was accepted".into()),
        }
        stop.send(()).map_err(|()| "host did not accept shutdown")?;
        join.await??;
        Ok(())
    }
}
