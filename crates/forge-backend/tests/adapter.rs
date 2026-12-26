//! Adapter integration tests over a real loopback listener. The control seam
//! is a bounded transport fake.

mod common;

use std::sync::Arc;
use std::time::Duration;

use forge_backend::bridge::{BridgeDrainReport, BridgeOutcome, CommandExecutor};
use forge_backend::config::BackendConfig;
use forge_backend::error::ErrorCode;
use forge_backend::http::{AppState, ServerJoinState, ShutdownPhase, serve};
use forge_backend::ops::Command;
use tokio::sync::oneshot;
use uuid::Uuid;

const SECRET: &str = "test-issuer-secret";

#[tokio::test]
async fn http_connection_limit_sheds_excess_sockets_and_recovers_capacity()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::AsyncWriteExt;
    let live = common::LiveTestHandles::start("adapter")?;
    let state = AppState::new(
        config(0)?.with_http_connection_limit(2),
        fake_executor(8, QueueBehavior::Complete),
        live.handles(),
    );
    let address = serve(state.clone()).await?;
    let mut occupied = Vec::new();
    for _ in 0..2 {
        let mut stream = tokio::net::TcpStream::connect(address).await?;
        stream.write_all(b"GET /healthz HTTP/1.1\r\nHost:").await?;
        occupied.push(stream);
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while state.http_connection_stats().active != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let excess = tokio::time::timeout(
        Duration::from_millis(500),
        http_request(address, "GET", "/healthz", None, None),
    )
    .await;
    drop(occupied);
    let recovered = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok((200, _)) = http_request(address, "GET", "/healthz", None, None).await {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    let drained = state.shutdown(Duration::from_secs(2)).await;
    let shed = match &excess {
        Ok(Err(_)) => true,
        Ok(Ok((0, response))) => response.is_empty(),
        _ => false,
    };
    assert!(shed, "excess connection was not shed: {excess:?}");
    recovered?;
    assert!(drained.is_successful());
    let connection_snapshot = state.http_connection_stats();
    assert_eq!(connection_snapshot.active, 0);
    assert!(connection_snapshot.rejected >= 1);
    Ok(())
}

#[tokio::test]
async fn http_trickled_headers_have_an_absolute_deadline() -> Result<(), Box<dyn std::error::Error>>
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let live = common::LiveTestHandles::start("adapter")?;
    let state = AppState::new(
        config(0)?.with_http_input_deadline(Duration::from_millis(100)),
        fake_executor(8, QueueBehavior::Complete),
        live.handles(),
    );
    let address = serve(state.clone()).await?;
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nX-Test: ")
        .await?;
    let (mut read, mut write) = stream.into_split();
    let writer = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        for _ in 0..30 {
            tick.tick().await;
            if write.write_all(b"a").await.is_err() {
                break;
            }
        }
    });
    let mut bytes = Vec::new();
    let response = tokio::time::timeout(Duration::from_secs(1), read.read_to_end(&mut bytes)).await;
    drop(read);
    writer.await?;
    let drained = state.shutdown(Duration::from_secs(2)).await;
    assert!(
        response.is_ok(),
        "trickle traffic renewed the header deadline: {response:?}"
    );
    if let Ok(Err(error)) = &response {
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
        ));
    }
    let text = String::from_utf8(bytes)?;
    assert!(
        text.is_empty() || text.starts_with("HTTP/1.1 408"),
        "{text}"
    );
    assert_eq!(state.http_connection_stats().active, 0);
    assert!(state.http_connection_stats().transport_failures >= 1);
    assert!(drained.is_successful());
    Ok(())
}

#[tokio::test]
async fn http_header_and_body_size_limits_reject_before_application_admission()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let executor = fake_executor(8, QueueBehavior::Complete);
    let live = common::LiveTestHandles::start("adapter")?;
    let state = AppState::new(config(0)?, executor.clone(), live.handles());
    let address = serve(state.clone()).await?;
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    let mut headers =
        String::from("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for index in 0..forge_backend::config::MAX_HTTP_HEADERS {
        use std::fmt::Write;
        write!(headers, "X-Limit-{index}: a\r\n")?;
    }
    headers.push_str("\r\n");
    stream.write_all(headers.as_bytes()).await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response)).await??;
    assert!(String::from_utf8(response)?.starts_with("HTTP/1.1 431"));
    let oversized = "a".repeat(forge_backend::config::MAX_BODY_BYTES + 1);
    let (status, _) = tokio::time::timeout(
        Duration::from_secs(2),
        http_request(
            address,
            "POST",
            "/api/v1/commands/location.list",
            Some(SECRET),
            Some(&oversized),
        ),
    )
    .await??;
    assert_eq!(status, 413);
    assert_eq!(
        executor.submitted.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        http_request(address, "GET", "/healthz", None, None)
            .await?
            .0,
        200
    );
    assert!(state.shutdown(Duration::from_secs(2)).await.is_successful());
    Ok(())
}

#[tokio::test]
async fn http_incomplete_body_times_out_before_application_admission()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let executor = fake_executor(8, QueueBehavior::Complete);
    let live = common::LiveTestHandles::start("adapter")?;
    let state = AppState::new(
        config(0)?.with_http_input_deadline(Duration::from_millis(100)),
        executor.clone(),
        live.handles(),
    );
    let address = serve(state.clone()).await?;
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    let headers = format!(
        "POST /api/v1/commands/location.list HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {SECRET}\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n{{"
    );
    stream.write_all(headers.as_bytes()).await?;
    let mut bytes = Vec::new();
    let response =
        tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut bytes)).await;
    drop(stream);
    let drained = state.shutdown(Duration::from_secs(2)).await;
    assert!(
        matches!(response, Ok(Ok(_))),
        "incomplete body did not produce a bounded reply"
    );
    let response = String::from_utf8(bytes)?;
    assert!(response.starts_with("HTTP/1.1 408"), "{response}");
    assert_eq!(
        executor.submitted.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(drained.is_successful());
    Ok(())
}

#[tokio::test]
async fn http_shutdown_stops_partial_body_without_admitting_a_command()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::AsyncWriteExt;
    let executor = fake_executor(8, QueueBehavior::Complete);
    let live = common::LiveTestHandles::start("adapter")?;
    let state = AppState::new(config(0)?, executor.clone(), live.handles());
    let address = serve(state.clone()).await?;
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream.write_all(b"POST /api/v1/commands/location.list HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await?;
    // The following request confirms the accept loop is serving connections.
    assert_eq!(
        http_request(address, "GET", "/healthz", None, None)
            .await?
            .0,
        200
    );
    let while_partial = state.shutdown(Duration::from_millis(500)).await;
    drop(stream);
    let final_report = state.shutdown(Duration::from_secs(2)).await;
    assert!(
        while_partial.is_successful(),
        "partial ingress retained shutdown: {while_partial:?}"
    );
    assert!(final_report.is_successful());
    assert_eq!(
        executor.submitted.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    Ok(())
}

fn config(port: u16) -> Result<BackendConfig, forge_backend::ConfigError> {
    let config = BackendConfig::new(
        std::net::IpAddr::from([127, 0, 0, 1]),
        port,
        SECRET,
        forge_domain::ForgeBackendId::from_uuid(Uuid::from_u128(1)),
        forge_domain::OrchestrationIssuerId::from_uuid(Uuid::from_u128(2)),
    )?;
    Ok(config.with_command_deadline(Duration::from_secs(2)))
}

/// Deterministic fake executor with an explicit queue capacity and optional
/// per-command completion behavior.
struct FakeExecutor {
    capacity: usize,
    behavior: QueueBehavior,
    queue: std::sync::Mutex<std::collections::VecDeque<Job>>,
    inflight: std::sync::atomic::AtomicUsize,
    submitted: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for FakeExecutor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FakeExecutor")
            .field("capacity", &self.capacity)
            .field("behavior", &self.behavior)
            .field("inflight", &self.inflight())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueBehavior {
    /// Complete each command immediately with a fixed result.
    Complete,
    /// Never complete; commands stay admitted (for deadline/unknown tests).
    Stall,
    /// Durable command committed, but its post-commit observation failed.
    CommittedUnconfirmed,
}

struct Job {
    _reply: oneshot::Sender<BridgeOutcome>,
}

fn fake_executor(capacity: usize, behavior: QueueBehavior) -> Arc<FakeExecutor> {
    Arc::new(FakeExecutor {
        capacity,
        behavior,
        queue: std::sync::Mutex::new(std::collections::VecDeque::new()),
        inflight: std::sync::atomic::AtomicUsize::new(0),
        submitted: std::sync::atomic::AtomicUsize::new(0),
    })
}

impl CommandExecutor for FakeExecutor {
    fn submit(
        &self,
        command: Command,
    ) -> Result<oneshot::Receiver<BridgeOutcome>, forge_backend::ForgeError> {
        self.submitted
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let Ok(mut queue) = self.queue.lock() else {
            return Err(forge_backend::ForgeError::internal());
        };
        if queue.len() >= self.capacity {
            return Err(forge_backend::ForgeError::capacity_exceeded(
                "command bridge queue",
            ));
        }
        let (reply, receiver) = oneshot::channel();
        match self.behavior {
            QueueBehavior::Complete => {
                let outcome = BridgeOutcome::Completed(Ok(
                    serde_json::json!({ "echo": command.request_id() }),
                ));
                let _ = reply.send(outcome);
            }
            QueueBehavior::Stall => {
                let _ = command;
                queue.push_back(Job { _reply: reply });
            }
            QueueBehavior::CommittedUnconfirmed => {
                let error = forge_backend::ForgeError::from_control_view(
                    &forge_control::ControlErrorView::from_service(
                        forge_control::ControlErrorCode::CommittedButUnconfirmed,
                        true,
                    ),
                );
                let _ = reply.send(BridgeOutcome::Completed(Err(error)));
            }
        }
        Ok(receiver)
    }

    fn inflight(&self) -> usize {
        self.inflight.load(std::sync::atomic::Ordering::Acquire)
    }

    fn drain_and_join(&self, _drain_timeout: Duration) -> BridgeDrainReport {
        BridgeDrainReport {
            pending_commands: self.inflight(),
            pending_workers: 0,
            worker_panics: 0,
            ownership_failed: false,
        }
    }
}

/// One-shot raw HTTP client used for every real-listener request.
async fn http_request(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(address).await;
    if stream.is_err() {
        tokio::time::sleep(Duration::from_millis(200)).await;
        stream = tokio::net::TcpStream::connect(address).await;
    }
    let mut stream = stream.map_err(Box::<dyn std::error::Error>::from)?;
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(bearer) = bearer {
        request.push_str("Authorization: Bearer ");
        request.push_str(bearer);
        request.push_str("\r\n");
    }
    if let Some(body) = body {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str("Content-Length: ");
        request.push_str(body.len().to_string().as_str());
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    if let Some(body) = body {
        request.push_str(body);
    }
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(Box::<dyn std::error::Error>::from)?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .map_err(Box::<dyn std::error::Error>::from)?;
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, text))
}

fn assert_error_code(
    response: &str,
    expected: ErrorCode,
) -> Result<(), Box<dyn std::error::Error>> {
    let reply: serde_json::Value = serde_json::from_str(body_of(response).as_str())?;
    assert_eq!(
        reply["error"]["code"].as_str(),
        Some(expected.as_str()),
        "unexpected failure envelope: {response}"
    );
    Ok(())
}

fn body_of(response: &str) -> String {
    response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default()
}

async fn spawn_server(
    executor: Arc<FakeExecutor>,
) -> Result<(std::net::SocketAddr, AppState, common::LiveTestHandles), Box<dyn std::error::Error>> {
    let live = common::LiveTestHandles::start("adapter")?;
    let state = AppState::new(config(0)?, executor, live.handles());
    let address = serve(state.clone()).await?;
    Ok((address, state, live))
}

fn envelope_body(op: &str, payload: &str) -> String {
    let request_id = Uuid::from_u128(0x11);
    format!(r#"{{"forge_api":1,"request_id":"{request_id}","op":"{op}","payload":{payload}}}"#)
}

fn resolve_payload() -> serde_json::Value {
    serde_json::json!({
        "location_id": Uuid::from_u128(1),
        "expected_revision": 1,
        "relative_root": ".",
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_and_op_contract_rejects_mismatches_and_unknown_ops()
-> Result<(), Box<dyn std::error::Error>> {
    let executor = fake_executor(8, QueueBehavior::Complete);
    let (address, _state, _live) = spawn_server(Arc::clone(&executor)).await?;

    // URL/body op mismatch is rejected before admission.
    let (status, response) = http_request(
        address,
        "POST",
        "/api/v1/commands/workspace.resolve",
        Some(SECRET),
        Some(&envelope_body("location.list", "{}")),
    )
    .await?;
    assert_eq!(status, 400);
    let reply: serde_json::Value = serde_json::from_str(body_of(&response).as_str())?;
    assert_eq!(reply["forge_api"], 1);
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error"]["code"], "INVALID_INPUT");
    assert_eq!(
        reply["request_id"],
        serde_json::json!(Uuid::from_u128(0x11)),
        "failure envelopes keep version and request identity"
    );

    // Unknown and removed ops are typed rejections before admission.
    for op in ["does.not_exist", "goal.read", "location.state"] {
        let (status, response) = http_request(
            address,
            "POST",
            &format!("/api/v1/commands/{op}"),
            Some(SECRET),
            Some(&envelope_body(op, "{}")),
        )
        .await?;
        assert_eq!(status, 400);
        let reply: serde_json::Value = serde_json::from_str(body_of(&response).as_str())?;
        assert_eq!(reply["error"]["message"], format!("unsupported op {op}"));
        assert_eq!(
            reply["request_id"],
            serde_json::json!(Uuid::from_u128(0x11))
        );
    }
    assert_eq!(
        executor.submitted.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bearer_gate_all_non_health_endpoints() -> Result<(), Box<dyn std::error::Error>> {
    let (address, _state, _live) = spawn_server(fake_executor(8, QueueBehavior::Complete)).await?;

    // Health stays unauthenticated.
    let (status, _) = http_request(address, "GET", "/healthz", None, None).await?;
    assert_eq!(status, 200);

    // Commands require the issuer bearer: a missing or wrong one is refused.
    let body = envelope_body("workspace.resolve", "{}");
    for bearer in [None, Some("wrong")] {
        let (status, response) = http_request(
            address,
            "POST",
            "/api/v1/commands/workspace.resolve",
            bearer,
            Some(&body),
        )
        .await?;
        assert_eq!(status, 400);
        assert_error_code(&response, ErrorCode::AuthFailed)?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inflight_saturation_and_shutdown_phase_order() -> Result<(), Box<dyn std::error::Error>> {
    let executor = fake_executor(1, QueueBehavior::Stall);
    let live = common::LiveTestHandles::start("adapter")?;
    let state = AppState::new(
        config(0)?,
        Arc::clone(&executor) as Arc<dyn CommandExecutor>,
        live.handles(),
    );
    let address = serve(state.clone()).await?;
    assert_eq!(state.phase(), ShutdownPhase::Admitting);

    // Phase 1: admission stopped; new requests rejected while the listener
    // is still alive.
    state.stop_admission();
    let (status, response) = http_request(
        address,
        "POST",
        "/api/v1/commands/workspace.resolve",
        Some(SECRET),
        Some(&envelope_body("workspace.resolve", "{}")),
    )
    .await?;
    assert_eq!(status, 503);
    assert_error_code(&response, ErrorCode::CapacityExceeded)?;

    // Saturate the single queue slot, then observe the immediate typed
    // CapacityExceeded (no waiting).
    let stalled = forge_backend::parse_command(
        forge_backend::CommandOp::WorkspaceResolve,
        Uuid::from_u128(0x21),
        &resolve_payload(),
    )?;
    {
        let executor_ref: &dyn CommandExecutor = executor.as_ref();
        let first = executor_ref.submit(stalled.clone())?;
        let _first = first;
        let second = executor_ref.submit(stalled);
        assert!(
            second.is_err(),
            "saturated queue must reject the second submit"
        );
        let Err(error) = second else {
            return Ok(());
        };
        assert_eq!(error.code(), ErrorCode::CapacityExceeded);
        assert!(error.retryable());
    }

    // Phases 2..3: bounded inflight drain, worker join. The
    // graceful shutdown then closes the listener, so any later connect is
    // expected to fail.
    let shutdown = state.shutdown(Duration::from_millis(100)).await;
    assert_eq!(shutdown.bridge.pending_commands, 0);
    assert_eq!(shutdown.bridge.pending_workers, 0);
    assert_eq!(shutdown.pending_tasks, 0);
    assert_eq!(shutdown.server, ServerJoinState::Joined);
    assert!(shutdown.is_complete());
    assert!(
        shutdown.is_successful(),
        "stalled command was never admitted to a worker"
    );
    assert_eq!(state.phase(), ShutdownPhase::Join);
    assert!(
        tokio::net::TcpStream::connect(address).await.is_err(),
        "joined server task must close the listener"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capability_and_health_shape() -> Result<(), Box<dyn std::error::Error>> {
    let executor = fake_executor(1, QueueBehavior::Stall);
    let (address, state, _live) = spawn_server(executor).await?;
    assert!(matches!(serve(state.clone()).await,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists));
    let (status, _) = http_request(address, "GET", "/healthz", None, None).await?;
    assert_eq!(status, 200);
    let (status, response) = http_request(address, "GET", "/api/v1/capability", None, None).await?;
    assert_eq!(status, 200);
    let capability: serde_json::Value = serde_json::from_str(body_of(&response).as_str())?;
    assert_eq!(capability["forge_api"], 1);
    let expected = [
        "location.remove",
        "location.list",
        "workspace.resolve",
        "workspace.register",
        "workspace.registration_probe",
        "workspace.inventory",
        "workspace.find",
        "location.register",
    ]
    .map(|op| serde_json::json!({"op": op, "session_bound": false}));
    assert_eq!(capability["supported_ops"], serde_json::json!(expected));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admitted_command_missing_deadline_result_maps_to_unknown_outcome()
-> Result<(), Box<dyn std::error::Error>> {
    let executor = fake_executor(8, QueueBehavior::Stall);
    let (address, _state, _live) = spawn_server(executor).await?;
    let body = envelope_body("workspace.resolve", &resolve_payload().to_string());
    let (status, response) = http_request(
        address,
        "POST",
        "/api/v1/commands/workspace.resolve",
        Some(SECRET),
        Some(&body),
    )
    .await?;
    // The command was admitted; the stalled reply after the deadline proves
    // nothing about the command, so the outcome is unknown, never "not run".
    assert_eq!(status, 202);
    let reply: serde_json::Value = serde_json::from_str(body_of(&response).as_str())?;
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error"]["code"], "UNKNOWN_OUTCOME");
    assert_eq!(reply["error"]["retryable"], false);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admitted_workspace_registration_unknown_outcome_carries_request_readback()
-> Result<(), Box<dyn std::error::Error>> {
    let locator = forge_control::WorkspaceLocator::new(
        forge_domain::LocationId::from_uuid(Uuid::from_u128(0x701)),
        forge_domain::LocationRevision::INITIAL,
        std::path::Path::new("workspace-多字节"),
    )?;
    let locator_wire = locator.encode();
    let proposed_workspace_id = Uuid::from_u128(0x702);
    let expected_root_fingerprint = "0123456789abcdef0123456789abcdef";

    for behavior in [QueueBehavior::Stall, QueueBehavior::CommittedUnconfirmed] {
        let live = common::LiveTestHandles::start("adapter")?;
        let state = AppState::new(
            config(0)?.with_command_deadline(Duration::from_millis(20)),
            fake_executor(8, behavior),
            live.handles(),
        );
        let address = serve(state.clone()).await?;
        let payload = serde_json::json!({
            "locator": locator_wire.as_str(),
            "proposed_workspace_id": proposed_workspace_id,
            "expected_root_fingerprint": expected_root_fingerprint,
            "observed_at_ms": 42,
        });
        let body = envelope_body("workspace.register", &payload.to_string());
        let (status, response) = http_request(
            address,
            "POST",
            "/api/v1/commands/workspace.register",
            Some(SECRET),
            Some(&body),
        )
        .await?;
        assert_eq!(status, 202, "registration unknown response: {response}");
        let reply: serde_json::Value = serde_json::from_str(body_of(&response).as_str())?;
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"]["code"], "UNKNOWN_OUTCOME");
        assert_eq!(reply["error"]["retryable"], false);
        assert_eq!(reply["error"]["recovery_action"], "read_back");
        // These fields guide a current-state readback; they are not a
        // historical registration receipt or proof that the effect committed.
        assert_eq!(
            reply["error"]["readback"],
            serde_json::json!({
                "kind": "workspace_registration",
                "locator": locator_wire.as_str(),
                "proposed_workspace_id": proposed_workspace_id,
                "expected_root_fingerprint": expected_root_fingerprint,
            })
        );
        assert!(reply["error"]["readback"].get("workspace").is_none());
        assert!(state.shutdown(Duration::from_secs(2)).await.is_successful());
    }
    Ok(())
}
