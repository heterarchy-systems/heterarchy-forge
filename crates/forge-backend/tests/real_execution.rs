//! The backend over a real control worker, registry and loopback listener.

#[path = "real_execution/location_removal.rs"]
mod location_removal;
#[path = "real_execution/registry_ops.rs"]
mod registry_ops;
#[path = "real_execution/workspace_registration.rs"]
mod workspace_registration;

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use forge_backend::config::BackendConfig;
use forge_backend::http::{AppState, assemble, serve};
use forge_control::{ForgeControl, ForgeControlClient, ForgeControlWorker, WorkspaceLocator};
use forge_domain::{LocationId, LocationRevision};
use forge_persistence::GlobalRegistry;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const SECRET: &str = "real-execution-bearer";

/// Owned temporary directory holding the registry and the fixture projects.
struct TestRoot(PathBuf);

impl TestRoot {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let root = std::env::temp_dir().join(format!("forge-backend-{label}-{}", Uuid::now_v7()));
        fs::create_dir_all(&root)?;
        Ok(Self(root))
    }

    async fn serve(&self) -> Result<Host, Box<dyn Error>> {
        self.serve_with(backend_config()?).await
    }

    /// Serve this root's registry, creating it when it does not exist yet.
    async fn serve_with(&self, config: BackendConfig) -> Result<Host, Box<dyn Error>> {
        let registry = GlobalRegistry::open(self.0.join("registry.sqlite3"))?;
        let (client, worker) = ForgeControlWorker::start(ForgeControl::new(registry))?;
        let state = assemble(config, &client, Uuid::now_v7())?;
        let address = serve(state.clone()).await?;
        Ok(Host {
            client,
            worker,
            state,
            address,
        })
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Host {
    client: ForgeControlClient,
    worker: ForgeControlWorker,
    state: AppState,
    address: SocketAddr,
}

impl Host {
    async fn stop(mut self) -> Result<(), Box<dyn Error>> {
        let report = self.state.shutdown(Duration::from_secs(5)).await;
        self.worker.shutdown()?;
        if !report.is_successful() {
            return Err(format!("backend shutdown was incomplete: {report:?}").into());
        }
        Ok(())
    }
}

fn backend_config() -> Result<BackendConfig, forge_backend::ConfigError> {
    BackendConfig::new(
        std::net::Ipv4Addr::LOCALHOST.into(),
        0,
        SECRET,
        forge_domain::ForgeBackendId::from_uuid(Uuid::from_u128(1)),
        forge_domain::OrchestrationIssuerId::from_uuid(Uuid::from_u128(2)),
    )
}

fn command_request(op: &str, payload: &Value, bearer: Option<&str>) -> String {
    let body = json!({
        "forge_api": 1,
        "request_id": Uuid::now_v7(),
        "op": op,
        "payload": payload,
    })
    .to_string();
    let authorization = bearer.map_or_else(String::new, |value| {
        format!("Authorization: Bearer {value}\r\n")
    });
    format!(
        "POST /api/v1/commands/{op} HTTP/1.1\r\nHost: 127.0.0.1\r\n{authorization}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn send(address: SocketAddr, request: &str) -> std::io::Result<tokio::net::TcpStream> {
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream.write_all(request.as_bytes()).await?;
    Ok(stream)
}

async fn read_response(stream: tokio::net::TcpStream) -> Result<(u16, String), Box<dyn Error>> {
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        stream.take(1024 * 1024).read_to_string(&mut response),
    )
    .await??;
    let status = response
        .split_whitespace()
        .nth(1)
        .ok_or("HTTP status missing")?
        .parse()?;
    let body = response
        .split_once("\r\n\r\n")
        .ok_or("HTTP body missing")?
        .1;
    Ok((status, body.to_owned()))
}

async fn post_command(
    address: SocketAddr,
    op: &str,
    payload: Value,
) -> Result<(u16, Value), Box<dyn Error>> {
    let stream = send(address, &command_request(op, &payload, Some(SECRET))).await?;
    let (status, body) = read_response(stream).await?;
    Ok((status, serde_json::from_str(&body)?))
}

async fn get(address: SocketAddr, path: &str) -> Result<(u16, String), Box<dyn Error>> {
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    read_response(send(address, &request).await?).await
}
