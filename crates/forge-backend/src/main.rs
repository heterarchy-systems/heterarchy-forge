//! Standalone Forge HTTP backend (`forge-backend serve <config.json>`).
//!
//! Strict JSON config supplies the listen address, the SQLite registry, the
//! backend, issuer and destination ids, and the API bearer file.

#![deny(unsafe_code)]

use std::env;
use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use forge_backend::config::BackendConfig;
use forge_backend::http::{AppState, serve};
use forge_control::{ForgeControl, ForgeControlWorker};
use forge_domain::{ForgeBackendId, OrchestrationIssuerId};
use forge_persistence::GlobalRegistry;
use serde::Deserialize;
use tokio::runtime::Builder;
use uuid::Uuid;

mod relocation;

const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_SECRET_BYTES: usize = 4 * 1024;
const SHUTDOWN_OBSERVATION_BUDGET: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostConfig {
    listen: SocketAddr,
    registry_path: PathBuf,
    backend_id: Uuid,
    issuer_id: Uuid,
    destination_id: Uuid,
    api_bearer_file: PathBuf,
}

#[derive(Debug)]
enum HostError {
    Usage,
    ConfigRead,
    ConfigMalformed,
    ConfigPathNotAbsolute(&'static str),
    RegistryInitPathNotAbsolute,
    RegistryUnavailable,
    RegistryInit,
    SecretRead(&'static str),
    SecretEncoding(&'static str),
    SecretEmpty(&'static str),
    SecretMalformed(&'static str),
    Runtime,
    ControlWorkerStart,
    ControlWorkerShutdown,
    BackendConfig,
    BackendAssemble,
    BackendServe,
    ServeFenceBusy,
    ServeFenceUnavailable,
    Signal,
    HttpShutdownIncomplete,
    StartupCleanupIncomplete,
    Relocation(relocation::RelocationError),
}

impl fmt::Display for HostError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Usage => {
                "usage: forge-backend serve <config.json> \
                 | forge-backend init-registry <registry.sqlite3> \
                 | forge-backend relocate-workspace <private-plan.json>"
            }
            Self::ConfigRead => "backend configuration could not be read",
            Self::ConfigMalformed => "backend configuration is not valid strict JSON",
            Self::ConfigPathNotAbsolute(field) => {
                return write!(formatter, "{field} must be an absolute path");
            }
            Self::RegistryInitPathNotAbsolute => {
                return formatter.write_str("the registry path must be an absolute path");
            }
            Self::RegistryUnavailable => "the configured Registry is unavailable",
            Self::RegistryInit => "the Registry could not be initialized",
            Self::SecretRead(field) => return write!(formatter, "{field} could not be read"),
            Self::SecretEncoding(field) => return write!(formatter, "{field} is not valid UTF-8"),
            Self::SecretEmpty(field) => return write!(formatter, "{field} is empty"),
            Self::SecretMalformed(field) => {
                return write!(formatter, "{field} contains invalid newline content");
            }
            Self::Runtime => "Tokio runtime could not be created",
            Self::ControlWorkerStart => "Forge control worker could not be started",
            Self::ControlWorkerShutdown => "Forge control worker did not shut down cleanly",
            Self::BackendConfig => "backend configuration was rejected",
            Self::BackendAssemble => "backend composition failed",
            Self::BackendServe => "backend listener could not be started",
            Self::ServeFenceBusy => {
                return write!(
                    formatter,
                    "another forge-backend serve process already owns this Registry"
                );
            }
            Self::ServeFenceUnavailable => "the serve fence could not be taken",
            Self::Signal => "termination signal could not be observed",
            Self::HttpShutdownIncomplete => "backend HTTP shutdown still owns resources",
            Self::StartupCleanupIncomplete => "startup failed and owned cleanup was incomplete",
            Self::Relocation(error) => return fmt::Display::fmt(error, formatter),
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for HostError {}

struct RunningHost {
    state: AppState,
    control_worker: ForgeControlWorker,
    // Declared last: the fence releases only after every other owner stopped.
    serve_fence: forge_backend::serve_fence::ServeFence,
}

impl RunningHost {
    async fn shutdown(self, budget: Duration) -> Result<(), HostError> {
        // Locals drop in reverse declaration order. Retain the exclusive
        // Registry fence until the state and every remaining owner is dropped,
        // including an early error from cleanup.
        let _serve_fence = self.serve_fence;
        let state = self.state;
        let mut control_worker = self.control_worker;
        // HTTP admission and its owned bridge drain first.
        state.stop_admission();
        let mut http_report = state.shutdown(budget).await;

        let control_result = await_shutdown_worker(
            tokio::task::spawn_blocking(move || control_worker.shutdown()),
            "control worker",
            budget,
        )
        .await;

        // A blocking bridge or server owner can outlive the first bounded
        // observation.  Retry the root-owned HTTP drain after its dependencies
        // have stopped; never manufacture a Join result from the first report.
        if !http_report.is_successful() {
            http_report = state.shutdown(budget).await;
        }

        if !http_report.is_successful() {
            return Err(HostError::HttpShutdownIncomplete);
        }
        control_result
            .map_err(|_| HostError::ControlWorkerShutdown)?
            .map_err(|_| HostError::ControlWorkerShutdown)
    }
}

/// Blocking authority work cannot safely be aborted. Report a pending phase
/// after its observation budget, retain its handle, and wait for completion
/// before stopping the next dependency. This is not a hard process-exit timer.
async fn await_shutdown_worker<T>(
    mut task: tokio::task::JoinHandle<T>,
    phase: &'static str,
    budget: Duration,
) -> Result<T, tokio::task::JoinError> {
    if let Ok(result) = tokio::time::timeout(budget, &mut task).await {
        return result;
    }
    let _ = writeln!(
        std::io::stderr(),
        "forge-backend shutdown pending: {phase}; waiting for owned work"
    );
    task.await
}

fn main() {
    if let Err(error) = entrypoint() {
        let _ = writeln!(std::io::stderr(), "forge-backend failed: {error}");
        std::process::exit(1);
    }
}

fn entrypoint() -> Result<(), HostError> {
    match parse_command()? {
        HostCommand::Serve(config_path) => serve_entrypoint(&config_path),
        HostCommand::InitRegistry(path) => init_registry_entrypoint(&path),
        HostCommand::RelocateWorkspace(plan) => {
            relocation::run(&plan).map_err(HostError::Relocation)
        }
    }
}

enum HostCommand {
    Serve(PathBuf),
    InitRegistry(PathBuf),
    RelocateWorkspace(PathBuf),
}

fn parse_command() -> Result<HostCommand, HostError> {
    let mut arguments = env::args_os();
    let _program = arguments.next();
    let command = arguments
        .next()
        .ok_or(HostError::Usage)?
        .to_string_lossy()
        .into_owned();
    match command.as_str() {
        "serve" => {
            let config = arguments.next().ok_or(HostError::Usage)?;
            if arguments.next().is_some() {
                return Err(HostError::Usage);
            }
            Ok(HostCommand::Serve(PathBuf::from(config)))
        }
        "init-registry" => {
            let path = arguments.next().ok_or(HostError::Usage)?;
            if arguments.next().is_some() {
                return Err(HostError::Usage);
            }
            Ok(HostCommand::InitRegistry(PathBuf::from(path)))
        }
        "relocate-workspace" => {
            let plan = arguments.next().ok_or(HostError::Usage)?;
            if arguments.next().is_some() {
                return Err(HostError::Usage);
            }
            Ok(HostCommand::RelocateWorkspace(PathBuf::from(plan)))
        }
        _ => Err(HostError::Usage),
    }
}

/// Create-or-open the Global Registry at the exact absolute path, then exit.
/// This is the standalone bootstrap step for an empty state volume; `serve`
/// itself stays fail-closed on a missing registry.
fn init_registry_entrypoint(path: &Path) -> Result<(), HostError> {
    if !path.is_absolute() {
        return Err(HostError::RegistryInitPathNotAbsolute);
    }
    drop(GlobalRegistry::open(path).map_err(|_| HostError::RegistryInit)?);
    println!("{}", path.display());
    Ok(())
}

fn serve_entrypoint(config_path: &Path) -> Result<(), HostError> {
    let config = read_config(config_path)?;
    validate_config_paths(&config)?;
    let api_secret = read_secret(&config.api_bearer_file, "api bearer file")?;
    let runtime = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| HostError::Runtime)?;
    let host = bootstrap_host(&config, api_secret)?;
    runtime.block_on(run_host(host))
}

fn read_config(path: &Path) -> Result<HostConfig, HostError> {
    let bytes = read_bounded(path, MAX_CONFIG_BYTES, None)?;
    serde_json::from_slice(&bytes).map_err(|_| HostError::ConfigMalformed)
}

fn read_secret(path: &Path, field: &'static str) -> Result<String, HostError> {
    let bytes = read_bounded(path, MAX_SECRET_BYTES, Some(field))?;
    let secret = String::from_utf8(bytes).map_err(|_| HostError::SecretEncoding(field))?;
    let normalized = match secret.strip_suffix("\r\n") {
        Some(value) => value,
        None => match secret.strip_suffix('\n') {
            Some(value) => value,
            None => secret.as_str(),
        },
    };
    if normalized.is_empty() {
        return Err(HostError::SecretEmpty(field));
    }
    if normalized.contains(['\r', '\n']) {
        return Err(HostError::SecretMalformed(field));
    }
    Ok(normalized.to_owned())
}

fn read_bounded(
    path: &Path,
    limit: usize,
    secret_field: Option<&'static str>,
) -> Result<Vec<u8>, HostError> {
    let file = File::open(path)
        .map_err(|_| secret_field.map_or(HostError::ConfigRead, HostError::SecretRead))?;
    let read_limit = u64::try_from(limit)
        .ok()
        .and_then(|value| value.checked_add(1))
        .ok_or(HostError::ConfigRead)?;
    let mut bytes = Vec::new();
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|_| secret_field.map_or(HostError::ConfigRead, HostError::SecretRead))?;
    if bytes.len() > limit {
        return Err(secret_field.map_or(HostError::ConfigRead, HostError::SecretRead));
    }
    Ok(bytes)
}

fn validate_config_paths(config: &HostConfig) -> Result<(), HostError> {
    if config.destination_id.is_nil() {
        return Err(HostError::BackendConfig);
    }
    if !config.registry_path.is_absolute() {
        return Err(HostError::ConfigPathNotAbsolute("registry_path"));
    }
    if !config.api_bearer_file.is_absolute() {
        return Err(HostError::ConfigPathNotAbsolute("api_bearer_file"));
    }
    Ok(())
}

fn acquire_registry_owner(
    registry_path: &Path,
) -> Result<(forge_backend::ServeFence, GlobalRegistry), HostError> {
    let serve_fence = forge_backend::serve_fence::ServeFence::acquire(registry_path).map_err(
        |error| match error {
            forge_backend::serve_fence::ServeFenceError::Busy { .. } => HostError::ServeFenceBusy,
            _ => HostError::ServeFenceUnavailable,
        },
    )?;
    relocation::ensure_complete(registry_path).map_err(HostError::Relocation)?;
    let registry =
        GlobalRegistry::open_existing(registry_path).map_err(|_| HostError::RegistryUnavailable)?;
    Ok((serve_fence, registry))
}

fn bootstrap_host(config: &HostConfig, api_secret: String) -> Result<RunningHost, HostError> {
    let backend_config = BackendConfig::new(
        config.listen.ip(),
        config.listen.port(),
        api_secret,
        ForgeBackendId::from_uuid(config.backend_id),
        OrchestrationIssuerId::from_uuid(config.issuer_id),
    )
    .map_err(|_| HostError::BackendConfig)?;
    let (serve_fence, registry) = acquire_registry_owner(&config.registry_path)?;
    let (control_client, mut control_worker) =
        ForgeControlWorker::start(ForgeControl::new(registry))
            .map_err(|_| HostError::ControlWorkerStart)?;
    let Ok(state) = forge_backend::http::assemble(backend_config, &control_client, Uuid::now_v7())
    else {
        control_worker
            .shutdown()
            .map_err(|_| HostError::StartupCleanupIncomplete)?;
        return Err(HostError::BackendAssemble);
    };
    Ok(RunningHost {
        state,
        control_worker,
        serve_fence,
    })
}

async fn run_host(host: RunningHost) -> Result<(), HostError> {
    let Ok(address) = serve(host.state.clone()).await else {
        host.shutdown(SHUTDOWN_OBSERVATION_BUDGET)
            .await
            .map_err(|_| HostError::StartupCleanupIncomplete)?;
        return Err(HostError::BackendServe);
    };
    println!("{address}");

    // SIGINT (Ctrl-C) and SIGTERM both observe the same fixed shutdown order;
    // SIGTERM is what container runtimes send on stop.
    let signal = tokio::select! {
        signal = tokio::signal::ctrl_c() => signal,
        signal = terminate_signal() => signal,
    };
    let cleanup = host.shutdown(SHUTDOWN_OBSERVATION_BUDGET).await;
    cleanup?;
    signal.map_err(|_| HostError::Signal)
}

async fn terminate_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    terminate.recv().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::await_shutdown_worker;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;

    #[derive(Debug)]
    struct FenceDropProbe {
        registry: std::path::PathBuf,
        held: Arc<AtomicBool>,
        report: forge_backend::BridgeDrainReport,
    }

    impl Drop for FenceDropProbe {
        fn drop(&mut self) {
            self.held.store(
                matches!(
                    forge_backend::ServeFence::acquire(&self.registry),
                    Err(forge_backend::ServeFenceError::Busy { .. })
                ),
                Ordering::Release,
            );
        }
    }

    impl forge_backend::CommandExecutor for FenceDropProbe {
        fn submit(
            &self,
            _: forge_backend::Command,
        ) -> Result<
            tokio::sync::oneshot::Receiver<forge_backend::BridgeOutcome>,
            forge_backend::ForgeError,
        > {
            Err(forge_backend::ForgeError::invalid_input(
                "drop probe admits no commands",
            ))
        }
        fn inflight(&self) -> usize {
            0
        }
        fn drain_and_join(&self, _: Duration) -> forge_backend::BridgeDrainReport {
            self.report
        }
    }

    async fn check_host_fence_drop(failed_bridge: bool) -> Result<(), Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("forge-host-fence-drop-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let registry = root.join("registry.sqlite3");
        let (control, worker) = forge_control::ForgeControlWorker::start(
            forge_control::ForgeControl::new(forge_persistence::GlobalRegistry::open(&registry)?),
        )?;
        let held = Arc::new(AtomicBool::new(false));
        let executor = FenceDropProbe {
            registry: registry.clone(),
            held: Arc::clone(&held),
            report: forge_backend::BridgeDrainReport {
                worker_panics: usize::from(failed_bridge),
                ..forge_backend::BridgeDrainReport::default()
            },
        };
        let config = forge_backend::BackendConfig::new(
            std::net::Ipv4Addr::LOCALHOST.into(),
            0,
            "host-fence-drop-test",
            forge_domain::ForgeBackendId::from_uuid(uuid::Uuid::now_v7()),
            forge_domain::OrchestrationIssuerId::from_uuid(uuid::Uuid::now_v7()),
        )?;
        let state = forge_backend::AppState::new(
            config,
            Arc::new(executor),
            forge_backend::http::LiveRuntimeHandles {
                probe: Arc::new(control),
                runtime_instance: uuid::Uuid::now_v7(),
            },
        );
        let host = super::RunningHost {
            state,
            control_worker: worker,
            serve_fence: forge_backend::ServeFence::acquire(&registry)?,
        };
        let result = host.shutdown(Duration::from_secs(1)).await;
        assert_eq!(result.is_err(), failed_bridge);
        assert!(
            held.load(Ordering::Acquire),
            "state must drop while Registry remains exclusively fenced"
        );
        drop(forge_backend::ServeFence::acquire(&registry)?);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn config_refuses_removed_keys() -> Result<(), Box<dyn std::error::Error>> {
        let config = serde_json::json!({
            "listen": "127.0.0.1:0",
            "registry_path": "/registry.sqlite3",
            "backend_id": uuid::Uuid::from_u128(1),
            "issuer_id": uuid::Uuid::from_u128(2),
            "destination_id": uuid::Uuid::from_u128(3),
            "api_bearer_file": "/bearer",
        });
        serde_json::from_value::<super::HostConfig>(config.clone())?;
        for key in [
            "node_worktrees_root",
            "dag_run_worktrees_root",
            "product_cache_root",
            "rust_ci",
            "session_authority",
            "session_bearer_file",
        ] {
            let mut old = config.clone();
            old[key] = serde_json::Value::Null;
            let error = serde_json::from_value::<super::HostConfig>(old)
                .err()
                .ok_or(key)?;
            assert!(
                error
                    .to_string()
                    .contains(&format!("unknown field `{key}`")),
                "{key}: {error}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn host_shutdown_retains_fence_through_state_drop_on_success_and_error()
    -> Result<(), Box<dyn std::error::Error>> {
        check_host_fence_drop(false).await?;
        check_host_fence_drop(true).await
    }

    #[tokio::test]
    async fn shutdown_observation_timeout_retains_worker_until_completion()
    -> Result<(), Box<dyn std::error::Error>> {
        let (release, blocked) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::spawn(blocked);
        let mut shutdown = Box::pin(await_shutdown_worker(
            worker,
            "controlled worker",
            Duration::ZERO,
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(1), &mut shutdown)
                .await
                .is_err()
        );
        release
            .send(())
            .map_err(|()| "shutdown dropped the owned worker")?;
        shutdown.await??;
        Ok(())
    }
}
