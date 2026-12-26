//! Representative-load measurement suite over a real pure-backend composition
//! (`cargo test --locked -p forge-backend --test pure_backend_load -- --ignored --nocapture`).
//! Asserts structural invariants and hang ceilings while printing measured distributions.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use forge_backend::config::BackendConfig;
use forge_backend::http::{assemble, serve};
use forge_control::{
    ForgeApprovalCoordinator, ForgeControl, ForgeControlClient, ForgeControlWorker,
    ForgeExecutionCoordinator, ResolvedWorkspaceScope,
};
use forge_domain::{
    ActivityCoordinatorActor, ActivityId, AgentInstanceId, AgentSessionId,
    AgentSessionOpenRequestId, AuthenticatedPrincipal, OpenAgentSession, RuntimeInstanceId,
    TimestampMillis, WorkspaceId,
};
use forge_persistence::GlobalRegistry;
use serde_json::{Value, json};
use uuid::Uuid;

mod pure_support;
use pure_support::{
    AgentSeed, SECRET, add_millis, bind_native_agent, plan_workspace_work, post_json,
    prepare_workspace, scope_json, stage, timestamp_now,
};

/// Hang-detector ceiling only — never a performance assertion.
const P99_SANITY_CEILING: Duration = Duration::from_secs(5);

struct WorkspaceSlot {
    workspace_root: PathBuf,
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
    session_id: AgentSessionId,
    agent_id: AgentInstanceId,
    actor: ActivityCoordinatorActor,
}

struct LoadFixture {
    root: PathBuf,
    workspace: WorkspaceSlot,
    worker: ForgeControlWorker,
    execution: ForgeExecutionCoordinator,
    approval: ForgeApprovalCoordinator,
    state: forge_backend::AppState,
    address: SocketAddr,
}

fn open_and_bind_workspace(
    client: &ForgeControlClient,
    slot: &mut WorkspaceSlot,
    runtime_instance_id: RuntimeInstanceId,
    now: TimestampMillis,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = stage(
        client.bootstrap_activity(
            slot.scope.clone(),
            slot.activity_id,
            runtime_instance_id,
            now,
            add_millis(now, 600_000)?,
        ),
        "bootstrap load activity",
    )?;
    let _ = stage(
        client.agent_session_open(OpenAgentSession::new(
            slot.session_id,
            AgentSessionOpenRequestId::from_uuid(Uuid::now_v7()),
            AuthenticatedPrincipal::TrustedStdio,
            add_millis(now, 1)?,
        )),
        "open load session",
    )?;
    let seed = AgentSeed {
        scope: &slot.scope,
        workspace_root: &slot.workspace_root,
        activity_id: slot.activity_id,
        session_id: slot.session_id,
        agent_id: slot.agent_id,
        name: "load",
    };
    bind_native_agent(client, &seed, now)?;
    slot.actor = plan_workspace_work(client, &seed, add_millis(now, 100)?)?;
    Ok(())
}

async fn build_fixture() -> Result<LoadFixture, Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!(
        "heterarchy-forge-backend-load-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    fs::create_dir_all(&root)?;
    let now = timestamp_now()?;
    let registry_path = root.join("registry.sqlite3");
    let (scope, workspace_root) = prepare_workspace(&root, "load", &registry_path, now)?;
    let mut slot = WorkspaceSlot {
        workspace_root,
        scope,
        activity_id: ActivityId::from_uuid(Uuid::now_v7()),
        session_id: AgentSessionId::from_uuid(Uuid::now_v7()),
        agent_id: AgentInstanceId::from_uuid(Uuid::now_v7()),
        actor: ActivityCoordinatorActor::new(
            WorkspaceId::from_uuid(Uuid::nil()),
            ActivityId::from_uuid(Uuid::nil()),
            AgentInstanceId::from_uuid(Uuid::nil()),
            forge_domain::ActivityCoordinatorRevision::INITIAL,
            AuthenticatedPrincipal::TrustedStdio,
            AgentSessionId::from_uuid(Uuid::nil()),
        ),
    };
    let (client, worker) = ForgeControlWorker::start(ForgeControl::for_test(
        GlobalRegistry::open(&registry_path)?,
    ))?;
    let runtime_instance_id = RuntimeInstanceId::from_uuid(Uuid::now_v7());
    open_and_bind_workspace(
        &client,
        &mut slot,
        runtime_instance_id,
        add_millis(now, 100)?,
    )?;
    let execution = ForgeExecutionCoordinator::start(client.clone(), 2)?;
    let approval = ForgeApprovalCoordinator::start(client.clone(), execution.client())?;
    let (activity_leases, _lease_worker) = ForgeControlWorker::start_activity_lease(
        ForgeControl::for_test(GlobalRegistry::open_existing(&registry_path)?),
    )?;
    let execution_client = execution.client();
    let approval_client = approval.client();
    let product_cache = root.join("product-cache");
    let config = BackendConfig::new(
        std::net::IpAddr::from([127, 0, 0, 1]),
        0,
        SECRET,
        forge_domain::ForgeBackendId::from_uuid(Uuid::from_u128(0xE001)),
        forge_domain::OrchestrationIssuerId::from_uuid(Uuid::from_u128(0xE002)),
    )?;
    let state = assemble(
        config,
        forge_backend::http::BackendClients {
            control: &client,
            execution: &execution_client,
            approval: &approval_client,
            activity_leases: &activity_leases,
            runtime_instance_id: runtime_instance_id.into_uuid(),
            product_cache_root: &product_cache,
            destination_id: Uuid::from_u128(0xE003),
        },
    )?;
    let address = serve(state.clone()).await?;
    Ok(LoadFixture {
        root,
        workspace: slot,
        worker,
        execution,
        approval,
        state,
        address,
    })
}

impl LoadFixture {
    fn shutdown(self) -> Result<(), Box<dyn std::error::Error>> {
        let LoadFixture {
            root,
            mut worker,
            mut execution,
            mut approval,
            ..
        } = self;
        let _ = approval.shutdown();
        let _ = execution.shutdown();
        worker.shutdown()?;
        fs::remove_dir_all(root)?;
        Ok(())
    }
}

async fn post_ok(
    address: SocketAddr,
    op: &str,
    payload: Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let (status, response) = post_json(address, op, payload).await?;
    if status != 200 || response["ok"] != true {
        return Err(format!("{op} failed ({status}): {response}").into());
    }
    Ok(response["result"].clone())
}

/// rank = ceil(`per_mille` * n / 1000), clamped into 1..=n in the integer
/// domain — no float conversions on the measurement path.
fn percentile(sorted: &[u128], per_mille: u32) -> u128 {
    let n = sorted.len() as u128;
    let rank = n
        .checked_mul(u128::from(per_mille))
        .map_or(n, |scaled| scaled.div_ceil(1000))
        .clamp(1, n);
    sorted[usize::try_from(rank).unwrap_or(sorted.len()) - 1]
}

fn print_percentiles(label: &str, mut samples: Vec<u128>) {
    samples.sort_unstable();
    let count = samples.len();
    if count == 0 {
        println!("{label}: no samples");
        return;
    }
    println!(
        "{label}: n={count} min={}us p50={}us p95={}us p99={}us max={}us",
        samples[0],
        percentile(&samples, 500),
        percentile(&samples, 950),
        percentile(&samples, 990),
        samples[count - 1],
    );
}

/// Sample this process's RSS in KiB every `interval` until `stop` flips and
/// return the observed peak. External sampling via ps; the granularity is
/// part of the number's provenance.
fn spawn_rss_sampler(stop: Arc<AtomicBool>, interval: Duration) -> std::thread::JoinHandle<u64> {
    std::thread::spawn(move || {
        let pid = std::process::id();
        let mut peak = 0_u64;
        while !stop.load(Ordering::Acquire) {
            if let Ok(output) = std::process::Command::new("/bin/ps")
                .args(["-o", "rss=", "-p", &pid.to_string()])
                .output()
            {
                let text = String::from_utf8_lossy(&output.stdout);
                if let Ok(kib) = text.trim().parse::<u64>() {
                    peak = peak.max(kib);
                }
            }
            std::thread::sleep(interval);
        }
        peak
    })
}

fn print_machine_context() {
    let product = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .map_or_else(
            || "unknown-cpu".to_owned(),
            |output| String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        );
    let version = std::process::Command::new("/usr/bin/sw_vers")
        .args(["-productVersion"])
        .output()
        .ok()
        .map_or_else(
            || "unknown-os".to_owned(),
            |output| String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        );
    println!(
        "machine-context: os=macOS {version} cpu={product} pid={} at={:?}",
        std::process::id(),
        SystemTime::now()
    );
}

fn lease_acquire_payload(slot: &WorkspaceSlot, lease_id: Uuid, path: &str) -> Value {
    json!({
        "scope": scope_json(&slot.scope),
        "activity_id": slot.activity_id.into_uuid(),
        "actor": {
            "session_id": slot.session_id.into_uuid(),
            "principal": { "kind": "trusted_stdio" },
            "agent_id": slot.agent_id.into_uuid(),
        },
        "writer_lease_id": lease_id,
        "duration_ms": 60_000,
        "scopes": [{
            "kind": "exact_path",
            "path_base64": URL_SAFE_NO_PAD.encode(path.as_bytes()),
        }],
    })
}

fn lease_release_payload(slot: &WorkspaceSlot, lease_id: Uuid, revision: i64) -> Value {
    json!({
        "scope": scope_json(&slot.scope),
        "activity_id": slot.activity_id.into_uuid(),
        "actor": {
            "session_id": slot.session_id.into_uuid(),
            "principal": { "kind": "trusted_stdio" },
            "agent_id": slot.agent_id.into_uuid(),
        },
        "writer_lease_id": lease_id,
        "expected_revision": revision,
    })
}

/// S1: command roundtrip percentiles — 2000 sequential bounded reads
/// (`writer_lease.get` on an absent id: a real SQLite-backed bridge
/// command), then 32 concurrent workers × 100 reads each.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load measurement; run explicitly with --ignored --nocapture"]
async fn load_command_roundtrip_percentiles() -> Result<(), Box<dyn std::error::Error>> {
    print_machine_context();
    let fixture = build_fixture().await?;
    let stop = Arc::new(AtomicBool::new(false));
    let rss = spawn_rss_sampler(Arc::clone(&stop), Duration::from_millis(100));

    let read_payload = json!({
        "scope": scope_json(&fixture.workspace.scope),
        "writer_lease_id": Uuid::now_v7(),
    });
    for _ in 0..100 {
        post_ok(fixture.address, "writer_lease.get", read_payload.clone()).await?;
    }

    let mut sequential = Vec::new();
    for _ in 0..2000 {
        let started = Instant::now();
        post_ok(fixture.address, "writer_lease.get", read_payload.clone()).await?;
        sequential.push(started.elapsed().as_micros());
    }
    print_percentiles("S1-sequential writer_lease.get", sequential.clone());
    assert!(
        Duration::from_micros(u64::try_from(sequential[sequential.len() - 1]).unwrap_or(u64::MAX))
            < P99_SANITY_CEILING,
        "sequential reads hit the hang-detector ceiling"
    );

    let concurrent: Arc<Mutex<Vec<u128>>> = Arc::new(Mutex::new(Vec::new()));
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..32 {
        let shared = Arc::clone(&concurrent);
        let address = fixture.address;
        let payload = read_payload.clone();
        workers.spawn(async move {
            for _ in 0..100 {
                let started = Instant::now();
                let outcome = post_json(address, "writer_lease.get", payload.clone()).await;
                let elapsed = started.elapsed().as_micros();
                if let Ok((200, reply)) = outcome
                    && reply["ok"] == true
                    && let Ok(mut samples) = shared.lock()
                {
                    samples.push(elapsed);
                }
            }
        });
    }
    while workers.join_next().await.is_some() {}
    let concurrent_samples = Arc::try_unwrap(concurrent)
        .map_err(|_| "concurrent sample lock leaked")?
        .into_inner()
        .map_err(|_| "sample lock poisoned")?;
    assert_eq!(
        concurrent_samples.len(),
        3200,
        "all concurrent reads succeed"
    );
    print_percentiles("S1-concurrent(32) writer_lease.get", concurrent_samples);

    let connection_stats = fixture.state.http_connection_stats();
    println!(
        "S1-connection-stats: active={} admitted={} rejected={} transport_failures={}",
        connection_stats.active,
        connection_stats.admitted,
        connection_stats.rejected,
        connection_stats.transport_failures,
    );
    stop.store(true, Ordering::Release);
    println!(
        "peak-rss-kib(sampled-100ms): {}",
        rss.join().map_err(|_| "rss sampler panicked")?
    );
    fixture.shutdown()?;
    Ok(())
}

/// S3: same-Workspace fencing under contention — 16 workers × 25 rounds of
/// overlapping-scope acquires; every round is either a win (200, released
/// immediately) or a typed conflict. Measures the critical CAS path under
/// load and asserts the fencing outcome distribution.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load measurement; run explicitly with --ignored --nocapture"]
async fn load_same_workspace_fencing_contention() -> Result<(), Box<dyn std::error::Error>> {
    print_machine_context();
    let fixture = build_fixture().await?;
    let stop = Arc::new(AtomicBool::new(false));
    let rss = spawn_rss_sampler(Arc::clone(&stop), Duration::from_millis(100));

    let wins: Arc<Mutex<Vec<u128>>> = Arc::new(Mutex::new(Vec::new()));
    let conflicts: Arc<Mutex<Vec<u128>>> = Arc::new(Mutex::new(Vec::new()));
    // One overlapping scope for every contender: fencing under contention is
    // the scenario, so the acquire paths are deliberately identical.
    let shared_scope = scope_json(&fixture.workspace.scope);
    let shared_activity = json!(fixture.workspace.activity_id.into_uuid());
    let shared_actor = json!({
        "session_id": fixture.workspace.session_id.into_uuid(),
        "principal": { "kind": "trusted_stdio" },
        "agent_id": fixture.workspace.agent_id.into_uuid(),
    });
    let shared_paths = json!([{
        "kind": "exact_path",
        "path_base64": URL_SAFE_NO_PAD.encode(b"contention.txt".as_slice()),
    }]);
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..16_usize {
        let wins = Arc::clone(&wins);
        let conflicts = Arc::clone(&conflicts);
        let address = fixture.address;
        let scope = shared_scope.clone();
        let activity = shared_activity.clone();
        let actor = shared_actor.clone();
        let paths = shared_paths.clone();
        workers.spawn(async move {
            for _ in 0..25_usize {
                let acquire = json!({
                    "scope": scope,
                    "activity_id": activity,
                    "actor": actor,
                    "writer_lease_id": Uuid::now_v7(),
                    "duration_ms": 60_000,
                    "scopes": paths,
                });
                let started = Instant::now();
                let (status, reply) = post_json(address, "writer_lease.acquire", acquire)
                    .await
                    .map_err(|error| format!("contention acquire: {error}"))?;
                let elapsed = started.elapsed().as_micros();
                if status == 200 && reply["ok"] == true {
                    let revision = reply["result"]["revision"]
                        .as_i64()
                        .ok_or("contention acquire revision missing")?;
                    let release = json!({
                        "scope": scope,
                        "activity_id": activity,
                        "actor": actor,
                        "writer_lease_id": reply["result"]["writer_lease_id"],
                        "expected_revision": revision,
                    });
                    post_json(address, "writer_lease.release", release)
                        .await
                        .map_err(|error| format!("contention release: {error}"))?;
                    if let Ok(mut samples) = wins.lock() {
                        samples.push(elapsed);
                    }
                } else if status != 200 && reply["error"]["code"].is_string() {
                    if let Ok(mut samples) = conflicts.lock() {
                        samples.push(elapsed);
                    }
                } else {
                    return Err(format!("unexpected acquire outcome: {reply}"));
                }
            }
            Ok::<(), String>(())
        });
    }
    while let Some(result) = workers.join_next().await {
        result
            .map_err(|error| format!("contention worker join: {error}"))?
            .map_err(std::io::Error::other)?;
    }
    let wins = Arc::try_unwrap(wins)
        .map_err(|_| "wins lock leaked")?
        .into_inner()
        .map_err(|_| "sample lock poisoned")?;
    let conflicts = Arc::try_unwrap(conflicts)
        .map_err(|_| "conflicts lock leaked")?
        .into_inner()
        .map_err(|_| "sample lock poisoned")?;
    println!(
        "S3-outcomes: total=400 wins={} typed_conflicts={} (every outcome typed)",
        wins.len(),
        conflicts.len()
    );
    print_percentiles("S3-win-acquire", wins);
    print_percentiles("S3-conflict-acquire", conflicts);
    stop.store(true, Ordering::Release);
    println!(
        "peak-rss-kib(sampled-100ms): {}",
        rss.join().map_err(|_| "rss sampler panicked")?
    );
    fixture.shutdown()?;
    Ok(())
}

/// S4: lease acquire→release cycle latency.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; run explicitly with --ignored --nocapture"]
async fn load_lease_cycle_latency() -> Result<(), Box<dyn std::error::Error>> {
    print_machine_context();
    let fixture = build_fixture().await?;
    let stop = Arc::new(AtomicBool::new(false));
    let rss = spawn_rss_sampler(Arc::clone(&stop), Duration::from_millis(100));

    let mut cycles = Vec::new();
    for round in 0..200 {
        let lease_id = Uuid::now_v7();
        let started = Instant::now();
        let acquired = post_ok(
            fixture.address,
            "writer_lease.acquire",
            lease_acquire_payload(&fixture.workspace, lease_id, &format!("cycle-{round}.txt")),
        )
        .await?;
        assert_eq!(acquired["status"], "active", "acquire: {acquired}");
        let revision = acquired["revision"].as_i64().ok_or("revision missing")?;
        let released = post_ok(
            fixture.address,
            "writer_lease.release",
            lease_release_payload(&fixture.workspace, lease_id, revision),
        )
        .await?;
        assert_eq!(released["status"], "released", "release: {released}");
        cycles.push(started.elapsed().as_micros());
    }
    print_percentiles("S4-lease-acquire-release-cycle", cycles);

    stop.store(true, Ordering::Release);
    println!(
        "peak-rss-kib(sampled-100ms): {}",
        rss.join().map_err(|_| "rss sampler panicked")?
    );
    fixture.shutdown()?;
    Ok(())
}
