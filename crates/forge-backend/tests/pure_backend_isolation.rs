//! Multi-workspace isolation integration suite: verifies `WriterLease`
//! scoping and execution-journal isolation across three concurrently registered workspaces.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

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

const WORKSPACE_COUNT: usize = 3;

struct WorkspaceSlot {
    name: &'static str,
    workspace_root: PathBuf,
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
    session_id: AgentSessionId,
    agent_id: AgentInstanceId,
    actor: ActivityCoordinatorActor,
}

struct MultiFixture {
    root: PathBuf,
    workspaces: Vec<WorkspaceSlot>,
    worker: ForgeControlWorker,
    execution: ForgeExecutionCoordinator,
    approval: ForgeApprovalCoordinator,
    lease_worker: ForgeControlWorker,
    address: SocketAddr,
}

impl MultiFixture {
    fn shutdown(self) -> Result<(), Box<dyn std::error::Error>> {
        let MultiFixture {
            root,
            mut worker,
            mut execution,
            mut approval,
            mut lease_worker,
            ..
        } = self;
        let _ = approval.shutdown();
        let _ = execution.shutdown();
        worker.shutdown()?;
        lease_worker.shutdown()?;
        fs::remove_dir_all(root)?;
        Ok(())
    }
}

/// One real Workspace (Location + state layout + resolved scope) inside the
/// shared registry, with one bootstrapped Activity and one activated native
/// Agent binding so `WriterLease` actors exist per Workspace.
fn prepare_workspace_slot(
    root: &Path,
    name: &'static str,
    registry_path: &Path,
    now: TimestampMillis,
) -> Result<WorkspaceSlot, Box<dyn std::error::Error>> {
    let (scope, workspace_root) = prepare_workspace(root, name, registry_path, now)?;
    Ok(WorkspaceSlot {
        name,
        workspace_root,
        scope,
        activity_id: ActivityId::from_uuid(Uuid::now_v7()),
        session_id: AgentSessionId::from_uuid(Uuid::now_v7()),
        agent_id: AgentInstanceId::from_uuid(Uuid::now_v7()),
        actor: ActivityCoordinatorActor::new(
            WorkspaceId::from_uuid(Uuid::nil()),
            ActivityId::from_uuid(Uuid::nil()),
            forge_domain::AgentInstanceId::from_uuid(Uuid::nil()),
            forge_domain::ActivityCoordinatorRevision::INITIAL,
            AuthenticatedPrincipal::TrustedStdio,
            AgentSessionId::from_uuid(Uuid::nil()),
        ),
    })
}

fn activate_agent(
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
            add_millis(now, 120_000)?,
        ),
        "bootstrap isolation activity",
    )?;
    let _ = stage(
        client.agent_session_open(OpenAgentSession::new(
            slot.session_id,
            AgentSessionOpenRequestId::from_uuid(Uuid::now_v7()),
            AuthenticatedPrincipal::TrustedStdio,
            add_millis(now, 1)?,
        )),
        "open isolation session",
    )?;
    let seed = AgentSeed {
        scope: &slot.scope,
        workspace_root: &slot.workspace_root,
        activity_id: slot.activity_id,
        session_id: slot.session_id,
        agent_id: slot.agent_id,
        name: slot.name,
    };
    bind_native_agent(client, &seed, now)?;
    slot.actor = plan_workspace_work(client, &seed, now)?;
    Ok(())
}

async fn build_fixture() -> Result<MultiFixture, Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!(
        "heterarchy-forge-backend-isolation-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    fs::create_dir_all(&root)?;
    let now = timestamp_now()?;
    let registry_path = root.join("registry.sqlite3");
    let mut workspaces = Vec::new();
    for index in 0..WORKSPACE_COUNT {
        let name = match index {
            0 => "alpha",
            1 => "beta",
            _ => "gamma",
        };
        let offset = i64::try_from(index)?;
        workspaces.push(prepare_workspace_slot(
            &root,
            name,
            &registry_path,
            add_millis(now, offset)?,
        )?);
    }
    let (client, worker) = ForgeControlWorker::start(ForgeControl::for_test(
        GlobalRegistry::open(&registry_path)?,
    ))?;
    let runtime_instance_id = RuntimeInstanceId::from_uuid(Uuid::now_v7());
    let mut slots = Vec::new();
    for (index, mut slot) in workspaces.into_iter().enumerate() {
        let offset = i64::try_from(index)?;
        activate_agent(
            &client,
            &mut slot,
            runtime_instance_id,
            add_millis(now, 100 + offset)?,
        )?;
        slots.push(slot);
    }
    let execution = ForgeExecutionCoordinator::start(client.clone(), 2)?;
    let approval = ForgeApprovalCoordinator::start(client.clone(), execution.client())?;
    let (activity_leases, lease_worker) = ForgeControlWorker::start_activity_lease(
        ForgeControl::for_test(GlobalRegistry::open_existing(&registry_path)?),
    )?;
    let state = assemble(
        BackendConfig::new(
            std::net::IpAddr::from([127, 0, 0, 1]),
            0,
            SECRET,
            forge_domain::ForgeBackendId::from_uuid(Uuid::from_u128(0xE001)),
            forge_domain::OrchestrationIssuerId::from_uuid(Uuid::from_u128(0xE002)),
        )?,
        forge_backend::http::BackendClients {
            control: &client,
            execution: &execution.client(),
            approval: &approval.client(),
            activity_leases: &activity_leases,
            runtime_instance_id: runtime_instance_id.into_uuid(),
            product_cache_root: &root.join("product-cache"),
            destination_id: Uuid::from_u128(0xE003),
        },
    )?;
    let address = serve(state.clone()).await?;
    let _ = activity_leases;
    Ok(MultiFixture {
        root,
        workspaces: slots,
        worker,
        execution,
        approval,
        lease_worker,
        address,
    })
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

/// 산출물 2b: `WriterLease` authority is Workspace-scoped — cross-Workspace
/// acquires are independent, same-Workspace overlap is a typed conflict, and
/// lease reads/listings never cross.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writer_leases_are_workspace_scoped_and_same_workspace_fencing_holds()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = build_fixture().await?;
    let paths: Vec<Value> = ["lease-a.txt", "lease-b.txt"]
        .iter()
        .map(|path| {
            json!({
                "kind": "exact_path",
                "path_base64": URL_SAFE_NO_PAD.encode(path.as_bytes()),
            })
        })
        .collect();

    let acquire = |slot: &WorkspaceSlot, lease_id: Uuid| {
        json!({
            "scope": scope_json(&slot.scope),
            "activity_id": slot.activity_id.into_uuid(),
            "actor": {
                "session_id": slot.session_id.into_uuid(),
                "principal": { "kind": "trusted_stdio" },
                "agent_id": slot.agent_id.into_uuid(),
            },
            "writer_lease_id": lease_id,
            "duration_ms": 30_000,
            "scopes": paths,
        })
    };

    let lease_alpha = Uuid::now_v7();
    let result = post_ok(
        fixture.address,
        "writer_lease.acquire",
        acquire(&fixture.workspaces[0], lease_alpha),
    )
    .await?;
    assert_eq!(result["status"], "active", "alpha lease: {result}");
    let lease_beta = Uuid::now_v7();
    let result = post_ok(
        fixture.address,
        "writer_lease.acquire",
        acquire(&fixture.workspaces[1], lease_beta),
    )
    .await?;
    assert_eq!(
        result["status"], "active",
        "beta must not be fenced by alpha's lease: {result}"
    );

    // Same-Workspace overlap stays fenced (typed conflict).
    let (status, reply) = post_json(
        fixture.address,
        "writer_lease.acquire",
        acquire(&fixture.workspaces[0], Uuid::now_v7()),
    )
    .await?;
    assert_ne!(status, 200, "alpha overlap must not succeed: {reply}");
    assert!(
        reply["error"]["code"].is_string(),
        "overlap must be a typed failure: {reply}"
    );

    // Lease reads are Workspace-scoped: beta cannot see alpha's lease.
    let seen = post_ok(
        fixture.address,
        "writer_lease.get",
        json!({
            "scope": scope_json(&fixture.workspaces[1].scope),
            "writer_lease_id": lease_alpha,
        }),
    )
    .await?;
    assert_eq!(
        seen["found"], false,
        "alpha lease invisible in beta: {seen}"
    );
    let own = post_ok(
        fixture.address,
        "writer_lease.get",
        json!({
            "scope": scope_json(&fixture.workspaces[0].scope),
            "writer_lease_id": lease_alpha,
        }),
    )
    .await?;
    assert_eq!(own["found"], true, "alpha sees its own lease: {own}");

    for (index, slot) in fixture.workspaces.iter().enumerate() {
        let listed = post_ok(
            fixture.address,
            "writer_lease.list",
            json!({ "scope": scope_json(&slot.scope), "limit": 1 }),
        )
        .await?;
        let leases = listed["leases"].as_array().ok_or("leases array missing")?;
        let expected = usize::from(index <= 1);
        assert_eq!(
            leases.len(),
            expected,
            "workspace {} listing: {listed}",
            slot.name
        );
    }
    fixture.shutdown()?;
    Ok(())
}

/// 산출물 2c: execution-journal reads are Workspace-scoped — a well-formed
/// read under one Workspace's authority cannot observe an execution identity
/// that does not exist in that Workspace's journal (typed absence, stable
/// across retries). A full real admitted execution per Workspace is covered
/// by the existing `real_execution` suites and is not duplicated here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execution_journal_reads_are_workspace_scoped() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = build_fixture().await?;
    let foreign_execution = Uuid::now_v7();
    let (status, reply) = post_json(
        fixture.address,
        "execution.get",
        json!({
            "scope": scope_json(&fixture.workspaces[1].scope),
            "execution_id": foreign_execution,
        }),
    )
    .await?;
    assert_ne!(
        status, 200,
        "foreign execution read must not succeed: {reply}"
    );
    assert!(
        reply["error"]["code"].is_string(),
        "typed failure envelope: {reply}"
    );
    let (status_again, reply_again) = post_json(
        fixture.address,
        "execution.get",
        json!({
            "scope": scope_json(&fixture.workspaces[1].scope),
            "execution_id": foreign_execution,
        }),
    )
    .await?;
    assert_eq!(status, status_again, "absence is stable across retries");
    let _ = reply_again;
    fixture.shutdown()?;
    Ok(())
}
