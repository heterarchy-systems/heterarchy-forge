//! Shared test helpers for `forge-backend` integration test targets.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_backend::http::LiveRuntimeHandles;
use forge_control::{
    ForgeControl, ForgeControlWorker, ForgeExecutionCoordinator, ResolvedWorkspaceScope,
};
use forge_domain::TimestampMillis;
use forge_persistence::GlobalRegistry;
use serde_json::{Value, json};
use uuid::Uuid;

pub(crate) fn timestamp_now() -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    Ok(TimestampMillis::new(i64::try_from(millis)?)?)
}

pub(crate) fn add_millis(
    value: TimestampMillis,
    delta: i64,
) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    let next = value.get().checked_add(delta).ok_or("timestamp overflow")?;
    Ok(TimestampMillis::new(next)?)
}

pub(crate) fn scope_json(scope: &ResolvedWorkspaceScope) -> Value {
    json!({
        "workspace_id": scope.workspace_id().into_uuid(),
        "workspace_revision": scope.workspace_revision().get(),
        "locator": {
            "location_id": scope.locator().location_id().into_uuid(),
            "expected_revision": scope.locator().expected_revision().get(),
            "relative_root": scope.locator().relative_root().to_string_lossy(),
        }
    })
}

/// Owned real control + execution workers providing [`LiveRuntimeHandles`]
/// for fake-executor HTTP tests without `OnceLock` or unconfigured collaborators.
pub(crate) struct LiveTestHandles {
    root: PathBuf,
    execution: Option<ForgeExecutionCoordinator>,
    worker: Option<ForgeControlWorker>,
    handles: LiveRuntimeHandles,
}

impl LiveTestHandles {
    pub(crate) fn start(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("forge-live-handles-{label}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let registry = GlobalRegistry::open(root.join("registry.sqlite3"))?;
        let (client, worker) = ForgeControlWorker::start(ForgeControl::for_test(registry))?;
        let execution = ForgeExecutionCoordinator::start(client.clone(), 2)?;
        let handles = LiveRuntimeHandles {
            probe: Arc::new(client),
            execution_fast_lane: Arc::new(execution.client()),
            runtime_instance: Uuid::now_v7(),
        };
        Ok(Self {
            root,
            execution: Some(execution),
            worker: Some(worker),
            handles,
        })
    }

    pub(crate) fn handles(&self) -> LiveRuntimeHandles {
        self.handles.clone()
    }
}

impl Drop for LiveTestHandles {
    fn drop(&mut self) {
        if let Some(mut execution) = self.execution.take() {
            let _ = execution.shutdown();
        }
        if let Some(mut worker) = self.worker.take() {
            let _ = worker.shutdown();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
