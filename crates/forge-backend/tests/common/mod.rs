//! Shared test helpers for `forge-backend` integration test targets.

use std::path::PathBuf;
use std::sync::Arc;

use forge_backend::http::LiveRuntimeHandles;
use forge_control::{ForgeControl, ForgeControlWorker};
use forge_persistence::GlobalRegistry;
use uuid::Uuid;

/// An owned real control worker providing [`LiveRuntimeHandles`]
/// for fake-executor HTTP tests; dropping it stops the worker and removes its directory.
pub(crate) struct LiveTestHandles {
    root: PathBuf,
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
        let handles = LiveRuntimeHandles {
            probe: Arc::new(client),
            runtime_instance: Uuid::now_v7(),
        };
        Ok(Self {
            root,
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
        if let Some(mut worker) = self.worker.take() {
            let _ = worker.shutdown();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
