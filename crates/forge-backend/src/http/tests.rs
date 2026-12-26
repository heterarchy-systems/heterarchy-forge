use std::sync::Arc;

use super::ShutdownPhase;

#[derive(Debug)]
struct DrainProbe {
    calls: std::sync::atomic::AtomicUsize,
    entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

impl crate::bridge::CommandExecutor for DrainProbe {
    fn submit(
        &self,
        _command: crate::ops::Command,
    ) -> Result<tokio::sync::oneshot::Receiver<crate::bridge::BridgeOutcome>, crate::ForgeError>
    {
        Err(crate::ForgeError::internal())
    }

    fn inflight(&self) -> usize {
        0
    }

    fn drain_and_join(&self, _budget: std::time::Duration) -> crate::bridge::BridgeDrainReport {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(entered) = self.entered.lock().ok().and_then(|mut slot| slot.take()) {
            let _ = entered.send(());
        }
        if let Some(release) = self.release.lock().ok().and_then(|mut slot| slot.take()) {
            let _ = release.blocking_recv();
        }
        crate::bridge::BridgeDrainReport::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_cancellation_and_timeout_retain_capacity_and_shutdown_ownership()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;

    for cancel_observer in [true, false] {
        let root = std::env::temp_dir().join(format!("forge-readiness-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let registry = forge_persistence::GlobalRegistry::open(root.join("registry.sqlite3"))?;
        let (client, mut worker) =
            forge_control::ForgeControlWorker::start(forge_control::ForgeControl::new(registry))?;
        // Another writer's transaction keeps the worker inside one registration
        // for as long as the Registry busy timeout, well past the probe budget.
        let writer = rusqlite::Connection::open(root.join("registry.sqlite3"))?;
        writer.execute_batch("BEGIN IMMEDIATE")?;
        let blocked_client = client.clone();
        let request = forge_control::RegisterLocationRequest {
            id: forge_domain::LocationId::from_uuid(uuid::Uuid::now_v7()),
            name: "blocked".to_owned(),
            selected_path: root.clone(),
            observed_at: forge_domain::TimestampMillis::new(1)?,
        };
        let blocked =
            tokio::task::spawn_blocking(move || blocked_client.register_location(request));
        loop {
            let reader = client.clone();
            let read = tokio::task::spawn_blocking(move || reader.location_list());
            if tokio::time::timeout(Duration::from_millis(100), read)
                .await
                .is_err()
            {
                break;
            }
        }
        let config = crate::BackendConfig::new(
            std::net::IpAddr::from([127, 0, 0, 1]),
            0,
            "readiness-test-credential",
            forge_domain::ForgeBackendId::from_uuid(uuid::Uuid::now_v7()),
            forge_domain::OrchestrationIssuerId::from_uuid(uuid::Uuid::now_v7()),
        )?;
        let state = super::AppState::new(
            config,
            Arc::new(DrainProbe {
                calls: std::sync::atomic::AtomicUsize::new(0),
                entered: std::sync::Mutex::new(None),
                release: std::sync::Mutex::new(None),
            }),
            super::LiveRuntimeHandles {
                probe: Arc::new(client),
                runtime_instance: uuid::Uuid::now_v7(),
            },
        );
        let observing_state = state.clone();
        let observer =
            tokio::spawn(async move { super::readyz(axum::extract::State(observing_state)).await });
        tokio::time::timeout(Duration::from_secs(2), async {
            while state.ready_probe.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        if cancel_observer {
            observer.abort();
            assert!(observer.await.is_err_and(|error| error.is_cancelled()));
        } else {
            let response = tokio::time::timeout(Duration::from_secs(3), observer).await??;
            assert_eq!(
                response.status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
        }
        let available_while_blocked = state.ready_probe.available_permits();
        let pending = state.shutdown(Duration::ZERO).await;
        let response = super::readyz(axum::extract::State(state.clone())).await;
        writer.execute_batch("ROLLBACK")?;
        blocked.await??;
        let settled = state.shutdown(Duration::from_secs(2)).await;
        worker.shutdown()?;
        std::fs::remove_dir_all(root)?;

        assert_eq!(
            available_while_blocked, 0,
            "an unfinished probe retains its slot"
        );
        assert_eq!(
            pending.pending_tasks, 1,
            "shutdown must account for the probe"
        );
        assert!(!pending.is_complete());
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(settled.is_successful());
        assert_eq!(state.ready_probe.available_permits(), 1);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_shutdown_observer_retains_one_cleanup_owner()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let probe = Arc::new(DrainProbe {
        calls: std::sync::atomic::AtomicUsize::new(0),
        entered: std::sync::Mutex::new(Some(entered_tx)),
        release: std::sync::Mutex::new(Some(release_rx)),
    });
    let config = crate::BackendConfig::new(
        std::net::IpAddr::from([127, 0, 0, 1]),
        0,
        "cleanup-test-credential",
        forge_domain::ForgeBackendId::from_uuid(uuid::Uuid::from_u128(1)),
        forge_domain::OrchestrationIssuerId::from_uuid(uuid::Uuid::from_u128(2)),
    )?;
    let root = std::env::temp_dir().join(format!("forge-cleanup-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&root)?;
    let (client, mut worker) =
        forge_control::ForgeControlWorker::start(forge_control::ForgeControl::new(
            forge_persistence::GlobalRegistry::open(root.join("registry.sqlite3"))?,
        ))?;
    let state = super::AppState::new(
        config,
        probe.clone(),
        super::LiveRuntimeHandles {
            probe: Arc::new(client),
            runtime_instance: uuid::Uuid::now_v7(),
        },
    );
    let observing_state = state.clone();
    let observer =
        tokio::spawn(async move { observing_state.shutdown(Duration::from_secs(5)).await });
    tokio::time::timeout(Duration::from_secs(2), entered_rx).await??;
    observer.abort();
    assert!(observer.await.is_err_and(|error| error.is_cancelled()));
    let _ = release_tx.send(());
    let report =
        tokio::time::timeout(Duration::from_secs(2), state.shutdown(Duration::ZERO)).await?;
    assert!(report.is_successful());
    assert_eq!(report.server, super::ServerJoinState::NotStarted);
    assert_eq!(probe.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    worker.shutdown()?;
    std::fs::remove_dir_all(&root)?;
    assert_eq!(state.phase(), ShutdownPhase::Join);
    Ok(())
}
