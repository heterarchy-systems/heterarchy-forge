#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use forge_control::{
        AgentBindingActivateRequest, AgentBindingReserveRequest, AgentOperationsDelegationRequest,
        CoordinatorClaimRequest, DagRunCandidateAdmissionGetRequest,
        DagRunCandidateSettlementGetRequest, DagRunConvergeRequest, DagRunConvergenceCandidate,
        DagRunMemberCaptureRequest, DagRunPurgeRequest, DagRunSettleRequest,
        DagRunSettlementGetRequest, DagRunWorkspaceGetRequest, DagRunWorkspaceProvisionRequest,
        EffectFactOutboxReadRequest, ForgeApprovalCoordinator, ForgeControl, ForgeControlWorker,
        ForgeExecutionCoordinator,
    };
    use forge_domain::{
        ActivityId, AgentDeclaredRole, AgentDisplayName, AgentInstanceId, AgentSessionId,
        AgentSessionOpenRequestId, AgentTransportKind, AuthenticatedPrincipal,
        DagRunCandidateAdmissionId, DagRunCandidateSettlementId, DagRunId, DagRunMemberId,
        DagRunWorkspaceMode, EstablishWorkspace, ForgeBackendId, LocationId, LocationRevision,
        OpenAgentSession, OrchestrationIssuerId, RuntimeInstanceId, TimestampMillis, WorkspaceId,
        WorkspaceRoot,
    };
    use forge_persistence::{
        AgentBindingActivationRequest, AgentBindingReservationRequest,
        AgentOperationsFreezeRequest, GlobalRegistry, WorkspaceStore,
    };
    use forge_workspace::{LocationService, WorkspaceStateLayout};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use uuid::Uuid;

    use crate::bridge::{CommandExecutor, ControlBridge};
    use crate::client::{ForgeHttpClient, ForgeHttpClientError, ForgeHttpServiceCode};
    use crate::config::BackendConfig;
    use crate::events::ControlEventQuery;
    use crate::http::{AppState, router};
    use crate::ops::dag_run::{DagRunConvergenceOutcomeWire, SettlementJournalStateWire};
    use crate::ops::effect_facts::wire::EffectFactWire;

    static NEXT_HTTP_DAG_RUN_SEQ: AtomicU64 = AtomicU64::new(1);

    struct HttpDagRunTestEnv {
        root: PathBuf,
        workspace_root: PathBuf,
        registry_path: PathBuf,
        location_id: LocationId,
    }

    impl HttpDagRunTestEnv {
        fn new(label: &str) -> Result<Self, Box<dyn Error>> {
            let seq = NEXT_HTTP_DAG_RUN_SEQ.fetch_add(1, Ordering::Relaxed);
            // Must remain outside /Volumes/256.SSD/RustBuild so Forge path_policy allows worktrees.
            let root = PathBuf::from(format!(
                "/var/tmp/heterarchy-forge-backend-dag-run-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&root)?;
            let location_root = root.join("location");
            let workspace_root = location_root.join("workspace-0");
            fs::create_dir_all(&workspace_root)?;
            let registry_path = root.join("registry.sqlite3");
            let location_id = LocationId::from_uuid(Uuid::now_v7());
            let mut locations = LocationService::new(GlobalRegistry::open(&registry_path)?);
            let location = locations.register_selected_path(
                location_id,
                "Backend DAG Run Test Location",
                &location_root,
                TimestampMillis::new(1)?,
            )?;
            drop(locations);
            let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
            let canonical_ws_root =
                WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?;
            let _store = WorkspaceStore::open(
                &layout,
                EstablishWorkspace::new(
                    WorkspaceId::from_uuid(Uuid::now_v7()),
                    location.id(),
                    canonical_ws_root,
                    layout.root_fingerprint()?,
                    TimestampMillis::new(2)?,
                ),
            )?;
            Ok(Self {
                root,
                workspace_root,
                registry_path,
                location_id,
            })
        }
    }

    impl Drop for HttpDagRunTestEnv {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn now_ts() -> Result<TimestampMillis, Box<dyn Error>> {
        let millis = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        Ok(TimestampMillis::new(i64::try_from(millis)?)?)
    }

    struct LiveHttpDagRunHarness {
        env: HttpDagRunTestEnv,
        http_client: ForgeHttpClient,
        scope: forge_control::ResolvedWorkspaceScope,
        activity_id: ActivityId,
        agent_id: AgentInstanceId,
        session_id: AgentSessionId,
        principal: AuthenticatedPrincipal,
        migration_id: Uuid,
        destination_id: Uuid,
        live_now: TimestampMillis,
        stop_tx: oneshot::Sender<()>,
        server_join: tokio::task::JoinHandle<Result<(), std::io::Error>>,
        bridge: Arc<ControlBridge>,
        approval: ForgeApprovalCoordinator,
        execution: ForgeExecutionCoordinator,
        control_worker: ForgeControlWorker,
    }

    struct CoordinatorIdentity {
        runtime_instance_id: RuntimeInstanceId,
        activity_id: ActivityId,
        agent_id: AgentInstanceId,
        session_id: AgentSessionId,
        principal: AuthenticatedPrincipal,
        live_now: TimestampMillis,
    }

    struct DelegationIds {
        migration_id: Uuid,
        destination_id: Uuid,
    }

    impl LiveHttpDagRunHarness {
        async fn start() -> Result<Self, Box<dyn Error>> {
            let env = HttpDagRunTestEnv::new("e2e")?;
            fs::write(
                env.workspace_root.join("shared.txt"),
                "line1\nline2\nline3\nline4\nline5\n",
            )?;
            let control = ForgeControl::for_test(GlobalRegistry::open(&env.registry_path)?);
            let (control_client, control_worker) = ForgeControlWorker::start(control)?;
            let locator = control_client
                .workspace_discover(env.location_id, LocationRevision::INITIAL)?
                .into_iter()
                .find(|entry| entry.display_name() == "workspace-0")
                .ok_or("workspace-0 missing")?
                .locator()
                .clone();
            let scope = control_client.resolve_workspace(
                env.location_id,
                LocationRevision::INITIAL,
                locator,
            )?;
            let live_now = now_ts()?;
            let coords = CoordinatorIdentity {
                runtime_instance_id: RuntimeInstanceId::from_uuid(Uuid::now_v7()),
                activity_id: ActivityId::from_uuid(Uuid::now_v7()),
                agent_id: AgentInstanceId::from_uuid(Uuid::now_v7()),
                session_id: AgentSessionId::from_uuid(Uuid::now_v7()),
                principal: AuthenticatedPrincipal::TrustedStdio,
                live_now,
            };
            let _activity = control_client.bootstrap_activity(
                scope.clone(),
                coords.activity_id,
                coords.runtime_instance_id,
                live_now,
                TimestampMillis::new(live_now.get() + 600_000)?,
            )?;
            let _session = control_client.agent_session_open(OpenAgentSession::new(
                coords.session_id,
                AgentSessionOpenRequestId::from_uuid(Uuid::now_v7()),
                coords.principal,
                live_now,
            ))?;
            let (migration_id, destination_id) =
                activate_delegated_coordinator(&env, &control_client, &scope, &coords)?;
            Self::spawn_http_server(
                env,
                control_client,
                control_worker,
                scope,
                coords,
                DelegationIds {
                    migration_id,
                    destination_id,
                },
            )
            .await
        }

        async fn spawn_http_server(
            env: HttpDagRunTestEnv,
            control_client: forge_control::ForgeControlClient,
            control_worker: ForgeControlWorker,
            scope: forge_control::ResolvedWorkspaceScope,
            coords: CoordinatorIdentity,
            delegation: DelegationIds,
        ) -> Result<Self, Box<dyn Error>> {
            let execution = ForgeExecutionCoordinator::start(control_client.clone(), 1)?;
            let approval =
                ForgeApprovalCoordinator::start(control_client.clone(), execution.client())?;
            let product_cache_root = env.root.join("product-cache");
            fs::create_dir_all(&product_cache_root)?;
            let backend_id = ForgeBackendId::from_uuid(Uuid::now_v7());
            let issuer_id = OrchestrationIssuerId::from_uuid(Uuid::now_v7());
            let secret = "dag-run-http-integration-secret";
            let config =
                BackendConfig::new("127.0.0.1".parse()?, 0, secret, backend_id, issuer_id)?;
            let bridge = Arc::new(ControlBridge::start(
                &control_client,
                &execution.client(),
                &approval.client(),
                coords.runtime_instance_id,
                &config,
                &product_cache_root,
                delegation.destination_id,
            )?);
            let state = AppState::new(
                config,
                bridge.clone(),
                Arc::new(ControlEventQuery::new(control_client.clone())),
                crate::http::LiveRuntimeHandles {
                    probe: Arc::new(control_client.clone()),
                    execution_fast_lane: Arc::new(execution.client()),
                    runtime_instance: coords.runtime_instance_id.into_uuid(),
                },
            );
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            let authority = listener.local_addr()?;
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let server_join = tokio::spawn(async move {
                let app = router(state);
                axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = stop_rx.await;
                    })
                    .await
            });
            let http_client = ForgeHttpClient::new(
                authority,
                secret,
                backend_id,
                delegation.destination_id,
                Duration::from_secs(5),
            )?;
            Ok(Self {
                env,
                http_client,
                scope,
                activity_id: coords.activity_id,
                agent_id: coords.agent_id,
                session_id: coords.session_id,
                principal: coords.principal,
                migration_id: delegation.migration_id,
                destination_id: delegation.destination_id,
                live_now: coords.live_now,
                stop_tx,
                server_join,
                bridge,
                approval,
                execution,
                control_worker,
            })
        }

        async fn shutdown(mut self) -> Result<(), Box<dyn Error>> {
            let _ = self.stop_tx.send(());
            self.server_join.await??;
            let _ = self.bridge.drain_and_join(Duration::from_secs(2));
            let _ = self.approval.shutdown();
            let _ = self.execution.shutdown();
            self.control_worker.shutdown()?;
            Ok(())
        }
    }

    fn activate_delegated_coordinator(
        env: &HttpDagRunTestEnv,
        control_client: &forge_control::ForgeControlClient,
        scope: &forge_control::ResolvedWorkspaceScope,
        coords: &CoordinatorIdentity,
    ) -> Result<(Uuid, Uuid), Box<dyn Error>> {
        let layout = WorkspaceStateLayout::inspect_existing(&env.workspace_root)?
            .ok_or("workspace layout missing")?;
        let mut store = WorkspaceStore::open_existing(&layout)?;
        let freeze = store.freeze_agent_operations(&AgentOperationsFreezeRequest::new(
            Uuid::now_v7(),
            Uuid::now_v7(),
            coords.live_now,
        )?)?;
        drop(store);
        let migration_id = freeze.migration_id();
        let destination_id = freeze.destination_id();

        let binding_req_id = Uuid::now_v7();
        let reservation = AgentBindingReservationRequest::new(
            binding_req_id,
            coords.activity_id,
            coords.agent_id,
            coords.session_id,
            coords.principal,
            coords.live_now,
        )?;
        let _reserved = control_client.reserve_agent_binding(AgentBindingReserveRequest {
            scope: scope.clone(),
            freeze: freeze.clone(),
            reservation,
            observed_at: coords.live_now,
        })?;
        let delegation =
            control_client.delegate_agent_operations(AgentOperationsDelegationRequest {
                scope: scope.clone(),
                freeze,
                manifest_digest: [0xC1; 32],
                observed_at: coords.live_now,
            })?;
        let activation = AgentBindingActivationRequest::new(
            binding_req_id,
            [0xC2; 32],
            AgentDisplayName::new("DAG Run HTTP Coordinator".to_owned())?,
            AgentDeclaredRole::new("coordinator".to_owned())?,
            AgentTransportKind::Stdio,
        )?;
        let _activated = control_client.activate_agent_binding(AgentBindingActivateRequest {
            scope: scope.clone(),
            delegation,
            activation,
            session_id: coords.session_id,
            principal: coords.principal,
            observed_at: coords.live_now,
        })?;
        let _coordinator = control_client.activity_coordinator_claim(CoordinatorClaimRequest {
            session_id: coords.session_id,
            scope: scope.clone(),
            activity_id: coords.activity_id,
            agent_id: coords.agent_id,
            principal: coords.principal,
            observed_at: coords.live_now,
        })?;
        Ok((migration_id, destination_id))
    }

    async fn converge_share_and_branch(
        h: &LiveHttpDagRunHarness,
        dag_run_id: DagRunId,
        share_id: DagRunMemberId,
        branch_id: DagRunMemberId,
    ) -> Result<(String, [u8; 32]), Box<dyn Error>> {
        let share_ws = h
            .http_client
            .dag_run_workspace_provision(&DagRunWorkspaceProvisionRequest {
                scope: h.scope.clone(),
                session_id: h.session_id,
                principal: h.principal,
                dag_run_id,
                member_id: share_id,
                mode: DagRunWorkspaceMode::Share,
                candidate_commit_oid: None,
                observed_at: h.live_now,
                scoped_source: None,
            })
            .await?;
        let branch_ws = h
            .http_client
            .dag_run_workspace_provision(&DagRunWorkspaceProvisionRequest {
                scope: h.scope.clone(),
                session_id: h.session_id,
                principal: h.principal,
                dag_run_id,
                member_id: branch_id,
                mode: DagRunWorkspaceMode::Branch,
                candidate_commit_oid: None,
                observed_at: h.live_now,
                scoped_source: None,
            })
            .await?;

        let inspected = h
            .http_client
            .dag_run_workspace_get(&DagRunWorkspaceGetRequest {
                scope: h.scope.clone(),
                dag_run_id,
                member_id: share_id,
            })
            .await?;
        assert!(inspected.found);
        assert_eq!(inspected.receipt.as_ref(), Some(&share_ws));

        fs::write(
            PathBuf::from(&share_ws.worktree_path).join("shared.txt"),
            "line1-http-share\nline2\nline3\nline4\nline5\n",
        )?;
        fs::write(
            PathBuf::from(&branch_ws.worktree_path).join("shared.txt"),
            "line1\nline2\nline3\nline4\nline5-http-branch\n",
        )?;

        let share_out = h
            .http_client
            .dag_run_member_capture(&DagRunMemberCaptureRequest {
                scope: h.scope.clone(),
                session_id: h.session_id,
                principal: h.principal,
                dag_run_id,
                member_id: share_id,
                captured_at: h.live_now,
            })
            .await?;
        let branch_out = h
            .http_client
            .dag_run_member_capture(&DagRunMemberCaptureRequest {
                scope: h.scope.clone(),
                session_id: h.session_id,
                principal: h.principal,
                dag_run_id,
                member_id: branch_id,
                captured_at: h.live_now,
            })
            .await?;

        let DagRunConvergenceOutcomeWire::Converged {
            converged_commit_oid,
            converged_diff_digest,
            ..
        } = h
            .http_client
            .dag_run_converge(&DagRunConvergeRequest {
                scope: h.scope.clone(),
                session_id: h.session_id,
                principal: h.principal,
                dag_run_id,
                candidates: vec![
                    DagRunConvergenceCandidate {
                        member_id: share_id,
                        expected_output_commit_oid: share_out.output_commit_oid,
                        expected_diff_digest: decode_hex_32(&share_out.diff_digest)?,
                    },
                    DagRunConvergenceCandidate {
                        member_id: branch_id,
                        expected_output_commit_oid: branch_out.output_commit_oid,
                        expected_diff_digest: decode_hex_32(&branch_out.diff_digest)?,
                    },
                ],
                observed_at: h.live_now,
            })
            .await?
        else {
            return Err("expected converged outcome over HTTP".into());
        };
        Ok((converged_commit_oid, decode_hex_32(&converged_diff_digest)?))
    }

    async fn verify_settle_and_outbox(
        h: &LiveHttpDagRunHarness,
        dag_run_id: DagRunId,
        converged_commit_oid: String,
        expected_digest: [u8; 32],
    ) -> Result<(), Box<dyn Error>> {
        let settlement_id = Uuid::now_v7();
        let settled = h
            .http_client
            .dag_run_settle(&DagRunSettleRequest {
                scope: h.scope.clone(),
                activity_id: h.activity_id,
                session_id: h.session_id,
                principal: h.principal,
                coordinator_agent_id: h.agent_id,
                dag_run_id,
                settlement_id,
                converged_commit_oid: converged_commit_oid.clone(),
                expected_diff_digest: expected_digest,
                settled_at: h.live_now,
            })
            .await?;
        assert_eq!(settled.receipt.state, SettlementJournalStateWire::Applied);
        assert_eq!(settled.outbox_sequence, Some(1));
        assert_eq!(
            fs::read_to_string(h.env.workspace_root.join("shared.txt"))?,
            "line1-http-share\nline2\nline3\nline4\nline5-http-branch\n"
        );

        let outbox = h
            .http_client
            .effect_fact_outbox(&EffectFactOutboxReadRequest {
                scope: h.scope.clone(),
                migration_id: h.migration_id,
                destination_id: h.destination_id,
                after: 0,
                limit: 16,
            })
            .await?;
        assert_eq!(outbox.entries.len(), 1);
        assert!(matches!(
            &outbox.entries[0].fact,
            EffectFactWire::DagRunSettled {
                settlement_id: wire_sid,
                dag_run_id: wire_run,
                ..
            } if *wire_sid == settlement_id && *wire_run == dag_run_id.into_uuid()
        ));

        let conflict_err = h
            .http_client
            .dag_run_settle(&DagRunSettleRequest {
                scope: h.scope.clone(),
                activity_id: h.activity_id,
                session_id: h.session_id,
                principal: h.principal,
                coordinator_agent_id: h.agent_id,
                dag_run_id,
                settlement_id: Uuid::now_v7(),
                converged_commit_oid,
                expected_diff_digest: expected_digest,
                settled_at: h.live_now,
            })
            .await
            .err()
            .ok_or("conflicting settlement_id must fail over HTTP")?;
        assert!(matches!(
            conflict_err,
            ForgeHttpClientError::Service {
                code: ForgeHttpServiceCode::PlanningConflict,
                ..
            }
        ));
        Ok(())
    }

    async fn verify_purge_and_post_state(
        h: &LiveHttpDagRunHarness,
        dag_run_id: DagRunId,
        share_id: DagRunMemberId,
    ) -> Result<(), Box<dyn Error>> {
        let pre_purge = h
            .http_client
            .dag_run_settlement_get(&DagRunSettlementGetRequest {
                scope: h.scope.clone(),
                dag_run_id,
            })
            .await?;
        assert!(pre_purge.receipt.is_some());
        assert!(
            h.http_client
                .dag_run_purge(&DagRunPurgeRequest {
                    scope: h.scope.clone(),
                    session_id: h.session_id,
                    principal: h.principal,
                    dag_run_id,
                })
                .await?
                .purged
        );
        assert!(
            !h.http_client
                .dag_run_workspace_get(&DagRunWorkspaceGetRequest {
                    scope: h.scope.clone(),
                    dag_run_id,
                    member_id: share_id,
                })
                .await?
                .found
        );
        let post_purge = h
            .http_client
            .dag_run_settlement_get(&DagRunSettlementGetRequest {
                scope: h.scope.clone(),
                dag_run_id,
            })
            .await?;
        assert!(post_purge.receipt.is_none());
        assert_eq!(post_purge.outbox_entry.map(|e| e.sequence), Some(1));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_client_dag_run_lifecycle_settles_emits_kind_6_and_purges()
    -> Result<(), Box<dyn Error>> {
        let h = LiveHttpDagRunHarness::start().await?;
        let dag_run_id = DagRunId::from_uuid(Uuid::now_v7());
        let share_id = DagRunMemberId::from_uuid(Uuid::now_v7());
        let branch_id = DagRunMemberId::from_uuid(Uuid::now_v7());
        let admission_get = h
            .http_client
            .dag_run_candidate_admission_get(&DagRunCandidateAdmissionGetRequest {
                scope: h.scope.clone(),
                activity_id: h.activity_id,
                session_id: h.session_id,
                principal: h.principal,
                coordinator_agent_id: h.agent_id,
                dag_run_id,
                member_id: branch_id,
                admission_id: DagRunCandidateAdmissionId::from_uuid(Uuid::now_v7()),
            })
            .await?;
        assert!(!admission_get.found);
        assert!(admission_get.receipt.is_none());
        let settlement_get = h
            .http_client
            .dag_run_candidate_settlement_get(&DagRunCandidateSettlementGetRequest {
                scope: h.scope.clone(),
                dag_run_id,
                member_id: branch_id,
                settlement_id: DagRunCandidateSettlementId::from_uuid(Uuid::now_v7()),
            })
            .await?;
        assert!(!settlement_get.found);
        assert!(settlement_get.receipt.is_none());
        let bad_oid_err = h
            .http_client
            .dag_run_workspace_provision(&DagRunWorkspaceProvisionRequest {
                scope: h.scope.clone(),
                session_id: h.session_id,
                principal: h.principal,
                dag_run_id,
                member_id: share_id,
                mode: DagRunWorkspaceMode::Share,
                candidate_commit_oid: Some("../bad".to_owned()),
                observed_at: h.live_now,
                scoped_source: None,
            })
            .await
            .err()
            .ok_or("client preflight must reject invalid OID")?;
        assert_eq!(bad_oid_err, ForgeHttpClientError::InvalidRequest);

        let (converged_commit_oid, expected_digest) =
            converge_share_and_branch(&h, dag_run_id, share_id, branch_id).await?;
        verify_settle_and_outbox(&h, dag_run_id, converged_commit_oid, expected_digest).await?;
        verify_purge_and_post_state(&h, dag_run_id, share_id).await?;
        h.shutdown().await
    }

    fn decode_hex_32(value: &str) -> Result<[u8; 32], Box<dyn Error>> {
        let bytes = crate::ops::decode_hex(value).map_err(|_| "invalid hex digest")?;
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "expected 32-byte digest".into())
    }
}
