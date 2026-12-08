use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_domain::{
    ActivityId, AgentDeclaredRole, AgentDisplayName, AgentInstanceId, AgentSessionId,
    AgentSessionOpenRequestId, AgentTransportKind, AuthenticatedPrincipal, DagRunId,
    DagRunMemberId, DagRunWorkspaceMode, EstablishWorkspace, LocationId, LocationRevision,
    OpenAgentSession, RuntimeInstanceId, TimestampMillis, WorkspaceId, WorkspaceRoot,
};
use forge_persistence::{AgentOperationsFreezeRequest, EffectFact, GlobalRegistry, WorkspaceStore};
use forge_workspace::{
    DagRunConvergenceOutcome, LocationService, SettlementJournalState, WorkspaceLocator,
    WorkspaceStateLayout,
};
use uuid::Uuid;

use super::{
    DagRunConvergeRequest, DagRunConvergenceCandidate, DagRunMemberCaptureRequest,
    DagRunPurgeRequest, DagRunSettleRequest, DagRunSettlementGetRequest, DagRunWorkspaceGetRequest,
    DagRunWorkspaceProvisionRequest, MAX_DAG_RUN_CONVERGENCE_CANDIDATES,
};
use crate::{
    AgentOperationsDelegationRequest, AgentSessionResolveRequest, ControlErrorCode,
    CoordinatorClaimRequest, EffectFactOutboxReadRequest, ForgeControl, ForgeControlClient,
    ForgeControlWorker, ResolvedWorkspaceScope,
};

static NEXT_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct DagRunTestEnv {
    root: PathBuf,
    workspace_root: PathBuf,
    registry_path: PathBuf,
    location_id: LocationId,
}

impl DagRunTestEnv {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = NEXT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        // Must remain outside /Volumes/256.SSD/RustBuild so Forge path_policy accepts
        // both node_worktrees_root and dag_run_worktrees_root under /var/tmp.
        let root = PathBuf::from(format!(
            "/var/tmp/heterarchy-forge-dag-run-ctl-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root)?;
        let location_root = root.join("location");
        let workspace_root = location_root.join("workspace-0");
        fs::create_dir_all(&workspace_root)?;

        let registry_path = root.join("registry.sqlite3");
        let location_id = LocationId::from_uuid(id(0xF100 + u128::from(seq)));
        let mut locations = LocationService::new(GlobalRegistry::open(&registry_path)?);
        let location = locations.register_selected_path(
            location_id,
            "DAG Run Control Test Location",
            &location_root,
            ts(1)?,
        )?;
        drop(locations);

        let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
        let canonical_ws_root =
            WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?;
        let workspace_id = WorkspaceId::from_uuid(id(0xF200 + u128::from(seq)));
        let _store = WorkspaceStore::open(
            &layout,
            EstablishWorkspace::new(
                workspace_id,
                location.id(),
                canonical_ws_root,
                layout.root_fingerprint()?,
                ts(2)?,
            ),
        )?;
        Ok(Self {
            root,
            workspace_root,
            registry_path,
            location_id,
        })
    }

    fn start_worker(
        &self,
    ) -> Result<(ForgeControlClient, ForgeControlWorker), Box<dyn std::error::Error>> {
        let control = ForgeControl::new(GlobalRegistry::open(&self.registry_path)?);
        Ok(ForgeControlWorker::start(control)?)
    }

    fn locator(
        &self,
        client: &ForgeControlClient,
    ) -> Result<WorkspaceLocator, Box<dyn std::error::Error>> {
        let entries = client.workspace_discover(self.location_id, LocationRevision::INITIAL)?;
        let entry = entries
            .into_iter()
            .find(|entry| entry.display_name() == "workspace-0")
            .ok_or("workspace-0 missing in location")?;
        Ok(entry.locator().clone())
    }
}

impl Drop for DagRunTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct DagRunActorHarness {
    env: DagRunTestEnv,
    client: ForgeControlClient,
    worker: ForgeControlWorker,
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
    coordinator_id: AgentInstanceId,
    session_id: AgentSessionId,
    principal: AuthenticatedPrincipal,
}

impl DagRunActorHarness {
    fn start(label: &str, seed: u128) -> Result<Self, Box<dyn std::error::Error>> {
        let env = DagRunTestEnv::new(label)?;
        fs::write(
            env.workspace_root.join("shared.txt"),
            "line1\nline2\nline3\nline4\nline5\n",
        )?;
        let (client, worker) = env.start_worker()?;
        let locator = env.locator(&client)?;
        let scope =
            client.resolve_workspace(env.location_id, LocationRevision::INITIAL, locator)?;
        let lease_until = ts(now_ts()?.get() + 600_000)?;
        let activity_id = ActivityId::from_uuid(id(seed + 1));
        let _activity = client.bootstrap_activity(
            scope.clone(),
            activity_id,
            RuntimeInstanceId::from_uuid(id(seed + 2)),
            ts(1)?,
            lease_until,
        )?;
        let coordinator_id = AgentInstanceId::from_uuid(id(seed + 3));
        let (session_id, principal) =
            open_stdio_session_coordinator(&client, &scope, activity_id, coordinator_id, ts(2)?)?;
        Ok(Self {
            env,
            client,
            worker,
            scope,
            activity_id,
            coordinator_id,
            session_id,
            principal,
        })
    }

    fn provision(
        &self,
        dag_run_id: DagRunId,
        member_id: DagRunMemberId,
        mode: DagRunWorkspaceMode,
        observed_at_ms: i64,
    ) -> Result<forge_workspace::DagRunWorkspaceReceipt, Box<dyn std::error::Error>> {
        Ok(self
            .client
            .dag_run_workspace_provision(DagRunWorkspaceProvisionRequest {
                scope: self.scope.clone(),
                session_id: self.session_id,
                principal: self.principal,
                dag_run_id,
                member_id,
                mode,
                candidate_commit_oid: None,
                observed_at: ts(observed_at_ms)?,
            })?)
    }

    fn capture(
        &self,
        dag_run_id: DagRunId,
        member_id: DagRunMemberId,
        captured_at: TimestampMillis,
    ) -> Result<forge_workspace::DagRunMemberOutputReceipt, crate::ControlClientError> {
        self.client
            .dag_run_member_capture(DagRunMemberCaptureRequest {
                scope: self.scope.clone(),
                session_id: self.session_id,
                principal: self.principal,
                dag_run_id,
                member_id,
                captured_at,
            })
    }
}

fn id(seed: u128) -> Uuid {
    Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0000 | seed)
}

fn ts(ms: i64) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    Ok(TimestampMillis::new(ms)?)
}

fn now_ts() -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    Ok(TimestampMillis::new(i64::try_from(millis)?)?)
}

fn delegate_workspace(
    h: &DagRunActorHarness,
    seed: u128,
) -> Result<forge_persistence::AgentOperationsDelegation, Box<dyn std::error::Error>> {
    let layout = WorkspaceStateLayout::inspect_existing(&h.env.workspace_root)?
        .ok_or("workspace layout missing")?;
    let mut store = WorkspaceStore::open_existing(&layout)?;
    let freeze = store.freeze_agent_operations(&AgentOperationsFreezeRequest::new(
        id(seed + 1),
        id(seed + 2),
        ts(10)?,
    )?)?;
    drop(store);
    Ok(h.client
        .delegate_agent_operations(AgentOperationsDelegationRequest {
            scope: h.scope.clone(),
            freeze,
            manifest_digest: [0xAB; 32],
            observed_at: ts(11)?,
        })?)
}

fn open_stdio_session_coordinator(
    client: &ForgeControlClient,
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    agent_id: AgentInstanceId,
    observed_at: TimestampMillis,
) -> Result<(AgentSessionId, AuthenticatedPrincipal), Box<dyn std::error::Error>> {
    let session_id = AgentSessionId::from_uuid(agent_id.into_uuid());
    let principal = AuthenticatedPrincipal::TrustedStdio;
    let _session = client.agent_session_open(OpenAgentSession::new(
        session_id,
        AgentSessionOpenRequestId::from_uuid(id(agent_id
            .into_uuid()
            .as_u128()
            .wrapping_add(0x500))),
        principal,
        observed_at,
    ))?;
    let agent = forge_domain::RegisteredAgentInstance::create_bound(
        agent_id,
        scope.workspace_id(),
        activity_id,
        session_id,
        AgentDisplayName::new("DAG Run Coordinator".to_owned())?,
        AgentDeclaredRole::new("coordinator".to_owned())?,
        AgentTransportKind::Stdio,
        principal,
        observed_at,
    );
    let _ = crate::legacy_agent_fixture::seed_client_agent(
        client,
        scope,
        &agent,
        forge_domain::AgentEventId::from_uuid(agent_id.into_uuid()),
    )?;
    let _binding = client.activity_coordinator_claim(CoordinatorClaimRequest {
        session_id,
        scope: scope.clone(),
        activity_id,
        agent_id,
        principal,
        observed_at,
    })?;
    Ok((session_id, principal))
}

fn verify_inherit_read_only_guards(
    h: &DagRunActorHarness,
    dag_run_id: DagRunId,
    inherit_id: DagRunMemberId,
) -> Result<(), Box<dyn std::error::Error>> {
    let inherit_receipt = h.provision(dag_run_id, inherit_id, DagRunWorkspaceMode::Inherit, 20)?;
    let _clean = h.capture(dag_run_id, inherit_id, ts(23)?)?;
    let inherit_converge_err = h
        .client
        .dag_run_converge(DagRunConvergeRequest {
            scope: h.scope.clone(),
            session_id: h.session_id,
            principal: h.principal,
            dag_run_id,
            candidates: vec![DagRunConvergenceCandidate {
                member_id: inherit_id,
                expected_output_commit_oid: None,
                expected_diff_digest: None,
            }],
            observed_at: ts(24)?,
        })
        .err()
        .ok_or("Inherit member must not be allowed in convergence")?;
    assert_eq!(inherit_converge_err.code(), ControlErrorCode::DagConflict);

    fs::write(
        inherit_receipt.worktree_path().join("shared.txt"),
        "mutated\n",
    )?;
    let inherit_mut_err = h
        .capture(dag_run_id, inherit_id, ts(25)?)
        .err()
        .ok_or("mutated Inherit view must fail capture")?;
    assert_eq!(inherit_mut_err.code(), ControlErrorCode::DagConflict);
    Ok(())
}

fn verify_settle_replay_and_purge(
    h: &DagRunActorHarness,
    delegation: &forge_persistence::AgentOperationsDelegation,
    dag_run_id: DagRunId,
    share_receipt: &forge_workspace::DagRunWorkspaceReceipt,
    branch_worktree: &Path,
    converged_commit_oid: &str,
    converged_diff_digest: [u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    let settlement_id = id(0x5E01);
    let settle_req = |sid, settled_at| DagRunSettleRequest {
        scope: h.scope.clone(),
        activity_id: Some(h.activity_id),
        session_id: h.session_id,
        principal: h.principal,
        coordinator_agent_id: h.coordinator_id,
        dag_run_id,
        settlement_id: sid,
        converged_commit_oid: converged_commit_oid.to_owned(),
        expected_diff_digest: Some(converged_diff_digest),
        settled_at,
    };
    let settled = h
        .client
        .dag_run_settle(settle_req(settlement_id, ts(40)?))?;
    assert_eq!(settled.receipt.state(), SettlementJournalState::Applied);
    assert_eq!(settled.outbox_sequence, Some(1));
    assert_eq!(
        fs::read_to_string(h.env.workspace_root.join("shared.txt"))?,
        "line1-share\nline2\nline3\nline4\nline5-branch\n"
    );

    let generic_facts = h.client.effect_fact_outbox(EffectFactOutboxReadRequest {
        scope: h.scope.clone(),
        migration_id: delegation.migration_id(),
        destination_id: delegation.destination_id(),
        after: 0,
        limit: 16,
    })?;
    assert_eq!(generic_facts.len(), 1);
    assert!(matches!(
        generic_facts[0].fact(),
        EffectFact::DagRunSettled(fact)
            if fact.dag_run_id() == dag_run_id && fact.settlement_id() == settlement_id
    ));
    assert_eq!(
        h.client
            .dag_run_settle(settle_req(settlement_id, ts(41)?))?,
        settled
    );
    let replay_conflict = h
        .client
        .dag_run_settle(settle_req(id(0x5E99), ts(42)?))
        .err()
        .ok_or("mismatched settlement_id must conflict")?;
    assert_eq!(
        replay_conflict.code(),
        ControlErrorCode::AgentDagReplayConflict
    );

    let view_before = h
        .client
        .dag_run_settlement_get(DagRunSettlementGetRequest {
            scope: h.scope.clone(),
            dag_run_id,
        })?;
    assert_eq!(view_before.receipt.as_ref(), Some(&settled.receipt));

    h.client.dag_run_purge(DagRunPurgeRequest {
        scope: h.scope.clone(),
        session_id: h.session_id,
        principal: h.principal,
        dag_run_id,
    })?;
    assert!(!share_receipt.worktree_path().exists() && !branch_worktree.exists());
    assert!(
        h.client
            .dag_run_workspace_get(DagRunWorkspaceGetRequest {
                scope: h.scope.clone(),
                dag_run_id,
                member_id: share_receipt.member_id(),
            })?
            .is_none()
    );
    let view_after = h
        .client
        .dag_run_settlement_get(DagRunSettlementGetRequest {
            scope: h.scope.clone(),
            dag_run_id,
        })?;
    assert!(view_after.receipt.is_none());
    assert_eq!(
        view_after
            .outbox_entry
            .map(forge_persistence::DagRunSettledOutboxEntry::sequence),
        Some(1)
    );
    Ok(())
}

#[test]
fn dag_run_lifecycle_settles_outbox_and_survives_purge() -> Result<(), Box<dyn std::error::Error>> {
    let mut h = DagRunActorHarness::start("lifecycle", 0xE100)?;
    let delegation = delegate_workspace(&h, 0xD100)?;
    let dag_run_id = DagRunId::from_uuid(id(0x5A01));
    let share_id = DagRunMemberId::from_uuid(id(0x5B02));
    let branch_id = DagRunMemberId::from_uuid(id(0x5B03));

    verify_inherit_read_only_guards(&h, dag_run_id, DagRunMemberId::from_uuid(id(0x5B01)))?;
    let share_receipt = h.provision(dag_run_id, share_id, DagRunWorkspaceMode::Share, 21)?;
    let branch_receipt = h.provision(dag_run_id, branch_id, DagRunWorkspaceMode::Branch, 22)?;
    assert!(
        !share_receipt
            .worktree_path()
            .starts_with(&h.env.workspace_root)
    );
    assert!(
        !branch_receipt
            .worktree_path()
            .starts_with(&h.env.workspace_root)
    );
    assert_eq!(
        h.client.dag_run_workspace_get(DagRunWorkspaceGetRequest {
            scope: h.scope.clone(),
            dag_run_id,
            member_id: share_id,
        })?,
        Some(share_receipt.clone())
    );

    fs::write(
        share_receipt.worktree_path().join("shared.txt"),
        "line1-share\nline2\nline3\nline4\nline5\n",
    )?;
    fs::write(
        branch_receipt.worktree_path().join("shared.txt"),
        "line1\nline2\nline3\nline4\nline5-branch\n",
    )?;
    let share_out = h.capture(dag_run_id, share_id, ts(30)?)?;
    let branch_out = h.capture(dag_run_id, branch_id, ts(31)?)?;
    let DagRunConvergenceOutcome::Converged {
        converged_commit_oid,
        converged_diff_digest,
        ..
    } = h.client.dag_run_converge(DagRunConvergeRequest {
        scope: h.scope.clone(),
        session_id: h.session_id,
        principal: h.principal,
        dag_run_id,
        candidates: vec![
            DagRunConvergenceCandidate {
                member_id: share_id,
                expected_output_commit_oid: Some(share_out.output_commit_oid().to_owned()),
                expected_diff_digest: Some(share_out.diff_digest()),
            },
            DagRunConvergenceCandidate {
                member_id: branch_id,
                expected_output_commit_oid: Some(branch_out.output_commit_oid().to_owned()),
                expected_diff_digest: Some(branch_out.diff_digest()),
            },
        ],
        observed_at: ts(32)?,
    })?
    else {
        return Err("expected Converged outcome".into());
    };

    verify_settle_replay_and_purge(
        &h,
        &delegation,
        dag_run_id,
        &share_receipt,
        branch_receipt.worktree_path(),
        &converged_commit_oid,
        converged_diff_digest,
    )?;
    h.worker.shutdown()?;
    Ok(())
}

#[test]
fn conflicting_convergence_returns_conflict() -> Result<(), Box<dyn std::error::Error>> {
    let mut h = DagRunActorHarness::start("conflict", 0xE300)?;
    let conflict_run = DagRunId::from_uuid(id(0x5D01));
    let cm1 = DagRunMemberId::from_uuid(id(0x5D11));
    let cm2 = DagRunMemberId::from_uuid(id(0x5D12));
    let cr1 = h.provision(conflict_run, cm1, DagRunWorkspaceMode::Share, 30)?;
    let cr2 = h.provision(conflict_run, cm2, DagRunWorkspaceMode::Branch, 31)?;
    fs::write(
        cr1.worktree_path().join("shared.txt"),
        "line1-conflict-a\nline2\nline3\nline4\nline5\n",
    )?;
    fs::write(
        cr2.worktree_path().join("shared.txt"),
        "line1-conflict-b\nline2\nline3\nline4\nline5\n",
    )?;
    let _ = h.capture(conflict_run, cm1, ts(32)?)?;
    let _ = h.capture(conflict_run, cm2, ts(33)?)?;
    let conflict_outcome = h.client.dag_run_converge(DagRunConvergeRequest {
        scope: h.scope.clone(),
        session_id: h.session_id,
        principal: h.principal,
        dag_run_id: conflict_run,
        candidates: vec![
            DagRunConvergenceCandidate {
                member_id: cm1,
                expected_output_commit_oid: None,
                expected_diff_digest: None,
            },
            DagRunConvergenceCandidate {
                member_id: cm2,
                expected_output_commit_oid: None,
                expected_diff_digest: None,
            },
        ],
        observed_at: ts(34)?,
    })?;
    assert!(matches!(
        conflict_outcome,
        DagRunConvergenceOutcome::Conflict { conflicting_member_id, .. }
            if conflicting_member_id == cm2
    ));
    h.worker.shutdown()?;
    Ok(())
}

#[test]
fn invalid_dag_run_control_inputs_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let mut h = DagRunActorHarness::start("invalid-inputs", 0xE310)?;
    let conflict_run = DagRunId::from_uuid(id(0x5D02));

    let bad_oid_err = h
        .client
        .dag_run_workspace_provision(DagRunWorkspaceProvisionRequest {
            scope: h.scope.clone(),
            session_id: h.session_id,
            principal: h.principal,
            dag_run_id: conflict_run,
            member_id: DagRunMemberId::from_uuid(id(0x5D13)),
            mode: DagRunWorkspaceMode::Inherit,
            candidate_commit_oid: Some("../bad-oid".to_owned()),
            observed_at: ts(35)?,
        })
        .err()
        .ok_or("malformed OID must fail")?;
    assert_eq!(bad_oid_err.code(), ControlErrorCode::InvalidInput);

    let wrong_session_err = h
        .client
        .dag_run_workspace_provision(DagRunWorkspaceProvisionRequest {
            scope: h.scope.clone(),
            session_id: AgentSessionId::from_uuid(id(0x9999)),
            principal: h.principal,
            dag_run_id: conflict_run,
            member_id: DagRunMemberId::from_uuid(id(0x5D14)),
            mode: DagRunWorkspaceMode::Inherit,
            candidate_commit_oid: None,
            observed_at: ts(36)?,
        })
        .err()
        .ok_or("unknown session must fail")?;
    assert_eq!(
        wrong_session_err.code(),
        ControlErrorCode::AgentSessionNotFound
    );

    let too_many = (0..=MAX_DAG_RUN_CONVERGENCE_CANDIDATES)
        .map(|i| DagRunConvergenceCandidate {
            member_id: DagRunMemberId::from_uuid(id(0x6000 + i as u128)),
            expected_output_commit_oid: None,
            expected_diff_digest: None,
        })
        .collect();
    let oversized_err = h
        .client
        .dag_run_converge(DagRunConvergeRequest {
            scope: h.scope.clone(),
            session_id: h.session_id,
            principal: h.principal,
            dag_run_id: conflict_run,
            candidates: too_many,
            observed_at: ts(37)?,
        })
        .err()
        .ok_or("oversized candidates must fail")?;
    assert_eq!(oversized_err.code(), ControlErrorCode::InvalidInput);
    h.worker.shutdown()?;
    Ok(())
}

#[test]
fn forbidden_ssd_worktree_root_and_closed_session_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    struct ClosedSessionAuthority;
    impl crate::AgentSessionAuthority for ClosedSessionAuthority {
        fn open(
            &self,
            _request: &OpenAgentSession,
        ) -> Result<forge_domain::AgentSessionOpenOutcome, crate::ControlError> {
            Err(crate::ControlError::new(
                ControlErrorCode::AgentSessionConflict,
            ))
        }

        fn resolve(
            &self,
            request: AgentSessionResolveRequest,
        ) -> Result<Option<forge_domain::RegisteredAgentSession>, crate::ControlError> {
            let t1 = ts(1).map_err(|_| crate::ControlError::new(ControlErrorCode::Internal))?;
            let t2 = ts(2).map_err(|_| crate::ControlError::new(ControlErrorCode::Internal))?;
            let open = forge_domain::RegisteredAgentSession::open(
                request.session_id,
                AgentSessionOpenRequestId::from_uuid(id(0x7001)),
                request.principal,
                t1,
            );
            let closed = open
                .close(forge_domain::AgentSessionRevision::INITIAL, t2)
                .map_err(|_| crate::ControlError::new(ControlErrorCode::Internal))?;
            Ok(Some(closed))
        }
    }
    let env = DagRunTestEnv::new("guards")?;

    let control = ForgeControl::with_session_authority(
        LocationService::new(GlobalRegistry::open(&env.registry_path)?),
        Box::new(ClosedSessionAuthority),
    )
    .with_dag_run_worktrees_root(
        Path::new("/Volumes/256.SSD/RustBuild/forge/bad-dag-run").to_path_buf(),
    );
    let locator = control
        .workspace_discover(env.location_id, LocationRevision::INITIAL)?
        .into_iter()
        .find(|entry| entry.display_name() == "workspace-0")
        .ok_or("workspace-0 missing")?
        .locator()
        .clone();
    let scope = control.resolve_workspace(env.location_id, LocationRevision::INITIAL, &locator)?;
    let session_id = AgentSessionId::from_uuid(id(0x7101));
    let err = control
        .dag_run_workspace_provision(&DagRunWorkspaceProvisionRequest {
            scope: scope.clone(),
            session_id,
            principal: AuthenticatedPrincipal::TrustedStdio,
            dag_run_id: DagRunId::from_uuid(id(0x7201)),
            member_id: DagRunMemberId::from_uuid(id(0x7202)),
            mode: DagRunWorkspaceMode::Share,
            candidate_commit_oid: None,
            observed_at: ts(10)?,
        })
        .err()
        .ok_or("closed session must reject dag_run_workspace_provision")?;
    assert_eq!(err.code(), ControlErrorCode::AgentSessionClosed);

    let ssd_control = ForgeControl::new(GlobalRegistry::open(&env.registry_path)?)
        .with_dag_run_worktrees_root(
            Path::new("/Volumes/256.SSD/RustBuild/forge/bad-dag-run").to_path_buf(),
        );
    let _ = ssd_control.agent_session_open(&OpenAgentSession::new(
        session_id,
        AgentSessionOpenRequestId::from_uuid(id(0x7102)),
        AuthenticatedPrincipal::TrustedStdio,
        ts(10)?,
    ))?;
    let ssd_err = ssd_control
        .dag_run_workspace_provision(&DagRunWorkspaceProvisionRequest {
            scope,
            session_id,
            principal: AuthenticatedPrincipal::TrustedStdio,
            dag_run_id: DagRunId::from_uuid(id(0x7201)),
            member_id: DagRunMemberId::from_uuid(id(0x7202)),
            mode: DagRunWorkspaceMode::Share,
            candidate_commit_oid: None,
            observed_at: ts(11)?,
        })
        .err()
        .ok_or("SSD root must be rejected")?;
    assert_eq!(ssd_err.code(), ControlErrorCode::InvalidInput);
    Ok(())
}

fn seed_bound_worker(
    h: &DagRunActorHarness,
    worker_id: AgentInstanceId,
    worker_session: AgentSessionId,
    observed_at: TimestampMillis,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = h.client.agent_session_open(OpenAgentSession::new(
        worker_session,
        AgentSessionOpenRequestId::from_uuid(id(worker_id.into_uuid().as_u128() ^ 0x4444)),
        h.principal,
        observed_at,
    ))?;
    let worker_agent = forge_domain::RegisteredAgentInstance::create_bound(
        worker_id,
        h.scope.workspace_id(),
        h.activity_id,
        worker_session,
        AgentDisplayName::new("Non-coordinator worker".to_owned())?,
        AgentDeclaredRole::new("worker".to_owned())?,
        AgentTransportKind::Stdio,
        h.principal,
        observed_at,
    );
    let _ = crate::legacy_agent_fixture::seed_client_agent(
        &h.client,
        &h.scope,
        &worker_agent,
        forge_domain::AgentEventId::from_uuid(worker_id.into_uuid()),
    )?;
    Ok(())
}

#[test]
fn dag_run_settle_requires_registered_attached_coordinator_even_without_activity_id()
-> Result<(), Box<dyn std::error::Error>> {
    let mut h = DagRunActorHarness::start("settle-auth", 0xE400)?;
    let dag_run_id = DagRunId::from_uuid(id(0x5E51));
    let member_id = DagRunMemberId::from_uuid(id(0x5E52));
    let receipt = h.provision(dag_run_id, member_id, DagRunWorkspaceMode::Share, 20)?;
    fs::write(
        receipt.worktree_path().join("shared.txt"),
        "line1-auth\nline2\nline3\nline4\nline5\n",
    )?;
    let _out = h.capture(dag_run_id, member_id, ts(21)?)?;
    let DagRunConvergenceOutcome::Converged {
        converged_commit_oid,
        converged_diff_digest,
        ..
    } = h.client.dag_run_converge(DagRunConvergeRequest {
        scope: h.scope.clone(),
        session_id: h.session_id,
        principal: h.principal,
        dag_run_id,
        candidates: vec![DagRunConvergenceCandidate {
            member_id,
            expected_output_commit_oid: None,
            expected_diff_digest: None,
        }],
        observed_at: ts(22)?,
    })?
    else {
        return Err("expected converged outcome".into());
    };

    // Unregistered coordinator UUID must fail closed even when activity_id is None.
    let missing_err = h
        .client
        .dag_run_settle(DagRunSettleRequest {
            scope: h.scope.clone(),
            activity_id: None,
            session_id: h.session_id,
            principal: h.principal,
            coordinator_agent_id: AgentInstanceId::from_uuid(id(0x9991)),
            dag_run_id,
            settlement_id: id(0x5E61),
            converged_commit_oid: converged_commit_oid.clone(),
            expected_diff_digest: Some(converged_diff_digest),
            settled_at: ts(23)?,
        })
        .err()
        .ok_or("unregistered coordinator_agent_id must fail")?;
    assert_eq!(missing_err.code(), ControlErrorCode::AgentNotFound);

    // Non-coordinator attached agent on the same Activity must also fail closed.
    let worker_id = AgentInstanceId::from_uuid(id(0x9992));
    let worker_session = AgentSessionId::from_uuid(worker_id.into_uuid());
    seed_bound_worker(&h, worker_id, worker_session, ts(24)?)?;
    let non_coord_err = h
        .client
        .dag_run_settle(DagRunSettleRequest {
            scope: h.scope.clone(),
            activity_id: Some(h.activity_id),
            session_id: worker_session,
            principal: h.principal,
            coordinator_agent_id: worker_id,
            dag_run_id,
            settlement_id: id(0x5E62),
            converged_commit_oid: converged_commit_oid.clone(),
            expected_diff_digest: Some(converged_diff_digest),
            settled_at: ts(25)?,
        })
        .err()
        .ok_or("non-coordinator agent must fail dag_run_settle")?;
    assert_eq!(non_coord_err.code(), ControlErrorCode::CoordinatorConflict);

    // Valid registered attached Coordinator succeeds with activity_id: None.
    let settled = h.client.dag_run_settle(DagRunSettleRequest {
        scope: h.scope.clone(),
        activity_id: None,
        session_id: h.session_id,
        principal: h.principal,
        coordinator_agent_id: h.coordinator_id,
        dag_run_id,
        settlement_id: id(0x5E63),
        converged_commit_oid,
        expected_diff_digest: Some(converged_diff_digest),
        settled_at: ts(26)?,
    })?;
    assert_eq!(settled.receipt.state(), SettlementJournalState::Applied);
    h.worker.shutdown()?;
    Ok(())
}
