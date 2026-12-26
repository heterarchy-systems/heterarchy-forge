use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_domain::{
    ActivityId, AgentDeclaredRole, AgentDisplayName, AgentInstanceId, AgentSessionId,
    AgentSessionOpenRequestId, AgentTransportKind, AuthenticatedPrincipal, DagRunId,
    DagRunMemberId, DagRunWorkspaceMode, EstablishWorkspace, LocationId, LocationRevision,
    OpenAgentSession, RuntimeInstanceId, TimestampMillis, WorkspaceId, WorkspaceRelativePath,
    WorkspaceRoot,
};
use forge_persistence::{AgentOperationsFreezeRequest, EffectFact, GlobalRegistry, WorkspaceStore};
use forge_workspace::{
    DagRunConvergenceOutcome, LocationService, SettlementJournalState, WorkspaceLocator,
    WorkspaceStateLayout,
};
use uuid::Uuid;

use super::{
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest, DagRunConvergeRequest,
    DagRunConvergenceCandidate, DagRunMemberCaptureRequest, DagRunPurgeRequest,
    DagRunSettleRequest, DagRunSettlementGetRequest, DagRunWorkspaceGetRequest,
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
    dag_run_worktrees_root: PathBuf,
}

impl DagRunTestEnv {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = NEXT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "heterarchy-forge-dag-run-ctl-{label}-{}-{seq}",
            std::process::id()
        ));
        let external_base = std::env::var_os("HETERARCHY_FORGE_DAG_RUN_TEST_WORKTREES_ROOT")
            .map_or_else(
                || PathBuf::from("/var/tmp/heterarchy-forge-dag-run-test-worktrees"),
                PathBuf::from,
            );
        let dag_run_worktrees_root =
            external_base.join(format!("{label}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&dag_run_worktrees_root)?;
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
            dag_run_worktrees_root,
        })
    }

    fn start_worker(
        &self,
    ) -> Result<(ForgeControlClient, ForgeControlWorker), Box<dyn std::error::Error>> {
        let control = ForgeControl::for_test(GlobalRegistry::open(&self.registry_path)?)
            .with_node_worktrees_root(self.dag_run_worktrees_root.join("node-workspaces"))
            .with_dag_run_worktrees_root(self.dag_run_worktrees_root.clone());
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
        let _ = fs::remove_dir_all(&self.dag_run_worktrees_root);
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
                scoped_source: None,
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
                expected_output_commit_oid: "0".repeat(40),
                expected_diff_digest: [0_u8; 32],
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
        activity_id: h.activity_id,
        session_id: h.session_id,
        principal: h.principal,
        coordinator_agent_id: h.coordinator_id,
        dag_run_id,
        settlement_id: sid,
        converged_commit_oid: converged_commit_oid.to_owned(),
        expected_diff_digest: converged_diff_digest,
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
                expected_output_commit_oid: share_out.output_commit_oid().to_owned(),
                expected_diff_digest: share_out.diff_digest(),
            },
            DagRunConvergenceCandidate {
                member_id: branch_id,
                expected_output_commit_oid: branch_out.output_commit_oid().to_owned(),
                expected_diff_digest: branch_out.diff_digest(),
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
    let o1 = h.capture(conflict_run, cm1, ts(32)?)?;
    let o2 = h.capture(conflict_run, cm2, ts(33)?)?;
    let conflict_outcome = h.client.dag_run_converge(DagRunConvergeRequest {
        scope: h.scope.clone(),
        session_id: h.session_id,
        principal: h.principal,
        dag_run_id: conflict_run,
        candidates: vec![
            DagRunConvergenceCandidate {
                member_id: cm1,
                expected_output_commit_oid: o1.output_commit_oid().to_owned(),
                expected_diff_digest: o1.diff_digest(),
            },
            DagRunConvergenceCandidate {
                member_id: cm2,
                expected_output_commit_oid: o2.output_commit_oid().to_owned(),
                expected_diff_digest: o2.diff_digest(),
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
            scoped_source: None,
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
            scoped_source: None,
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
            expected_output_commit_oid: "0".repeat(40),
            expected_diff_digest: [0_u8; 32],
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

    let control = ForgeControl::new(
        LocationService::new(GlobalRegistry::open(&env.registry_path)?),
        Box::new(ClosedSessionAuthority),
        crate::WorktreesConfig {
            node_worktrees_root: env.dag_run_worktrees_root.join("node-workspaces"),
            dag_run_worktrees_root: Path::new("/Volumes/256.SSD/RustBuild/forge/bad-dag-run")
                .to_path_buf(),
        },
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
            scoped_source: None,
        })
        .err()
        .ok_or("closed session must reject dag_run_workspace_provision")?;
    assert_eq!(err.code(), ControlErrorCode::AgentSessionClosed);

    let ssd_control = ForgeControl::for_test(GlobalRegistry::open(&env.registry_path)?)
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
            scoped_source: None,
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
    let out = h.capture(dag_run_id, member_id, ts(21)?)?;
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
            expected_output_commit_oid: out.output_commit_oid().to_owned(),
            expected_diff_digest: out.diff_digest(),
        }],
        observed_at: ts(22)?,
    })?
    else {
        return Err("expected converged outcome".into());
    };

    // Unregistered coordinator UUID must fail closed with required activity_id.
    let missing_err = h
        .client
        .dag_run_settle(DagRunSettleRequest {
            scope: h.scope.clone(),
            activity_id: h.activity_id,
            session_id: h.session_id,
            principal: h.principal,
            coordinator_agent_id: AgentInstanceId::from_uuid(id(0x9991)),
            dag_run_id,
            settlement_id: id(0x5E61),
            converged_commit_oid: converged_commit_oid.clone(),
            expected_diff_digest: converged_diff_digest,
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
            activity_id: h.activity_id,
            session_id: worker_session,
            principal: h.principal,
            coordinator_agent_id: worker_id,
            dag_run_id,
            settlement_id: id(0x5E62),
            converged_commit_oid: converged_commit_oid.clone(),
            expected_diff_digest: converged_diff_digest,
            settled_at: ts(25)?,
        })
        .err()
        .ok_or("non-coordinator agent must fail dag_run_settle")?;
    assert_eq!(non_coord_err.code(), ControlErrorCode::CoordinatorConflict);

    // Valid registered attached Coordinator succeeds with required activity_id.
    let settled = h.client.dag_run_settle(DagRunSettleRequest {
        scope: h.scope.clone(),
        activity_id: h.activity_id,
        session_id: h.session_id,
        principal: h.principal,
        coordinator_agent_id: h.coordinator_id,
        dag_run_id,
        settlement_id: id(0x5E63),
        converged_commit_oid,
        expected_diff_digest: converged_diff_digest,
        settled_at: ts(26)?,
    })?;
    assert_eq!(settled.receipt.state(), SettlementJournalState::Applied);
    h.worker.shutdown()?;
    Ok(())
}

fn run_git(repo: &Path, arguments: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let output = Command::new(forge_workspace::FORGE_GIT_PROGRAM)
        .current_dir(repo)
        .args(arguments)
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "git command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ))
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

#[test]
// One fixture preserves the admission, authority, settlement, and replay
// sequence needed to prove that no source effect precedes explicit approval.
#[allow(clippy::too_many_lines)]
fn scoped_candidate_admission_isolated_replay_and_authority_fenced()
-> Result<(), Box<dyn std::error::Error>> {
    let env = DagRunTestEnv::new("candidate-admission")?;
    let (client, mut worker) = env.start_worker()?;
    let locator = env.locator(&client)?;
    let scope = client.resolve_workspace(env.location_id, LocationRevision::INITIAL, locator)?;
    let activity_id = ActivityId::from_uuid(id(0xE701));
    let now = now_ts()?;
    let lease_until = ts(now.get() + 600_000)?;
    let _activity = client.bootstrap_activity(
        scope.clone(),
        activity_id,
        RuntimeInstanceId::from_uuid(id(0xE702)),
        ts(1)?,
        lease_until,
    )?;
    let exact_paths = ["repo/src/lib.rs", "repo/new.rs"];
    let source_control = ForgeControl::for_test(GlobalRegistry::open(&env.registry_path)?)
        .with_node_worktrees_root(env.dag_run_worktrees_root.join("node-workspaces"))
        .with_dag_run_worktrees_root(env.dag_run_worktrees_root.clone());
    let authority = crate::filesystem::source_write_test_support::seed_source_write_authority(
        &source_control,
        &scope,
        &crate::filesystem::source_write_test_support::SourceWriteTestRequest::new(
            activity_id,
            now,
            0xE710,
            &exact_paths,
        ),
    )?;

    let repo_root = env.workspace_root.join("repo");
    fs::create_dir_all(repo_root.join("src"))?;
    fs::write(repo_root.join("src/lib.rs"), "committed baseline\n")?;
    fs::write(repo_root.join("src/keep.rs"), "unaffected baseline\n")?;
    run_git(&repo_root, &["init", "--quiet"])?;
    run_git(&repo_root, &["config", "user.name", "Forge Candidate Test"])?;
    run_git(
        &repo_root,
        &["config", "user.email", "forge-candidate-test@localhost"],
    )?;
    run_git(&repo_root, &["add", "src/lib.rs", "src/keep.rs"])?;
    run_git(&repo_root, &["commit", "--quiet", "-m", "baseline"])?;
    let head = forge_domain::GitObjectId::from_str(&format!(
        "sha1:{}",
        run_git(&repo_root, &["rev-parse", "HEAD"])?.trim()
    ))?;
    fs::write(repo_root.join("src/lib.rs"), "dirty baseline\n")?;
    fs::write(repo_root.join("new.rs"), "selected untracked baseline\n")?;
    let scoped_source =
        forge_domain::DagRunScopedSource::new(vec![forge_domain::DagRunScopedRepository::new(
            WorkspaceRelativePath::new(PathBuf::from("repo"))?,
            forge_domain::GitCommitId::from_sha1_bytes(*head.as_bytes()),
            vec![WorkspaceRelativePath::new(PathBuf::from("repo/new.rs"))?],
        )?])?;
    let dag_run_id = DagRunId::from_uuid(id(0xE720));
    let member_id = DagRunMemberId::from_uuid(id(0xE721));
    let workspace = client.dag_run_workspace_provision(DagRunWorkspaceProvisionRequest {
        scope: scope.clone(),
        session_id: authority.session_id(),
        principal: authority.principal(),
        dag_run_id,
        member_id,
        mode: DagRunWorkspaceMode::Inherit,
        candidate_commit_oid: None,
        observed_at: now,
        scoped_source: Some(scoped_source.clone()),
    })?;
    let proposal = forge_domain::DagRunCandidateProposal::new(vec![
        forge_domain::DagRunCandidateFileChange::Write {
            path: WorkspaceRelativePath::new(PathBuf::from("repo/src/lib.rs"))?,
            bytes: b"candidate contents\n".to_vec(),
            executable: false,
        },
        forge_domain::DagRunCandidateFileChange::Delete {
            path: WorkspaceRelativePath::new(PathBuf::from("repo/new.rs"))?,
        },
    ])?;
    let request = DagRunCandidateAdmissionRequest {
        scope: scope.clone(),
        activity_id,
        authority,
        dag_run_id,
        member_id,
        admission_id: forge_domain::DagRunCandidateAdmissionId::from_uuid(id(0xE722)),
        expected_source_scope_digest: scoped_source.digest(),
        expected_baseline_tree_blake3: workspace.initial_tree_blake3().to_owned(),
        proposal,
    };
    let receipt = client.dag_run_candidate_admit(request.clone())?;
    assert_eq!(receipt.workspace_id(), scope.workspace_id());
    assert_eq!(workspace.mode(), DagRunWorkspaceMode::Inherit);
    assert_eq!(receipt.output().mode(), DagRunWorkspaceMode::Branch);
    assert_eq!(
        fs::read_to_string(receipt.candidate_worktree_path().join("repo/src/lib.rs"))?,
        "candidate contents\n"
    );
    assert!(
        !receipt
            .candidate_worktree_path()
            .join("repo/new.rs")
            .exists()
    );
    assert_eq!(
        fs::read_to_string(workspace.worktree_path().join("repo/src/lib.rs"))?,
        "dirty baseline\n"
    );
    assert!(workspace.worktree_path().join("repo/new.rs").exists());
    assert_eq!(client.dag_run_candidate_admit(request.clone())?, receipt);

    let admission_view =
        client.dag_run_candidate_admission_get(DagRunCandidateAdmissionGetRequest {
            scope: scope.clone(),
            activity_id,
            session_id: authority.session_id(),
            principal: authority.principal(),
            coordinator_agent_id: authority.agent_id(),
            dag_run_id,
            member_id,
            admission_id: request.admission_id,
        })?;
    assert_eq!(admission_view, Some(receipt.clone()));
    let wrong_coordinator = client
        .dag_run_candidate_admission_get(DagRunCandidateAdmissionGetRequest {
            scope: scope.clone(),
            activity_id,
            session_id: authority.session_id(),
            principal: authority.principal(),
            coordinator_agent_id: AgentInstanceId::from_uuid(id(0xE72C)),
            dag_run_id,
            member_id,
            admission_id: request.admission_id,
        })
        .err()
        .ok_or("candidate admission GET by another Coordinator must fail closed")?;
    assert_eq!(
        wrong_coordinator.code(),
        ControlErrorCode::CoordinatorConflict
    );
    let wrong_admission = client
        .dag_run_candidate_admission_get(DagRunCandidateAdmissionGetRequest {
            scope: scope.clone(),
            activity_id,
            session_id: authority.session_id(),
            principal: authority.principal(),
            coordinator_agent_id: authority.agent_id(),
            dag_run_id,
            member_id,
            admission_id: forge_domain::DagRunCandidateAdmissionId::from_uuid(id(0xE72A)),
        })
        .err()
        .ok_or("candidate admission GET with another ID must fail closed")?;
    assert_eq!(wrong_admission.code(), ControlErrorCode::FileConflict);

    let baseline_head = run_git(&repo_root, &["rev-parse", "HEAD"])?;
    let approved_paths = receipt
        .output()
        .changed_paths()
        .iter()
        .map(|path| WorkspaceRelativePath::new(PathBuf::from(path)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut settlement_request = DagRunCandidateSettleRequest {
        scope: scope.clone(),
        activity_id,
        session_id: authority.session_id(),
        principal: authority.principal(),
        coordinator_agent_id: authority.agent_id(),
        member_authority: authority,
        dag_run_id,
        member_id,
        admission_id: receipt.admission_id(),
        settlement_id: forge_domain::DagRunCandidateSettlementId::from_uuid(id(0xE72B)),
        expected_admission_request_digest: receipt.request_digest(),
        expected_admission_agent_revision: authority.expected_agent_revision(),
        expected_admission_writer_lease_revision: authority.expected_writer_lease_revision(),
        expected_source_scope_digest: receipt.source_scope_digest(),
        expected_baseline_tree_blake3: receipt.baseline_tree_blake3().to_owned(),
        expected_proposal_digest: receipt.proposal_digest(),
        expected_candidate_commit_oid: receipt.output().output_commit_oid().to_owned(),
        expected_candidate_tree_blake3: receipt.output().final_tree_blake3().to_owned(),
        expected_candidate_diff_digest: receipt.output().diff_digest(),
        approved_paths,
    };
    let mut extra_path_settlement = settlement_request.clone();
    extra_path_settlement.approved_paths.insert(
        1,
        WorkspaceRelativePath::new(PathBuf::from("repo/src/keep.rs"))?,
    );
    let approval_error = client
        .dag_run_candidate_settle(extra_path_settlement)
        .err()
        .ok_or("candidate settlement with a path outside the exact diff must conflict")?;
    assert_eq!(approval_error.code(), ControlErrorCode::FileConflict);
    assert_eq!(
        fs::read_to_string(repo_root.join("src/lib.rs"))?,
        "dirty baseline\n"
    );
    assert!(repo_root.join("new.rs").exists());

    let renewal_at = now_ts()?;
    let renewed_lease = client.writer_lease_renew(crate::WriterLeaseRenewRequest {
        scope: scope.clone(),
        activity_id,
        principal: authority.principal(),
        command: forge_domain::RenewWriterLease::new(
            authority.writer_lease_id(),
            authority.agent_id(),
            authority.expected_writer_lease_revision(),
            forge_domain::WriterLeaseDurationMillis::MAX,
            renewal_at,
            authority.session_id(),
            authority.principal(),
        )?,
    })?;
    let renewed_authority = forge_domain::SourceWriteAuthority::new(
        authority.agent_id(),
        authority.expected_agent_revision(),
        authority.principal(),
        authority.attribution(),
        authority.writer_lease_id(),
        renewed_lease.revision(),
        authority.session_id(),
    );
    settlement_request.member_authority = renewed_authority;

    fs::write(repo_root.join("src/keep.rs"), "drifted baseline\n")?;
    let drift_error = client
        .dag_run_candidate_settle(settlement_request.clone())
        .err()
        .ok_or("candidate settlement must reject source drift")?;
    assert_eq!(drift_error.code(), ControlErrorCode::DagConflict);
    fs::write(repo_root.join("src/keep.rs"), "unaffected baseline\n")?;

    let mut stale_current_authority = settlement_request.clone();
    stale_current_authority.member_authority = authority;
    let stale_settlement_error = client
        .dag_run_candidate_settle(stale_current_authority)
        .err()
        .ok_or("candidate settlement must reject stale current lease authority")?;
    assert_eq!(
        stale_settlement_error.code(),
        ControlErrorCode::WriterLeaseConflict
    );

    let mut wrong_admission_revision = settlement_request.clone();
    wrong_admission_revision.expected_admission_writer_lease_revision = renewed_lease.revision();
    let revision_proof_error = client
        .dag_run_candidate_settle(wrong_admission_revision)
        .err()
        .ok_or("candidate settlement must reject changed admission revision proof")?;
    assert_eq!(revision_proof_error.code(), ControlErrorCode::FileConflict);

    let attribution = renewed_authority.attribution();
    let changed_purpose_authority = forge_domain::SourceWriteAuthority::new(
        renewed_authority.agent_id(),
        renewed_authority.expected_agent_revision(),
        renewed_authority.principal(),
        forge_domain::GoalNodeAttribution::new(
            forge_domain::GoalId::from_uuid(id(0xE72D)),
            attribution.expected_goal_revision(),
            attribution.dag_revision(),
            attribution.node_id(),
            attribution.expected_node_revision(),
        ),
        renewed_authority.writer_lease_id(),
        renewed_authority.expected_writer_lease_revision(),
        renewed_authority.session_id(),
    );
    let mut changed_purpose = settlement_request.clone();
    changed_purpose.member_authority = changed_purpose_authority;
    let purpose_error = client
        .dag_run_candidate_settle(changed_purpose)
        .err()
        .ok_or("candidate settlement must reject changed goal attribution")?;
    assert_eq!(purpose_error.code(), ControlErrorCode::FileConflict);

    let reassigned_authority = forge_domain::SourceWriteAuthority::new(
        AgentInstanceId::from_uuid(id(0xE72E)),
        renewed_authority.expected_agent_revision(),
        renewed_authority.principal(),
        renewed_authority.attribution(),
        renewed_authority.writer_lease_id(),
        renewed_authority.expected_writer_lease_revision(),
        renewed_authority.session_id(),
    );
    let mut reassigned = settlement_request.clone();
    reassigned.member_authority = reassigned_authority;
    let reassigned_error = client
        .dag_run_candidate_settle(reassigned)
        .err()
        .ok_or("candidate settlement must reject reassigned member authority")?;
    assert_eq!(reassigned_error.code(), ControlErrorCode::FileConflict);

    let next_agent_revision = authority.expected_agent_revision().checked_next()?;
    let mismatched_authority = forge_domain::SourceWriteAuthority::new(
        authority.agent_id(),
        next_agent_revision,
        authority.principal(),
        authority.attribution(),
        authority.writer_lease_id(),
        authority.expected_writer_lease_revision(),
        authority.session_id(),
    );
    let mut mismatched_replay = request.clone();
    mismatched_replay.authority = mismatched_authority;
    let replay_error = client
        .dag_run_candidate_admit(mismatched_replay)
        .err()
        .ok_or("authority-mismatched admission replay must conflict")?;
    assert_eq!(replay_error.code(), ControlErrorCode::FileConflict);

    let second_member = DagRunMemberId::from_uuid(id(0xE723));
    let _second_workspace =
        client.dag_run_workspace_provision(DagRunWorkspaceProvisionRequest {
            scope: scope.clone(),
            session_id: authority.session_id(),
            principal: authority.principal(),
            dag_run_id,
            member_id: second_member,
            mode: DagRunWorkspaceMode::Inherit,
            candidate_commit_oid: None,
            observed_at: now_ts()?,
            scoped_source: Some(scoped_source.clone()),
        })?;
    let stale_lease_authority = forge_domain::SourceWriteAuthority::new(
        authority.agent_id(),
        authority.expected_agent_revision(),
        authority.principal(),
        authority.attribution(),
        authority.writer_lease_id(),
        renewed_lease.revision().checked_next()?,
        authority.session_id(),
    );
    let mut stale_lease = request.clone();
    stale_lease.member_id = second_member;
    stale_lease.admission_id = forge_domain::DagRunCandidateAdmissionId::from_uuid(id(0xE724));
    stale_lease.authority = stale_lease_authority;
    let lease_error = client
        .dag_run_candidate_admit(stale_lease)
        .err()
        .ok_or("stale Writer Lease revision must reject admission")?;
    assert_eq!(lease_error.code(), ControlErrorCode::WriterLeaseConflict);

    let completed = client.dag_run_member_capture(DagRunMemberCaptureRequest {
        scope: scope.clone(),
        session_id: authority.session_id(),
        principal: authority.principal(),
        dag_run_id,
        member_id,
        captured_at: now_ts()?,
    })?;
    assert_eq!(completed, *receipt.output());
    let convergence = client.dag_run_converge(DagRunConvergeRequest {
        scope: scope.clone(),
        session_id: authority.session_id(),
        principal: authority.principal(),
        dag_run_id,
        candidates: vec![DagRunConvergenceCandidate {
            member_id,
            expected_output_commit_oid: completed.output_commit_oid().to_owned(),
            expected_diff_digest: completed.diff_digest(),
        }],
        observed_at: now_ts()?,
    })?;
    assert!(matches!(
        convergence,
        DagRunConvergenceOutcome::Converged { .. }
    ));
    let settled = client.dag_run_candidate_settle(settlement_request.clone())?;
    assert_eq!(settled.state(), SettlementJournalState::Applied);
    assert_eq!(run_git(&repo_root, &["rev-parse", "HEAD"])?, baseline_head);
    assert_eq!(
        fs::read_to_string(repo_root.join("src/lib.rs"))?,
        "candidate contents\n"
    );
    assert_eq!(
        fs::read_to_string(repo_root.join("src/keep.rs"))?,
        "unaffected baseline\n"
    );
    assert!(!repo_root.join("new.rs").exists());
    let changed_source_get = client
        .dag_run_candidate_admission_get(DagRunCandidateAdmissionGetRequest {
            scope: scope.clone(),
            activity_id,
            session_id: authority.session_id(),
            principal: authority.principal(),
            coordinator_agent_id: authority.agent_id(),
            dag_run_id,
            member_id,
            admission_id: request.admission_id,
        })
        .err()
        .ok_or("candidate admission GET must reject source drift after settlement")?;
    assert_eq!(changed_source_get.code(), ControlErrorCode::FileConflict);
    let settlement_view =
        client.dag_run_candidate_settlement_get(DagRunCandidateSettlementGetRequest {
            scope: scope.clone(),
            dag_run_id,
            member_id,
            settlement_id: settlement_request.settlement_id,
        })?;
    assert_eq!(settlement_view.receipt, Some(settled.clone()));
    assert_eq!(
        client.dag_run_candidate_settle(settlement_request.clone())?,
        settled
    );

    let renewal_at = now_ts()?;
    let twice_renewed_lease = client.writer_lease_renew(crate::WriterLeaseRenewRequest {
        scope: scope.clone(),
        activity_id,
        principal: authority.principal(),
        command: forge_domain::RenewWriterLease::new(
            authority.writer_lease_id(),
            authority.agent_id(),
            renewed_lease.revision(),
            forge_domain::WriterLeaseDurationMillis::MAX,
            renewal_at,
            authority.session_id(),
            authority.principal(),
        )?,
    })?;
    let twice_renewed_authority = forge_domain::SourceWriteAuthority::new(
        authority.agent_id(),
        authority.expected_agent_revision(),
        authority.principal(),
        authority.attribution(),
        authority.writer_lease_id(),
        twice_renewed_lease.revision(),
        authority.session_id(),
    );
    let current_snapshot_readback =
        client.dag_run_candidate_settlement_get(DagRunCandidateSettlementGetRequest {
            scope: scope.clone(),
            dag_run_id,
            member_id,
            settlement_id: settlement_request.settlement_id,
        })?;
    assert_eq!(current_snapshot_readback.receipt, Some(settled.clone()));
    let mut changed_cas_retry = settlement_request.clone();
    changed_cas_retry.member_authority = twice_renewed_authority;
    let changed_cas_error = client
        .dag_run_candidate_settle(changed_cas_retry)
        .err()
        .ok_or("same settlement ID with changed current CAS must conflict after readback")?;
    assert_eq!(changed_cas_error.code(), ControlErrorCode::FileConflict);

    let mut changed_preimage = settlement_request.clone();
    changed_preimage.expected_candidate_diff_digest = [0xFF; 32];
    let changed_preimage_error = client
        .dag_run_candidate_settle(changed_preimage)
        .err()
        .ok_or("same settlement ID with a different candidate preimage must conflict")?;
    assert_eq!(
        changed_preimage_error.code(),
        ControlErrorCode::FileConflict
    );

    assert_eq!(
        fs::read_to_string(repo_root.join("src/lib.rs"))?,
        "candidate contents\n"
    );
    assert_eq!(
        fs::read_to_string(repo_root.join("src/keep.rs"))?,
        "unaffected baseline\n"
    );
    assert!(!repo_root.join("new.rs").exists());
    worker.shutdown()?;
    Ok(())
}
