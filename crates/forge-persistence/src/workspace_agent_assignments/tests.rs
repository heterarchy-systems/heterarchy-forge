mod evaluation_evidence;

use std::fs;
use std::path::PathBuf;

use forge_domain::{
    AcknowledgeAgentAssignmentCancellation, ActivityCoordinatorActor, ActivityId,
    AgentAssignmentId, AgentAssignmentResult, AgentAssignmentSourceRef, AgentAssignmentSourceUrl,
    AgentAssignmentState, AgentAssignmentTarget, AgentDeclaredRole, AgentDisplayName,
    AgentInstanceId, AgentSessionId, AgentTransportKind, AuthenticatedPrincipal, BootstrapActivity,
    CancelAgentAssignment, ClaimActivityCoordinator, ClaimAgentAssignment, CloseActivity,
    DagAcceptanceCriterion, DagHeadRevision, DagNodeDefinition, DagNodeId, DagNodeObjective,
    DagNodeOrdinal, DagNodeTitle, DagRevision, DagRevisionId, DagRevisionNumber,
    EstablishWorkspace, GoalContract, GoalId, GoalObjective, GoalRevision, GoalStatement,
    LocationId, OfferAgentAssignment, RegisteredAgentInstance, RegisteredDagNode, RegisteredGoal,
    RuntimeInstanceId, SubmitAgentAssignment, TimestampMillis, WorkspaceId, WorkspaceRevision,
    WorkspaceRoot,
};
use forge_workspace::WorkspaceStateLayout;
use sha2::Digest;
use uuid::Uuid;

use crate::{AgentAssignmentStoreError, WorkspaceStore, WorkspaceStoreError};

use super::*;

#[test]
fn schema_round_trips_and_rejects_missing_index() -> Result<(), Box<dyn std::error::Error>> {
    let connection = Connection::open_in_memory()?;
    connection.pragma_update(None, "foreign_keys", true)?;
    create_schema(&connection)?;
    validate_schema(&connection)?;
    connection.execute_batch("DROP INDEX agent_assignments_active_agent_idx;")?;
    assert!(matches!(
        validate_schema(&connection),
        Err(AgentAssignmentStoreError::DamagedSchema(
            "agent_assignments_active_agent_idx"
        ))
    ));
    Ok(())
}

struct AssignmentFixture {
    root: PathBuf,
    layout: WorkspaceStateLayout,
    store: WorkspaceStore,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    coordinator: ActivityCoordinatorActor,
    coordinator_agent: RegisteredAgentInstance,
    target_a: RegisteredAgentInstance,
    target_b: RegisteredAgentInstance,
    goal: RegisteredGoal,
    nodes: [RegisteredDagNode; 2],
}

fn ts(value: i64) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    Ok(TimestampMillis::new(value)?)
}

fn admitted_at() -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    ts(100)
}

fn seed_goal_and_nodes(
    store: &mut WorkspaceStore,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    coordinator: ActivityCoordinatorActor,
) -> Result<(RegisteredGoal, [RegisteredDagNode; 2]), Box<dyn std::error::Error>> {
    seed_goal_and_nodes_with_ids(store, workspace_id, activity_id, coordinator, 0xA240)
}

fn seed_goal_and_nodes_with_ids(
    store: &mut WorkspaceStore,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    coordinator: ActivityCoordinatorActor,
    id_base: u128,
) -> Result<(RegisteredGoal, [RegisteredDagNode; 2]), Box<dyn std::error::Error>> {
    let goal = RegisteredGoal::create(
        GoalId::from_uuid(Uuid::from_u128(id_base)),
        workspace_id,
        activity_id,
        GoalContract::new(
            GoalObjective::new("Coordinate connected participant work".to_owned())?,
            vec![GoalStatement::new(
                "The participant reports a bounded result".to_owned(),
            )?],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?,
        ts(7)?,
    );
    let goal = store.insert_goal(coordinator, &goal, admitted_at()?)?;
    let definitions = [
        DagNodeDefinition::new(
            DagNodeId::from_uuid(Uuid::from_u128(id_base + 0x10)),
            DagNodeOrdinal::new(0)?,
            DagNodeTitle::new("Research A".to_owned())?,
            DagNodeObjective::new("Research one bounded source".to_owned())?,
            vec![DagAcceptanceCriterion::new("A report exists".to_owned())?],
        )?,
        DagNodeDefinition::new(
            DagNodeId::from_uuid(Uuid::from_u128(id_base + 0x11)),
            DagNodeOrdinal::new(1)?,
            DagNodeTitle::new("Research B".to_owned())?,
            DagNodeObjective::new("Research another bounded source".to_owned())?,
            vec![DagAcceptanceCriterion::new("B report exists".to_owned())?],
        )?,
    ];
    let dag = DagRevision::new(
        DagRevisionId::from_uuid(Uuid::from_u128(id_base + 0x20)),
        goal.id(),
        goal.revision(),
        DagRevisionNumber::INITIAL,
        None,
        definitions.to_vec(),
        Vec::new(),
        ts(8)?,
    )?;
    let nodes = [
        RegisteredDagNode::create(goal.id(), dag.number(), definitions[0].clone(), ts(8)?),
        RegisteredDagNode::create(goal.id(), dag.number(), definitions[1].clone(), ts(8)?),
    ];
    let _ = store.insert_dag_revision(&dag, &nodes, &[], None)?;
    Ok((goal, nodes))
}

fn fixture() -> Result<AssignmentFixture, Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!(
        "forge-assignment-e2e-{}-{}",
        std::process::id(),
        Uuid::now_v7(),
    ));
    fs::create_dir(&root)?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(0xA200));
    let activity_id = ActivityId::from_uuid(Uuid::from_u128(0xA201));
    let location_id = LocationId::from_uuid(Uuid::from_u128(0xA202));
    let command = EstablishWorkspace::new(
        workspace_id,
        location_id,
        WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
        layout.root_fingerprint()?,
        ts(1)?,
    );
    let mut store = WorkspaceStore::open(&layout, &command)?;
    store.bootstrap_activity(&BootstrapActivity::new(
        activity_id,
        workspace_id,
        WorkspaceRevision::INITIAL,
        RuntimeInstanceId::from_uuid(Uuid::from_u128(0xA2FF)),
        ts(101)?,
        ts(2)?,
    ))?;
    let principal = AuthenticatedPrincipal::TrustedStdio;
    let coordinator_agent = bound_agent(0xA210, workspace_id, activity_id, ts(3)?, principal)?;
    let target_a = bound_agent(0xA220, workspace_id, activity_id, ts(4)?, principal)?;
    let target_b = bound_agent(0xA230, workspace_id, activity_id, ts(5)?, principal)?;
    let seed_connection = Connection::open(layout.database_path())?;
    seed_connection.pragma_update(None, "foreign_keys", true)?;
    crate::legacy_agent_seed::seed_agent(
        &seed_connection,
        &coordinator_agent,
        Some(crate::workspace_agent_events::derived_event_id(
            coordinator_agent.id(),
            coordinator_agent.revision(),
            forge_domain::AgentEventKind::Joined,
        )),
    )?;
    crate::legacy_agent_seed::seed_agent(
        &seed_connection,
        &target_a,
        Some(crate::workspace_agent_events::derived_event_id(
            target_a.id(),
            target_a.revision(),
            forge_domain::AgentEventKind::Joined,
        )),
    )?;
    crate::legacy_agent_seed::seed_agent(
        &seed_connection,
        &target_b,
        Some(crate::workspace_agent_events::derived_event_id(
            target_b.id(),
            target_b.revision(),
            forge_domain::AgentEventKind::Joined,
        )),
    )?;
    drop(seed_connection);
    let binding = store.claim_activity_coordinator(
        ClaimActivityCoordinator::new(
            workspace_id,
            activity_id,
            coordinator_agent.id(),
            principal,
            ts(6)?,
            coordinator_agent
                .session_id()
                .ok_or("coordinator session missing")?,
        ),
        admitted_at()?,
    )?;
    let coordinator = ActivityCoordinatorActor::new(
        workspace_id,
        activity_id,
        coordinator_agent.id(),
        binding.revision(),
        principal,
        coordinator_agent
            .session_id()
            .ok_or("coordinator session missing")?,
    );
    let (goal, nodes) = seed_goal_and_nodes(&mut store, workspace_id, activity_id, coordinator)?;
    Ok(AssignmentFixture {
        root,
        layout,
        store,
        workspace_id,
        activity_id,
        coordinator,
        coordinator_agent,
        target_a,
        target_b,
        goal,
        nodes,
    })
}

#[test]
fn expired_exact_offer_replay_is_blocked_while_assignment_readback_remains_available()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let offer = offer_command(
        &fixture,
        0xA260,
        target(&fixture.target_a),
        &fixture.nodes[0],
        10,
    );
    let offered = fixture
        .store
        .offer_agent_assignment(&offer, admitted_at()?)?;

    let replay = fixture.store.offer_agent_assignment(&offer, ts(101)?);
    assert!(matches!(
        replay,
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::Coordinator(
                CoordinatorStoreError::ActivityLeaseNotLive(activity_id)
            )
        )) if activity_id == fixture.activity_id
    ));
    assert_eq!(
        fixture.store.get_agent_assignment(offer.assignment_id())?,
        Some(offered)
    );
    assert!(fixture.store.effect_fact_outbox(0, 64)?.is_empty());
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn expired_activity_blocks_coordinator_dag_commit_before_ledger_write()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let goal_id = GoalId::from_uuid(Uuid::from_u128(0xA261));
    let definition = DagNodeDefinition::new(
        DagNodeId::from_uuid(Uuid::from_u128(0xA265)),
        DagNodeOrdinal::new(0)?,
        DagNodeTitle::new("Expired plan node".to_owned())?,
        DagNodeObjective::new("Must not be admitted after lease expiry".to_owned())?,
        vec![DagAcceptanceCriterion::new("The plan is live".to_owned())?],
    )?;
    let revision = DagRevision::new(
        DagRevisionId::from_uuid(Uuid::from_u128(0xA262)),
        goal_id,
        GoalRevision::INITIAL,
        DagRevisionNumber::INITIAL,
        None,
        vec![definition.clone()],
        Vec::new(),
        ts(0)?,
    )?;
    let node = RegisteredDagNode::create(goal_id, DagRevisionNumber::INITIAL, definition, ts(0)?);
    let draft = forge_domain::AgentDagDraft::new(revision, vec![node], Vec::new())?;
    let request = forge_domain::AgentDagPlanRequest::new(
        forge_domain::AgentDagPlanRequestId::from_uuid(Uuid::from_u128(0xA263)),
        fixture.coordinator,
        forge_domain::GoalAttribution::new(goal_id, GoalRevision::INITIAL),
        None,
        None,
        draft,
        forge_domain::AgentWorkUpdateId::from_uuid(Uuid::from_u128(0xA264)),
        forge_domain::AgentWorkUpdateSequence::INITIAL,
        ts(0)?,
    );

    assert!(matches!(
        fixture
            .store
            .commit_coordinator_dag_plan(&request, ts(101)?),
        Err(WorkspaceStoreError::AgentDag(
            crate::AgentDagStoreError::Coordinator(
                CoordinatorStoreError::ActivityLeaseNotLive(activity_id)
            )
        )) if activity_id == fixture.activity_id
    ));
    let connection = Connection::open(fixture.layout.database_path())?;
    let rows: i64 = connection.query_row(
        "SELECT COUNT(*) FROM agent_dag_plan_ledger WHERE request_id = ?1",
        params![request.id().into_uuid().as_bytes()],
        |row| row.get(0),
    )?;
    assert_eq!(rows, 0);
    drop(connection);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn expired_activity_blocks_agent_dag_node_start_complete_and_update()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let before = fixture
        .store
        .get_current_dag(fixture.goal.id())?
        .ok_or("initial DAG missing")?;
    let node = &fixture.nodes[0];
    let scope = crate::DagTransitionScope::new(
        fixture.workspace_id,
        fixture.activity_id,
        fixture.goal.id(),
        fixture.goal.revision(),
        node.dag_revision(),
    );
    let transition = crate::DagNodeTransition::new(scope, node.id(), node.revision(), ts(0)?);
    let session_id = fixture
        .target_a
        .session_id()
        .ok_or("target Agent session missing")?;

    assert!(matches!(
        fixture.store.start_dag_node_authorized(
            transition,
            session_id,
            fixture.target_a.principal(),
            ts(101)?,
        ),
        Err(WorkspaceStoreError::Dag(crate::DagStoreError::Coordinator(
            CoordinatorStoreError::ActivityLeaseNotLive(activity_id)
        ))) if activity_id == fixture.activity_id
    ));
    assert!(matches!(
        fixture.store.complete_dag_node_authorized(
            transition,
            session_id,
            fixture.target_a.principal(),
            ts(101)?,
        ),
        Err(WorkspaceStoreError::Dag(crate::DagStoreError::Coordinator(
            CoordinatorStoreError::ActivityLeaseNotLive(activity_id)
        ))) if activity_id == fixture.activity_id
    ));
    assert!(matches!(
        fixture
            .store
            .update_dag_node(node, node.revision(), ts(101)?),
        Err(WorkspaceStoreError::Dag(crate::DagStoreError::Coordinator(
            CoordinatorStoreError::ActivityLeaseNotLive(activity_id)
        ))) if activity_id == fixture.activity_id
    ));
    assert_eq!(
        fixture.store.get_current_dag(fixture.goal.id())?,
        Some(before),
        "expired Agent writes must leave the DAG projection unchanged"
    );
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

fn bound_agent(
    value: u128,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    observed_at: TimestampMillis,
    principal: AuthenticatedPrincipal,
) -> Result<RegisteredAgentInstance, Box<dyn std::error::Error>> {
    Ok(RegisteredAgentInstance::create_bound(
        AgentInstanceId::from_uuid(Uuid::from_u128(value)),
        workspace_id,
        activity_id,
        AgentSessionId::from_uuid(Uuid::from_u128(value + 0x5000)),
        AgentDisplayName::new(format!("Connected {value}"))?,
        AgentDeclaredRole::new("participant".to_owned())?,
        AgentTransportKind::Stdio,
        principal,
        observed_at,
    ))
}

fn target(agent: &RegisteredAgentInstance) -> AgentAssignmentTarget {
    AgentAssignmentTarget::new(
        agent.id(),
        agent
            .session_id()
            .unwrap_or_else(|| unreachable!("fixture agent has a session")),
        agent.principal(),
        agent.revision(),
    )
}

fn offer_command(
    fixture: &AssignmentFixture,
    assignment_id: u128,
    target: AgentAssignmentTarget,
    node: &RegisteredDagNode,
    observed_at: i64,
) -> OfferAgentAssignment {
    offer_command_budgeted(fixture, assignment_id, target, node, observed_at, None)
}

fn offer_command_budgeted(
    fixture: &AssignmentFixture,
    assignment_id: u128,
    target: AgentAssignmentTarget,
    node: &RegisteredDagNode,
    observed_at: i64,
    credit_budget: Option<forge_domain::WorkCreditBudget>,
) -> OfferAgentAssignment {
    OfferAgentAssignment::new(
        AgentAssignmentId::from_uuid(Uuid::from_u128(assignment_id)),
        fixture.coordinator,
        target,
        fixture.goal.id(),
        fixture.goal.revision(),
        fixture.goal.timestamps().created_at(),
        node.dag_revision(),
        DagHeadRevision::INITIAL,
        node.id(),
        node.revision(),
        credit_budget,
        TimestampMillis::new(observed_at).unwrap_or_else(|_| unreachable!("valid test timestamp")),
    )
}

struct ForeignAssignmentFixture {
    activity_id: ActivityId,
    coordinator: ActivityCoordinatorActor,
    target_agent: RegisteredAgentInstance,
    goal: RegisteredGoal,
    nodes: [RegisteredDagNode; 2],
    offer: OfferAgentAssignment,
}

fn foreign_assignment_fixture(
    fixture: &mut AssignmentFixture,
    assignment_id: AgentAssignmentId,
) -> Result<ForeignAssignmentFixture, Box<dyn std::error::Error>> {
    let activity_id = ActivityId::from_uuid(Uuid::from_u128(0xA270));
    fixture.store.bootstrap_activity(&BootstrapActivity::new(
        activity_id,
        fixture.workspace_id,
        WorkspaceRevision::INITIAL,
        RuntimeInstanceId::from_uuid(Uuid::from_u128(0xA27F)),
        ts(101)?,
        ts(30)?,
    ))?;
    let coordinator_agent = bound_agent(
        0xA280,
        fixture.workspace_id,
        activity_id,
        ts(31)?,
        AuthenticatedPrincipal::TrustedStdio,
    )?;
    let target_agent = bound_agent(
        0xA281,
        fixture.workspace_id,
        activity_id,
        ts(32)?,
        AuthenticatedPrincipal::TrustedStdio,
    )?;
    let seed_connection = Connection::open(fixture.layout.database_path())?;
    seed_connection.pragma_update(None, "foreign_keys", true)?;
    for agent in [&coordinator_agent, &target_agent] {
        crate::legacy_agent_seed::seed_agent(
            &seed_connection,
            agent,
            Some(crate::workspace_agent_events::derived_event_id(
                agent.id(),
                agent.revision(),
                forge_domain::AgentEventKind::Joined,
            )),
        )?;
    }
    drop(seed_connection);
    let binding = fixture.store.claim_activity_coordinator(
        ClaimActivityCoordinator::new(
            fixture.workspace_id,
            activity_id,
            coordinator_agent.id(),
            AuthenticatedPrincipal::TrustedStdio,
            ts(33)?,
            coordinator_agent
                .session_id()
                .ok_or("foreign coordinator session missing")?,
        ),
        admitted_at()?,
    )?;
    let coordinator = ActivityCoordinatorActor::new(
        fixture.workspace_id,
        activity_id,
        coordinator_agent.id(),
        binding.revision(),
        AuthenticatedPrincipal::TrustedStdio,
        coordinator_agent
            .session_id()
            .ok_or("foreign coordinator session missing")?,
    );
    let (goal, nodes) = seed_goal_and_nodes_with_ids(
        &mut fixture.store,
        fixture.workspace_id,
        activity_id,
        coordinator,
        0xA290,
    )?;
    let offer = OfferAgentAssignment::new(
        assignment_id,
        coordinator,
        target(&target_agent),
        goal.id(),
        goal.revision(),
        goal.timestamps().created_at(),
        nodes[0].dag_revision(),
        DagHeadRevision::INITIAL,
        nodes[0].id(),
        nodes[0].revision(),
        None,
        ts(40)?,
    );
    Ok(ForeignAssignmentFixture {
        activity_id,
        coordinator,
        target_agent,
        goal,
        nodes,
        offer,
    })
}

fn assert_goal_dag_scope_unchanged(
    store: &WorkspaceStore,
    goal_a: &RegisteredGoal,
    dag_a: &crate::StoredDagRevision,
    goal_b: &RegisteredGoal,
    dag_b: &crate::StoredDagRevision,
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        store
            .get_goal(goal_a.id())?
            .ok_or("local Goal missing after seal")?
            .revision(),
        goal_a.revision()
    );
    assert_eq!(
        store
            .get_current_dag(goal_a.id())?
            .ok_or("local DAG missing after seal")?
            .head(),
        dag_a.head()
    );
    assert_eq!(
        store
            .get_goal(goal_b.id())?
            .ok_or("foreign Goal missing after seal")?
            .revision(),
        goal_b.revision()
    );
    assert_eq!(
        store
            .get_current_dag(goal_b.id())?
            .ok_or("foreign DAG missing after seal")?
            .head(),
        dag_b.head()
    );
    Ok(())
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One atomic seal regression preserves foreign work and first-sealer provenance across replay."
)]
fn offer_seal_reports_foreign_assignment_without_mutating_work_scope()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let assignment_id = AgentAssignmentId::from_uuid(Uuid::from_u128(0xA2C0));
    let foreign = foreign_assignment_fixture(&mut fixture, assignment_id)?;
    let offered = fixture
        .store
        .offer_agent_assignment(&foreign.offer, admitted_at()?)?;
    assert_eq!(offered.activity_id(), foreign.activity_id);
    assert_eq!(
        fixture
            .store
            .offer_agent_assignment(&foreign.offer, admitted_at()?)?,
        offered
    );
    let changed_offer = OfferAgentAssignment::new(
        assignment_id,
        foreign.coordinator,
        target(&foreign.target_agent),
        foreign.goal.id(),
        foreign.goal.revision(),
        foreign.goal.timestamps().created_at(),
        foreign.nodes[0].dag_revision(),
        DagHeadRevision::INITIAL,
        foreign.nodes[0].id(),
        foreign.nodes[0].revision(),
        None,
        ts(41)?,
    );
    assert!(matches!(
        fixture
            .store
            .offer_agent_assignment(&changed_offer, admitted_at()?),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::IdentityConflict
        ))
    ));
    assert!(
        fixture
            .store
            .get_agent_assignment_offer_seal_local(
                fixture.workspace_id,
                fixture.activity_id,
                assignment_id,
            )?
            .is_none(),
        "no seal row is distinct from the foreign Assignment already being present"
    );

    let goal_a = fixture
        .store
        .get_goal(fixture.goal.id())?
        .ok_or("local Goal missing")?;
    let dag_a = fixture
        .store
        .get_current_dag(goal_a.id())?
        .ok_or("local DAG missing")?;
    let goal_b = fixture
        .store
        .get_goal(foreign.goal.id())?
        .ok_or("foreign Goal missing")?;
    let dag_b = fixture
        .store
        .get_current_dag(goal_b.id())?
        .ok_or("foreign DAG missing")?;
    let sealed = fixture.store.seal_agent_assignment_offer_authorized(
        fixture.workspace_id,
        fixture.activity_id,
        assignment_id,
        fixture.coordinator,
        ts(50)?,
    )?;
    let present = sealed
        .current_assignment()
        .ok_or("foreign Assignment should remain present")?;
    assert_eq!(sealed.requested_activity_id(), fixture.activity_id);
    assert_eq!(sealed.sealed_at(), ts(50)?);
    assert_eq!(
        sealed.seal_authority(),
        AgentAssignmentOfferSealAuthority::Coordinator {
            agent_id: fixture.coordinator_agent.id(),
            session_id: fixture.coordinator.session_id(),
            expected_coordinator_revision: fixture.coordinator.expected_revision(),
        }
    );
    assert_eq!(present.activity_id(), foreign.activity_id);
    assert_eq!(
        present.goal_created_at(),
        foreign.goal.timestamps().created_at()
    );
    assert_eq!(present.state(), AgentAssignmentState::Offered);
    assert!(!present.cancellation_requested());
    assert!(present.result().is_none());
    assert_goal_dag_scope_unchanged(&fixture.store, &goal_a, &dag_a, &goal_b, &dag_b)?;

    let replayed = fixture.store.seal_agent_assignment_offer_local(
        fixture.workspace_id,
        fixture.activity_id,
        assignment_id,
        ts(51)?,
    )?;
    assert_eq!(replayed.sealed_at(), ts(50)?);
    assert_eq!(replayed.seal_authority(), sealed.seal_authority());
    assert_eq!(replayed.current_assignment(), Some(present));
    assert_eq!(
        fixture.store.get_agent_assignment_offer_seal_local(
            fixture.workspace_id,
            fixture.activity_id,
            assignment_id,
        )?,
        Some(sealed),
        "exact readback returns the immutable first seal and current global row"
    );
    let root = fixture.layout.workspace_root().to_path_buf();
    drop(fixture.store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn offer_seal_survives_assignment_deletion_and_blocks_delayed_local_offer()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let assignment_id = AgentAssignmentId::from_uuid(Uuid::from_u128(0xA2C0));
    let foreign = foreign_assignment_fixture(&mut fixture, assignment_id)?;
    let _ = fixture
        .store
        .offer_agent_assignment(&foreign.offer, admitted_at()?)?;
    let delayed_local_offer = OfferAgentAssignment::new(
        assignment_id,
        fixture.coordinator,
        target(&fixture.target_a),
        fixture.goal.id(),
        fixture.goal.revision(),
        fixture.goal.timestamps().created_at(),
        fixture.nodes[0].dag_revision(),
        DagHeadRevision::INITIAL,
        fixture.nodes[0].id(),
        fixture.nodes[0].revision(),
        None,
        ts(60)?,
    );
    let sealed = fixture.store.seal_agent_assignment_offer_local(
        fixture.workspace_id,
        fixture.activity_id,
        assignment_id,
        ts(50)?,
    )?;
    let present = sealed
        .current_assignment()
        .ok_or("foreign Assignment should remain present")?;
    assert_eq!(
        sealed.seal_authority(),
        AgentAssignmentOfferSealAuthority::LocalOperator
    );
    assert_eq!(present.activity_id(), foreign.activity_id);
    assert_eq!(present.state(), AgentAssignmentState::Offered);
    assert!(!present.cancellation_requested());
    let coordinator_replay = fixture.store.seal_agent_assignment_offer_authorized(
        fixture.workspace_id,
        fixture.activity_id,
        assignment_id,
        fixture.coordinator,
        ts(51)?,
    )?;
    assert_eq!(coordinator_replay.sealed_at(), ts(50)?);
    assert_eq!(
        coordinator_replay.seal_authority(),
        AgentAssignmentOfferSealAuthority::LocalOperator
    );

    let root = fixture.layout.workspace_root().to_path_buf();
    let layout =
        WorkspaceStateLayout::inspect_existing(&root)?.ok_or("existing Workspace state missing")?;
    drop(fixture.store);
    let delete_connection = Connection::open(fixture.layout.database_path())?;
    delete_connection.pragma_update(None, "foreign_keys", true)?;
    assert_eq!(
        delete_connection.execute(
            "DELETE FROM agent_assignments WHERE assignment_id = ?1",
            params![assignment_id.into_uuid().as_bytes()],
        )?,
        1
    );
    drop(delete_connection);

    let mut reopened = WorkspaceStore::open_existing(&layout)?;
    let absent_now_sealed = reopened
        .get_agent_assignment_offer_seal_local(
            fixture.workspace_id,
            fixture.activity_id,
            assignment_id,
        )?
        .ok_or("seal should survive Assignment deletion and reopen")?;
    assert_eq!(absent_now_sealed.sealed_at(), ts(50)?);
    assert_eq!(
        absent_now_sealed.seal_authority(),
        AgentAssignmentOfferSealAuthority::LocalOperator
    );
    assert!(absent_now_sealed.absent_now_sealed());
    assert!(matches!(
        reopened.offer_agent_assignment(&delayed_local_offer, admitted_at()?),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::OfferAdmissionSealed {
                activity_id,
                assignment_id: blocked_id,
            }
        )) if activity_id == fixture.activity_id && blocked_id == assignment_id
    ));
    let foreign_reoffer = reopened.offer_agent_assignment(&foreign.offer, admitted_at()?)?;
    assert_eq!(foreign_reoffer.activity_id(), foreign.activity_id);
    let current_foreign = reopened
        .get_agent_assignment_offer_seal_local(
            fixture.workspace_id,
            fixture.activity_id,
            assignment_id,
        )?
        .and_then(|snapshot| snapshot.current_assignment().cloned())
        .ok_or("foreign Activity's independent admission remains available")?;
    assert_eq!(current_foreign.activity_id(), foreign.activity_id);

    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

fn close_fresh_activity_with_coordinator(
    fixture: &mut AssignmentFixture,
    activity_id: ActivityId,
    owner: forge_domain::RuntimeInstanceId,
) -> Result<ActivityCoordinatorActor, Box<dyn std::error::Error>> {
    let leased = fixture.store.bootstrap_activity(&BootstrapActivity::new(
        activity_id,
        fixture.workspace_id,
        WorkspaceRevision::INITIAL,
        owner,
        ts(100)?,
        ts(70)?,
    ))?;
    let coordinator_agent = bound_agent(
        0xA2D2,
        fixture.workspace_id,
        activity_id,
        ts(71)?,
        AuthenticatedPrincipal::TrustedStdio,
    )?;
    let seed_connection = Connection::open(fixture.layout.database_path())?;
    seed_connection.pragma_update(None, "foreign_keys", true)?;
    crate::legacy_agent_seed::seed_agent(
        &seed_connection,
        &coordinator_agent,
        Some(crate::workspace_agent_events::derived_event_id(
            coordinator_agent.id(),
            coordinator_agent.revision(),
            forge_domain::AgentEventKind::Joined,
        )),
    )?;
    drop(seed_connection);
    let coordinator_session = coordinator_agent
        .session_id()
        .ok_or("closed Activity Coordinator session missing")?;
    let binding = fixture.store.claim_activity_coordinator(
        ClaimActivityCoordinator::new(
            fixture.workspace_id,
            activity_id,
            coordinator_agent.id(),
            AuthenticatedPrincipal::TrustedStdio,
            ts(72)?,
            coordinator_session,
        ),
        ts(99)?,
    )?;
    let coordinator = ActivityCoordinatorActor::new(
        fixture.workspace_id,
        activity_id,
        coordinator_agent.id(),
        binding.revision(),
        AuthenticatedPrincipal::TrustedStdio,
        coordinator_session,
    );
    let closed = fixture.store.close_activity(&CloseActivity::new(
        activity_id,
        owner,
        leased.lease_revision(),
        ts(80)?,
    ))?;
    assert_eq!(closed.state(), forge_domain::ActivityState::Closed);
    Ok(coordinator)
}

#[test]
fn closed_activity_offer_seal_recovery_requires_local_operator()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let closed_activity_id = ActivityId::from_uuid(Uuid::from_u128(0xA2D1));
    let owner = forge_domain::RuntimeInstanceId::from_uuid(Uuid::from_u128(0xA2D0));
    let coordinator =
        close_fresh_activity_with_coordinator(&mut fixture, closed_activity_id, owner)?;
    let assignment_id = AgentAssignmentId::from_uuid(Uuid::from_u128(0xA2D3));
    assert!(matches!(
        fixture.store.seal_agent_assignment_offer_authorized(
            fixture.workspace_id,
            closed_activity_id,
            assignment_id,
            coordinator,
            ts(81)?,
        ),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::Coordinator(_)
        ))
    ));
    let sealed = fixture.store.seal_agent_assignment_offer_local(
        fixture.workspace_id,
        closed_activity_id,
        assignment_id,
        ts(82)?,
    )?;
    assert!(sealed.absent_now_sealed());
    assert_eq!(
        sealed.seal_authority(),
        AgentAssignmentOfferSealAuthority::LocalOperator
    );
    assert!(matches!(
        fixture.store.get_agent_assignment_offer_seal_authorized(
            fixture.workspace_id,
            closed_activity_id,
            assignment_id,
            coordinator,
            ts(83)?,
        ),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::Coordinator(_)
        ))
    ));
    assert_eq!(
        fixture
            .store
            .get_agent_assignment_offer_seal_local(
                fixture.workspace_id,
                closed_activity_id,
                assignment_id,
            )?
            .as_ref(),
        Some(&sealed)
    );

    let root = fixture.layout.workspace_root().to_path_buf();
    drop(fixture.store);
    fs::remove_dir_all(root)?;
    Ok(())
}

fn install_delegation_seal(
    store: &mut WorkspaceStore,
    seed: u128,
    at: i64,
) -> Result<crate::AgentOperationsDelegation, Box<dyn std::error::Error>> {
    let freeze = store.freeze_agent_operations(&crate::AgentOperationsFreezeRequest::new(
        Uuid::from_u128(seed),
        Uuid::from_u128(seed + 1),
        ts(at)?,
    )?)?;
    Ok(store.delegate_agent_operations(&freeze, [0x5C; 32], ts(at + 1)?)?)
}

fn assert_node_assignment_snapshot(
    store: &WorkspaceStore,
    snapshot: &crate::DagNodeAssignmentSnapshot,
    scope: crate::DagNodeEvidenceScope,
    expected_head: crate::DagHead,
    expected_node_revision: forge_domain::DagNodeRevision,
    expected_assignment: Option<forge_domain::AgentAssignmentSummary>,
) -> Result<(), Box<dyn std::error::Error>> {
    let workspace = store.workspace()?;
    let goal = store.get_goal(scope.goal_id())?.ok_or("goal missing")?;
    let activity = store
        .get_activity(goal.activity_id())?
        .ok_or("activity missing")?;
    let requested_dag = store
        .get_dag_revision(scope.goal_id(), scope.dag_revision())?
        .ok_or("requested DAG revision missing")?;
    assert_eq!(snapshot.workspace_id(), workspace.id());
    assert_eq!(snapshot.activity_id(), activity.id());
    assert_eq!(snapshot.goal_revision(), goal.revision());
    assert_eq!(snapshot.goal_created_at(), goal.timestamps().created_at());
    assert_eq!(
        snapshot.dag_base_goal_revision(),
        requested_dag.revision().base_goal_revision()
    );
    assert_eq!(snapshot.scope(), scope);
    assert_eq!(snapshot.head(), expected_head);
    assert_eq!(snapshot.node_revision(), expected_node_revision);
    assert_eq!(snapshot.assignment(), expected_assignment);
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "One lifecycle regression observes exact assignment state across offer, DAG advance, and reopen."
)]
#[test]
fn two_participants_claim_distinct_nodes_without_moving_main_focus_and_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let main_before = fixture
        .store
        .get_agent(fixture.coordinator_agent.id())?
        .ok_or("coordinator missing")?;
    let scope_a = crate::DagNodeEvidenceScope::new(
        fixture.goal.id(),
        fixture.nodes[0].dag_revision(),
        fixture.nodes[0].id(),
    );
    let scope_b = crate::DagNodeEvidenceScope::new(
        fixture.goal.id(),
        fixture.nodes[1].dag_revision(),
        fixture.nodes[1].id(),
    );
    let initial_head = fixture
        .store
        .get_current_dag(fixture.goal.id())?
        .ok_or("initial DAG missing")?
        .head();
    let runner_session = fixture
        .target_a
        .session_id()
        .ok_or("target A session missing")?;
    let submitted_session = fixture
        .target_b
        .session_id()
        .ok_or("target B session missing")?;
    let offered_a = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA270,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
        ),
        admitted_at()?,
    )?;
    let offered_b = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA271,
            target(&fixture.target_b),
            &fixture.nodes[1],
            11,
        ),
        admitted_at()?,
    )?;
    let offered_snapshot = fixture
        .store
        .dag_node_assignment_snapshot(scope_a)?
        .ok_or("offered node snapshot missing")?;
    assert_node_assignment_snapshot(
        &fixture.store,
        &offered_snapshot,
        scope_a,
        initial_head,
        fixture.nodes[0].revision(),
        Some(offered_a.summary(0)),
    )?;
    let corruption_layout = WorkspaceStateLayout::inspect_existing(&fixture.root)?
        .ok_or("assignment fixture layout missing")?;
    let corruption = Connection::open(corruption_layout.database_path())?;
    let goal_created_at_ms = fixture.goal.timestamps().created_at().get();
    corruption.execute(
        "UPDATE agent_assignments SET goal_created_at_ms = ?1 WHERE assignment_id = ?2",
        params![
            goal_created_at_ms + 1,
            offered_a.id().into_uuid().as_bytes()
        ],
    )?;
    assert!(matches!(
        fixture.store.dag_node_assignment_snapshot(scope_a),
        Err(crate::WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::GoalConflict
        ))
    ));
    corruption.execute(
        "UPDATE agent_assignments SET goal_created_at_ms = ?1 WHERE assignment_id = ?2",
        params![goal_created_at_ms, offered_a.id().into_uuid().as_bytes()],
    )?;
    drop(corruption);
    let offered_summary = offered_snapshot.assignment().ok_or("assignment missing")?;
    assert_eq!(offered_summary.target_agent_id(), fixture.target_a.id());
    assert_eq!(offered_summary.target_session_id(), runner_session);
    assert_eq!(offered_summary.state(), AgentAssignmentState::Offered);
    assert!(!offered_summary.cancellation_requested());

    let claimed_a = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered_a.id(),
            target(&fixture.target_a),
            offered_a.revision(),
            ts(12)?,
        ),
        admitted_at()?,
    )?;
    let claimed_b = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered_b.id(),
            target(&fixture.target_b),
            offered_b.revision(),
            ts(13)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(claimed_a.state(), AgentAssignmentState::Running);
    assert_eq!(claimed_b.state(), AgentAssignmentState::Running);
    // Each claim starts its Pending DAG node, and RegisteredDagNode::start
    // advances that node's revision exactly once.
    let runner_node_revision = fixture.nodes[0].revision().checked_next()?;
    let submitter_node_revision = fixture.nodes[1].revision().checked_next()?;
    assert_eq!(
        fixture.store.get_agent(fixture.coordinator_agent.id())?,
        Some(main_before)
    );
    assert_eq!(
        fixture
            .store
            .get_agent(fixture.target_a.id())?
            .ok_or("target A missing")?
            .focus()
            .node()
            .ok_or("target A focus missing")?
            .node_id(),
        fixture.nodes[0].id()
    );
    assert_eq!(
        fixture
            .store
            .get_agent(fixture.target_b.id())?
            .ok_or("target B missing")?
            .focus()
            .node()
            .ok_or("target B focus missing")?
            .node_id(),
        fixture.nodes[1].id()
    );
    let cancelled_a = fixture
        .store
        .cancel_agent_assignment(&CancelAgentAssignment::new(
            claimed_a.id(),
            fixture.coordinator,
            claimed_a.revision(),
            ts(14)?,
        ))?;
    assert_eq!(cancelled_a.state(), AgentAssignmentState::Running);
    assert!(cancelled_a.cancellation_requested());
    let current_target_b = target(
        &fixture
            .store
            .get_agent(fixture.target_b.id())?
            .ok_or("target B missing after claim")?,
    );
    let submitted_b = fixture.store.submit_agent_assignment(
        &SubmitAgentAssignment::new(
            claimed_b.id(),
            current_target_b,
            claimed_b.revision(),
            AgentAssignmentResult::new(
                "bounded participant report".to_owned(),
                vec![AgentAssignmentSourceRef::Url(
                    AgentAssignmentSourceUrl::new("https://example.test/node-b".to_owned())?,
                )],
                None,
            )?,
            ts(15)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(submitted_b.state(), AgentAssignmentState::Submitted);

    let next_number = DagRevisionNumber::new(2)?;
    let next_definitions = fixture
        .nodes
        .iter()
        .map(|node| node.definition().clone())
        .collect::<Vec<_>>();
    let next_dag = DagRevision::new(
        DagRevisionId::from_uuid(Uuid::from_u128(0xA262)),
        fixture.goal.id(),
        fixture.goal.revision(),
        next_number,
        Some(initial_head.dag_revision()),
        next_definitions,
        Vec::new(),
        ts(16)?,
    )?;
    let next_nodes = [
        RegisteredDagNode::create(
            fixture.goal.id(),
            next_number,
            fixture.nodes[0].definition().clone(),
            ts(16)?,
        ),
        RegisteredDagNode::create(
            fixture.goal.id(),
            next_number,
            fixture.nodes[1].definition().clone(),
            ts(16)?,
        ),
    ];
    let advanced_dag = fixture.store.insert_dag_revision(
        &next_dag,
        &next_nodes,
        &[],
        Some(initial_head.revision()),
    )?;
    assert_eq!(advanced_dag.head().dag_revision(), next_number);

    let mut goal_connection = Connection::open(corruption_layout.database_path())?;
    let current_goal = crate::workspace_goals::get_goal(&goal_connection, fixture.goal.id())?
        .ok_or("Goal missing before revision advance")?;
    let paused_goal = current_goal.pause(current_goal.revision(), ts(17)?)?;
    let paused_goal = crate::workspace_goals::update_goal(
        &mut goal_connection,
        &paused_goal,
        current_goal.revision(),
    )?;
    drop(goal_connection);

    let historical_snapshot_a = fixture
        .store
        .dag_node_assignment_snapshot(scope_a)?
        .ok_or("historical running node snapshot missing")?;
    assert_node_assignment_snapshot(
        &fixture.store,
        &historical_snapshot_a,
        scope_a,
        advanced_dag.head(),
        runner_node_revision,
        Some(cancelled_a.summary(0)),
    )?;
    assert_eq!(
        historical_snapshot_a.goal_revision(),
        paused_goal.revision()
    );
    assert_eq!(
        historical_snapshot_a.dag_base_goal_revision(),
        GoalRevision::INITIAL
    );
    assert_ne!(
        historical_snapshot_a.goal_revision(),
        historical_snapshot_a.dag_base_goal_revision()
    );
    assert_ne!(
        historical_snapshot_a.head().dag_revision(),
        scope_a.dag_revision()
    );
    let historical_a = historical_snapshot_a
        .assignment()
        .ok_or("assignment missing")?;
    assert_eq!(historical_a.target_agent_id(), fixture.target_a.id());
    assert_eq!(historical_a.target_session_id(), runner_session);
    assert_eq!(historical_a.state(), AgentAssignmentState::Running);
    assert!(historical_a.cancellation_requested());

    let historical_snapshot_b = fixture
        .store
        .dag_node_assignment_snapshot(scope_b)?
        .ok_or("historical submitted node snapshot missing")?;
    assert_node_assignment_snapshot(
        &fixture.store,
        &historical_snapshot_b,
        scope_b,
        advanced_dag.head(),
        submitter_node_revision,
        Some(submitted_b.summary(1)),
    )?;
    let historical_b = historical_snapshot_b
        .assignment()
        .ok_or("assignment missing")?;
    assert_eq!(historical_b.target_agent_id(), fixture.target_b.id());
    assert_eq!(historical_b.target_session_id(), submitted_session);
    assert_eq!(historical_b.state(), AgentAssignmentState::Submitted);
    assert!(!historical_b.cancellation_requested());

    let new_scope =
        crate::DagNodeEvidenceScope::new(fixture.goal.id(), next_number, next_nodes[0].id());
    let new_node_snapshot = fixture
        .store
        .dag_node_assignment_snapshot(new_scope)?
        .ok_or("unassigned new node snapshot missing")?;
    assert_node_assignment_snapshot(
        &fixture.store,
        &new_node_snapshot,
        new_scope,
        advanced_dag.head(),
        next_nodes[0].revision(),
        None,
    )?;
    let missing_node_scope = crate::DagNodeEvidenceScope::new(
        fixture.goal.id(),
        next_number,
        DagNodeId::from_uuid(Uuid::from_u128(0xA2FC)),
    );
    assert!(
        fixture
            .store
            .dag_node_assignment_snapshot(missing_node_scope)?
            .is_none()
    );

    drop(fixture.store);
    let existing =
        WorkspaceStateLayout::inspect_existing(&fixture.root)?.ok_or("layout missing")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(
        reopened.get_agent_assignment(cancelled_a.id())?.as_ref(),
        Some(&cancelled_a)
    );
    assert_eq!(
        reopened.get_agent_assignment(submitted_b.id())?.as_ref(),
        Some(&submitted_b)
    );
    let reopened_snapshot_a = reopened
        .dag_node_assignment_snapshot(scope_a)?
        .ok_or("reopened historical node snapshot missing")?;
    assert_node_assignment_snapshot(
        &reopened,
        &reopened_snapshot_a,
        scope_a,
        advanced_dag.head(),
        runner_node_revision,
        Some(cancelled_a.summary(0)),
    )?;
    let reopened_snapshot_b = reopened
        .dag_node_assignment_snapshot(scope_b)?
        .ok_or("reopened submitted node snapshot missing")?;
    assert_node_assignment_snapshot(
        &reopened,
        &reopened_snapshot_b,
        scope_b,
        advanced_dag.head(),
        submitter_node_revision,
        Some(submitted_b.summary(1)),
    )?;
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "One regression enumerates all independent claim admission fences in one lifecycle trace."
)]
#[test]
fn claim_fences_wrong_session_stale_coordinator_goal_dag_and_duplicate()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let offered = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA280,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
        ),
        admitted_at()?,
    )?;
    let wrong_target = AgentAssignmentTarget::new(
        fixture.target_a.id(),
        AgentSessionId::from_uuid(Uuid::from_u128(0xA2FF)),
        fixture.target_a.principal(),
        fixture.target_a.revision(),
    );
    assert!(matches!(
        fixture.store.claim_agent_assignment(
            &ClaimAgentAssignment::new(offered.id(), wrong_target, offered.revision(), ts(11)?,),
            admitted_at()?
        ),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::TargetConflict
        ))
    ));
    assert_eq!(
        fixture
            .store
            .get_agent_assignment(offered.id())?
            .map(|row| row.state()),
        Some(AgentAssignmentState::Offered)
    );

    let stale_coordinator = ActivityCoordinatorActor::new(
        fixture.workspace_id,
        fixture.activity_id,
        fixture.coordinator_agent.id(),
        forge_domain::ActivityCoordinatorRevision::new(99)?,
        fixture.coordinator.principal(),
        fixture.coordinator.session_id(),
    );
    let stale_offer = OfferAgentAssignment::new(
        AgentAssignmentId::from_uuid(Uuid::from_u128(0xA281)),
        stale_coordinator,
        target(&fixture.target_b),
        fixture.goal.id(),
        fixture.goal.revision(),
        fixture.goal.timestamps().created_at(),
        fixture.nodes[1].dag_revision(),
        DagHeadRevision::INITIAL,
        fixture.nodes[1].id(),
        fixture.nodes[1].revision(),
        None,
        ts(12)?,
    );
    assert!(matches!(
        fixture
            .store
            .offer_agent_assignment(&stale_offer, admitted_at()?),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::Coordinator(_)
        ))
    ));
    let stale_goal = OfferAgentAssignment::new(
        AgentAssignmentId::from_uuid(Uuid::from_u128(0xA282)),
        fixture.coordinator,
        target(&fixture.target_b),
        fixture.goal.id(),
        GoalRevision::new(2)?,
        fixture.goal.timestamps().created_at(),
        fixture.nodes[1].dag_revision(),
        DagHeadRevision::INITIAL,
        fixture.nodes[1].id(),
        fixture.nodes[1].revision(),
        None,
        ts(13)?,
    );
    assert!(matches!(
        fixture
            .store
            .offer_agent_assignment(&stale_goal, admitted_at()?),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::GoalConflict
        ))
    ));
    let stale_dag = OfferAgentAssignment::new(
        AgentAssignmentId::from_uuid(Uuid::from_u128(0xA283)),
        fixture.coordinator,
        target(&fixture.target_b),
        fixture.goal.id(),
        fixture.goal.revision(),
        fixture.goal.timestamps().created_at(),
        fixture.nodes[1].dag_revision(),
        DagHeadRevision::new(99)?,
        fixture.nodes[1].id(),
        fixture.nodes[1].revision(),
        None,
        ts(14)?,
    );
    assert!(matches!(
        fixture
            .store
            .offer_agent_assignment(&stale_dag, admitted_at()?),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::DagConflict
        ))
    ));
    let claimed = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered.id(),
            target(&fixture.target_a),
            offered.revision(),
            ts(15)?,
        ),
        admitted_at()?,
    )?;
    let duplicate = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            claimed.id(),
            target(&fixture.target_a),
            offered.revision(),
            ts(16)?,
        ),
        admitted_at()?,
    );
    assert!(matches!(
        duplicate,
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::Agent(_)
        ))
    ));
    assert_eq!(
        fixture
            .store
            .get_agent_assignment(claimed.id())?
            .map(|row| row.state()),
        Some(AgentAssignmentState::Running)
    );
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "One regression keeps submission validation and cancellation/effect acknowledgement as one lifecycle trace."
)]
#[test]
fn result_sources_are_goal_validated_and_running_cancel_waits_for_effect_ack()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let offered = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA290,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
        ),
        admitted_at()?,
    )?;
    let claimed = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered.id(),
            target(&fixture.target_a),
            offered.revision(),
            ts(11)?,
        ),
        admitted_at()?,
    )?;
    let current_target = target(
        &fixture
            .store
            .get_agent(fixture.target_a.id())?
            .ok_or("target missing after claim")?,
    );
    let invalid_source = AgentAssignmentResult::new(
        "report".to_owned(),
        vec![AgentAssignmentSourceRef::Provenance(
            forge_domain::GoalEvidenceRef::Execution(forge_domain::ExecutionId::from_uuid(
                Uuid::from_u128(0xA2EE),
            )),
        )],
        None,
    )?;
    assert!(matches!(
        fixture.store.submit_agent_assignment(
            &SubmitAgentAssignment::new(
                claimed.id(),
                current_target,
                claimed.revision(),
                invalid_source,
                ts(12)?,
            ),
            admitted_at()?
        ),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::EvidenceMissing(_)
        ))
    ));
    let valid_result = AgentAssignmentResult::new(
        "bounded participant report".to_owned(),
        vec![AgentAssignmentSourceRef::Url(
            AgentAssignmentSourceUrl::new("https://example.test/source".to_owned())?,
        )],
        None,
    )?;
    let submitted = fixture.store.submit_agent_assignment(
        &SubmitAgentAssignment::new(
            claimed.id(),
            current_target,
            claimed.revision(),
            valid_result,
            ts(13)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(submitted.state(), AgentAssignmentState::Submitted);
    assert_eq!(
        submitted.result().map(AgentAssignmentResult::report),
        Some("bounded participant report")
    );
    assert!(matches!(
        fixture.store.submit_agent_assignment(
            &SubmitAgentAssignment::new(
                submitted.id(),
                current_target,
                submitted.revision(),
                AgentAssignmentResult::new("changed".to_owned(), Vec::new(), None)?,
                ts(14)?,
            ),
            admitted_at()?
        ),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::Transition(
                forge_domain::AgentAssignmentTransitionError::InvalidState
            )
        ))
    ));

    let offered_cancel = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA291,
            target(&fixture.target_b),
            &fixture.nodes[1],
            15,
        ),
        admitted_at()?,
    )?;
    let claimed_cancel = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered_cancel.id(),
            target(&fixture.target_b),
            offered_cancel.revision(),
            ts(16)?,
        ),
        admitted_at()?,
    )?;
    let current_target_b = target(
        &fixture
            .store
            .get_agent(fixture.target_b.id())?
            .ok_or("target B missing after claim")?,
    );
    let external = rusqlite::Connection::open(fixture.layout.database_path())?;
    external.execute(
        "INSERT INTO writer_leases (
            lease_id, workspace_id, activity_id, agent_id, state,
            acquired_at_ms, updated_at_ms, lease_until_ms, revision
         ) VALUES (?1, ?2, ?3, ?4, 0, 20, 20, 1000, 1)",
        rusqlite::params![
            Uuid::from_u128(0xA2F0).as_bytes(),
            fixture.workspace_id.into_uuid().as_bytes(),
            fixture.activity_id.into_uuid().as_bytes(),
            fixture.target_b.id().into_uuid().as_bytes(),
        ],
    )?;
    drop(external);
    let requested = fixture
        .store
        .cancel_agent_assignment(&CancelAgentAssignment::new(
            claimed_cancel.id(),
            fixture.coordinator,
            claimed_cancel.revision(),
            ts(21)?,
        ))?;
    assert_eq!(requested.state(), AgentAssignmentState::Running);
    assert!(requested.cancellation_requested());
    assert!(matches!(
        fixture.store.acknowledge_agent_assignment_cancellation(
            &AcknowledgeAgentAssignmentCancellation::new(
                requested.id(),
                current_target_b,
                requested.revision(),
                ts(22)?,
            ),
        ),
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::NoActiveEffects
        ))
    ));
    let cleanup = rusqlite::Connection::open(fixture.layout.database_path())?;
    cleanup.execute(
        "DELETE FROM writer_leases WHERE lease_id = ?1",
        rusqlite::params![Uuid::from_u128(0xA2F0).as_bytes()],
    )?;
    drop(cleanup);
    let cancelled = fixture.store.acknowledge_agent_assignment_cancellation(
        &AcknowledgeAgentAssignmentCancellation::new(
            requested.id(),
            current_target_b,
            requested.revision(),
            ts(23)?,
        ),
    )?;
    assert_eq!(cancelled.state(), AgentAssignmentState::Cancelled);
    drop(fixture.store);
    let existing =
        WorkspaceStateLayout::inspect_existing(&fixture.root)?.ok_or("layout missing")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(
        reopened
            .get_agent_assignment(submitted.id())?
            .and_then(|row| row.result().map(|result| result.report().to_owned())),
        Some("bounded participant report".to_owned())
    );
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn credit_budget_round_trips_and_rejects_out_of_band_values()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    for (seed, at, budget, expected) in [
        (
            0xA2A0,
            10,
            Some(forge_domain::WorkCreditBudget::One),
            Some(1_i64),
        ),
        (
            0xA2A1,
            20,
            Some(forge_domain::WorkCreditBudget::Three),
            Some(3_i64),
        ),
        (
            0xA2A2,
            30,
            Some(forge_domain::WorkCreditBudget::Five),
            Some(5_i64),
        ),
    ] {
        let offered = fixture.store.offer_agent_assignment(
            &offer_command_budgeted(
                &fixture,
                seed,
                target(&fixture.target_a),
                &fixture.nodes[0],
                10,
                budget,
            ),
            admitted_at()?,
        )?;
        assert_eq!(offered.credit_budget(), budget);
        let assignment_id = offered.id();
        let offered_revision = offered.revision();
        assert_eq!(
            fixture.store.get_agent_assignment(assignment_id)?,
            Some(offered),
            "the frozen budget must survive a durable read-back"
        );
        let stored = stored_budget(&fixture.layout.database_path(), assignment_id)?;
        assert_eq!(stored, expected);
        // Cancel frees the single active target/node pair for the next
        // budget case.
        let cancelled = fixture
            .store
            .cancel_agent_assignment(&CancelAgentAssignment::new(
                assignment_id,
                fixture.coordinator,
                offered_revision,
                ts(at)?,
            ))?;
        assert_eq!(cancelled.state(), AgentAssignmentState::Cancelled);
    }
    let unbudgeted = fixture.store.offer_agent_assignment(
        &offer_command_budgeted(
            &fixture,
            0xA2A3,
            target(&fixture.target_a),
            &fixture.nodes[0],
            40,
            None,
        ),
        admitted_at()?,
    )?;
    assert_eq!(unbudgeted.credit_budget(), None);
    let stored = stored_budget(&fixture.layout.database_path(), unbudgeted.id())?;
    assert_eq!(stored, None, "a credit-ineligible offer must store NULL");

    assert_credit_budget_check_rejects_two(&fixture.layout.database_path())?;
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

/// The column CHECK is the last line of defense behind the domain
/// constructor: only NULL/1/3/5 may be persisted.
fn assert_credit_budget_check_rejects_two(
    database: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let forbidden = Connection::open(database)?.execute(
        "INSERT INTO agent_assignments (
            assignment_id, workspace_id, activity_id, goal_id, goal_created_at_ms,
            goal_revision, dag_revision, dag_head_revision, node_id, node_revision,
            coordinator_agent_id, coordinator_session_id, coordinator_principal_kind,
            coordinator_principal_id, coordinator_revision, target_agent_id,
            target_session_id, target_principal_kind, target_principal_id,
            target_agent_revision, state, cancellation_requested, created_at_ms,
            updated_at_ms, revision, credit_budget
         ) VALUES (?1, ?2, ?3, ?4, 1, 1, 1, 1, ?5, 1, ?6, ?7, 0, NULL, 1,
            ?8, ?9, 0, NULL, 1, 0, 0, 1, 1, 1, 2)",
        params![
            Uuid::from_u128(0xA2A9).as_bytes(),
            Uuid::from_u128(0xA200).as_bytes(),
            Uuid::from_u128(0xA201).as_bytes(),
            Uuid::from_u128(0xA240).as_bytes(),
            Uuid::from_u128(0xA251).as_bytes(),
            Uuid::from_u128(0xA210).as_bytes(),
            Uuid::from_u128(0xA210 + 0x5000).as_bytes(),
            Uuid::from_u128(0xA230).as_bytes(),
            Uuid::from_u128(0xA230 + 0x5000).as_bytes(),
        ],
    );
    assert!(
        forbidden.is_err(),
        "credit_budget = 2 must be rejected by the column CHECK"
    );
    Ok(())
}

fn stored_budget(
    database: &std::path::Path,
    assignment_id: AgentAssignmentId,
) -> Result<Option<i64>, Box<dyn std::error::Error>> {
    let connection = Connection::open(database)?;
    let stored = connection
        .query_row(
            "SELECT credit_budget FROM agent_assignments WHERE assignment_id = ?1",
            params![assignment_id.into_uuid().as_bytes()],
            |row| row.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten();
    drop(connection);
    Ok(stored)
}

fn submitted_assignment_with_budget(
    fixture: &mut AssignmentFixture,
    seed: u128,
    budget: Option<forge_domain::WorkCreditBudget>,
    report: &str,
    sources: Vec<AgentAssignmentSourceRef>,
) -> Result<RegisteredAgentAssignment, Box<dyn std::error::Error>> {
    let offered = fixture.store.offer_agent_assignment(
        &offer_command_budgeted(
            fixture,
            seed,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
            budget,
        ),
        admitted_at()?,
    )?;
    let claimed = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered.id(),
            target(&fixture.target_a),
            offered.revision(),
            ts(11)?,
        ),
        admitted_at()?,
    )?;
    let current_target = target(
        &fixture
            .store
            .get_agent(fixture.target_a.id())?
            .ok_or("target missing after claim")?,
    );
    let submitted = fixture.store.submit_agent_assignment(
        &SubmitAgentAssignment::new(
            claimed.id(),
            current_target,
            claimed.revision(),
            AgentAssignmentResult::new(report.to_owned(), sources, None)?,
            ts(12)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(submitted.state(), AgentAssignmentState::Submitted);
    Ok(submitted)
}

#[test]
fn submit_emits_exactly_one_assignment_submitted_fact_with_exact_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let delegation = install_delegation_seal(&mut fixture.store, 0xA2A8, 8)?;
    let sources = linked_submission_sources(&fixture)?;
    let submitted = submitted_assignment_with_budget(
        &mut fixture,
        0xA2A9,
        Some(forge_domain::WorkCreditBudget::Three),
        "bounded participant report",
        sources,
    )?;
    let facts = fixture.store.effect_fact_outbox(0, 64)?;
    assert_eq!(facts.len(), 2, "offer + submit emit exactly two facts");
    assert!(matches!(
        facts[0].fact(),
        crate::EffectFact::AssignmentOffered(_)
    ));
    let crate::EffectFact::AssignmentSubmitted(fact) = facts[1].fact() else {
        return Err("the submit must emit an assignment-submitted fact".into());
    };
    assert_eq!(facts[1].sequence(), 2);
    assert_eq!(facts[1].migration_id(), delegation.migration_id());
    assert_eq!(facts[1].destination_id(), delegation.destination_id());
    assert_eq!(facts[1].workspace_id(), fixture.workspace_id);
    assert_eq!(fact.assignment_id(), submitted.id());
    assert_eq!(fact.workspace_id(), fixture.workspace_id);
    assert_eq!(fact.activity_id(), fixture.activity_id);
    assert_eq!(fact.goal_id(), fixture.goal.id());
    assert_eq!(fact.node_id(), fixture.nodes[0].id());
    assert_eq!(fact.target_agent_id(), fixture.target_a.id());
    assert_eq!(fact.target_session_id(), fixture.target_a.session_id());
    assert_eq!(fact.source_count(), 2);
    assert_eq!(fact.source_kinds(), Some([0, 1].as_slice()));
    assert!(fact.source_digests().is_some());
    assert_eq!(
        fact.result_digest(),
        Some(sha2::Sha256::digest("bounded participant report".as_bytes()).into())
    );
    assert_eq!(fact.submitted_at(), ts(12)?);
    assert_submitted_exact_replay_then_conflict(&fixture, submitted.id())?;
    let digest = fact
        .source_digests()
        .ok_or("submitted source digests missing")?;
    let hex_digest = digest.iter().fold(String::new(), |mut out, b| {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02X}"));
        out
    });
    assert_eq!(
        hex_digest,
        "6570D12AA8C1D82E0E7379267E29E144A8BAA51AE0E449B443C98893618C25E9"
    );
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

fn linked_submission_sources(
    fixture: &AssignmentFixture,
) -> Result<Vec<AgentAssignmentSourceRef>, Box<dyn std::error::Error>> {
    let evidence_id = Uuid::from_u128(7);
    let connection = Connection::open(fixture.layout.database_path())?;
    connection.pragma_update(None, "foreign_keys", true)?;
    connection.execute(
        "INSERT INTO goal_evidence_refs(goal_id,evidence_kind,evidence_id,associated_at_ms) VALUES(?1,0,?2,9)",
        params![fixture.goal.id().into_uuid().as_bytes(), evidence_id.as_bytes()],
    )?;
    Ok(vec![
        AgentAssignmentSourceRef::Url(AgentAssignmentSourceUrl::new(
            "https://example.com/artifact".to_owned(),
        )?),
        AgentAssignmentSourceRef::Provenance(forge_domain::GoalEvidenceRef::ChangeSet(
            forge_domain::ChangeSetId::from_uuid(evidence_id),
        )),
    ])
}

/// Exact replay of the durable submitted row must be a no-op, while a
/// payload that differs from the durable identity must conflict.
fn assert_submitted_exact_replay_then_conflict(
    fixture: &AssignmentFixture,
    assignment_id: AgentAssignmentId,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut replay_connection = Connection::open(fixture.layout.database_path())?;
    replay_connection.pragma_update(None, "foreign_keys", true)?;
    let replay_transaction =
        replay_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let durable = get_in_transaction(&replay_transaction, assignment_id)?
        .ok_or("submitted assignment missing")?;
    crate::workspace_effect_fact_outbox::append_assignment_submitted(
        &replay_transaction,
        &durable,
    )?;
    replay_transaction.commit()?;
    drop(replay_connection);
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        2,
        "exact replay must not duplicate the submitted fact"
    );

    let changed = changed_submitted_assignment(&durable)?;
    let mut conflict_connection = Connection::open(fixture.layout.database_path())?;
    let conflict_transaction =
        conflict_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    assert!(matches!(
        crate::workspace_effect_fact_outbox::append_assignment_submitted(
            &conflict_transaction,
            &changed,
        ),
        Err(crate::EffectFactOutboxError::ReplayConflict)
    ));
    conflict_transaction.rollback()?;
    drop(conflict_connection);
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        2,
        "a conflicting retry must not mutate the submitted fact"
    );
    Ok(())
}

fn changed_submitted_assignment(
    durable: &RegisteredAgentAssignment,
) -> Result<RegisteredAgentAssignment, Box<dyn std::error::Error>> {
    Ok(RegisteredAgentAssignment::from_parts(
        durable.id(),
        durable.workspace_id(),
        durable.activity_id(),
        durable.goal_id(),
        durable.goal_created_at(),
        durable.goal_revision(),
        durable.dag_revision(),
        durable.dag_head_revision(),
        durable.node_id(),
        durable.node_revision(),
        durable.coordinator(),
        durable.target(),
        durable.state(),
        durable.cancellation_requested(),
        durable.credit_budget(),
        Some(AgentAssignmentResult::new(
            "changed report".to_owned(),
            Vec::new(),
            None,
        )?),
        durable.reviewed_by(),
        durable.created_at(),
        durable.updated_at(),
        durable.revision(),
        durable.origin(),
    )?)
}

fn assert_assignment_review_append_rejected(
    fixture: &AssignmentFixture,
    assignment_id: AgentAssignmentId,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut connection = Connection::open(fixture.layout.database_path())?;
    connection.pragma_update(None, "foreign_keys", true)?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let durable =
        get_in_transaction(&transaction, assignment_id)?.ok_or("cancelled assignment missing")?;
    assert!(matches!(
        crate::workspace_effect_fact_outbox::append_assignment_reviewed(&transaction, &durable,),
        Err(crate::EffectFactOutboxError::AssignmentNotReviewed)
    ));
    transaction.rollback()?;
    drop(connection);
    Ok(())
}

fn assert_offer_submit_offer_fact_order(facts: &[crate::EffectFactOutboxEntry]) {
    assert_eq!(
        facts.len(),
        3,
        "no non-review path may emit an assignment-review fact"
    );
    assert!(matches!(
        facts[0].fact(),
        crate::EffectFact::AssignmentOffered(_)
    ));
    assert!(matches!(
        facts[1].fact(),
        crate::EffectFact::AssignmentSubmitted(_)
    ));
    assert!(matches!(
        facts[2].fact(),
        crate::EffectFact::AssignmentOffered(_)
    ));
}

#[allow(
    clippy::too_many_lines,
    reason = "One regression proves offer and claim survival while the submit transaction rolls back."
)]
#[test]
fn submit_fact_append_failure_rolls_back_assignment_and_sources()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let _delegation = install_delegation_seal(&mut fixture.store, 0xA2AA, 8)?;
    let offered = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA2AB,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
        ),
        admitted_at()?,
    )?;
    let claimed = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered.id(),
            target(&fixture.target_a),
            offered.revision(),
            ts(11)?,
        ),
        admitted_at()?,
    )?;
    let current_target = target(
        &fixture
            .store
            .get_agent(fixture.target_a.id())?
            .ok_or("target missing after claim")?,
    );

    // Abort the payload insert after the outbox header is attempted. The
    // submit must roll its assignment/source writes and the kind-4 header
    // back with the failed payload append.
    let raw = Connection::open(fixture.layout.database_path())?;
    raw.execute_batch(
        "CREATE TRIGGER fail_assignment_submitted_payload
         BEFORE INSERT ON effect_fact_outbox_entries
         WHEN NEW.fact_kind = 4
         BEGIN
             SELECT RAISE(ABORT, 'submit payload failure');
         END;",
    )?;
    drop(raw);
    let result = fixture.store.submit_agent_assignment(
        &SubmitAgentAssignment::new(
            claimed.id(),
            current_target,
            claimed.revision(),
            AgentAssignmentResult::new(
                "bounded participant report".to_owned(),
                vec![AgentAssignmentSourceRef::Url(
                    AgentAssignmentSourceUrl::new("https://example.test/source".to_owned())?,
                )],
                None,
            )?,
            ts(12)?,
        ),
        admitted_at()?,
    );
    assert!(matches!(
        result,
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::EffectFact(_)
        ))
    ));

    let connection = Connection::open(fixture.layout.database_path())?;
    let (state, revision, source_rows, fact_rows, submitted_rows): (i64, i64, i64, i64, i64) =
        connection.query_row(
            "SELECT
                (SELECT state FROM agent_assignments WHERE assignment_id=?1),
                (SELECT revision FROM agent_assignments WHERE assignment_id=?1),
                (SELECT COUNT(*) FROM agent_assignment_sources WHERE assignment_id=?1),
                (SELECT COUNT(*) FROM effect_fact_outbox_entries),
                (SELECT COUNT(*) FROM effect_fact_outbox_entries WHERE fact_kind=4)",
            params![claimed.id().into_uuid().as_bytes()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )?;
    assert_eq!(
        (state, revision, source_rows),
        (1, claimed.revision().get(), 0),
        "failed submit must preserve the Running row, revision, and source set"
    );
    assert_eq!(fact_rows, 1, "the old kind-3 offer receipt must remain");
    assert_eq!(submitted_rows, 0, "no kind-4 receipt may survive rollback");
    let result: Option<String> = connection.query_row(
        "SELECT report FROM agent_assignments WHERE assignment_id=?1",
        params![claimed.id().into_uuid().as_bytes()],
        |row| row.get(0),
    )?;
    assert_eq!(result, None, "the submitted result must roll back");
    drop(connection);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn undelegated_submit_has_no_fact_and_autocommit_is_rejected()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let offered = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA2AC,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
        ),
        admitted_at()?,
    )?;
    let claimed = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered.id(),
            target(&fixture.target_a),
            offered.revision(),
            ts(11)?,
        ),
        admitted_at()?,
    )?;
    let current_target = target(
        &fixture
            .store
            .get_agent(fixture.target_a.id())?
            .ok_or("target missing after claim")?,
    );
    let submitted = fixture.store.submit_agent_assignment(
        &SubmitAgentAssignment::new(
            claimed.id(),
            current_target,
            claimed.revision(),
            AgentAssignmentResult::new("report".to_owned(), Vec::new(), None)?,
            ts(12)?,
        ),
        admitted_at()?,
    )?;
    assert!(fixture.store.effect_fact_outbox(0, 64)?.is_empty());

    let mut connection = Connection::open(fixture.layout.database_path())?;
    assert!(matches!(
        crate::workspace_effect_fact_outbox::append_assignment_submitted(&connection, &submitted,),
        Err(crate::EffectFactOutboxError::MissingTransaction)
    ));
    let transaction = connection.transaction()?;
    assert!(matches!(
        crate::workspace_effect_fact_outbox::append_assignment_submitted(&transaction, &claimed,),
        Err(crate::EffectFactOutboxError::AssignmentNotSubmitted)
    ));
    transaction.rollback()?;
    drop(connection);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn ordinary_writer_refuses_to_drop_cut_continuation_origin()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let source = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA9B0,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
        ),
        admitted_at()?,
    )?;
    let origin = forge_domain::AgentAssignmentOrigin::CutContinuation(
        forge_domain::AgentAssignmentContinuationOrigin::new(
            Uuid::from_u128(0xA9B1),
            Uuid::from_u128(0xA9B2),
            source.id(),
        )?,
    );
    let candidate = RegisteredAgentAssignment::from_parts(
        AgentAssignmentId::from_uuid(Uuid::from_u128(0xA9B3)),
        source.workspace_id(),
        source.activity_id(),
        source.goal_id(),
        source.goal_created_at(),
        source.goal_revision(),
        source.dag_revision(),
        source.dag_head_revision(),
        source.node_id(),
        source.node_revision(),
        source.coordinator(),
        target(&fixture.coordinator_agent),
        AgentAssignmentState::Offered,
        false,
        source.credit_budget(),
        None,
        None,
        ts(11)?,
        ts(11)?,
        AgentAssignmentRevision::INITIAL,
        origin,
    )?;
    let mut connection = Connection::open(fixture.layout.database_path())?;
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    assert!(matches!(
        insert_assignment(&tx, &candidate),
        Err(AgentAssignmentStoreError::Transition(
            AgentAssignmentTransitionError::ContinuationAuthorityRequired
        ))
    ));
    assert!(matches!(
        crate::workspace_effect_fact_outbox::append_assignment_offered(&tx, &candidate),
        Err(crate::EffectFactOutboxError::ContinuationAdmissionFactRequired)
    ));
    assert!(matches!(
        update_assignment(&tx, &source, &candidate),
        Err(AgentAssignmentStoreError::Transition(
            AgentAssignmentTransitionError::ContinuationAuthorityRequired
        ))
    ));
    assert!(matches!(
        update_assignment(&tx, &candidate, &candidate),
        Err(AgentAssignmentStoreError::Transition(
            AgentAssignmentTransitionError::ContinuationAuthorityRequired
        ))
    ));
    assert!(get_in_transaction(&tx, candidate.id())?.is_none());
    assert_eq!(get_in_transaction(&tx, source.id())?, Some(source.clone()));
    tx.commit()?;
    drop(connection);
    assert_eq!(
        fixture.store.get_agent_assignment(source.id())?,
        Some(source)
    );
    drop(fixture.store);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn promoted_assignment_target_cannot_review_its_own_submitted_result()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let _delegation = install_delegation_seal(&mut fixture.store, 0xA8B0, 8)?;
    let submitted = submitted_assignment_with_budget(
        &mut fixture,
        0xA8C0,
        Some(forge_domain::WorkCreditBudget::Three),
        "submitted before promotion",
        Vec::new(),
    )?;
    let promoted = fixture.store.transfer_activity_coordinator(
        forge_domain::TransferActivityCoordinator::new(
            fixture.coordinator,
            fixture.target_a.id(),
            ts(13)?,
        ),
        admitted_at()?,
    )?;
    let actor = ActivityCoordinatorActor::new(
        fixture.workspace_id,
        fixture.activity_id,
        fixture.target_a.id(),
        promoted.revision(),
        fixture.target_a.principal(),
        fixture
            .target_a
            .session_id()
            .ok_or("target Session missing")?,
    );
    let before_facts = fixture.store.effect_fact_outbox(0, 64)?;
    for accepted in [true, false] {
        let command =
            ReviewAgentAssignment::new(submitted.id(), actor, submitted.revision(), ts(14)?);
        let result = if accepted {
            fixture
                .store
                .accept_agent_assignment(&command, admitted_at()?)
        } else {
            fixture
                .store
                .reject_agent_assignment(&command, admitted_at()?)
        };
        assert!(
            matches!(
                result,
                Err(WorkspaceStoreError::AgentAssignment(
                    AgentAssignmentStoreError::Transition(
                        AgentAssignmentTransitionError::CoordinatorTargetSameAgent
                    )
                ))
            ),
            "promotion must not permit self-review"
        );
        assert_eq!(
            fixture.store.get_agent_assignment(submitted.id())?,
            Some(submitted.clone())
        );
        assert_eq!(fixture.store.effect_fact_outbox(0, 64)?, before_facts);
    }
    let returned = fixture.store.transfer_activity_coordinator(
        forge_domain::TransferActivityCoordinator::new(
            actor,
            fixture.coordinator_agent.id(),
            ts(15)?,
        ),
        admitted_at()?,
    )?;
    let independent = ActivityCoordinatorActor::new(
        fixture.workspace_id,
        fixture.activity_id,
        fixture.coordinator_agent.id(),
        returned.revision(),
        fixture.coordinator_agent.principal(),
        fixture
            .coordinator_agent
            .session_id()
            .ok_or("Coordinator Session missing")?,
    );
    let accepted = fixture.store.accept_agent_assignment(
        &ReviewAgentAssignment::new(submitted.id(), independent, submitted.revision(), ts(16)?),
        admitted_at()?,
    )?;
    assert_eq!(accepted.state(), AgentAssignmentState::Accepted);
    let reviews: Vec<_> = fixture
        .store
        .effect_fact_outbox(0, 64)?
        .into_iter()
        .filter_map(|entry| {
            if let crate::EffectFact::AssignmentReviewed(fact) = entry.fact() {
                Some(*fact.as_ref())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(reviews.len(), 1);
    assert_eq!(reviews[0].reviewer_agent_id(), independent.agent_id());
    assert_eq!(reviews[0].target_agent_id(), fixture.target_a.id());
    drop(fixture.store);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn accept_emits_exactly_one_assignment_reviewed_fact_with_exact_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let delegation = install_delegation_seal(&mut fixture.store, 0xA2B0, 8)?;
    let report = "bounded participant report";
    let submitted = submitted_assignment_with_budget(
        &mut fixture,
        0xA2C0,
        Some(forge_domain::WorkCreditBudget::Three),
        report,
        Vec::new(),
    )?;
    let expected_digest: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(report.as_bytes()).into()
    };
    let accepted = fixture.store.accept_agent_assignment(
        &ReviewAgentAssignment::new(
            submitted.id(),
            fixture.coordinator,
            submitted.revision(),
            ts(13)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(accepted.state(), AgentAssignmentState::Accepted);

    let mut replay_connection = Connection::open(fixture.layout.database_path())?;
    replay_connection.pragma_update(None, "foreign_keys", true)?;
    let replay_transaction =
        replay_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let durable_accepted = get_in_transaction(&replay_transaction, accepted.id())?
        .ok_or("accepted assignment missing")?;
    crate::workspace_effect_fact_outbox::append_assignment_submitted(
        &replay_transaction,
        &durable_accepted,
    )?;
    replay_transaction.commit()?;
    drop(replay_connection);

    // The offer and submit inside this lifecycle emit kind-3 and kind-4
    // receipts; the review appends exactly one kind-2 fact beside them.
    let facts = fixture.store.effect_fact_outbox(0, 64)?;
    assert_eq!(facts.len(), 3, "offer + submit + review emit three facts");
    assert!(matches!(
        facts[0].fact(),
        crate::EffectFact::AssignmentOffered(_)
    ));
    assert!(matches!(
        facts[1].fact(),
        crate::EffectFact::AssignmentSubmitted(_)
    ));
    let Some(submitted_fact) = facts.iter().find_map(|entry| match entry.fact() {
        crate::EffectFact::AssignmentSubmitted(fact) => Some(fact.as_ref()),
        _ => None,
    }) else {
        return Err("the submitted lifecycle must retain its kind-4 fact".into());
    };
    assert_eq!(submitted_fact.submitted_at(), ts(12)?);
    let entry = &facts[2];
    assert_eq!(entry.sequence(), 3);
    assert_eq!(entry.migration_id(), delegation.migration_id());
    assert_eq!(entry.destination_id(), delegation.destination_id());
    assert_eq!(entry.workspace_id(), fixture.workspace_id);
    let crate::EffectFact::AssignmentReviewed(fact) = entry.fact() else {
        return Err("the review must emit an assignment-review fact".into());
    };
    assert_eq!(fact.assignment_id(), submitted.id());
    assert_eq!(fact.workspace_id(), fixture.workspace_id);
    assert_eq!(fact.activity_id(), fixture.activity_id);
    assert_eq!(fact.goal_id(), fixture.goal.id());
    assert_eq!(fact.node_id(), fixture.nodes[0].id());
    assert_eq!(fact.target_agent_id(), fixture.target_a.id());
    assert_eq!(
        fact.target_session_id(),
        fixture.target_a.session_id(),
        "the fact must carry the exact bound target session"
    );
    assert_eq!(fact.outcome(), crate::AssignmentReviewedOutcome::Accepted);
    assert_eq!(
        fact.credit_budget(),
        Some(forge_domain::WorkCreditBudget::Three)
    );
    assert_eq!(fact.reviewer_agent_id(), fixture.coordinator.agent_id());
    assert_eq!(
        fact.reviewer_session_id(),
        Some(fixture.coordinator.session_id())
    );
    assert_eq!(fact.result_digest(), Some(expected_digest));
    assert_eq!(fact.observed_at(), ts(13)?);

    assert_exact_replay_then_conflict(&fixture, submitted.id())?;
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

/// Exact replay of the durable post-review row must be a no-op, while a
/// payload that differs from the durable identity must conflict.
fn assert_exact_replay_then_conflict(
    fixture: &AssignmentFixture,
    assignment_id: AgentAssignmentId,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut replay_connection = Connection::open(fixture.layout.database_path())?;
    replay_connection.pragma_update(None, "foreign_keys", true)?;
    let replay_transaction =
        replay_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let durable = get_in_transaction(&replay_transaction, assignment_id)?
        .ok_or("submitted assignment missing")?;
    crate::workspace_effect_fact_outbox::append_assignment_reviewed(&replay_transaction, &durable)?;
    replay_transaction.commit()?;
    drop(replay_connection);
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        3,
        "exact replay must not duplicate the review fact"
    );

    let tamper = Connection::open(fixture.layout.database_path())?;
    tamper.execute(
        "UPDATE effect_fact_outbox_entries SET payload = zeroblob(64) WHERE fact_kind = 2",
        [],
    )?;
    drop(tamper);
    let mut conflict_connection = Connection::open(fixture.layout.database_path())?;
    let conflict_transaction =
        conflict_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let durable = get_in_transaction(&conflict_transaction, assignment_id)?
        .ok_or("submitted assignment missing")?;
    assert!(matches!(
        crate::workspace_effect_fact_outbox::append_assignment_reviewed(
            &conflict_transaction,
            &durable,
        ),
        Err(crate::EffectFactOutboxError::CorruptRecord(_))
    ));
    conflict_transaction.rollback()?;
    drop(conflict_connection);
    let verify = Connection::open(fixture.layout.database_path())?;
    assert_eq!(
        verify.query_row(
            "SELECT COUNT(*) FROM effect_fact_outbox_entries",
            [],
            |row| row.get::<_, i64>(0),
        )?,
        3,
        "a conflicting retry must not duplicate the durable fact"
    );
    drop(verify);
    assert!(matches!(
        fixture.store.effect_fact_outbox(0, 64),
        Err(WorkspaceStoreError::EffectFactOutbox(
            crate::EffectFactOutboxError::CorruptRecord("effect_fact.payload_checksum")
        ))
    ));
    Ok(())
}

#[test]
fn review_fact_append_failure_rolls_back_the_accept() -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let _delegation = install_delegation_seal(&mut fixture.store, 0xA2D0, 8)?;
    let submitted = submitted_assignment_with_budget(
        &mut fixture,
        0xA2E0,
        None,
        "bounded participant report",
        Vec::new(),
    )?;

    // Remove the delegation authority the fact protocol depends on while
    // the database still claims a current schema. The review must fail
    // closed and roll the state CAS back with it.
    let raw = Connection::open(fixture.layout.database_path())?;
    raw.execute_batch("DROP TABLE agent_operations_delegations")?;
    drop(raw);
    let result = fixture.store.accept_agent_assignment(
        &ReviewAgentAssignment::new(
            submitted.id(),
            fixture.coordinator,
            submitted.revision(),
            ts(13)?,
        ),
        admitted_at()?,
    );
    assert!(matches!(
        result,
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::EffectFact(_)
        ))
    ));

    let conn = Connection::open(fixture.layout.database_path())?;
    let (state, revision): (i64, i64) = conn.query_row(
        "SELECT state, revision FROM agent_assignments WHERE assignment_id = ?1",
        params![submitted.id().into_uuid().as_bytes()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(
        (state, revision),
        (2, submitted.revision().get()),
        "the assignment must remain Submitted at its pre-review revision"
    );
    let fact_rows: i64 = conn.query_row(
        "SELECT COUNT(*) FROM effect_fact_outbox_entries",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        fact_rows, 2,
        "the pre-existing offer and submitted facts must survive the rollback"
    );
    let review_rows: i64 = conn.query_row(
        "SELECT COUNT(*) FROM effect_fact_outbox_entries WHERE fact_kind = 2",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        review_rows, 0,
        "no review fact rows may survive the rollback"
    );
    drop(conn);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn interrupt_round_trips_as_interrupted_with_cancellation_requested()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let _delegation = install_delegation_seal(&mut fixture.store, 0xA2FD, 8)?;
    let offered = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA300,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
        ),
        admitted_at()?,
    )?;
    let claimed = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered.id(),
            target(&fixture.target_a),
            offered.revision(),
            ts(11)?,
        ),
        admitted_at()?,
    )?;
    let interrupted = fixture
        .store
        .interrupt_agent_assignment(&InterruptAgentAssignment::new(
            claimed.id(),
            claimed.revision(),
            ts(12)?,
        ))?;
    assert_eq!(interrupted.state(), AgentAssignmentState::Interrupted);
    assert!(interrupted.cancellation_requested());
    drop(fixture.store);
    let existing =
        WorkspaceStateLayout::inspect_existing(&fixture.root)?.ok_or("layout missing")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    let read_back = reopened
        .get_agent_assignment(claimed.id())?
        .ok_or("interrupted assignment missing after reopen")?;
    assert_eq!(read_back.state(), AgentAssignmentState::Interrupted);
    assert!(
        read_back.cancellation_requested(),
        "the durable Interrupted row must keep the cancellation flag the schema CHECK allows"
    );
    let facts = reopened.effect_fact_outbox(0, 64)?;
    assert_eq!(facts.len(), 1, "interrupt must not add a kind-4 fact");
    assert!(matches!(
        facts[0].fact(),
        crate::EffectFact::AssignmentOffered(_)
    ));
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn offer_emits_exactly_one_assignment_offered_fact_with_exact_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    // Without the delegation seal the offer fact is a deliberate no-op.
    let unsealed = fixture.store.offer_agent_assignment(
        &offer_command_budgeted(
            &fixture,
            0xA310,
            target(&fixture.target_b),
            &fixture.nodes[1],
            9,
            Some(forge_domain::WorkCreditBudget::One),
        ),
        admitted_at()?,
    )?;
    assert_eq!(unsealed.state(), AgentAssignmentState::Offered);
    assert!(
        fixture.store.effect_fact_outbox(0, 64)?.is_empty(),
        "an offer without a delegation seal must not emit a fact"
    );

    let delegation = install_delegation_seal(&mut fixture.store, 0xA311, 9)?;
    let offered = fixture.store.offer_agent_assignment(
        &offer_command_budgeted(
            &fixture,
            0xA312,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
            Some(forge_domain::WorkCreditBudget::Three),
        ),
        admitted_at()?,
    )?;
    assert_eq!(offered.state(), AgentAssignmentState::Offered);

    let facts = fixture.store.effect_fact_outbox(0, 64)?;
    assert_eq!(facts.len(), 1, "one offer must emit exactly one fact");
    let entry = &facts[0];
    assert_eq!(entry.sequence(), 1);
    assert_eq!(entry.migration_id(), delegation.migration_id());
    assert_eq!(entry.destination_id(), delegation.destination_id());
    assert_eq!(entry.workspace_id(), fixture.workspace_id);
    let crate::EffectFact::AssignmentOffered(fact) = entry.fact() else {
        return Err("the offer must emit an assignment-offer fact".into());
    };
    assert_eq!(fact.assignment_id(), offered.id());
    assert_eq!(fact.workspace_id(), fixture.workspace_id);
    assert_eq!(fact.activity_id(), fixture.activity_id);
    assert_eq!(fact.goal_id(), fixture.goal.id());
    assert_eq!(fact.node_id(), fixture.nodes[0].id());
    assert_eq!(fact.target_agent_id(), fixture.target_a.id());
    assert_eq!(
        fact.target_session_id(),
        fixture.target_a.session_id(),
        "the fact must carry the exact bound target session"
    );
    assert_eq!(
        fact.credit_budget(),
        Some(forge_domain::WorkCreditBudget::Three)
    );
    assert_eq!(fact.offered_at(), ts(10)?);

    assert_offer_exact_replay_then_conflict(&fixture, offered.id())?;
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

/// Exact replay of the durable post-offer row must be a no-op, while a
/// payload that differs from the durable identity must conflict.
fn assert_offer_exact_replay_then_conflict(
    fixture: &AssignmentFixture,
    assignment_id: AgentAssignmentId,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut replay_connection = Connection::open(fixture.layout.database_path())?;
    replay_connection.pragma_update(None, "foreign_keys", true)?;
    let replay_transaction =
        replay_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let durable = get_in_transaction(&replay_transaction, assignment_id)?
        .ok_or("offered assignment missing")?;
    crate::workspace_effect_fact_outbox::append_assignment_offered(&replay_transaction, &durable)?;
    replay_transaction.commit()?;
    drop(replay_connection);
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        1,
        "exact replay must not duplicate the fact"
    );

    let tamper = Connection::open(fixture.layout.database_path())?;
    tamper.execute(
        "UPDATE effect_fact_outbox_entries SET payload = zeroblob(64) WHERE fact_kind = 3",
        [],
    )?;
    drop(tamper);
    let mut conflict_connection = Connection::open(fixture.layout.database_path())?;
    let conflict_transaction =
        conflict_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let durable = get_in_transaction(&conflict_transaction, assignment_id)?
        .ok_or("offered assignment missing")?;
    assert!(matches!(
        crate::workspace_effect_fact_outbox::append_assignment_offered(
            &conflict_transaction,
            &durable,
        ),
        Err(crate::EffectFactOutboxError::CorruptRecord(_))
    ));
    conflict_transaction.rollback()?;
    drop(conflict_connection);
    let verify = Connection::open(fixture.layout.database_path())?;
    assert_eq!(
        verify.query_row(
            "SELECT COUNT(*) FROM effect_fact_outbox_entries",
            [],
            |row| row.get::<_, i64>(0),
        )?,
        1,
        "a conflicting retry must not duplicate the durable fact"
    );
    drop(verify);
    assert!(matches!(
        fixture.store.effect_fact_outbox(0, 64),
        Err(WorkspaceStoreError::EffectFactOutbox(
            crate::EffectFactOutboxError::CorruptRecord("effect_fact.payload_checksum")
        ))
    ));
    Ok(())
}

#[test]
fn offer_fact_append_failure_rolls_back_the_offer() -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let _delegation = install_delegation_seal(&mut fixture.store, 0xA320, 8)?;

    // Remove the delegation authority the fact protocol depends on while
    // the database still claims a current schema. The offer must fail
    // closed and roll the durable insert back with it.
    let raw = Connection::open(fixture.layout.database_path())?;
    raw.execute_batch("DROP TABLE agent_operations_delegations")?;
    drop(raw);
    let result = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA321,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
        ),
        admitted_at()?,
    );
    assert!(matches!(
        result,
        Err(WorkspaceStoreError::AgentAssignment(
            AgentAssignmentStoreError::EffectFact(_)
        ))
    ));

    let conn = Connection::open(fixture.layout.database_path())?;
    let assignment_rows: i64 =
        conn.query_row("SELECT COUNT(*) FROM agent_assignments", [], |row| {
            row.get(0)
        })?;
    assert_eq!(
        assignment_rows, 0,
        "the offer must not survive the failed fact append"
    );
    let fact_rows: i64 = conn.query_row(
        "SELECT COUNT(*) FROM effect_fact_outbox_entries",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(fact_rows, 0, "no fact rows may survive the rollback");
    drop(conn);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn claim_submit_and_review_add_no_assignment_offered_facts()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let delegation = install_delegation_seal(&mut fixture.store, 0xA330, 8)?;
    let offered = fixture.store.offer_agent_assignment(
        &offer_command_budgeted(
            &fixture,
            0xA331,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
            Some(forge_domain::WorkCreditBudget::Five),
        ),
        admitted_at()?,
    )?;
    assert_eq!(fixture.store.effect_fact_outbox(0, 64)?.len(), 1);
    let claimed = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered.id(),
            target(&fixture.target_a),
            offered.revision(),
            ts(11)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        1,
        "claim must not add an offer fact"
    );
    let current_target = target(
        &fixture
            .store
            .get_agent(fixture.target_a.id())?
            .ok_or("target missing after claim")?,
    );
    let submitted = fixture.store.submit_agent_assignment(
        &SubmitAgentAssignment::new(
            claimed.id(),
            current_target,
            claimed.revision(),
            AgentAssignmentResult::new("report".to_owned(), Vec::new(), None)?,
            ts(12)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(submitted.state(), AgentAssignmentState::Submitted);
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        2,
        "submit must not add another offer fact"
    );
    let accepted = fixture.store.accept_agent_assignment(
        &ReviewAgentAssignment::new(
            submitted.id(),
            fixture.coordinator,
            submitted.revision(),
            ts(13)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(accepted.state(), AgentAssignmentState::Accepted);
    let facts = fixture.store.effect_fact_outbox(0, 64)?;
    assert_eq!(
        facts.len(),
        3,
        "submit and review each add exactly one lifecycle fact"
    );
    assert_eq!(facts[0].migration_id(), delegation.migration_id());
    assert!(matches!(
        facts[0].fact(),
        crate::EffectFact::AssignmentOffered(_)
    ));
    assert!(matches!(
        facts[1].fact(),
        crate::EffectFact::AssignmentSubmitted(_)
    ));
    assert!(matches!(
        facts[2].fact(),
        crate::EffectFact::AssignmentReviewed(_)
    ));

    // Terminal non-offer states are rejected at the fact layer itself.
    let mut rejection_connection = Connection::open(fixture.layout.database_path())?;
    rejection_connection.pragma_update(None, "foreign_keys", true)?;
    let rejection_transaction =
        rejection_connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let durable_accepted = get_in_transaction(&rejection_transaction, accepted.id())?
        .ok_or("accepted assignment missing")?;
    assert!(matches!(
        crate::workspace_effect_fact_outbox::append_assignment_offered(
            &rejection_transaction,
            &durable_accepted,
        ),
        Err(crate::EffectFactOutboxError::AssignmentNotOffered)
    ));
    rejection_transaction.rollback()?;
    drop(rejection_connection);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn claim_submit_and_cancel_emit_no_assignment_review_facts()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let _delegation = install_delegation_seal(&mut fixture.store, 0xA2F0, 8)?;
    let offered = fixture.store.offer_agent_assignment(
        &offer_command_budgeted(
            &fixture,
            0xA2F1,
            target(&fixture.target_a),
            &fixture.nodes[0],
            10,
            Some(forge_domain::WorkCreditBudget::Five),
        ),
        admitted_at()?,
    )?;
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        1,
        "the offer itself emits exactly one offer fact"
    );
    let claimed = fixture.store.claim_agent_assignment(
        &ClaimAgentAssignment::new(
            offered.id(),
            target(&fixture.target_a),
            offered.revision(),
            ts(11)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        1,
        "claim must not emit a review fact"
    );
    let current_target = target(
        &fixture
            .store
            .get_agent(fixture.target_a.id())?
            .ok_or("target missing after claim")?,
    );
    let submitted = fixture.store.submit_agent_assignment(
        &SubmitAgentAssignment::new(
            claimed.id(),
            current_target,
            claimed.revision(),
            AgentAssignmentResult::new("report".to_owned(), Vec::new(), None)?,
            ts(12)?,
        ),
        admitted_at()?,
    )?;
    assert_eq!(submitted.state(), AgentAssignmentState::Submitted);
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        2,
        "submit emits one submitted fact and no review fact"
    );

    // The cancel path is a terminal non-review mutation: it must never
    // emit an assignment-review fact.
    let offered_cancel = fixture.store.offer_agent_assignment(
        &offer_command(
            &fixture,
            0xA2F2,
            target(&fixture.target_b),
            &fixture.nodes[1],
            14,
        ),
        admitted_at()?,
    )?;
    assert_eq!(
        fixture.store.effect_fact_outbox(0, 64)?.len(),
        3,
        "the second offer emits exactly its own offer fact"
    );
    let cancelled = fixture
        .store
        .cancel_agent_assignment(&CancelAgentAssignment::new(
            offered_cancel.id(),
            fixture.coordinator,
            offered_cancel.revision(),
            ts(15)?,
        ))?;
    assert_eq!(cancelled.state(), AgentAssignmentState::Cancelled);
    let facts = fixture.store.effect_fact_outbox(0, 64)?;
    assert_offer_submit_offer_fact_order(&facts);

    // Terminal non-review states are rejected at the fact layer itself.
    assert_assignment_review_append_rejected(&fixture, cancelled.id())?;
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}
