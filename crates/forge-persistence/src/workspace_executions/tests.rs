use std::ffi::OsString;
use std::path::PathBuf;

use forge_domain::{
    ExecutionArgument, ExecutionKind, ExecutionProgram, ExecutionRequest, ExecutionScript,
};

use super::*;

fn fixture() -> Result<(Connection, WorkspaceId, ActivityId), Box<dyn std::error::Error>> {
    let connection = Connection::open_in_memory()?;
    connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE workspace(workspace_id BLOB UNIQUE);
         CREATE TABLE activities(
            activity_id BLOB PRIMARY KEY,
            workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id),
            state INTEGER NOT NULL
         );",
    )?;
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(1));
    let activity_id = ActivityId::from_uuid(Uuid::from_u128(2));
    connection.execute(
        "INSERT INTO workspace(workspace_id) VALUES (?1)",
        params![workspace_id.into_uuid().as_bytes()],
    )?;
    connection.execute(
        "INSERT INTO activities(activity_id, workspace_id, state) VALUES (?1, ?2, 1)",
        params![
            activity_id.into_uuid().as_bytes(),
            workspace_id.into_uuid().as_bytes()
        ],
    )?;
    create_schema(&connection)?;
    crate::workspace_verification::create_schema(&connection)?;
    crate::workspace_goal_deletion::create_schema(&connection)?;
    crate::workspace_semantic_events::create_schema(&connection)?;
    Ok((connection, workspace_id, activity_id))
}

fn reconcile_expired_authority_executions(
    connection: &mut Connection,
    observed_at: TimestampMillis,
    limit: ExecutionListLimit,
) -> Result<Vec<RegisteredExecution>, ExecutionStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let records =
        reconcile_expired_authority_executions_in_transaction(&transaction, observed_at, limit)?;
    transaction.commit()?;
    Ok(records)
}

fn request(
    id: u128,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    shell: bool,
) -> Result<ExecutionRequest, Box<dyn std::error::Error>> {
    let kind = if shell {
        ExecutionKind::Shell {
            script: ExecutionScript::new("printf test".to_owned())?,
        }
    } else {
        ExecutionKind::Structured {
            program: ExecutionProgram::new(PathBuf::from("/usr/bin/printf"))?,
            arguments: vec![ExecutionArgument::new(OsString::from("test"))?],
        }
    };
    Ok(ExecutionRequest::new(
        ExecutionAttribution::new(
            ExecutionId::from_uuid(Uuid::from_u128(id)),
            workspace_id,
            activity_id,
        ),
        kind,
        None,
        ExecutionLimits::new(
            ExecutionTimeoutMillis::new(1_000)?,
            ExecutionOutputLimit::new(16)?,
        ),
        ExecutionPermissions::new(true, false, false),
    )?)
}

struct AgentFixture {
    connection: Connection,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    owner: RuntimeInstanceId,
    agent_id: AgentInstanceId,
    goal_id: GoalId,
    node_id: DagNodeId,
}

struct AgentFixtureSeed {
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    owner: RuntimeInstanceId,
    agent_id: AgentInstanceId,
    session_id: AgentSessionId,
    goal_id: GoalId,
    node_id: DagNodeId,
}

fn create_agent_fixture_schema(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE workspace(workspace_id BLOB PRIMARY KEY);
         CREATE TABLE activities(
            activity_id BLOB PRIMARY KEY,
            workspace_id BLOB NOT NULL,
            state INTEGER NOT NULL,
            lease_owner_id BLOB,
            lease_until_ms INTEGER
         );
         CREATE TABLE agent_instances(
            agent_id BLOB PRIMARY KEY,
            workspace_id BLOB NOT NULL,
            activity_id BLOB NOT NULL,
            session_id BLOB,
            revision INTEGER NOT NULL,
            principal_kind INTEGER NOT NULL,
            principal_id BLOB,
            attachment_state INTEGER NOT NULL,
            focus_goal_id BLOB,
            focus_goal_revision INTEGER,
            focus_dag_revision INTEGER,
            focus_node_id BLOB,
            focus_node_revision INTEGER
         );
         CREATE TABLE goals(
            goal_id BLOB PRIMARY KEY,
            workspace_id BLOB NOT NULL,
            activity_id BLOB NOT NULL,
            state INTEGER NOT NULL,
            revision INTEGER NOT NULL
         );
         CREATE TABLE goal_dag_revisions(
            goal_id BLOB NOT NULL,
            dag_revision INTEGER NOT NULL,
            PRIMARY KEY(goal_id, dag_revision)
         );
         CREATE TABLE goal_dag_heads(
            goal_id BLOB PRIMARY KEY,
            dag_revision INTEGER NOT NULL
         );
         CREATE TABLE goal_dag_nodes(
            goal_id BLOB NOT NULL,
            dag_revision INTEGER NOT NULL,
            node_id BLOB NOT NULL,
            node_revision INTEGER NOT NULL,
            lifecycle_state INTEGER NOT NULL,
            PRIMARY KEY(goal_id, dag_revision, node_id)
         );",
    )
}

fn agent_fixture() -> Result<AgentFixture, Box<dyn std::error::Error>> {
    let connection = Connection::open_in_memory()?;
    create_agent_fixture_schema(&connection)?;
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(100));
    let activity_id = ActivityId::from_uuid(Uuid::from_u128(101));
    let owner = RuntimeInstanceId::from_uuid(Uuid::from_u128(102));
    let agent_id = AgentInstanceId::from_uuid(Uuid::from_u128(103));
    let session_id = AgentSessionId::from_uuid(Uuid::from_u128(106));
    let goal_id = GoalId::from_uuid(Uuid::from_u128(104));
    let node_id = DagNodeId::from_uuid(Uuid::from_u128(105));
    let seed = AgentFixtureSeed {
        workspace_id,
        activity_id,
        owner,
        agent_id,
        session_id,
        goal_id,
        node_id,
    };
    insert_agent_fixture_rows(&connection, &seed)?;
    create_schema(&connection)?;
    crate::workspace_verification::create_schema(&connection)?;
    crate::workspace_goal_deletion::create_schema(&connection)?;
    crate::workspace_semantic_events::create_schema(&connection)?;
    connection.execute_batch(
        "CREATE TABLE goal_verification_requirements (
            goal_id BLOB NOT NULL REFERENCES goals(goal_id),
            ordinal INTEGER NOT NULL, requirement_kind INTEGER NOT NULL,
            execution_digest BLOB NOT NULL, PRIMARY KEY(goal_id, ordinal)
        );",
    )?;
    Ok(AgentFixture {
        connection,
        workspace_id,
        activity_id,
        owner,
        agent_id,
        goal_id,
        node_id,
    })
}

fn insert_agent_fixture_rows(
    connection: &Connection,
    seed: &AgentFixtureSeed,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO workspace(workspace_id) VALUES (?1)",
        params![seed.workspace_id.into_uuid().as_bytes()],
    )?;
    connection.execute(
        "INSERT INTO activities(
            activity_id, workspace_id, state, lease_owner_id, lease_until_ms
         ) VALUES (?1, ?2, 1, ?3, 1000)",
        params![
            seed.activity_id.into_uuid().as_bytes(),
            seed.workspace_id.into_uuid().as_bytes(),
            seed.owner.into_uuid().as_bytes(),
        ],
    )?;
    connection.execute(
        "INSERT INTO agent_instances(
            agent_id, workspace_id, activity_id, session_id, revision, principal_kind,
            attachment_state, focus_goal_id, focus_goal_revision, focus_dag_revision,
            focus_node_id, focus_node_revision
         ) VALUES (?1, ?2, ?3, ?4, 1, 0, 0, ?5, 1, 1, ?6, 1)",
        params![
            seed.agent_id.into_uuid().as_bytes(),
            seed.workspace_id.into_uuid().as_bytes(),
            seed.activity_id.into_uuid().as_bytes(),
            seed.session_id.into_uuid().as_bytes(),
            seed.goal_id.into_uuid().as_bytes(),
            seed.node_id.into_uuid().as_bytes(),
        ],
    )?;
    connection.execute(
        "INSERT INTO goals(goal_id, workspace_id, activity_id, state, revision)
         VALUES (?1, ?2, ?3, 0, 1)",
        params![
            seed.goal_id.into_uuid().as_bytes(),
            seed.workspace_id.into_uuid().as_bytes(),
            seed.activity_id.into_uuid().as_bytes(),
        ],
    )?;
    connection.execute(
        "INSERT INTO goal_dag_revisions(goal_id, dag_revision) VALUES (?1, 1)",
        params![seed.goal_id.into_uuid().as_bytes()],
    )?;
    connection.execute(
        "INSERT INTO goal_dag_heads(goal_id, dag_revision) VALUES (?1, 1)",
        params![seed.goal_id.into_uuid().as_bytes()],
    )?;
    connection.execute(
        "INSERT INTO goal_dag_nodes(
            goal_id, dag_revision, node_id, node_revision, lifecycle_state
         ) VALUES (?1, 1, ?2, 1, 1)",
        params![
            seed.goal_id.into_uuid().as_bytes(),
            seed.node_id.into_uuid().as_bytes()
        ],
    )?;
    Ok(())
}

#[derive(Clone, Copy)]
struct AgentAuthoritySpec {
    agent_revision: AgentInstanceRevision,
    session_id: AgentSessionId,
    principal: AuthenticatedPrincipal,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_revision: DagNodeRevision,
}

impl AgentAuthoritySpec {
    const fn valid() -> Self {
        Self {
            agent_revision: AgentInstanceRevision::INITIAL,
            session_id: AgentSessionId::from_uuid(Uuid::from_u128(106)),
            principal: AuthenticatedPrincipal::TrustedStdio,
            goal_revision: GoalRevision::INITIAL,
            dag_revision: DagRevisionNumber::INITIAL,
            node_revision: DagNodeRevision::INITIAL,
        }
    }
}

fn agent_provenance(
    fixture: &AgentFixture,
    execution_id: ExecutionId,
    spec: AgentAuthoritySpec,
    command: &str,
) -> Result<ExecutionAgentProvenance, Box<dyn std::error::Error>> {
    Ok(ExecutionAgentProvenance::new(
        execution_id,
        fixture.agent_id,
        spec.agent_revision,
        spec.principal,
        GoalNodeAttribution::new(
            fixture.goal_id,
            spec.goal_revision,
            spec.dag_revision,
            fixture.node_id,
            spec.node_revision,
        ),
        ExecutionCommandId::new(command.to_owned())?,
        spec.session_id,
    ))
}

fn begin_agent(
    fixture: &mut AgentFixture,
    execution_id: ExecutionId,
    provenance: ExecutionAgentProvenance,
    owner: RuntimeInstanceId,
) -> Result<BeginExecutionRecord, ExecutionStoreError> {
    let request = request(
        execution_id.into_uuid().as_u128(),
        fixture.workspace_id,
        fixture.activity_id,
        false,
    )
    .map_err(|_| ExecutionStoreError::IntegerOverflow)?;
    let begin = BeginExecution::from_request(
        &request,
        ExecutionRequestDigest::from_bytes([9; 32]),
        TimestampMillis::new(20).map_err(|_| ExecutionStoreError::TimestampOrder)?,
    )
    .with_runtime_owner(owner)
    .with_provenance(provenance)
    .map_err(|_| ExecutionStoreError::AgentAuthorityConflict)?;
    let transaction = fixture
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let result = begin_execution_in_transaction(&transaction, &begin)?;
    transaction.commit()?;
    Ok(result)
}

#[test]
fn list_executions_qualifies_joined_order_scope_and_limit() -> Result<(), Box<dyn std::error::Error>>
{
    let mut fixture = agent_fixture()?;
    let foreign_activity_id = ActivityId::from_uuid(Uuid::from_u128(0x1F2));
    fixture.connection.execute(
        "INSERT INTO activities(activity_id, workspace_id, state)
         VALUES (?1, ?2, 1)",
        params![
            foreign_activity_id.into_uuid().as_bytes(),
            fixture.workspace_id.into_uuid().as_bytes(),
        ],
    )?;

    let owner = fixture.owner;
    for raw_id in [0xD801_u128, 0xD802, 0xD803] {
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(raw_id));
        let provenance = agent_provenance(
            &fixture,
            execution_id,
            AgentAuthoritySpec::valid(),
            "list-executions",
        )?;
        let _begun = begin_agent(&mut fixture, execution_id, provenance, owner)?;
    }

    let foreign_execution_id = ExecutionId::from_uuid(Uuid::from_u128(0xD804));
    let foreign_request = request(
        foreign_execution_id.into_uuid().as_u128(),
        fixture.workspace_id,
        foreign_activity_id,
        false,
    )?;
    let _foreign_begun = begin_execution(
        &mut fixture.connection,
        &BeginExecution::from_request(
            &foreign_request,
            ExecutionRequestDigest::from_bytes([0xD8; 32]),
            TimestampMillis::new(20)?,
        ),
    )?;

    let records = list_executions(
        &fixture.connection,
        fixture.activity_id,
        ExecutionListLimit::new(2)?,
    )?;
    assert_eq!(records.len(), 2);
    assert_eq!(
        records[0].id(),
        ExecutionId::from_uuid(Uuid::from_u128(0xD803))
    );
    assert_eq!(
        records[1].id(),
        ExecutionId::from_uuid(Uuid::from_u128(0xD802))
    );
    for record in records {
        assert_eq!(record.workspace_id(), fixture.workspace_id);
        assert_eq!(record.activity_id(), fixture.activity_id);
        let provenance = record.provenance().ok_or("joined provenance missing")?;
        assert_eq!(provenance.execution_id(), record.id());
        assert_eq!(provenance.agent_id(), fixture.agent_id);
    }
    Ok(())
}

fn install_output_commit_failure_guard(
    connection: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {
    connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TEMP TABLE execution_commit_guard_parent (
             id INTEGER PRIMARY KEY
         );
         CREATE TEMP TABLE execution_commit_guard_child (
             parent_id INTEGER REFERENCES execution_commit_guard_parent(id)
                 DEFERRABLE INITIALLY DEFERRED
         );
         CREATE TEMP TRIGGER execution_commit_guard
         AFTER INSERT ON execution_output_events
         BEGIN
             INSERT INTO execution_commit_guard_child(parent_id) VALUES (99);
         END;",
    )?;
    Ok(())
}

#[test]
fn output_commit_failure_preserves_unknown_outcome() -> Result<(), Box<dyn std::error::Error>> {
    let (mut connection, execution_id, first, _, _) = output_fixture(0xE900)?;
    install_output_commit_failure_guard(&connection)?;
    let outcome = append_output_events(&mut connection, std::slice::from_ref(&first));
    assert!(matches!(
        outcome,
        Err(ExecutionStoreError::CommittedUnconfirmed { source })
            if matches!(source.as_ref(), ExecutionStoreError::Sqlite(_))
    ));
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM execution_output_events WHERE execution_id = ?1",
        params![execution_id.into_uuid().as_bytes()],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

fn begin_verified(
    fixture: &mut AgentFixture,
    execution_id: ExecutionId,
) -> Result<(BeginExecution, forge_domain::VerificationInputEvidence), Box<dyn std::error::Error>> {
    use crate::workspace_verification;
    use forge_domain::{
        VerificationInputEvidence, VerificationInputFingerprint, VerificationInputId,
        VerificationInputPolicy,
    };

    fixture.connection.execute(
        "INSERT INTO goal_verification_requirements (goal_id, ordinal, requirement_kind, execution_digest)
         VALUES (?1, 0, 0, ?2)",
        params![fixture.goal_id.into_uuid().as_bytes(), &[9_u8; 32]],
    )?;
    let provenance = agent_provenance(
        fixture,
        execution_id,
        AgentAuthoritySpec::valid(),
        "make:ci",
    )?
    .with_project_command(ProjectCommandEvidence::new(
        ProjectCommandClass::Verify,
        ProjectCommandCatalogFingerprint::from_hash(FileContentHash::from_bytes([0x31; 32])),
    ));
    let request = request(
        execution_id.into_uuid().as_u128(),
        fixture.workspace_id,
        fixture.activity_id,
        false,
    )?;
    let begin = BeginExecution::from_request(
        &request,
        ExecutionRequestDigest::from_bytes([9; 32]),
        TimestampMillis::new(20)?,
    )
    .with_runtime_owner(fixture.owner)
    .with_provenance(provenance)?;
    let input = VerificationInputEvidence::from_parts(
        VerificationInputId::from_uuid(execution_id.into_uuid()),
        VerificationInputFingerprint::from_bytes([0x41; 32]),
        VerificationInputPolicy::V1,
        1,
        FileByteCount::new(4),
    )?;
    let transaction = fixture
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let started = begin_execution_in_transaction(&transaction, &begin)?;
    let proof = workspace_verification::begin_or_replay_in_transaction(
        &transaction,
        &begin,
        input,
        started.status(),
    )?;
    assert_eq!(proof.status(), BeginExecutionStatus::Created);
    assert!(!proof.run().state().is_terminal());
    assert_eq!(proof.requirements().len(), 1);
    transaction.commit()?;
    Ok((begin, input))
}

#[derive(Debug, Clone, Copy)]
enum VerificationOutputCase {
    Exact,
    Gap,
    Truncated,
    Failed,
    Cancelled,
    TimedOut,
    Missing,
    Changed,
    OutOfOrder,
}

impl VerificationOutputCase {
    fn events(
        self,
        id: ExecutionId,
    ) -> Result<Vec<ExecutionOutputEvent>, Box<dyn std::error::Error>> {
        if matches!(self, Self::Missing) {
            return Ok(Vec::new());
        }
        if matches!(self, Self::Gap) {
            return Ok(vec![ExecutionOutputEvent::Gap(
                forge_domain::ExecutionOutputGap::new(
                    id,
                    ExecutionOutputSequence::new(2)?,
                    forge_domain::ExecutionOutputGapParts::new(
                        ExecutionOutputSequence::new(1)?,
                        ExecutionOutputSequence::new(1)?,
                        Some(ExecutionOutputStream::Stdout),
                        4,
                        1,
                        forge_domain::ExecutionOutputGapCause::Backpressure,
                    ),
                )?,
            )]);
        }
        let bytes = if matches!(self, Self::Changed) {
            b"fail"
        } else {
            b"pass"
        };
        let sequence = if matches!(self, Self::OutOfOrder) {
            2
        } else {
            1
        };
        Ok(vec![ExecutionOutputEvent::Chunk(
            forge_domain::ExecutionOutputChunk::new(
                id,
                ExecutionOutputSequence::new(sequence)?,
                ExecutionOutputStream::Stdout,
                bytes,
            )?,
        )])
    }

    fn outcome(self, id: ExecutionId) -> ExecutionOutcome {
        let (completion, exit_code) = match self {
            Self::Failed => (ExecutionCompletionStatus::Exited, Some(1)),
            Self::Cancelled => (ExecutionCompletionStatus::Cancelled, None),
            Self::TimedOut => (ExecutionCompletionStatus::TimedOut, None),
            _ => (ExecutionCompletionStatus::Exited, Some(0)),
        };
        let truncated = matches!(self, Self::Truncated);
        ExecutionOutcome::new(
            id,
            ExecutionTermination::new(completion, exit_code, None),
            1,
            BoundedExecutionOutput::new(b"pass".to_vec(), if truncated { 8 } else { 4 }, truncated),
            BoundedExecutionOutput::new(Vec::new(), 0, false),
        )
    }

    fn disposition(self) -> forge_domain::VerificationRunDisposition {
        use forge_domain::VerificationRunDisposition as Disposition;
        match self {
            Self::Exact => Disposition::Accepted,
            Self::Gap | Self::Truncated => Disposition::Incomplete,
            Self::Failed | Self::Cancelled | Self::TimedOut => Disposition::Rejected,
            Self::Missing | Self::Changed | Self::OutOfOrder => Disposition::RecoveryRequired,
        }
    }
}

#[test]
fn effect_fact_append_failure_rolls_back_execution_and_verification_terminalization()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::workspace_verification;

    let mut fixture = agent_fixture()?;
    let id = ExecutionId::from_uuid(Uuid::from_u128(0xD7F1));
    let (_begin, _input) = begin_verified(&mut fixture, id)?;
    let running = mark_execution_running(
        &mut fixture.connection,
        MarkExecutionRunning::new(id, ExecutionRevision::INITIAL, TimestampMillis::new(21)?),
    )?;
    let events = VerificationOutputCase::Exact.events(id)?;
    append_output_events(&mut fixture.connection, &events)?;

    // Pretend this intentionally partial execution fixture is a current
    // Workspace without installing the delegation/outbox schemas. The
    // terminal transaction must fail closed and roll back all terminal
    // state rather than committing execution/verification without a fact.
    fixture
        .connection
        .pragma_update(None, "user_version", 40_i64)?;
    let Err(error) = complete_execution(
        &mut fixture.connection,
        &CompleteExecution::new(
            running.revision(),
            TimestampMillis::new(22)?,
            VerificationOutputCase::Exact.outcome(id),
        ),
    ) else {
        return Err(std::io::Error::other(
            "missing current-schema effect-fact authority unexpectedly succeeded",
        )
        .into());
    };
    assert!(matches!(error, ExecutionStoreError::EffectFactOutbox(_)));

    let persisted = get_execution(&fixture.connection, id)?.ok_or("execution disappeared")?;
    assert_eq!(persisted.state(), ExecutionState::Running);
    assert_eq!(persisted.revision(), running.revision());
    let proof = workspace_verification::get_verification_run(&fixture.connection, id)?
        .ok_or("verification run disappeared")?;
    assert_eq!(proof.state(), forge_domain::VerificationRunState::Starting);
    assert!(proof.terminal_status().is_none());
    Ok(())
}

#[test]
fn verification_terminalization_requires_complete_durable_output()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::workspace_verification;
    for case in [
        VerificationOutputCase::Exact,
        VerificationOutputCase::Gap,
        VerificationOutputCase::Truncated,
        VerificationOutputCase::Failed,
        VerificationOutputCase::Cancelled,
        VerificationOutputCase::TimedOut,
        VerificationOutputCase::Missing,
        VerificationOutputCase::Changed,
        VerificationOutputCase::OutOfOrder,
    ] {
        let mut fixture = agent_fixture()?;
        let id = ExecutionId::from_uuid(Uuid::from_u128(0xD701));
        let (_begin, _input) = begin_verified(&mut fixture, id)?;
        let running = mark_execution_running(
            &mut fixture.connection,
            MarkExecutionRunning::new(id, ExecutionRevision::INITIAL, TimestampMillis::new(21)?),
        )?;
        let events = case.events(id)?;
        append_output_events(&mut fixture.connection, &events)?;
        let terminal = complete_execution(
            &mut fixture.connection,
            &CompleteExecution::new(
                running.revision(),
                TimestampMillis::new(22)?,
                case.outcome(id),
            ),
        )?;
        let proof = workspace_verification::get_verification_run(&fixture.connection, id)?
            .ok_or("missing run")?;
        let status = proof.terminal_status().ok_or("missing terminal status")?;
        assert_eq!(status.disposition(), case.disposition(), "{case:?}");
        if matches!(case, VerificationOutputCase::Exact) {
            assert_eq!(
                status.output_integrity(),
                Some(forge_domain::VerificationOutputIntegrity::Complete)
            );
        }
        append_output_events(&mut fixture.connection, &events)?;
        let late = ExecutionOutputEvent::Chunk(forge_domain::ExecutionOutputChunk::new(
            id,
            ExecutionOutputSequence::new(3)?,
            ExecutionOutputStream::Stdout,
            b"late",
        )?);
        assert!(matches!(
            append_output_events(&mut fixture.connection, &[late]),
            Err(ExecutionStoreError::Terminal)
        ));
        let transaction = fixture
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        workspace_verification::finalize_in_transaction(&transaction, &terminal)?;
        let revision: i64 = transaction.query_row(
            "SELECT revision FROM verification_runs WHERE execution_id = ?1",
            params![id.into_uuid().as_bytes()],
            |row| row.get(0),
        )?;
        assert_eq!(revision, 2);
        transaction.commit()?;
    }
    Ok(())
}

#[test]
fn verification_begin_replay_conflicts_and_recovery_preserve_identity()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::workspace_verification;
    use forge_domain::{
        VerificationInputEvidence, VerificationInputFingerprint, VerificationInputPolicy,
        VerificationRunDisposition,
    };
    for expired in [false, true] {
        let mut fixture = agent_fixture()?;
        let id = ExecutionId::from_uuid(Uuid::from_u128(0xD702));
        let (begin, input) = begin_verified(&mut fixture, id)?;
        let transaction = fixture
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let replay = begin_execution_in_transaction(&transaction, &begin)?;
        let proof = workspace_verification::begin_or_replay_in_transaction(
            &transaction,
            &begin,
            input,
            replay.status(),
        )?;
        assert_eq!(proof.status(), BeginExecutionStatus::Existing);
        let other = VerificationInputEvidence::from_parts(
            input.id(),
            VerificationInputFingerprint::from_bytes([0x42; 32]),
            VerificationInputPolicy::V1,
            1,
            FileByteCount::new(4),
        )?;
        assert!(matches!(
            workspace_verification::begin_or_replay_in_transaction(
                &transaction,
                &begin,
                other,
                replay.status()
            ),
            Err(workspace_verification::VerificationStoreError::IdentityConflict)
        ));
        transaction.commit()?;
        let recovered = if expired {
            let _running = mark_execution_running(
                &mut fixture.connection,
                MarkExecutionRunning::new(
                    id,
                    ExecutionRevision::INITIAL,
                    TimestampMillis::new(21)?,
                ),
            )?;
            reconcile_expired_authority_executions(
                &mut fixture.connection,
                TimestampMillis::new(1001)?,
                ExecutionListLimit::new(8)?,
            )?
        } else {
            reconcile_interrupted_executions(
                &mut fixture.connection,
                TimestampMillis::new(22)?,
                ExecutionListLimit::new(8)?,
            )?
        };
        if expired {
            assert!(recovered.is_empty());
            assert_eq!(
                get_execution(&fixture.connection, id)?.map(|record| record.state()),
                Some(ExecutionState::Running)
            );
            let run = workspace_verification::get_verification_run(&fixture.connection, id)?
                .ok_or("missing retained run")?;
            assert!(run.terminal_status().is_none());
            continue;
        }
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].state(), ExecutionState::Interrupted);
        let run = workspace_verification::get_verification_run(&fixture.connection, id)?
            .ok_or("missing recovered run")?;
        assert_eq!(
            run.terminal_status()
                .ok_or("missing recovered status")?
                .disposition(),
            VerificationRunDisposition::RecoveryRequired
        );
        assert_eq!(
            workspace_verification::get_verification_requirement_links(&fixture.connection, id)?
                .len(),
            1
        );
    }
    Ok(())
}

fn generated_package_evidence() -> ProjectCommandEvidence {
    ProjectCommandEvidence::new(
        ProjectCommandClass::GeneratedPackage,
        ProjectCommandCatalogFingerprint::from_hash(FileContentHash::from_bytes(
            [0x31; FileContentHash::BYTE_LEN],
        )),
    )
}

fn successful_outcome(execution_id: ExecutionId) -> ExecutionOutcome {
    ExecutionOutcome::new(
        execution_id,
        ExecutionTermination::new(ExecutionCompletionStatus::Exited, Some(0), None),
        1,
        BoundedExecutionOutput::new(Vec::new(), 0, false),
        BoundedExecutionOutput::new(Vec::new(), 0, false),
    )
}

#[test]
fn generated_package_manifest_commits_with_successful_terminal_execution()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = agent_fixture()?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(0xC701));
    let provenance = agent_provenance(
        &fixture,
        execution_id,
        AgentAuthoritySpec::valid(),
        "make:package",
    )?
    .with_project_command(generated_package_evidence());
    let owner = fixture.owner;
    let started = begin_agent(&mut fixture, execution_id, provenance, owner)?;
    let running = mark_execution_running(
        &mut fixture.connection,
        MarkExecutionRunning::new(
            execution_id,
            started.record().revision(),
            TimestampMillis::new(21)?,
        ),
    )?;
    let manifest = GeneratedPackageManifest::new(
        fixture.workspace_id,
        execution_id,
        FileContentHash::from_bytes([0x71; FileContentHash::BYTE_LEN]),
        FileByteCount::new(42),
    );
    let completed = complete_execution_with_generated_package(
        &mut fixture.connection,
        &CompleteExecution::new(
            running.revision(),
            TimestampMillis::new(22)?,
            successful_outcome(execution_id),
        ),
        manifest,
    )?;
    assert_eq!(completed.state(), ExecutionState::Completed);
    let snapshot = get_execution_authorized_with_generated_package(
        &fixture.connection,
        fixture.workspace_id,
        completed.activity_id(),
        execution_id,
        completed
            .provenance()
            .ok_or("missing completed provenance")?,
    )?;
    assert_eq!(snapshot.record(), &completed);
    assert_eq!(snapshot.generated_package(), Some(manifest));
    let wrong = agent_provenance(
        &fixture,
        execution_id,
        AgentAuthoritySpec::valid(),
        "wrong-command",
    )?;
    assert!(matches!(
        get_execution_authorized_with_generated_package(
            &fixture.connection,
            fixture.workspace_id,
            completed.activity_id(),
            execution_id,
            &wrong,
        ),
        Err(ExecutionStoreError::AgentAuthorityConflict),
    ));
    assert_eq!(
        get_generated_package_manifest(&fixture.connection, execution_id)?,
        Some(manifest)
    );
    Ok(())
}

#[test]
fn generated_package_manifest_mismatch_rolls_back_terminal_completion()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = agent_fixture()?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(0xC702));
    let provenance = agent_provenance(
        &fixture,
        execution_id,
        AgentAuthoritySpec::valid(),
        "make:package",
    )?
    .with_project_command(generated_package_evidence());
    let owner = fixture.owner;
    let started = begin_agent(&mut fixture, execution_id, provenance, owner)?;
    let running = mark_execution_running(
        &mut fixture.connection,
        MarkExecutionRunning::new(
            execution_id,
            started.record().revision(),
            TimestampMillis::new(21)?,
        ),
    )?;
    let wrong_workspace = WorkspaceId::from_uuid(Uuid::from_u128(0xC703));
    let result = complete_execution_with_generated_package(
        &mut fixture.connection,
        &CompleteExecution::new(
            running.revision(),
            TimestampMillis::new(22)?,
            successful_outcome(execution_id),
        ),
        GeneratedPackageManifest::new(
            wrong_workspace,
            execution_id,
            FileContentHash::from_bytes([0x72; FileContentHash::BYTE_LEN]),
            FileByteCount::new(42),
        ),
    );
    assert!(matches!(
        result,
        Err(ExecutionStoreError::GeneratedArtifactConflict)
    ));
    assert_eq!(
        get_execution(&fixture.connection, execution_id)?.map(|record| record.state()),
        Some(ExecutionState::Running)
    );
    assert_eq!(
        get_generated_package_manifest(&fixture.connection, execution_id)?,
        None
    );
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum AgentAuthorityCase {
    Principal,
    Session,
    SessionUnresolved,
    AgentRevision,
    Detached,
    GoalRevision,
    DagHead,
    NodeRevision,
    NodeLifecycle,
    ActivityOwner,
    ActivityExpiry,
    ActivityClosed,
}

fn reject_agent_case(case: AgentAuthorityCase) -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = agent_fixture()?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(200 + case as u128));
    let (spec, owner) = agent_case_setup(&mut fixture, case)?;
    let provenance = agent_provenance(&fixture, execution_id, spec, "make:ci")?;
    let result = begin_agent(&mut fixture, execution_id, provenance, owner);
    assert!(
        matches!(
            result,
            Err(ExecutionStoreError::AgentAuthorityConflict | ExecutionStoreError::ActivityTerminal)
        ),
        "unexpected result for {case:?}: {result:?}"
    );
    let count: i64 =
        fixture
            .connection
            .query_row("SELECT COUNT(*) FROM executions", [], |row| row.get(0))?;
    assert_eq!(count, 0);
    Ok(())
}

fn agent_case_setup(
    fixture: &mut AgentFixture,
    case: AgentAuthorityCase,
) -> Result<(AgentAuthoritySpec, RuntimeInstanceId), Box<dyn std::error::Error>> {
    let mut spec = AgentAuthoritySpec::valid();
    let owner = match case {
        AgentAuthorityCase::Principal => {
            spec.principal =
                AuthenticatedPrincipal::DirectToken(DirectTokenId::from_uuid(Uuid::from_u128(300)));
            fixture.owner
        }
        AgentAuthorityCase::Session => {
            spec.session_id = AgentSessionId::from_uuid(Uuid::from_u128(301));
            fixture.owner
        }
        AgentAuthorityCase::SessionUnresolved => {
            fixture.connection.execute(
                "UPDATE agent_instances SET session_id = NULL WHERE agent_id = ?1",
                params![fixture.agent_id.into_uuid().as_bytes()],
            )?;
            fixture.owner
        }
        AgentAuthorityCase::AgentRevision => {
            spec.agent_revision = AgentInstanceRevision::new(2)?;
            fixture.owner
        }
        AgentAuthorityCase::GoalRevision => {
            spec.goal_revision = GoalRevision::new(2)?;
            fixture.owner
        }
        AgentAuthorityCase::DagHead => {
            fixture.connection.execute(
                "UPDATE goal_dag_heads SET dag_revision = 2 WHERE goal_id = ?1",
                params![fixture.goal_id.into_uuid().as_bytes()],
            )?;
            fixture.owner
        }
        AgentAuthorityCase::NodeRevision => {
            fixture.connection.execute(
                "UPDATE goal_dag_nodes SET node_revision = 2
                 WHERE goal_id = ?1 AND node_id = ?2",
                params![
                    fixture.goal_id.into_uuid().as_bytes(),
                    fixture.node_id.into_uuid().as_bytes(),
                ],
            )?;
            fixture.owner
        }
        AgentAuthorityCase::NodeLifecycle => {
            fixture.connection.execute(
                "UPDATE goal_dag_nodes SET lifecycle_state = 3
                 WHERE goal_id = ?1 AND node_id = ?2",
                params![
                    fixture.goal_id.into_uuid().as_bytes(),
                    fixture.node_id.into_uuid().as_bytes(),
                ],
            )?;
            fixture.owner
        }
        AgentAuthorityCase::Detached => {
            fixture.connection.execute(
                "UPDATE agent_instances SET attachment_state = 1 WHERE agent_id = ?1",
                params![fixture.agent_id.into_uuid().as_bytes()],
            )?;
            fixture.owner
        }
        AgentAuthorityCase::ActivityOwner => RuntimeInstanceId::from_uuid(Uuid::from_u128(400)),
        AgentAuthorityCase::ActivityExpiry => {
            fixture.connection.execute(
                "UPDATE activities SET lease_until_ms = 20 WHERE activity_id = ?1",
                params![fixture.activity_id.into_uuid().as_bytes()],
            )?;
            fixture.owner
        }
        AgentAuthorityCase::ActivityClosed => {
            fixture.connection.execute(
                "UPDATE activities SET state = 0 WHERE activity_id = ?1",
                params![fixture.activity_id.into_uuid().as_bytes()],
            )?;
            fixture.owner
        }
    };
    Ok((spec, owner))
}

#[test]
fn agent_admission_is_atomic_and_checks_every_authority_fence()
-> Result<(), Box<dyn std::error::Error>> {
    for case in [
        AgentAuthorityCase::Principal,
        AgentAuthorityCase::Session,
        AgentAuthorityCase::SessionUnresolved,
        AgentAuthorityCase::AgentRevision,
        AgentAuthorityCase::Detached,
        AgentAuthorityCase::GoalRevision,
        AgentAuthorityCase::DagHead,
        AgentAuthorityCase::NodeRevision,
        AgentAuthorityCase::NodeLifecycle,
        AgentAuthorityCase::ActivityClosed,
    ] {
        reject_agent_case(case)?;
    }
    Ok(())
}

#[test]
fn agent_admission_ignores_activity_heartbeat_owner_and_expiry()
-> Result<(), Box<dyn std::error::Error>> {
    for case in [
        AgentAuthorityCase::ActivityOwner,
        AgentAuthorityCase::ActivityExpiry,
    ] {
        let mut fixture = agent_fixture()?;
        let execution_id = ExecutionId::from_uuid(Uuid::from_u128(400 + case as u128));
        let (spec, owner) = agent_case_setup(&mut fixture, case)?;
        let provenance = agent_provenance(&fixture, execution_id, spec, "make:ci")?;
        let result = begin_agent(&mut fixture, execution_id, provenance, owner)?;
        assert_eq!(result.status(), BeginExecutionStatus::Created, "{case:?}");
        assert_eq!(
            result.record().state(),
            ExecutionState::Starting,
            "{case:?}"
        );
    }
    Ok(())
}

#[test]
fn exact_agent_retry_returns_existing_active_record_and_rejects_detached_agent()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = agent_fixture()?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(500));
    let provenance = agent_provenance(
        &fixture,
        execution_id,
        AgentAuthoritySpec::valid(),
        "make:ci",
    )?;
    let owner = fixture.owner;
    let started = begin_agent(&mut fixture, execution_id, provenance.clone(), owner)?;
    assert_eq!(started.status(), BeginExecutionStatus::Created);
    let retry = begin_agent(&mut fixture, execution_id, provenance.clone(), owner)?;
    assert_eq!(retry.status(), BeginExecutionStatus::Existing);
    assert_eq!(retry.record().provenance(), Some(&provenance));
    let running = mark_execution_running(
        &mut fixture.connection,
        MarkExecutionRunning::new(
            execution_id,
            started.record().revision(),
            TimestampMillis::new(21)?,
        ),
    )?;
    let outcome = ExecutionOutcome::new(
        execution_id,
        ExecutionTermination::new(ExecutionCompletionStatus::Exited, Some(0), None),
        1,
        BoundedExecutionOutput::new(Vec::new(), 0, false),
        BoundedExecutionOutput::new(Vec::new(), 0, false),
    );
    let _terminal = complete_execution(
        &mut fixture.connection,
        &CompleteExecution::new(running.revision(), TimestampMillis::new(22)?, outcome),
    )?;
    fixture.connection.execute(
        "UPDATE agent_instances SET attachment_state = 1 WHERE agent_id = ?1",
        params![fixture.agent_id.into_uuid().as_bytes()],
    )?;
    assert!(matches!(
        begin_agent(&mut fixture, execution_id, provenance, owner),
        Err(ExecutionStoreError::AgentAuthorityConflict)
    ));

    let mismatch = agent_provenance(
        &fixture,
        execution_id,
        AgentAuthoritySpec::valid(),
        "make:test",
    )?;
    assert!(matches!(
        begin_agent(&mut fixture, execution_id, mismatch, owner),
        Err(ExecutionStoreError::IdentityConflict)
    ));
    Ok(())
}

#[test]
fn historical_provenance_without_session_stays_unresolved_and_unusable()
-> Result<(), Box<dyn std::error::Error>> {
    let (fixture, execution_id, _) = authorized_fixture(630)?;
    fixture.connection.execute(
        "UPDATE execution_provenance SET session_id = NULL WHERE execution_id = ?1",
        params![execution_id.into_uuid().as_bytes()],
    )?;

    let record = get_execution(&fixture.connection, execution_id)?
        .ok_or("execution must remain after legacy session migration")?;
    let historical = record
        .provenance()
        .ok_or("historical provenance must remain after migration")?;
    assert_eq!(historical.session_id(), None);
    assert!(matches!(
        get_execution_authorized(
            &fixture.connection,
            fixture.workspace_id,
            fixture.activity_id,
            execution_id,
            historical,
        ),
        Err(ExecutionStoreError::AgentAuthorityConflict)
    ));
    Ok(())
}

#[test]
fn authorized_execution_read_checks_one_snapshot_without_current_goal_state()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = agent_fixture()?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(600));
    let provenance = agent_provenance(
        &fixture,
        execution_id,
        AgentAuthoritySpec::valid(),
        "make:ci",
    )?;
    let owner = fixture.owner;
    let started = begin_agent(&mut fixture, execution_id, provenance.clone(), owner)?;
    let authorized = get_execution_authorized(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &provenance,
    )?;
    assert_eq!(authorized, started.record().clone());

    let running = mark_execution_running(
        &mut fixture.connection,
        MarkExecutionRunning::new(
            execution_id,
            started.record().revision(),
            TimestampMillis::new(21)?,
        ),
    )?;
    let terminal = complete_execution(
        &mut fixture.connection,
        &CompleteExecution::new(
            running.revision(),
            TimestampMillis::new(22)?,
            ExecutionOutcome::new(
                execution_id,
                ExecutionTermination::new(ExecutionCompletionStatus::Exited, Some(0), None),
                1,
                BoundedExecutionOutput::new(Vec::new(), 0, false),
                BoundedExecutionOutput::new(Vec::new(), 0, false),
            ),
        ),
    )?;
    fixture.connection.execute(
        "UPDATE goal_dag_nodes SET lifecycle_state = 3
         WHERE goal_id = ?1 AND node_id = ?2",
        params![
            fixture.goal_id.into_uuid().as_bytes(),
            fixture.node_id.into_uuid().as_bytes(),
        ],
    )?;
    let terminal_authorized = get_execution_authorized(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &provenance,
    )?;
    assert_eq!(terminal_authorized, terminal);
    Ok(())
}

fn authorized_fixture(
    seed: u128,
) -> Result<(AgentFixture, ExecutionId, ExecutionAgentProvenance), Box<dyn std::error::Error>> {
    let mut fixture = agent_fixture()?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(seed));
    let provenance = agent_provenance(
        &fixture,
        execution_id,
        AgentAuthoritySpec::valid(),
        "make:ci",
    )?;
    let owner = fixture.owner;
    let _started = begin_agent(&mut fixture, execution_id, provenance.clone(), owner)?;
    Ok((fixture, execution_id, provenance))
}

fn assert_authorized_rejected(
    connection: &Connection,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    execution_id: ExecutionId,
    provenance: &ExecutionAgentProvenance,
) {
    assert!(matches!(
        get_execution_authorized(
            connection,
            workspace_id,
            activity_id,
            execution_id,
            provenance,
        ),
        Err(ExecutionStoreError::AgentAuthorityConflict)
    ));
}

#[test]
fn authorized_execution_read_rejects_provenance_drift() -> Result<(), Box<dyn std::error::Error>> {
    let (fixture, execution_id, valid) = authorized_fixture(610)?;
    let mut wrong_principal = AgentAuthoritySpec::valid();
    wrong_principal.principal =
        AuthenticatedPrincipal::DirectToken(DirectTokenId::from_uuid(Uuid::from_u128(611)));
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &agent_provenance(&fixture, execution_id, wrong_principal, "make:ci")?,
    );

    let mut wrong_revision = AgentAuthoritySpec::valid();
    wrong_revision.agent_revision = AgentInstanceRevision::new(2)?;
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &agent_provenance(&fixture, execution_id, wrong_revision, "make:ci")?,
    );

    let mut wrong_focus = AgentAuthoritySpec::valid();
    wrong_focus.node_revision = DagNodeRevision::new(2)?;
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &agent_provenance(&fixture, execution_id, wrong_focus, "make:ci")?,
    );
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &agent_provenance(
            &fixture,
            execution_id,
            AgentAuthoritySpec::valid(),
            "make:other",
        )?,
    );
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        ExecutionId::from_uuid(Uuid::from_u128(999)),
        &valid,
    );
    assert_authorized_rejected(
        &fixture.connection,
        WorkspaceId::from_uuid(Uuid::from_u128(998)),
        fixture.activity_id,
        execution_id,
        &valid,
    );
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        ActivityId::from_uuid(Uuid::from_u128(997)),
        execution_id,
        &valid,
    );
    Ok(())
}

#[test]
fn authorized_execution_read_rejects_current_agent_drift() -> Result<(), Box<dyn std::error::Error>>
{
    let (fixture, execution_id, valid) = authorized_fixture(620)?;
    let authorized = get_execution_authorized(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &valid,
    )?;
    assert_eq!(authorized.provenance(), Some(&valid));
    fixture.connection.execute(
        "UPDATE agent_instances SET revision = 2 WHERE agent_id = ?1",
        params![fixture.agent_id.into_uuid().as_bytes()],
    )?;
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &valid,
    );

    fixture.connection.execute(
        "UPDATE agent_instances SET revision = 1, attachment_state = 1
         WHERE agent_id = ?1",
        params![fixture.agent_id.into_uuid().as_bytes()],
    )?;
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &valid,
    );

    fixture.connection.execute(
        "UPDATE agent_instances SET attachment_state = 0, principal_kind = 1,
                principal_id = ?2
         WHERE agent_id = ?1",
        params![
            fixture.agent_id.into_uuid().as_bytes(),
            Uuid::from_u128(621).as_bytes(),
        ],
    )?;
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &valid,
    );

    fixture.connection.execute(
        "UPDATE agent_instances SET principal_kind = 0, principal_id = NULL,
                focus_node_revision = 2
         WHERE agent_id = ?1",
        params![fixture.agent_id.into_uuid().as_bytes()],
    )?;
    assert_authorized_rejected(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        execution_id,
        &valid,
    );
    Ok(())
}

#[test]
fn authorized_output_read_checks_provenance_and_cursor_in_one_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut fixture, execution_id, valid) = authorized_fixture(630)?;
    let event = ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
        execution_id,
        ExecutionOutputSequence::new(1)?,
        ExecutionOutputStream::Stdout,
        b"authorized",
    )?);
    append_output_events(&mut fixture.connection, std::slice::from_ref(&event))?;
    let read = read_output_events_authorized(
        &fixture.connection,
        fixture.activity_id,
        execution_id,
        &valid,
        ExecutionOutputCursor::initial(execution_id),
        MIN_EXECUTION_OUTPUT_READ_BYTES,
        1,
    )?;
    assert_eq!(read.events(), std::slice::from_ref(&event));

    let mut wrong_principal = AgentAuthoritySpec::valid();
    wrong_principal.principal =
        AuthenticatedPrincipal::DirectToken(DirectTokenId::from_uuid(Uuid::from_u128(631)));
    let wrong = agent_provenance(&fixture, execution_id, wrong_principal, "make:ci")?;
    assert!(matches!(
        read_output_events_authorized(
            &fixture.connection,
            fixture.activity_id,
            execution_id,
            &wrong,
            ExecutionOutputCursor::initial(execution_id),
            MIN_EXECUTION_OUTPUT_READ_BYTES,
            1,
        ),
        Err(ExecutionStoreError::AgentAuthorityConflict)
    ));
    assert!(matches!(
        read_output_events_authorized(
            &fixture.connection,
            fixture.activity_id,
            execution_id,
            &valid,
            ExecutionOutputCursor::initial(ExecutionId::from_uuid(Uuid::from_u128(999))),
            MIN_EXECUTION_OUTPUT_READ_BYTES,
            1,
        ),
        Err(ExecutionStoreError::InvalidOutputCursor)
    ));
    Ok(())
}

#[test]
fn authorized_execution_read_returns_record_and_output_from_one_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut fixture, execution_id, valid) = authorized_fixture(640)?;
    let event = ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
        execution_id,
        ExecutionOutputSequence::new(1)?,
        ExecutionOutputStream::Stdout,
        b"snapshot",
    )?);
    append_output_events(&mut fixture.connection, std::slice::from_ref(&event))?;

    let snapshot = read_execution_authorized(
        &fixture.connection,
        fixture.workspace_id,
        fixture.activity_id,
        &valid,
        ExecutionOutputCursor::initial(execution_id),
        MIN_EXECUTION_OUTPUT_READ_BYTES,
        1,
    )?;
    assert_eq!(snapshot.record().id(), execution_id);
    assert_eq!(snapshot.record().revision().get(), 1);
    assert_eq!(snapshot.output().events(), std::slice::from_ref(&event));
    assert_eq!(snapshot.output().terminal_state(), None);
    let (record, output) = snapshot.into_parts();
    assert_eq!(record.id(), execution_id);
    assert_eq!(output.events(), std::slice::from_ref(&event));

    let mut wrong_principal = AgentAuthoritySpec::valid();
    wrong_principal.principal =
        AuthenticatedPrincipal::DirectToken(DirectTokenId::from_uuid(Uuid::from_u128(641)));
    let wrong = agent_provenance(&fixture, execution_id, wrong_principal, "make:ci")?;
    assert!(matches!(
        read_execution_authorized(
            &fixture.connection,
            fixture.workspace_id,
            fixture.activity_id,
            &wrong,
            ExecutionOutputCursor::initial(execution_id),
            MIN_EXECUTION_OUTPUT_READ_BYTES,
            1,
        ),
        Err(ExecutionStoreError::AgentAuthorityConflict)
    ));
    assert!(matches!(
        read_execution_authorized(
            &fixture.connection,
            fixture.workspace_id,
            fixture.activity_id,
            &valid,
            ExecutionOutputCursor::initial(ExecutionId::from_uuid(Uuid::from_u128(999))),
            MIN_EXECUTION_OUTPUT_READ_BYTES,
            1,
        ),
        Err(ExecutionStoreError::InvalidOutputCursor)
    ));
    Ok(())
}

#[test]
fn schema_constants_match_created_sql_and_shape() -> Result<(), Box<dyn std::error::Error>> {
    let (connection, _, _) = fixture()?;
    for (kind, name, expected) in [
        ("table", "executions", EXPECTED_EXECUTIONS_TABLE_SQL),
        (
            "index",
            "executions_activity_created_idx",
            EXPECTED_EXECUTIONS_ACTIVITY_INDEX_SQL,
        ),
        (
            "index",
            "executions_state_updated_idx",
            EXPECTED_EXECUTIONS_STATE_INDEX_SQL,
        ),
        (
            "table",
            "execution_provenance",
            EXPECTED_EXECUTION_PROVENANCE_TABLE_SQL,
        ),
        (
            "table",
            "execution_output_events",
            EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL,
        ),
    ] {
        let actual: String = connection.query_row(
            "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
            params![kind, name],
            |row| row.get(0),
        )?;
        assert_eq!(normalized_sql(&actual), normalized_sql(expected), "{name}");
    }
    validate_schema(&connection)?;
    Ok(())
}

fn install_v30_output_schema(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute("DROP TABLE execution_output_events", [])?;
    connection.execute_batch(EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL_V30)
}

#[test]
fn v30_relaxed_gap_schema_is_rejected_by_current_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let (connection, _, _) = fixture()?;
    install_v30_output_schema(&connection)?;

    validate_schema_v30(&connection)?;
    assert!(matches!(
        validate_schema(&connection),
        Err(ExecutionStoreError::CorruptRecord(
            "execution_output_events"
        ))
    ));
    Ok(())
}

#[test]
fn v30_output_events_migrate_to_exact_current_schema() -> Result<(), Box<dyn std::error::Error>> {
    let (mut connection, execution_id, _, _, _) = output_fixture(70)?;
    install_v30_output_schema(&connection)?;
    connection.execute(
        "INSERT INTO execution_output_events (
            execution_id, sequence, event_kind, stream, bytes,
            first_missing, last_missing, omitted_bytes, omitted_chunks, gap_cause
         ) VALUES (?1, 1, 0, 0, ?2, NULL, NULL, NULL, NULL, NULL),
                  (?1, 2, 1, NULL, NULL, 1, 1, 5, 1, 1)",
        params![execution_id.into_uuid().as_bytes(), b"chunk".as_slice()],
    )?;
    validate_schema_v30(&connection)?;

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    migrate_output_events_to_v31(&transaction)?;
    transaction.commit()?;

    validate_schema(&connection)?;
    let actual_sql: String = connection.query_row(
        "SELECT sql FROM sqlite_schema
         WHERE type = 'table' AND name = 'execution_output_events'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        normalized_sql(&actual_sql),
        normalized_sql(EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL)
    );
    let row_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM execution_output_events WHERE execution_id = ?1",
        params![execution_id.into_uuid().as_bytes()],
        |row| row.get(0),
    )?;
    assert_eq!(row_count, 2);
    let legacy_table: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_schema
             WHERE type = 'table' AND name = 'execution_output_events_v30'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    assert!(legacy_table.is_none());
    let foreign_key_target: String = connection.query_row(
        "PRAGMA foreign_key_list(execution_output_events)",
        [],
        |row| row.get(2),
    )?;
    assert_eq!(foreign_key_target, "executions");
    Ok(())
}

#[test]
fn malformed_v30_output_gap_rolls_back_the_table_rebuild() -> Result<(), Box<dyn std::error::Error>>
{
    let (mut connection, execution_id, _, _, _) = output_fixture(71)?;
    install_v30_output_schema(&connection)?;
    connection.execute(
        "INSERT INTO execution_output_events (
            execution_id, sequence, event_kind, stream, bytes,
            first_missing, last_missing, omitted_bytes, omitted_chunks, gap_cause
         ) VALUES (?1, 1, 0, 0, ?2, NULL, NULL, NULL, NULL, NULL),
                  (?1, 3, 1, NULL, NULL, 1, 1, 5, 2, 1)",
        params![execution_id.into_uuid().as_bytes(), b"chunk".as_slice()],
    )?;

    let result = {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = migrate_output_events_to_v31(&transaction);
        if result.is_err() {
            transaction.rollback()?;
        }
        result
    };
    assert!(result.is_err());

    validate_schema_v30(&connection)?;
    let legacy_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM execution_output_events WHERE execution_id = ?1",
        params![execution_id.into_uuid().as_bytes()],
        |row| row.get(0),
    )?;
    assert_eq!(legacy_count, 2);
    let rebuilt_table: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_schema
             WHERE type = 'table' AND name = 'execution_output_events_v30'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    assert!(rebuilt_table.is_none());
    Ok(())
}

type OutputFixture = (
    Connection,
    ExecutionId,
    ExecutionOutputEvent,
    ExecutionOutputEvent,
    ExecutionOutputEvent,
);

fn output_fixture(seed: u128) -> Result<OutputFixture, Box<dyn std::error::Error>> {
    let (mut connection, workspace_id, activity_id) = fixture()?;
    let request = request(seed, workspace_id, activity_id, false)?;
    let started = begin_execution(
        &mut connection,
        &BeginExecution::from_request(
            &request,
            ExecutionRequestDigest::from_bytes([6; 32]),
            TimestampMillis::new(10)?,
        ),
    )?;
    let execution_id = started.record().id();
    let first = ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
        execution_id,
        ExecutionOutputSequence::new(1)?,
        ExecutionOutputStream::Stdout,
        b"one",
    )?);
    let second = ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
        execution_id,
        ExecutionOutputSequence::new(2)?,
        ExecutionOutputStream::Stderr,
        b"two",
    )?);
    let gap = ExecutionOutputEvent::Gap(ExecutionOutputGap::new(
        execution_id,
        ExecutionOutputSequence::new(4)?,
        ExecutionOutputGapParts::new(
            ExecutionOutputSequence::new(3)?,
            ExecutionOutputSequence::new(3)?,
            None,
            9,
            1,
            ExecutionOutputGapCause::OutputLimit,
        ),
    )?);
    Ok((connection, execution_id, first, second, gap))
}

#[test]
fn output_events_append_replay_conflict_and_atomic_rollback()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut connection, execution_id, first, second, gap) = output_fixture(60)?;
    append_output_events(
        &mut connection,
        &[second.clone(), first.clone(), gap.clone()],
    )?;
    append_output_events(
        &mut connection,
        &[second.clone(), first.clone(), gap.clone()],
    )?;

    let conflicting = ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
        execution_id,
        ExecutionOutputSequence::new(1)?,
        ExecutionOutputStream::Stdout,
        b"different",
    )?);
    let later = ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
        execution_id,
        ExecutionOutputSequence::new(5)?,
        ExecutionOutputStream::Stdout,
        b"later",
    )?);
    assert!(matches!(
        append_output_events(&mut connection, &[conflicting, later]),
        Err(ExecutionStoreError::OutputEventConflict)
    ));
    assert!(
        read_output_events(
            &connection,
            ExecutionOutputCursor::from_sequence(execution_id, ExecutionOutputSequence::new(4)?),
            MIN_EXECUTION_OUTPUT_READ_BYTES,
            8,
        )?
        .events()
        .is_empty()
    );
    Ok(())
}

#[test]
fn output_events_read_in_order_with_bounds_and_cursor_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut connection, execution_id, first, second, gap) = output_fixture(62)?;
    append_output_events(
        &mut connection,
        &[second.clone(), first.clone(), gap.clone()],
    )?;
    let initial = ExecutionOutputCursor::initial(execution_id);
    let first_read = read_output_events(&connection, initial, MIN_EXECUTION_OUTPUT_READ_BYTES, 1)?;
    assert_eq!(first_read.events().len(), 1);
    assert_eq!(first_read.events()[0], first);
    assert_eq!(first_read.next_cursor().after_sequence(), 1);
    assert!(first_read.truncated());
    assert!(first_read.terminal_state().is_none());

    let second_read = read_output_events(
        &connection,
        first_read.next_cursor(),
        MIN_EXECUTION_OUTPUT_READ_BYTES,
        8,
    )?;
    assert_eq!(second_read.events(), &[second.clone(), gap.clone()]);
    assert_eq!(second_read.next_cursor().after_sequence(), 4);
    assert!(!second_read.truncated());
    assert!(
        read_output_events(
            &connection,
            second_read.next_cursor(),
            MIN_EXECUTION_OUTPUT_READ_BYTES,
            8,
        )?
        .events()
        .is_empty()
    );

    assert!(matches!(
        read_output_events(&connection, initial, MIN_EXECUTION_OUTPUT_READ_BYTES - 1, 8),
        Err(ExecutionStoreError::InvalidOutputReadLimits { .. })
    ));
    assert!(matches!(
        read_output_events(
            &connection,
            initial,
            MAX_EXECUTION_OUTPUT_READ_BYTES,
            MAX_EXECUTION_OUTPUT_READ_EVENTS + 1,
        ),
        Err(ExecutionStoreError::InvalidOutputReadLimits { .. })
    ));
    assert!(matches!(
        read_output_events(
            &connection,
            ExecutionOutputCursor::from_sequence(execution_id, ExecutionOutputSequence::new(99)?),
            MAX_EXECUTION_OUTPUT_READ_BYTES,
            MAX_EXECUTION_OUTPUT_READ_EVENTS,
        ),
        Err(ExecutionStoreError::InvalidOutputCursor)
    ));
    assert!(matches!(
        read_output_events(
            &connection,
            ExecutionOutputCursor::from_sequence(
                ExecutionId::from_uuid(Uuid::from_u128(999)),
                ExecutionOutputSequence::new(1)?,
            ),
            MAX_EXECUTION_OUTPUT_READ_BYTES,
            MAX_EXECUTION_OUTPUT_READ_EVENTS,
        ),
        Err(ExecutionStoreError::InvalidOutputCursor)
    ));
    Ok(())
}

#[test]
fn output_event_shape_is_rejected_when_a_row_is_corrupted() -> Result<(), Box<dyn std::error::Error>>
{
    let (mut connection, workspace_id, activity_id) = fixture()?;
    let request = request(61, workspace_id, activity_id, false)?;
    let started = begin_execution(
        &mut connection,
        &BeginExecution::from_request(
            &request,
            ExecutionRequestDigest::from_bytes([7; 32]),
            TimestampMillis::new(10)?,
        ),
    )?;
    let execution_id = started.record().id();
    let event = ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
        execution_id,
        ExecutionOutputSequence::new(1)?,
        ExecutionOutputStream::Stdout,
        b"safe",
    )?);
    append_output_events(&mut connection, std::slice::from_ref(&event))?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.execute(
        "UPDATE execution_output_events
         SET event_kind = 1, stream = NULL, bytes = NULL
         WHERE execution_id = ?1 AND sequence = 1",
        params![execution_id.into_uuid().as_bytes()],
    )?;
    connection.pragma_update(None, "ignore_check_constraints", false)?;
    assert!(matches!(
        read_output_events(
            &connection,
            ExecutionOutputCursor::initial(execution_id),
            MAX_EXECUTION_OUTPUT_READ_BYTES,
            MAX_EXECUTION_OUTPUT_READ_EVENTS,
        ),
        Err(ExecutionStoreError::CorruptRecord(_))
    ));
    Ok(())
}

#[test]
fn lifecycle_is_cas_guarded_and_evidence_round_trips() -> Result<(), Box<dyn std::error::Error>> {
    let (mut connection, workspace_id, activity_id) = fixture()?;
    let request = request(3, workspace_id, activity_id, false)?;
    let starting = begin_execution(
        &mut connection,
        &BeginExecution::from_request(
            &request,
            ExecutionRequestDigest::from_bytes([3; 32]),
            TimestampMillis::new(10)?,
        ),
    )?;
    assert_eq!(starting.status(), BeginExecutionStatus::Created);
    assert_eq!(starting.record().state(), ExecutionState::Starting);
    let retry = begin_execution(
        &mut connection,
        &BeginExecution::from_request(
            &request,
            ExecutionRequestDigest::from_bytes([3; 32]),
            TimestampMillis::new(11)?,
        ),
    )?;
    assert_eq!(retry.status(), BeginExecutionStatus::Existing);
    assert_eq!(retry.record(), starting.record());
    assert!(matches!(
        begin_execution(
            &mut connection,
            &BeginExecution::from_request(
                &request,
                ExecutionRequestDigest::from_bytes([4; 32]),
                TimestampMillis::new(11)?,
            ),
        ),
        Err(ExecutionStoreError::IdentityConflict)
    ));
    let running = mark_execution_running(
        &mut connection,
        MarkExecutionRunning::new(
            starting.record().id(),
            starting.record().revision(),
            TimestampMillis::new(11)?,
        ),
    )?;
    let outcome = ExecutionOutcome::new(
        running.id(),
        ExecutionTermination::new(ExecutionCompletionStatus::Exited, Some(0), None),
        7,
        BoundedExecutionOutput::new(b"ok".to_vec(), 2, false),
        BoundedExecutionOutput::new(Vec::new(), 0, false),
    );
    let completed = complete_execution(
        &mut connection,
        &CompleteExecution::new(running.revision(), TimestampMillis::new(18)?, outcome),
    )?;
    assert_eq!(completed.state(), ExecutionState::Completed);
    assert_eq!(
        completed.outcome().ok_or("outcome")?.stdout().retained(),
        b"ok"
    );
    assert!(matches!(
        fail_execution(
            &mut connection,
            FailExecution::new(
                completed.id(),
                completed.revision(),
                TimestampMillis::new(19)?,
                ExecutionFailureCode::Supervision,
            ),
        ),
        Err(ExecutionStoreError::Terminal)
    ));
    Ok(())
}

#[test]
fn restart_reconciliation_interrupts_only_bounded_active_rows()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut connection, workspace_id, activity_id) = fixture()?;
    for id in 10..13 {
        let request = request(id, workspace_id, activity_id, true)?;
        let _record = begin_execution(
            &mut connection,
            &BeginExecution::from_request(
                &request,
                ExecutionRequestDigest::from_bytes([u8::try_from(id)?; 32]),
                TimestampMillis::new(i64::try_from(id)?)?,
            ),
        )?;
    }
    let first = reconcile_interrupted_executions(
        &mut connection,
        TimestampMillis::new(20)?,
        ExecutionListLimit::new(2)?,
    )?;
    assert_eq!(first.len(), 2);
    assert!(
        first
            .iter()
            .all(|record| record.state() == ExecutionState::Interrupted)
    );
    let remaining = reconcile_interrupted_executions(
        &mut connection,
        TimestampMillis::new(21)?,
        ExecutionListLimit::new(2)?,
    )?;
    assert_eq!(remaining.len(), 1);
    assert!(
        reconcile_interrupted_executions(
            &mut connection,
            TimestampMillis::new(22)?,
            ExecutionListLimit::new(2)?,
        )?
        .is_empty()
    );
    Ok(())
}

#[test]
fn expired_authority_reconciliation_touches_only_expired_leases()
-> Result<(), Box<dyn std::error::Error>> {
    let mut connection = Connection::open_in_memory()?;
    connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE workspace(workspace_id BLOB UNIQUE);
         CREATE TABLE activities(
            activity_id BLOB PRIMARY KEY,
            workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id),
            state INTEGER NOT NULL,
            lease_owner_id BLOB CHECK(lease_owner_id IS NULL OR length(lease_owner_id) = 16),
            lease_until_ms INTEGER CHECK(lease_until_ms IS NULL OR lease_until_ms >= 0),
            CHECK((lease_owner_id IS NULL) = (lease_until_ms IS NULL))
         );
         CREATE TABLE agent_instances(
            activity_id BLOB NOT NULL,
            session_id BLOB,
            attachment_state INTEGER NOT NULL
         );",
    )?;
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(1));
    connection.execute(
        "INSERT INTO workspace(workspace_id) VALUES (?1)",
        params![workspace_id.into_uuid().as_bytes()],
    )?;
    create_schema(&connection)?;
    crate::workspace_verification::create_schema(&connection)?;
    crate::workspace_goal_deletion::create_schema(&connection)?;
    crate::workspace_semantic_events::create_schema(&connection)?;
    for (raw_id, lease_until) in [
        (2_u128, Some(10_i64)),
        (3, Some(10_000)),
        (4, None),
        (5, Some(10)),
    ] {
        let activity_id = ActivityId::from_uuid(Uuid::from_u128(raw_id));
        let owner = Uuid::from_u128(0x900 + raw_id);
        match lease_until {
            Some(until) => connection.execute(
                "INSERT INTO activities (
                    activity_id, workspace_id, state,
                    lease_owner_id, lease_until_ms
                 ) VALUES (?1, ?2, 1, ?3, ?4)",
                params![
                    activity_id.into_uuid().as_bytes(),
                    workspace_id.into_uuid().as_bytes(),
                    owner.as_bytes().as_slice(),
                    until,
                ],
            )?,
            None => connection.execute(
                "INSERT INTO activities (
                    activity_id, workspace_id, state
                 ) VALUES (?1, ?2, 1)",
                params![
                    activity_id.into_uuid().as_bytes(),
                    workspace_id.into_uuid().as_bytes(),
                ],
            )?,
        };
        let _started = begin_execution(
            &mut connection,
            &BeginExecution::from_request(
                &request(raw_id * 10, workspace_id, activity_id, false)?,
                ExecutionRequestDigest::from_bytes([u8::try_from(raw_id).unwrap_or(u8::MAX); 32]),
                TimestampMillis::new(20)?,
            ),
        )?;
        if raw_id == 2 {
            connection.execute(
                "INSERT INTO agent_instances(activity_id, session_id, attachment_state)
                 VALUES (?1, ?2, 0)",
                params![
                    activity_id.into_uuid().as_bytes(),
                    Uuid::from_u128(0xA200).as_bytes(),
                ],
            )?;
        }
    }

    // An expired Activity with an attached session-bound Agent is retained;
    // only the expired Activity without a participant is classified.
    let reconciled = reconcile_expired_authority_executions(
        &mut connection,
        TimestampMillis::new(1_000)?,
        ExecutionListLimit::new(8)?,
    )?;
    assert_eq!(reconciled.len(), 1);
    assert_eq!(
        reconciled[0].activity_id(),
        ActivityId::from_uuid(Uuid::from_u128(5))
    );
    assert_eq!(reconciled[0].state(), ExecutionState::Interrupted);

    // The attached participant, live lease, and unleased execution stay Starting.
    for untouched in [20_u128, 30, 40] {
        let record = get_execution(
            &connection,
            ExecutionId::from_uuid(Uuid::from_u128(untouched)),
        )?
        .ok_or("untouched execution missing")?;
        assert_eq!(record.state(), ExecutionState::Starting, "{untouched}");
    }
    Ok(())
}

#[test]
fn native_closure_fact_round_trips_with_terminal_snapshot() -> Result<(), Box<dyn std::error::Error>>
{
    let (mut connection, workspace_id, activity_id) = fixture()?;
    native_closure::create_schema(&connection)?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(0xC105));
    let execution_request = request(
        execution_id.into_uuid().as_u128(),
        workspace_id,
        activity_id,
        false,
    )?;
    let begun = begin_execution(
        &mut connection,
        &BeginExecution::from_request(
            &execution_request,
            ExecutionRequestDigest::from_bytes([0x91; 32]),
            TimestampMillis::new(20)?,
        ),
    )?;
    let running = mark_execution_running(
        &mut connection,
        MarkExecutionRunning::new(
            execution_id,
            begun.record().revision(),
            TimestampMillis::new(21)?,
        ),
    )?;
    let observed_at = TimestampMillis::new(22)?;
    let closure =
        ExecutionNativeClosureFact::from_parts(forge_domain::ExecutionNativeClosureFactParts {
            attribution: ExecutionAttribution::new(execution_id, workspace_id, activity_id),
            request_digest: ExecutionRequestDigest::from_bytes([0x91; 32]),
            before_revision: running.revision(),
            after_revision: running.revision().checked_next()?,
            output_cursor: ExecutionOutputCursor::initial(execution_id),
            launch: forge_domain::NativeClosureLaunch::Baseline,
            runtime: forge_domain::NativeClosureRuntime::NotApplicable,
            process: forge_domain::NativeClosureProcess::NoChildSpawned,
            observed_at,
        })?;
    let outcome = ExecutionOutcome::new(
        execution_id,
        ExecutionTermination::new(ExecutionCompletionStatus::Exited, Some(0), None),
        1,
        BoundedExecutionOutput::new(Vec::new(), 0, false),
        BoundedExecutionOutput::new(Vec::new(), 0, false),
    );
    let completed = complete_execution_with_native_closure(
        &mut connection,
        &CompleteExecution::new(running.revision(), observed_at, outcome),
        None,
        Some(closure),
    )?;
    let snapshot = native_closure::snapshot(&connection, execution_id)?
        .ok_or("native closure snapshot missing")?;
    assert_eq!(snapshot.record(), &completed);
    assert_eq!(snapshot.manifest(), None);
    assert_eq!(snapshot.closure(), Some(closure));
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    assert!(matches!(
        native_closure::append_in_transaction(&transaction, &completed, &closure),
        Err(ExecutionStoreError::NativeClosureAlreadyExists)
    ));
    transaction.rollback()?;
    assert_eq!(
        native_closure::snapshot(&connection, execution_id)?
            .ok_or("snapshot lost")?
            .closure(),
        Some(closure)
    );
    Ok(())
}

#[test]
fn native_closure_conflict_rolls_back_terminal_transition_and_fact()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut connection, workspace_id, activity_id) = fixture()?;
    native_closure::create_schema(&connection)?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(0xC106));
    let execution_request = request(
        execution_id.into_uuid().as_u128(),
        workspace_id,
        activity_id,
        false,
    )?;
    let begun = begin_execution(
        &mut connection,
        &BeginExecution::from_request(
            &execution_request,
            ExecutionRequestDigest::from_bytes([0x92; 32]),
            TimestampMillis::new(20)?,
        ),
    )?;
    let running = mark_execution_running(
        &mut connection,
        MarkExecutionRunning::new(
            execution_id,
            begun.record().revision(),
            TimestampMillis::new(21)?,
        ),
    )?;
    let observed_at = TimestampMillis::new(22)?;
    let closure =
        ExecutionNativeClosureFact::from_parts(forge_domain::ExecutionNativeClosureFactParts {
            attribution: ExecutionAttribution::new(execution_id, workspace_id, activity_id),
            request_digest: ExecutionRequestDigest::from_bytes([0xFF; 32]),
            before_revision: running.revision(),
            after_revision: running.revision().checked_next()?,
            output_cursor: ExecutionOutputCursor::initial(execution_id),
            launch: forge_domain::NativeClosureLaunch::Baseline,
            runtime: forge_domain::NativeClosureRuntime::NotApplicable,
            process: forge_domain::NativeClosureProcess::NoChildSpawned,
            observed_at,
        })?;
    let outcome = ExecutionOutcome::new(
        execution_id,
        ExecutionTermination::new(ExecutionCompletionStatus::Exited, Some(0), None),
        1,
        BoundedExecutionOutput::new(Vec::new(), 0, false),
        BoundedExecutionOutput::new(Vec::new(), 0, false),
    );
    assert!(matches!(
        complete_execution_with_native_closure(
            &mut connection,
            &CompleteExecution::new(running.revision(), observed_at, outcome),
            None,
            Some(closure),
        ),
        Err(ExecutionStoreError::NativeClosureConflict)
    ));
    let persisted = get_execution(&connection, execution_id)?.ok_or("execution missing")?;
    assert_eq!(persisted.state(), ExecutionState::Running);
    assert_eq!(persisted.revision(), running.revision());
    assert_eq!(
        connection.query_row(
            "SELECT COUNT(*) FROM execution_native_closures WHERE execution_id = ?1",
            params![execution_id.into_uuid().as_bytes()],
            |row| row.get::<_, i64>(0),
        )?,
        0
    );
    Ok(())
}

#[test]
fn native_closure_snapshot_rejects_corrupt_fact_payload() -> Result<(), Box<dyn std::error::Error>>
{
    let (mut connection, workspace_id, activity_id) = fixture()?;
    native_closure::create_schema(&connection)?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(0xC107));
    let execution_request = request(
        execution_id.into_uuid().as_u128(),
        workspace_id,
        activity_id,
        false,
    )?;
    let begun = begin_execution(
        &mut connection,
        &BeginExecution::from_request(
            &execution_request,
            ExecutionRequestDigest::from_bytes([0x93; 32]),
            TimestampMillis::new(20)?,
        ),
    )?;
    let running = mark_execution_running(
        &mut connection,
        MarkExecutionRunning::new(
            execution_id,
            begun.record().revision(),
            TimestampMillis::new(21)?,
        ),
    )?;
    let observed_at = TimestampMillis::new(22)?;
    let closure =
        ExecutionNativeClosureFact::from_parts(forge_domain::ExecutionNativeClosureFactParts {
            attribution: ExecutionAttribution::new(execution_id, workspace_id, activity_id),
            request_digest: ExecutionRequestDigest::from_bytes([0x93; 32]),
            before_revision: running.revision(),
            after_revision: running.revision().checked_next()?,
            output_cursor: ExecutionOutputCursor::initial(execution_id),
            launch: forge_domain::NativeClosureLaunch::Baseline,
            runtime: forge_domain::NativeClosureRuntime::NotApplicable,
            process: forge_domain::NativeClosureProcess::NoChildSpawned,
            observed_at,
        })?;
    let outcome = ExecutionOutcome::new(
        execution_id,
        ExecutionTermination::new(ExecutionCompletionStatus::Exited, Some(0), None),
        1,
        BoundedExecutionOutput::new(Vec::new(), 0, false),
        BoundedExecutionOutput::new(Vec::new(), 0, false),
    );
    let _completed = complete_execution_with_native_closure(
        &mut connection,
        &CompleteExecution::new(running.revision(), observed_at, outcome),
        None,
        Some(closure),
    )?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.execute(
        "UPDATE execution_native_closures SET process_disposition = 99 WHERE execution_id = ?1",
        params![execution_id.into_uuid().as_bytes()],
    )?;
    connection.pragma_update(None, "ignore_check_constraints", false)?;
    assert!(matches!(
        native_closure::snapshot(&connection, execution_id),
        Err(ExecutionStoreError::CorruptRecord(
            "execution_native_closures.process_disposition"
        ))
    ));
    Ok(())
}
