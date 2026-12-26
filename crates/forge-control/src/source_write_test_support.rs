use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use forge_domain::{
    AcquireWriterLease, ActivityCoordinatorActor, ActivityId, AgentDagDraft, AgentDagPlanRequest,
    AgentDagPlanRequestId, AgentDeclaredRole, AgentDisplayName, AgentFocus, AgentFocusNode,
    AgentInstanceId, AgentInstanceRevision, AgentSessionId, AgentSessionOpenRequestId,
    AgentTransportKind, AgentWorkUpdateId, AgentWorkUpdateSequence, AuthenticatedPrincipal,
    DagAcceptanceCriterion, DagNodeDefinition, DagNodeId, DagNodeObjective, DagNodeOrdinal,
    DagNodeTitle, DagRevision, DagRevisionId, DagRevisionNumber, GoalAttribution, GoalContract,
    GoalId, GoalNodeAttribution, GoalObjective, GoalStatement, OpenAgentSession,
    RegisteredAgentInstance, RegisteredDagNode, RegisteredGoal, SourceWriteAuthority,
    TimestampMillis, WorkspaceRelativePath, WriterLease, WriterLeaseDurationMillis, WriterLeaseId,
    WriterLeaseScope, WriterLeaseScopeEntry, WriterLeaseScopeKind,
};
use uuid::Uuid;

use crate::{
    AgentDagPlanCommitRequest, AgentFocusRequest, CoordinatorClaimRequest, DagNodeStartRequest,
    ForgeControl, ResolvedWorkspaceScope, WriterLeaseAcquireRequest,
};

fn id(seed: u128, offset: u128) -> Uuid {
    Uuid::from_u128(seed.wrapping_add(offset))
}

fn session_id(request: &SourceWriteTestRequest<'_>) -> AgentSessionId {
    AgentSessionId::from_uuid(id(request.seed, 100))
}

fn timestamp_now() -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    let millis = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    Ok(TimestampMillis::new(millis)?)
}

pub(crate) struct SourceWriteTestRequest<'a> {
    activity_id: ActivityId,
    observed_at: TimestampMillis,
    seed: u128,
    exact_paths: &'a [&'a str],
}

impl<'a> SourceWriteTestRequest<'a> {
    pub(crate) const fn new(
        activity_id: ActivityId,
        observed_at: TimestampMillis,
        seed: u128,
        exact_paths: &'a [&'a str],
    ) -> Self {
        Self {
            activity_id,
            observed_at,
            seed,
            exact_paths,
        }
    }
}

fn attach_source_agent(
    control: &ForgeControl,
    scope: &ResolvedWorkspaceScope,
    request: &SourceWriteTestRequest<'_>,
) -> Result<(AgentInstanceId, ActivityCoordinatorActor), Box<dyn std::error::Error>> {
    let agent_id = AgentInstanceId::from_uuid(id(request.seed, 1));
    let agent = RegisteredAgentInstance::create_bound(
        agent_id,
        scope.workspace_id(),
        request.activity_id,
        session_id(request),
        AgentDisplayName::new("source-writer-test".to_owned())?,
        AgentDeclaredRole::new("source-writer-test".to_owned())?,
        AgentTransportKind::Stdio,
        AuthenticatedPrincipal::TrustedStdio,
        request.observed_at,
    );
    let _session = control.agent_session_open(&OpenAgentSession::new(
        session_id(request),
        AgentSessionOpenRequestId::from_uuid(id(request.seed, 101)),
        AuthenticatedPrincipal::TrustedStdio,
        request.observed_at,
    ))?;
    let _attached = crate::legacy_agent_fixture::seed_agent(
        control,
        scope,
        &agent,
        forge_domain::AgentEventId::from_uuid(agent_id.into_uuid()),
    )?;
    let coordinator = control.activity_coordinator_claim(
        &CoordinatorClaimRequest {
            session_id: session_id(request),
            scope: scope.clone(),
            activity_id: request.activity_id,
            agent_id,
            principal: AuthenticatedPrincipal::TrustedStdio,
            observed_at: request.observed_at,
        },
        timestamp_now()?,
    )?;
    Ok((
        agent_id,
        ActivityCoordinatorActor::new(
            scope.workspace_id(),
            request.activity_id,
            coordinator.agent_id(),
            coordinator.revision(),
            AuthenticatedPrincipal::TrustedStdio,
            session_id(request),
        ),
    ))
}

fn focus_source_agent(
    control: &ForgeControl,
    scope: &ResolvedWorkspaceScope,
    request: &SourceWriteTestRequest<'_>,
    agent_id: AgentInstanceId,
    actor: ActivityCoordinatorActor,
) -> Result<(RegisteredAgentInstance, RegisteredDagNode, RegisteredGoal), Box<dyn std::error::Error>>
{
    let goal = RegisteredGoal::create(
        GoalId::from_uuid(id(request.seed, 2)),
        scope.workspace_id(),
        request.activity_id,
        GoalContract::new(
            GoalObjective::new("Authorize source mutation fixture".to_owned())?,
            vec![GoalStatement::new(
                "Source mutation remains revision fenced".to_owned(),
            )?],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?,
        request.observed_at,
    );
    let _created = control.goal_create(scope, actor, &goal, timestamp_now()?)?;
    let definition = DagNodeDefinition::new(
        DagNodeId::from_uuid(id(request.seed, 3)),
        DagNodeOrdinal::new(0)?,
        DagNodeTitle::new("Mutate source".to_owned())?,
        DagNodeObjective::new("Apply one revision-fenced source mutation".to_owned())?,
        vec![DagAcceptanceCriterion::new(
            "Durable source authority is verified".to_owned(),
        )?],
    )?;
    let revision = DagRevision::new(
        DagRevisionId::from_uuid(id(request.seed, 4)),
        goal.id(),
        goal.revision(),
        DagRevisionNumber::INITIAL,
        None,
        vec![definition.clone()],
        Vec::new(),
        request.observed_at,
    )?;
    let pending = RegisteredDagNode::create(
        goal.id(),
        revision.number(),
        definition,
        request.observed_at,
    );
    let draft = AgentDagDraft::new(revision, vec![pending.clone()], Vec::new())?;
    let plan = AgentDagPlanRequest::new(
        AgentDagPlanRequestId::from_uuid(id(request.seed, 5)),
        actor,
        GoalAttribution::new(goal.id(), goal.revision()),
        None,
        None,
        draft,
        AgentWorkUpdateId::from_uuid(id(request.seed, 6)),
        AgentWorkUpdateSequence::INITIAL,
        request.observed_at,
    );
    let _stored = control.agent_dag_plan_commit(
        &AgentDagPlanCommitRequest {
            scope: scope.clone(),
            request: plan,
        },
        timestamp_now()?,
    )?;
    let active = control.dag_node_start(
        &DagNodeStartRequest {
            scope: scope.clone(),
            activity_id: request.activity_id,
            session_id: actor.session_id(),
            principal: actor.principal(),
            goal_id: goal.id(),
            expected_goal_revision: goal.revision(),
            expected_dag_revision: pending.dag_revision(),
            node_id: pending.id(),
            expected_revision: pending.revision(),
            observed_at: request.observed_at,
        },
        timestamp_now()?,
    )?;
    let focused = control.agent_set_focus(
        &AgentFocusRequest {
            scope: scope.clone(),
            activity_id: request.activity_id,
            actor,
            agent_id,
            expected_revision: AgentInstanceRevision::INITIAL,
            focus: AgentFocus::new(
                Some(GoalAttribution::new(goal.id(), goal.revision())),
                Some(active.dag_revision()),
                Some(AgentFocusNode::new(active.id(), active.revision())),
            )?,
            observed_at: request.observed_at,
        },
        timestamp_now()?,
    )?;
    Ok((focused, active, goal))
}

fn acquire_source_writer_lease(
    control: &ForgeControl,
    scope: &ResolvedWorkspaceScope,
    request: &SourceWriteTestRequest<'_>,
    agent_id: AgentInstanceId,
) -> Result<WriterLease, Box<dyn std::error::Error>> {
    let lease_scope = WriterLeaseScope::new(
        request
            .exact_paths
            .iter()
            .map(|path| {
                WorkspaceRelativePath::new(PathBuf::from(path))
                    .map(|path| WriterLeaseScopeEntry::new(WriterLeaseScopeKind::ExactPath, path))
            })
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    Ok(control.writer_lease_acquire(&WriterLeaseAcquireRequest {
        scope: scope.clone(),
        activity_id: request.activity_id,
        agent_id,
        principal: AuthenticatedPrincipal::TrustedStdio,
        command: AcquireWriterLease::new(
            WriterLeaseId::from_uuid(id(request.seed, 7)),
            scope.workspace_id(),
            request.activity_id,
            agent_id,
            lease_scope,
            WriterLeaseDurationMillis::MAX,
            request.observed_at,
            session_id(request),
            AuthenticatedPrincipal::TrustedStdio,
        )?,
    })?)
}

pub(crate) fn seed_source_write_authority(
    control: &ForgeControl,
    scope: &ResolvedWorkspaceScope,
    request: &SourceWriteTestRequest<'_>,
) -> Result<SourceWriteAuthority, Box<dyn std::error::Error>> {
    let (agent_id, actor) = attach_source_agent(control, scope, request)?;
    let (focused, active, goal) = focus_source_agent(control, scope, request, agent_id, actor)?;
    let lease = acquire_source_writer_lease(control, scope, request, agent_id)?;
    Ok(SourceWriteAuthority::new(
        focused.id(),
        focused.revision(),
        AuthenticatedPrincipal::TrustedStdio,
        GoalNodeAttribution::new(
            goal.id(),
            goal.revision(),
            active.dag_revision(),
            active.id(),
            active.revision(),
        ),
        lease.id(),
        lease.revision(),
        session_id(request),
    ))
}

const SEED_DIFF_BYTES: &[u8] = b"--- /dev/null\n+++ b/file.txt\n@@ -0,0 +1 @@\n+seed\n";
const SEED_DIFF_ZST: &[u8] = &[
    40, 181, 47, 253, 4, 88, 137, 1, 0, 45, 45, 45, 32, 47, 100, 101, 118, 47, 110, 117, 108, 108,
    10, 43, 43, 43, 32, 98, 47, 102, 105, 108, 101, 46, 116, 120, 116, 10, 64, 64, 32, 45, 48, 44,
    48, 32, 43, 49, 32, 64, 64, 10, 43, 115, 101, 101, 100, 10, 35, 60, 242, 250,
];

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn seed_applied_file_diff(
    control: &ForgeControl,
    scope: &ResolvedWorkspaceScope,
    activity: crate::FileActivityScope,
    goal: Option<forge_domain::GoalWorkAttribution>,
    _write_authority: SourceWriteAuthority,
    change_set_id: forge_domain::ChangeSetId,
    mutation_id: forge_domain::FileMutationId,
    relative_path: WorkspaceRelativePath,
    content: &[u8],
) -> Result<forge_domain::FileMutationRecord, Box<dyn std::error::Error>> {
    use std::os::unix::ffi::OsStrExt;
    let (fresh_scope, layout, store) = control.open_effect_workspace(scope)?;
    let activity_row = crate::filesystem::authorize_activity(&store, activity)?;
    let filesystem = forge_workspace::ConfinedWorkspace::open(&layout)?;
    let (pre_state, kind, precondition) = match filesystem.read(&relative_path) {
        Ok(read) => (
            read.state(),
            forge_domain::FileMutationKind::Replace,
            forge_domain::FilePrecondition::Matches(read.hash()),
        ),
        Err(forge_workspace::ConfinedFilesystemError::NotFound) => (
            forge_domain::FilePathState::Absent,
            forge_domain::FileMutationKind::Create,
            forge_domain::FilePrecondition::Absent,
        ),
        Err(error) => return Err(error.into()),
    };
    let diff_kind_code = match kind {
        forge_domain::FileMutationKind::Create => 0_i64,
        forge_domain::FileMutationKind::Replace => 1_i64,
        forge_domain::FileMutationKind::Delete => 2_i64,
    };
    let diff_id = forge_domain::DiffId::for_change_set(change_set_id);
    let artifact_name = format!("diff_{diff_id}.diff.zst");
    let target = layout.workspace_root().join(relative_path.as_path());
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&target, content)?;
    let post_read = filesystem.read(&relative_path)?;
    std::fs::write(layout.diffs().join(&artifact_name), SEED_DIFF_ZST)?;
    let expected = forge_workspace::DiffArtifactExpectation::new(
        diff_id,
        forge_domain::DiffPayloadHash::for_content(SEED_DIFF_ZST),
        forge_domain::DiffPayloadHash::for_content(SEED_DIFF_BYTES),
        forge_domain::DiffByteCount::new(u64::try_from(SEED_DIFF_ZST.len())?),
        forge_domain::DiffByteCount::new(u64::try_from(SEED_DIFF_BYTES.len())?),
    );
    let artifact_path = forge_domain::DiffArtifactRelativePath::new(
        std::path::PathBuf::from("diffs").join(artifact_name),
    )?;

    drop(store);
    let connection = rusqlite::Connection::open(layout.database_path())?;
    connection.pragma_update(None, "foreign_keys", true)?;
    let ts = activity.observed_at.get();
    connection.execute(
        "INSERT INTO diff_evidence (
            diff_id, changeset_id, workspace_id, activity_id, origin_kind, mutation_id,
            state, render_kind, pending_relative_path, artifact_relative_path,
            compressed_hash, uncompressed_hash, compressed_size, uncompressed_size,
            renderer_version, redaction_policy_version, created_at_ms, updated_at_ms, revision
         ) VALUES (
            ?1, ?2, ?3, ?4, 0, ?5,
            1, 0, NULL, ?6,
            ?7, ?8, ?9, ?10,
            1, 1, ?11, ?11, 2
         )",
        rusqlite::params![
            diff_id.into_uuid().as_bytes().as_slice(),
            change_set_id.into_uuid().as_bytes().as_slice(),
            fresh_scope.workspace_id().into_uuid().as_bytes().as_slice(),
            activity_row.id().into_uuid().as_bytes().as_slice(),
            mutation_id.into_uuid().as_bytes().as_slice(),
            artifact_path.as_path().as_os_str().as_bytes(),
            expected.compressed_hash().as_bytes().as_slice(),
            expected.uncompressed_hash().as_bytes().as_slice(),
            i64::try_from(expected.compressed_size().get())?,
            i64::try_from(expected.uncompressed_size().get())?,
            ts,
        ],
    )?;
    connection.execute(
        "INSERT INTO diff_entries (
            diff_id, ordinal, subject_kind, primary_path, secondary_path,
            kind, additions, deletions
         ) VALUES (?1, 0, 0, ?2, NULL, ?3, ?4, ?5)",
        rusqlite::params![
            diff_id.into_uuid().as_bytes().as_slice(),
            relative_path.as_path().as_os_str().as_bytes(),
            diff_kind_code,
            1_i64,
            0_i64,
        ],
    )?;
    if let Some(attribution) = goal {
        connection.execute(
            "INSERT OR IGNORE INTO goal_evidence_refs (goal_id, evidence_kind, evidence_id, associated_at_ms)
             VALUES (?1, 0, ?2, ?3)",
            rusqlite::params![
                attribution.goal().goal_id().into_uuid().as_bytes().as_slice(),
                change_set_id.into_uuid().as_bytes().as_slice(),
                ts,
            ],
        )?;
        if let Some(node) = attribution.node() {
            connection.execute(
                "INSERT OR IGNORE INTO goal_dag_node_evidence_refs (
                    goal_id, dag_revision, node_id, evidence_kind, evidence_id, associated_at_ms
                 ) VALUES (?1, ?2, ?3, 0, ?4, ?5)",
                rusqlite::params![
                    node.goal_id().into_uuid().as_bytes().as_slice(),
                    node.dag_revision().get(),
                    node.node_id().into_uuid().as_bytes().as_slice(),
                    change_set_id.into_uuid().as_bytes().as_slice(),
                    ts,
                ],
            )?;
        }
    }
    drop(connection);

    let intended_hash =
        forge_domain::FileContentHash::from_bytes(*blake3::hash(content).as_bytes());
    let change_set = forge_domain::RegisteredChangeSet::from_parts(
        forge_domain::ChangeSetAttribution::new(
            change_set_id,
            fresh_scope.workspace_id(),
            fresh_scope.workspace_revision(),
            activity_row.id(),
            activity.runtime_instance_id,
            activity_row.lease_revision(),
        ),
        forge_domain::ChangeSetState::Applied,
        forge_domain::ChangeSetTimestamps::new(activity.observed_at, activity.observed_at),
        forge_domain::ChangeSetRevision::INITIAL.checked_next()?,
        None,
    );
    let mutation = forge_domain::RegisteredFileMutation::from_parts(
        forge_domain::FileMutationIdentity::new(change_set_id, mutation_id),
        forge_domain::FileMutationPlan::new(relative_path, kind, precondition),
        Some(intended_hash),
        pre_state,
        Some(post_read.state()),
        forge_domain::FileMutationRevision::INITIAL.checked_next()?,
    );
    Ok(forge_domain::FileMutationRecord::new(change_set, mutation))
}
