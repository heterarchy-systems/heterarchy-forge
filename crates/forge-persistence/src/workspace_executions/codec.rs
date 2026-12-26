use super::{
    ActivityId, AgentInstanceId, AgentInstanceRevision, AgentSessionId, AuthenticatedPrincipal,
    BoundedExecutionOutput, DagNodeId, DagNodeRevision, DagRevisionNumber, DirectTokenId,
    ExecutionAgentProvenance, ExecutionAttribution, ExecutionCommandId, ExecutionCompletionStatus,
    ExecutionFailureCode, ExecutionId, ExecutionLimits, ExecutionMode, ExecutionOutcome,
    ExecutionOutputLimit, ExecutionPermissions, ExecutionRecordDefinition,
    ExecutionRecordLifecycle, ExecutionRequestDigest, ExecutionRevision, ExecutionState,
    ExecutionStoreError, ExecutionTermination, ExecutionTimeoutMillis, ExecutionTimestamps,
    FileByteCount, FileContentHash, GeneratedArtifactKind, GeneratedPackageManifest, GoalId,
    GoalNodeAttribution, GoalRevision, MAX_CWD_BYTES, MAX_OUTPUT_BYTES, OAuthGrantId, OsString,
    OsStringExt, PathBuf, ProjectCommandCatalogFingerprint, ProjectCommandClass,
    ProjectCommandEvidence, RegisteredExecution, Row, TimestampMillis, Uuid, WorkspaceId,
    WorkspaceRelativePath,
};

pub(super) fn decode_record(row: &Row<'_>) -> rusqlite::Result<RegisteredExecution> {
    decode_record_inner(row).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(error))
    })
}

pub(super) fn decode_record_inner(
    row: &Row<'_>,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    validate_exact_length("execution.execution_id", row.get(0)?, 16)?;
    validate_exact_length("execution.workspace_id", row.get(1)?, 16)?;
    validate_exact_length("execution.activity_id", row.get(2)?, 16)?;
    validate_exact_length(
        "execution.request_digest",
        row.get(3)?,
        ExecutionRequestDigest::BYTE_LEN,
    )?;
    validate_optional_bounded_length("execution.cwd", row.get(4)?, MAX_CWD_BYTES)?;
    validate_optional_bounded_length("execution.stdout", row.get(5)?, MAX_OUTPUT_BYTES)?;
    validate_optional_bounded_length("execution.stderr", row.get(6)?, MAX_OUTPUT_BYTES)?;

    let id = decode_execution_id(&row.get::<_, Vec<u8>>(7)?)?;
    let workspace_id = decode_workspace_id(&row.get::<_, Vec<u8>>(8)?)?;
    let activity_id = decode_activity_id(&row.get::<_, Vec<u8>>(9)?)?;
    let state = decode_state(row.get(10)?)?;
    let mode = decode_mode(row.get(11)?)?;
    let request_digest = decode_request_digest(&row.get::<_, Vec<u8>>(12)?)?;
    let cwd = row
        .get::<_, Option<Vec<u8>>>(13)?
        .map(|value| WorkspaceRelativePath::new(PathBuf::from(OsString::from_vec(value))))
        .transpose()
        .map_err(|_| ExecutionStoreError::CorruptRecord("execution.cwd"))?;
    let timeout = ExecutionTimeoutMillis::new(decode_u64("execution.timeout_ms", row.get(14)?)?)
        .map_err(|_| ExecutionStoreError::CorruptRecord("execution.timeout_ms"))?;
    let output_limit =
        ExecutionOutputLimit::new(decode_u64("execution.output_limit", row.get(15)?)?)
            .map_err(|_| ExecutionStoreError::CorruptRecord("execution.output_limit"))?;
    let permissions = ExecutionPermissions::new(
        decode_bool("execution.workspace_read", row.get(16)?)?,
        decode_bool("execution.workspace_write", row.get(17)?)?,
        decode_bool("execution.network", row.get(18)?)?,
    );
    let exit_code = row.get::<_, Option<i32>>(19)?;
    let signal = row.get::<_, Option<i32>>(20)?;
    let duration = row
        .get::<_, Option<i64>>(21)?
        .map(|value| decode_u64("execution.duration_ms", value))
        .transpose()?;
    let stdout = decode_output(row, 22, 23, 24, "execution.stdout")?;
    let stderr = decode_output(row, 25, 26, 27, "execution.stderr")?;
    let failure_code = row
        .get::<_, Option<i64>>(28)?
        .map(decode_failure)
        .transpose()?;
    let timestamps = ExecutionTimestamps::new(
        decode_timestamp("execution.created_at_ms", row.get(29)?)?,
        decode_timestamp("execution.updated_at_ms", row.get(30)?)?,
    )
    .map_err(|_| ExecutionStoreError::CorruptRecord("execution.timestamps"))?;
    let revision = ExecutionRevision::new(row.get(31)?)
        .map_err(|_| ExecutionStoreError::CorruptRecord("execution.revision"))?;

    let attribution = ExecutionAttribution::new(id, workspace_id, activity_id);
    let provenance = decode_provenance(row)?;
    let outcome = match (duration, stdout, stderr) {
        (Some(duration), Some(stdout), Some(stderr)) => Some(ExecutionOutcome::new(
            id,
            ExecutionTermination::new(completion_status_for_state(state)?, exit_code, signal),
            duration,
            stdout,
            stderr,
        )),
        (None, None, None) => None,
        _ => return Err(ExecutionStoreError::CorruptRecord("execution.outcome")),
    };
    RegisteredExecution::from_parts_with_provenance(
        attribution,
        ExecutionRecordDefinition::new(
            mode,
            cwd,
            ExecutionLimits::new(timeout, output_limit),
            permissions,
            request_digest,
        ),
        ExecutionRecordLifecycle::new(state, timestamps, revision, outcome, failure_code),
        provenance,
    )
    .map_err(|_| ExecutionStoreError::CorruptRecord("execution.evidence"))
}

pub(super) fn decode_provenance(
    row: &Row<'_>,
) -> Result<Option<ExecutionAgentProvenance>, ExecutionStoreError> {
    let execution_id = decode_execution_id(&row.get::<_, Vec<u8>>(7)?)?;
    NullableProvenanceFields::read(row)?.into_provenance(execution_id)
}

pub(super) struct NullableProvenanceFields {
    pub(super) agent_id: Option<Vec<u8>>,
    pub(super) agent_revision: Option<i64>,
    pub(super) principal_kind: Option<i64>,
    pub(super) principal_id: Option<Vec<u8>>,
    pub(super) goal_id: Option<Vec<u8>>,
    pub(super) goal_revision: Option<i64>,
    pub(super) dag_revision: Option<i64>,
    pub(super) node_id: Option<Vec<u8>>,
    pub(super) node_revision: Option<i64>,
    pub(super) command_id: Option<String>,
    pub(super) session_id: Option<Vec<u8>>,
    pub(super) project_command_class: Option<i64>,
    pub(super) catalog_fingerprint: Option<Vec<u8>>,
}

impl NullableProvenanceFields {
    pub(super) fn read(row: &Row<'_>) -> Result<Self, ExecutionStoreError> {
        Ok(Self {
            agent_id: row.get(32)?,
            agent_revision: row.get(33)?,
            principal_kind: row.get(34)?,
            principal_id: row.get(35)?,
            goal_id: row.get(36)?,
            goal_revision: row.get(37)?,
            dag_revision: row.get(38)?,
            node_id: row.get(39)?,
            node_revision: row.get(40)?,
            command_id: row.get(41)?,
            session_id: row.get(42)?,
            project_command_class: row.get(43)?,
            catalog_fingerprint: row.get(44)?,
        })
    }

    pub(super) fn into_provenance(
        self,
        execution_id: ExecutionId,
    ) -> Result<Option<ExecutionAgentProvenance>, ExecutionStoreError> {
        if self.is_absent() {
            return Ok(None);
        }
        let Self {
            agent_id: Some(agent_id),
            agent_revision: Some(agent_revision),
            principal_kind: Some(principal_kind),
            principal_id,
            goal_id: Some(goal_id),
            goal_revision: Some(goal_revision),
            dag_revision: Some(dag_revision),
            node_id: Some(node_id),
            node_revision: Some(node_revision),
            command_id: Some(command_id),
            session_id,
            project_command_class,
            catalog_fingerprint,
        } = self
        else {
            return Err(ExecutionStoreError::CorruptRecord(
                "execution_provenance.completeness",
            ));
        };
        validate_byte_length("execution_provenance.agent_id", agent_id.len(), 16)?;
        validate_optional_exact_length(
            "execution_provenance.principal_id",
            principal_id.as_deref(),
            16,
        )?;
        validate_byte_length("execution_provenance.goal_id", goal_id.len(), 16)?;
        validate_byte_length("execution_provenance.node_id", node_id.len(), 16)?;
        let provenance = ExecutionAgentProvenance::from_parts(
            execution_id,
            AgentInstanceId::from_uuid(decode_uuid("execution_provenance.agent_id", &agent_id)?),
            AgentInstanceRevision::new(agent_revision).map_err(|_| {
                ExecutionStoreError::CorruptRecord("execution_provenance.agent_revision")
            })?,
            decode_principal(principal_kind, principal_id)?,
            GoalNodeAttribution::new(
                GoalId::from_uuid(decode_uuid("execution_provenance.goal_id", &goal_id)?),
                GoalRevision::new(goal_revision).map_err(|_| {
                    ExecutionStoreError::CorruptRecord("execution_provenance.goal_revision")
                })?,
                DagRevisionNumber::new(dag_revision).map_err(|_| {
                    ExecutionStoreError::CorruptRecord("execution_provenance.dag_revision")
                })?,
                DagNodeId::from_uuid(decode_uuid("execution_provenance.node_id", &node_id)?),
                DagNodeRevision::new(node_revision).map_err(|_| {
                    ExecutionStoreError::CorruptRecord("execution_provenance.node_revision")
                })?,
            ),
            ExecutionCommandId::new(command_id).map_err(|_| {
                ExecutionStoreError::CorruptRecord("execution_provenance.command_id")
            })?,
            decode_optional_session_id(session_id)?,
        );
        Ok(Some(
            match decode_project_command_evidence(project_command_class, catalog_fingerprint)? {
                Some(evidence) => provenance.with_project_command(evidence),
                None => provenance,
            },
        ))
    }

    pub(super) fn is_absent(&self) -> bool {
        self.agent_id.is_none()
            && self.agent_revision.is_none()
            && self.principal_kind.is_none()
            && self.principal_id.is_none()
            && self.goal_id.is_none()
            && self.goal_revision.is_none()
            && self.dag_revision.is_none()
            && self.node_id.is_none()
            && self.node_revision.is_none()
            && self.command_id.is_none()
            && self.session_id.is_none()
            && self.project_command_class.is_none()
            && self.catalog_fingerprint.is_none()
    }
}

pub(super) fn decode_optional_session_id(
    value: Option<Vec<u8>>,
) -> Result<Option<AgentSessionId>, ExecutionStoreError> {
    value
        .map(|value| {
            validate_byte_length("execution_provenance.session_id", value.len(), 16)?;
            Ok(AgentSessionId::from_uuid(decode_uuid(
                "execution_provenance.session_id",
                &value,
            )?))
        })
        .transpose()
}

pub(super) fn decode_project_command_evidence(
    class: Option<i64>,
    fingerprint: Option<Vec<u8>>,
) -> Result<Option<ProjectCommandEvidence>, ExecutionStoreError> {
    match (class, fingerprint) {
        (None, None) => Ok(None),
        (Some(class), Some(fingerprint)) => {
            validate_byte_length(
                "execution_command_evidence.catalog_fingerprint",
                fingerprint.len(),
                FileContentHash::BYTE_LEN,
            )?;
            Ok(Some(ProjectCommandEvidence::new(
                decode_project_command_class(class)?,
                ProjectCommandCatalogFingerprint::from_hash(FileContentHash::from_bytes(
                    fingerprint.try_into().map_err(|_| {
                        ExecutionStoreError::CorruptRecord(
                            "execution_command_evidence.catalog_fingerprint",
                        )
                    })?,
                )),
            )))
        }
        _ => Err(ExecutionStoreError::CorruptRecord(
            "execution_command_evidence.completeness",
        )),
    }
}

pub(super) fn decode_generated_package_manifest(
    execution_id: ExecutionId,
    workspace_id: &[u8],
    kind: i64,
    content_hash: &[u8],
    byte_count: i64,
) -> Result<GeneratedPackageManifest, ExecutionStoreError> {
    let kind = decode_generated_artifact_kind(kind)?;
    if kind != GeneratedArtifactKind::MacOsInstallerPackage {
        return Err(ExecutionStoreError::CorruptRecord(
            "execution_generated_artifacts.artifact_kind",
        ));
    }
    validate_byte_length(
        "execution_generated_artifacts.workspace_id",
        workspace_id.len(),
        16,
    )?;
    validate_byte_length(
        "execution_generated_artifacts.content_hash",
        content_hash.len(),
        FileContentHash::BYTE_LEN,
    )?;
    let byte_count = u64::try_from(byte_count)
        .ok()
        .filter(|value| *value > 0)
        .ok_or(ExecutionStoreError::CorruptRecord(
            "execution_generated_artifacts.byte_count",
        ))?;
    Ok(GeneratedPackageManifest::new(
        WorkspaceId::from_uuid(decode_uuid(
            "execution_generated_artifacts.workspace_id",
            workspace_id,
        )?),
        execution_id,
        FileContentHash::from_bytes(content_hash.try_into().map_err(|_| {
            ExecutionStoreError::CorruptRecord("execution_generated_artifacts.content_hash")
        })?),
        FileByteCount::new(byte_count),
    ))
}

pub(super) fn decode_output(
    row: &Row<'_>,
    bytes_index: usize,
    total_index: usize,
    truncated_index: usize,
    field: &'static str,
) -> Result<Option<BoundedExecutionOutput>, ExecutionStoreError> {
    let bytes = row.get::<_, Option<Vec<u8>>>(bytes_index)?;
    let total = row.get::<_, Option<i64>>(total_index)?;
    let truncated = row.get::<_, Option<i64>>(truncated_index)?;
    match (bytes, total, truncated) {
        (Some(bytes), Some(total), Some(truncated)) => Ok(Some(BoundedExecutionOutput::new(
            bytes,
            decode_u64(field, total)?,
            decode_bool(field, truncated)?,
        ))),
        (None, None, None) => Ok(None),
        _ => Err(ExecutionStoreError::CorruptRecord(field)),
    }
}

pub(super) fn completion_status_for_state(
    state: ExecutionState,
) -> Result<ExecutionCompletionStatus, ExecutionStoreError> {
    match state {
        ExecutionState::Completed | ExecutionState::Failed => Ok(ExecutionCompletionStatus::Exited),
        ExecutionState::TimedOut => Ok(ExecutionCompletionStatus::TimedOut),
        ExecutionState::Cancelled => Ok(ExecutionCompletionStatus::Cancelled),
        ExecutionState::Starting | ExecutionState::Running | ExecutionState::Interrupted => {
            Err(ExecutionStoreError::CorruptRecord("execution.state"))
        }
    }
}

pub(super) const fn encode_state(state: ExecutionState) -> i64 {
    match state {
        ExecutionState::Starting => 0,
        ExecutionState::Running => 1,
        ExecutionState::Completed => 2,
        ExecutionState::Failed => 3,
        ExecutionState::TimedOut => 4,
        ExecutionState::Cancelled => 5,
        ExecutionState::Interrupted => 6,
    }
}

pub(super) fn decode_state(value: i64) -> Result<ExecutionState, ExecutionStoreError> {
    match value {
        0 => Ok(ExecutionState::Starting),
        1 => Ok(ExecutionState::Running),
        2 => Ok(ExecutionState::Completed),
        3 => Ok(ExecutionState::Failed),
        4 => Ok(ExecutionState::TimedOut),
        5 => Ok(ExecutionState::Cancelled),
        6 => Ok(ExecutionState::Interrupted),
        _ => Err(ExecutionStoreError::CorruptRecord("execution.state")),
    }
}

pub(super) const fn encode_project_command_class(value: ProjectCommandClass) -> i64 {
    match value {
        ProjectCommandClass::Verify => 0,
        ProjectCommandClass::GeneratedPackage => 1,
    }
}

pub(super) fn decode_project_command_class(
    value: i64,
) -> Result<ProjectCommandClass, ExecutionStoreError> {
    match value {
        0 => Ok(ProjectCommandClass::Verify),
        1 => Ok(ProjectCommandClass::GeneratedPackage),
        _ => Err(ExecutionStoreError::CorruptRecord(
            "execution_command_evidence.command_class",
        )),
    }
}

pub(super) const fn encode_generated_artifact_kind(value: GeneratedArtifactKind) -> i64 {
    match value {
        GeneratedArtifactKind::MacOsInstallerPackage => 0,
    }
}

pub(super) fn decode_generated_artifact_kind(
    value: i64,
) -> Result<GeneratedArtifactKind, ExecutionStoreError> {
    match value {
        0 => Ok(GeneratedArtifactKind::MacOsInstallerPackage),
        _ => Err(ExecutionStoreError::CorruptRecord(
            "execution_generated_artifacts.artifact_kind",
        )),
    }
}

pub(super) const fn encode_mode(mode: ExecutionMode) -> i64 {
    match mode {
        ExecutionMode::Structured => 0,
        ExecutionMode::Shell => 1,
    }
}

pub(super) fn decode_mode(value: i64) -> Result<ExecutionMode, ExecutionStoreError> {
    match value {
        0 => Ok(ExecutionMode::Structured),
        1 => Ok(ExecutionMode::Shell),
        _ => Err(ExecutionStoreError::CorruptRecord("execution.mode")),
    }
}

pub(super) const fn encode_failure(value: ExecutionFailureCode) -> i64 {
    match value {
        ExecutionFailureCode::Admission => 0,
        ExecutionFailureCode::SandboxUnavailable => 1,
        ExecutionFailureCode::InvalidWorkingDirectory => 2,
        ExecutionFailureCode::ProcessSpawn => 3,
        ExecutionFailureCode::Supervision => 4,
    }
}

pub(super) fn decode_failure(value: i64) -> Result<ExecutionFailureCode, ExecutionStoreError> {
    match value {
        0 => Ok(ExecutionFailureCode::Admission),
        1 => Ok(ExecutionFailureCode::SandboxUnavailable),
        2 => Ok(ExecutionFailureCode::InvalidWorkingDirectory),
        3 => Ok(ExecutionFailureCode::ProcessSpawn),
        4 => Ok(ExecutionFailureCode::Supervision),
        _ => Err(ExecutionStoreError::CorruptRecord("execution.failure_code")),
    }
}

pub(super) const fn encode_bool(value: bool) -> i64 {
    if value { 1 } else { 0 }
}

pub(super) fn decode_bool(field: &'static str, value: i64) -> Result<bool, ExecutionStoreError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ExecutionStoreError::CorruptRecord(field)),
    }
}

pub(super) const fn timestamp_i64(value: TimestampMillis) -> i64 {
    value.get()
}

pub(super) fn decode_timestamp(
    field: &'static str,
    value: i64,
) -> Result<TimestampMillis, ExecutionStoreError> {
    TimestampMillis::new(value).map_err(|_| ExecutionStoreError::CorruptRecord(field))
}

pub(super) fn decode_u64(field: &'static str, value: i64) -> Result<u64, ExecutionStoreError> {
    u64::try_from(value).map_err(|_| ExecutionStoreError::CorruptRecord(field))
}

pub(super) fn output_total_i64(
    output: &BoundedExecutionOutput,
) -> Result<i64, ExecutionStoreError> {
    i64::try_from(output.total_bytes()).map_err(|_| ExecutionStoreError::IntegerOverflow)
}

pub(super) fn decode_execution_id(value: &[u8]) -> Result<ExecutionId, ExecutionStoreError> {
    Uuid::from_slice(value)
        .map(ExecutionId::from_uuid)
        .map_err(|_| ExecutionStoreError::CorruptRecord("execution.execution_id"))
}

pub(super) fn decode_workspace_id(value: &[u8]) -> Result<WorkspaceId, ExecutionStoreError> {
    Uuid::from_slice(value)
        .map(WorkspaceId::from_uuid)
        .map_err(|_| ExecutionStoreError::CorruptRecord("execution.workspace_id"))
}

pub(super) fn decode_activity_id(value: &[u8]) -> Result<ActivityId, ExecutionStoreError> {
    Uuid::from_slice(value)
        .map(ActivityId::from_uuid)
        .map_err(|_| ExecutionStoreError::CorruptRecord("execution.activity_id"))
}

pub(super) fn decode_request_digest(
    value: &[u8],
) -> Result<ExecutionRequestDigest, ExecutionStoreError> {
    <[u8; ExecutionRequestDigest::BYTE_LEN]>::try_from(value)
        .map(ExecutionRequestDigest::from_bytes)
        .map_err(|_| ExecutionStoreError::CorruptRecord("execution.request_digest"))
}

pub(super) fn decode_uuid(field: &'static str, value: &[u8]) -> Result<Uuid, ExecutionStoreError> {
    Uuid::from_slice(value).map_err(|_| ExecutionStoreError::CorruptRecord(field))
}

pub(super) fn encode_principal(value: AuthenticatedPrincipal) -> (i64, Option<Vec<u8>>) {
    match value {
        AuthenticatedPrincipal::TrustedStdio => (0, None),
        AuthenticatedPrincipal::DirectToken(id) => (1, Some(id.into_uuid().into_bytes().to_vec())),
        AuthenticatedPrincipal::OAuthGrant(id) => (2, Some(id.into_uuid().into_bytes().to_vec())),
    }
}

pub(super) fn decode_principal(
    kind: i64,
    identifier: Option<Vec<u8>>,
) -> Result<AuthenticatedPrincipal, ExecutionStoreError> {
    match (kind, identifier) {
        (0, None) => Ok(AuthenticatedPrincipal::TrustedStdio),
        (1, Some(value)) => {
            validate_byte_length("execution_provenance.principal_id", value.len(), 16)?;
            Ok(AuthenticatedPrincipal::DirectToken(
                DirectTokenId::from_uuid(decode_uuid("execution_provenance.principal_id", &value)?),
            ))
        }
        (2, Some(value)) => {
            validate_byte_length("execution_provenance.principal_id", value.len(), 16)?;
            Ok(AuthenticatedPrincipal::OAuthGrant(OAuthGrantId::from_uuid(
                decode_uuid("execution_provenance.principal_id", &value)?,
            )))
        }
        _ => Err(ExecutionStoreError::CorruptRecord(
            "execution_provenance.principal",
        )),
    }
}

pub(super) fn validate_exact_length(
    field: &'static str,
    length: i64,
    expected: usize,
) -> Result<(), ExecutionStoreError> {
    if usize::try_from(length).ok() == Some(expected) {
        Ok(())
    } else {
        Err(ExecutionStoreError::CorruptRecord(field))
    }
}

pub(super) fn validate_byte_length(
    field: &'static str,
    actual: usize,
    expected: usize,
) -> Result<(), ExecutionStoreError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ExecutionStoreError::CorruptRecord(field))
    }
}

pub(super) fn validate_optional_exact_length(
    field: &'static str,
    value: Option<&[u8]>,
    expected: usize,
) -> Result<(), ExecutionStoreError> {
    value.map_or(Ok(()), |value| {
        validate_byte_length(field, value.len(), expected)
    })
}

pub(super) fn validate_optional_bounded_length(
    field: &'static str,
    length: Option<i64>,
    maximum: usize,
) -> Result<(), ExecutionStoreError> {
    match length {
        None => Ok(()),
        Some(length) => match usize::try_from(length) {
            Ok(actual)
                if (1..=maximum).contains(&actual) || (actual == 0 && field != "execution.cwd") =>
            {
                Ok(())
            }
            Ok(_) | Err(_) => Err(ExecutionStoreError::CorruptRecord(field)),
        },
    }
}
