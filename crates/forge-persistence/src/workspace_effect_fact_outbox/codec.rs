//! Deterministic checksummed binary payload codec for the consolidated
//! single-table `effect_fact_outbox_entries` store (schema v78+).
//!
//! Layout:
//! - 8-byte magic: `b"FGEFO1\0\0"`
//! - 1-byte `fact_kind` (`0..=6`)
//! - kind-specific canonical big-endian payload bytes
//! - 32-byte trailing SHA-256 digest over `magic || fact_kind || payload_bytes`

use forge_domain::{
    ActivityId, ActivityLeaseRevision, AgentAssignmentId, AgentInstanceId, AgentInstanceRevision,
    AgentSessionId, ApprovalRequestId, ChangeSetId, ChangeSetRevision, ChangeSetState,
    CheckpointId, DagNodeId, DagNodeRevision, DagRevisionNumber, DagRunId, DiffEvidenceState,
    DiffId, DiffRevision, ExecutionId, ExecutionRevision, ExecutionState, FileMutationFailureCode,
    GoalEvidenceRef, GoalId, GoalRevision, MAX_AGENT_ASSIGNMENT_SOURCES, RuntimeInstanceId,
    TimestampMillis, VerificationInputFingerprint, VerificationInputId,
    VerificationOutputFingerprint, VerificationOutputIntegrity, VerificationRunDisposition,
    WorkCreditBudget, WorkspaceId, WorkspaceRevision,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::assignment_submitted::{
    AssignmentSubmittedEffectFact, AssignmentSubmittedSourceRef, SubmissionSources,
    validate_source_refs_for_fact,
};
use super::dag_settled::{DagSettledEffectFact, DagSettledEffectFactParts};
use super::{
    ASSIGNMENT_OFFERED_KIND, ASSIGNMENT_REVIEWED_KIND, ASSIGNMENT_SUBMITTED_KIND,
    AssignmentOfferedEffectFact, AssignmentReviewedEffectFact, AssignmentReviewedOutcome,
    CHANGE_SET_TERMINAL_KIND, ChangeSetTerminalEffectFact, DAG_SETTLED_KIND, DIGEST_BYTES,
    EXECUTION_TERMINAL_KIND, EffectFact, EffectFactOutboxError, EffectFactVerificationEvidence,
    ExecutionTerminalEffectFact, UUID_BYTES,
};
use crate::dag_run_settled::{
    DAG_RUN_SETTLED_KIND, DagRunSettledEffectFact, DagRunSettledEffectFactParts,
};

const PAYLOAD_MAGIC: &[u8; 8] = b"FGEFO1\0\0";
const MIN_PAYLOAD_LEN: usize = 8 + 1 + DIGEST_BYTES;

pub(crate) type DecodedPayload = (EffectFact, Option<Box<[AssignmentSubmittedSourceRef]>>);

pub(crate) fn entity_id_for_fact(fact: &EffectFact) -> Uuid {
    match fact {
        EffectFact::ExecutionTerminal(fact) => fact.execution_id().into_uuid(),
        EffectFact::ChangeSetTerminal(fact) => fact.change_set_id().into_uuid(),
        EffectFact::AssignmentReviewed(fact) => fact.assignment_id().into_uuid(),
        EffectFact::AssignmentOffered(fact) => fact.assignment_id().into_uuid(),
        EffectFact::AssignmentSubmitted(fact) => fact.assignment_id().into_uuid(),
        EffectFact::DagSettled(fact) => fact.settlement_id(),
        EffectFact::DagRunSettled(fact) => fact.settlement_id(),
    }
}

pub(crate) fn fact_kind_for_fact(fact: &EffectFact) -> i64 {
    match fact {
        EffectFact::ExecutionTerminal(_) => EXECUTION_TERMINAL_KIND,
        EffectFact::ChangeSetTerminal(_) => CHANGE_SET_TERMINAL_KIND,
        EffectFact::AssignmentReviewed(_) => ASSIGNMENT_REVIEWED_KIND,
        EffectFact::AssignmentOffered(_) => ASSIGNMENT_OFFERED_KIND,
        EffectFact::AssignmentSubmitted(_) => ASSIGNMENT_SUBMITTED_KIND,
        EffectFact::DagSettled(_) => DAG_SETTLED_KIND,
        EffectFact::DagRunSettled(_) => DAG_RUN_SETTLED_KIND,
    }
}

pub(crate) fn encode_payload(
    fact: &EffectFact,
    submitted_source_refs: Option<&[AssignmentSubmittedSourceRef]>,
) -> Result<Vec<u8>, EffectFactOutboxError> {
    let kind = u8::try_from(fact_kind_for_fact(fact))
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.fact_kind"))?;
    let mut writer = VecWriter::new();
    writer.push(PAYLOAD_MAGIC);
    writer.push_u8(kind);
    match fact {
        EffectFact::ExecutionTerminal(fact) => encode_execution_terminal(&mut writer, fact)?,
        EffectFact::ChangeSetTerminal(fact) => encode_change_set_terminal(&mut writer, fact)?,
        EffectFact::AssignmentReviewed(fact) => encode_assignment_reviewed(&mut writer, fact),
        EffectFact::AssignmentOffered(fact) => encode_assignment_offered(&mut writer, fact),
        EffectFact::AssignmentSubmitted(fact) => {
            encode_assignment_submitted(&mut writer, fact, submitted_source_refs)?;
        }
        EffectFact::DagSettled(fact) => encode_dag_settled(&mut writer, fact),
        EffectFact::DagRunSettled(fact) => encode_dag_run_settled(&mut writer, fact),
    }
    let checksum: [u8; DIGEST_BYTES] = Sha256::digest(&writer.buf).into();
    writer.push(&checksum);
    Ok(writer.buf)
}

pub(crate) fn decode_payload(
    bytes: &[u8],
    expected_fact_kind: i64,
    expected_workspace_id: WorkspaceId,
    expected_entity_id: Uuid,
) -> Result<DecodedPayload, EffectFactOutboxError> {
    if bytes.len() < MIN_PAYLOAD_LEN {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.payload_length",
        ));
    }
    let body_len = bytes.len() - DIGEST_BYTES;
    let body = &bytes[..body_len];
    let stored_checksum = &bytes[body_len..];
    let computed: [u8; DIGEST_BYTES] = Sha256::digest(body).into();
    if stored_checksum != computed.as_slice() {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.payload_checksum",
        ));
    }
    let mut reader = SliceReader::new(body);
    let magic = reader.read_exact::<8>("effect_fact.payload_magic")?;
    if &magic != PAYLOAD_MAGIC {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.payload_magic",
        ));
    }
    let stored_kind = i64::from(reader.read_u8("effect_fact.fact_kind")?);
    if stored_kind != expected_fact_kind {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.fact_kind",
        ));
    }
    let decoded = match stored_kind {
        EXECUTION_TERMINAL_KIND => {
            let fact = decode_execution_terminal(&mut reader)?;
            (EffectFact::ExecutionTerminal(Box::new(fact)), None)
        }
        CHANGE_SET_TERMINAL_KIND => {
            let fact = decode_change_set_terminal(&mut reader, expected_workspace_id)?;
            (EffectFact::ChangeSetTerminal(Box::new(fact)), None)
        }
        ASSIGNMENT_REVIEWED_KIND => {
            let fact = decode_assignment_reviewed(&mut reader, expected_workspace_id)?;
            (EffectFact::AssignmentReviewed(Box::new(fact)), None)
        }
        ASSIGNMENT_OFFERED_KIND => {
            let fact = decode_assignment_offered(&mut reader, expected_workspace_id)?;
            (EffectFact::AssignmentOffered(Box::new(fact)), None)
        }
        ASSIGNMENT_SUBMITTED_KIND => {
            let (fact, refs) = decode_assignment_submitted(&mut reader, expected_workspace_id)?;
            (EffectFact::AssignmentSubmitted(Box::new(fact)), refs)
        }
        DAG_SETTLED_KIND => {
            let fact = decode_dag_settled(&mut reader, expected_workspace_id)?;
            (EffectFact::DagSettled(Box::new(fact)), None)
        }
        DAG_RUN_SETTLED_KIND => {
            let fact = decode_dag_run_settled(&mut reader, expected_workspace_id)?;
            (EffectFact::DagRunSettled(Box::new(fact)), None)
        }
        _ => {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.fact_kind",
            ));
        }
    };
    reader.ensure_exhausted("effect_fact.payload_trailing_bytes")?;
    if entity_id_for_fact(&decoded.0) != expected_entity_id {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.entity_id",
        ));
    }
    Ok(decoded)
}

fn encode_execution_terminal(
    writer: &mut VecWriter,
    fact: &ExecutionTerminalEffectFact,
) -> Result<(), EffectFactOutboxError> {
    writer.push_uuid(fact.execution_id().into_uuid());
    writer.push_uuid(fact.activity_id().into_uuid());
    writer.push_i64(fact.execution_revision().get());
    writer.push_u8(encode_execution_state_byte(fact.state())?);
    writer.push_i64(fact.observed_at().get());
    writer.push_uuid(fact.agent_id().into_uuid());
    writer.push_i64(fact.agent_revision().get());
    writer.push_optional_uuid(fact.session_id().map(AgentSessionId::into_uuid));
    writer.push_uuid(fact.goal_id().into_uuid());
    writer.push_i64(fact.goal_revision().get());
    writer.push_i64(fact.dag_revision().get());
    writer.push_uuid(fact.node_id().into_uuid());
    writer.push_i64(fact.node_revision().get());
    if let Some(verification) = fact.verification() {
        writer.push_u8(1);
        writer.push_uuid(verification.input_id().into_uuid());
        writer.push(verification.input_fingerprint().as_bytes());
        writer.push_u8(encode_disposition_byte(verification.disposition()));
        if let Some(integrity) = verification.output_integrity() {
            writer.push_u8(1);
            writer.push_u8(encode_integrity_byte(integrity));
        } else {
            writer.push_u8(0);
        }
        writer.push_optional_digest(
            verification
                .output_fingerprint()
                .map(|value| *value.as_bytes()),
        );
    } else {
        writer.push_u8(0);
    }
    Ok(())
}

fn decode_execution_terminal(
    reader: &mut SliceReader<'_>,
) -> Result<ExecutionTerminalEffectFact, EffectFactOutboxError> {
    let execution_id = ExecutionId::from_uuid(reader.read_uuid("effect_fact.execution_id")?);
    let activity_id = ActivityId::from_uuid(reader.read_uuid("effect_fact.activity_id")?);
    let execution_revision =
        ExecutionRevision::new(reader.read_i64("effect_fact.execution_revision")?)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.execution_revision"))?;
    let state = decode_execution_state_byte(reader.read_u8("effect_fact.execution_state")?)?;
    let observed_at = TimestampMillis::new(reader.read_i64("effect_fact.observed_at")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.observed_at"))?;
    let agent_id = AgentInstanceId::from_uuid(reader.read_uuid("effect_fact.agent_id")?);
    let agent_revision = AgentInstanceRevision::new(reader.read_i64("effect_fact.agent_revision")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.agent_revision"))?;
    let session_id = reader
        .read_optional_uuid("effect_fact.session_flag", "effect_fact.session_id")?
        .map(AgentSessionId::from_uuid);
    let goal_id = GoalId::from_uuid(reader.read_uuid("effect_fact.goal_id")?);
    let goal_revision = GoalRevision::new(reader.read_i64("effect_fact.goal_revision")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.goal_revision"))?;
    let dag_revision = DagRevisionNumber::new(reader.read_i64("effect_fact.dag_revision")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.dag_revision"))?;
    let node_id = DagNodeId::from_uuid(reader.read_uuid("effect_fact.node_id")?);
    let node_revision = DagNodeRevision::new(reader.read_i64("effect_fact.node_revision")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.node_revision"))?;
    let has_verification = reader.read_bool("effect_fact.verification")?;
    let verification = if has_verification {
        let input_id =
            VerificationInputId::from_uuid(reader.read_uuid("effect_fact.verification_input_id")?);
        let input_fingerprint = VerificationInputFingerprint::from_bytes(
            reader.read_digest("effect_fact.verification_input_fingerprint")?,
        );
        let disposition =
            decode_disposition_byte(reader.read_u8("effect_fact.verification_disposition")?)?;
        let output_integrity = if reader.read_bool("effect_fact.verification_output_integrity")? {
            Some(decode_integrity_byte(
                reader.read_u8("effect_fact.verification_output_integrity")?,
            )?)
        } else {
            None
        };
        let output_fingerprint = reader
            .read_optional_digest(
                "effect_fact.verification_output_fingerprint",
                "effect_fact.verification_output_fingerprint",
            )?
            .map(VerificationOutputFingerprint::from_bytes);
        if (disposition != VerificationRunDisposition::RecoveryRequired
            && (output_integrity.is_none() || output_fingerprint.is_none()))
            || (output_integrity.is_some() != output_fingerprint.is_some())
        {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.verification",
            ));
        }
        Some(EffectFactVerificationEvidence::from_persisted_parts(
            input_id,
            input_fingerprint,
            disposition,
            output_integrity,
            output_fingerprint,
        ))
    } else {
        None
    };
    Ok(ExecutionTerminalEffectFact::from_persisted_parts(
        execution_id,
        activity_id,
        execution_revision,
        state,
        observed_at,
        agent_id,
        agent_revision,
        session_id,
        goal_id,
        goal_revision,
        dag_revision,
        node_id,
        node_revision,
        verification,
    ))
}

fn encode_change_set_terminal(
    writer: &mut VecWriter,
    fact: &ChangeSetTerminalEffectFact,
) -> Result<(), EffectFactOutboxError> {
    writer.push_uuid(fact.change_set_id().into_uuid());
    writer.push_uuid(fact.workspace_id().into_uuid());
    writer.push_i64(fact.workspace_revision().get());
    writer.push_uuid(fact.activity_id().into_uuid());
    writer.push_uuid(fact.runtime_instance_id().into_uuid());
    writer.push_i64(fact.activity_lease_revision().get());
    writer.push_i64(fact.change_set_revision().get());
    writer.push_u8(encode_change_set_state_byte(fact.state())?);
    if let Some(code) = fact.failure_code() {
        writer.push_u8(1);
        writer.push_u8(encode_failure_code_byte(code));
    } else {
        writer.push_u8(0);
    }
    writer.push_uuid(fact.diff_id().into_uuid());
    writer.push_u8(encode_diff_state_byte(fact.diff_state())?);
    writer.push_i64(fact.diff_revision().get());
    writer.push_i64(fact.observed_at().get());
    writer.push_optional_uuid(fact.producer_agent_id().map(AgentInstanceId::into_uuid));
    writer.push_optional_uuid(fact.producer_session_id().map(AgentSessionId::into_uuid));
    Ok(())
}

fn decode_change_set_terminal(
    reader: &mut SliceReader<'_>,
    expected_workspace_id: WorkspaceId,
) -> Result<ChangeSetTerminalEffectFact, EffectFactOutboxError> {
    let change_set_id = ChangeSetId::from_uuid(reader.read_uuid("effect_fact.change_set_id")?);
    let workspace_id = WorkspaceId::from_uuid(reader.read_uuid("effect_fact.workspace_id")?);
    if workspace_id != expected_workspace_id {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.workspace_id",
        ));
    }
    let workspace_revision =
        WorkspaceRevision::new(reader.read_i64("effect_fact.workspace_revision")?)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.workspace_revision"))?;
    let activity_id = ActivityId::from_uuid(reader.read_uuid("effect_fact.activity_id")?);
    let runtime_instance_id =
        RuntimeInstanceId::from_uuid(reader.read_uuid("effect_fact.runtime_instance_id")?);
    let activity_lease_revision =
        ActivityLeaseRevision::new(reader.read_i64("effect_fact.activity_lease_revision")?)
            .map_err(|_| {
                EffectFactOutboxError::CorruptRecord("effect_fact.activity_lease_revision")
            })?;
    let change_set_revision =
        ChangeSetRevision::new(reader.read_i64("effect_fact.change_set_revision")?)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.change_set_revision"))?;
    let state = decode_change_set_state_byte(reader.read_u8("effect_fact.change_set_state")?)?;
    let failure_code = if reader.read_bool("effect_fact.failure_code")? {
        Some(decode_failure_code_byte(
            reader.read_u8("effect_fact.failure_code")?,
        )?)
    } else {
        None
    };
    if (state == ChangeSetState::Applied && failure_code.is_some())
        || (state == ChangeSetState::Failed && failure_code.is_none())
    {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.failure_code",
        ));
    }
    let diff_id = DiffId::from_uuid(reader.read_uuid("effect_fact.diff_id")?);
    let diff_state = decode_diff_state_byte(reader.read_u8("effect_fact.diff_state")?)?;
    let diff_revision = DiffRevision::new(reader.read_i64("effect_fact.diff_revision")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.diff_revision"))?;
    let observed_at = TimestampMillis::new(reader.read_i64("effect_fact.observed_at")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.observed_at"))?;
    let producer_agent_id = reader
        .read_optional_uuid(
            "effect_fact.producer_agent_flag",
            "effect_fact.producer_agent_id",
        )?
        .map(AgentInstanceId::from_uuid);
    let producer_session_id = reader
        .read_optional_uuid(
            "effect_fact.producer_session_flag",
            "effect_fact.producer_session_id",
        )?
        .map(AgentSessionId::from_uuid);
    Ok(ChangeSetTerminalEffectFact::from_persisted_parts(
        change_set_id,
        workspace_id,
        workspace_revision,
        activity_id,
        runtime_instance_id,
        activity_lease_revision,
        change_set_revision,
        state,
        failure_code,
        diff_id,
        diff_state,
        diff_revision,
        observed_at,
        producer_agent_id,
        producer_session_id,
    ))
}

fn encode_assignment_reviewed(writer: &mut VecWriter, fact: &AssignmentReviewedEffectFact) {
    writer.push_uuid(fact.assignment_id().into_uuid());
    writer.push_uuid(fact.workspace_id().into_uuid());
    writer.push_uuid(fact.activity_id().into_uuid());
    writer.push_uuid(fact.goal_id().into_uuid());
    writer.push_uuid(fact.node_id().into_uuid());
    writer.push_uuid(fact.target_agent_id().into_uuid());
    writer.push_optional_uuid(fact.target_session_id().map(AgentSessionId::into_uuid));
    writer.push_u8(match fact.outcome() {
        AssignmentReviewedOutcome::Accepted => 0,
        AssignmentReviewedOutcome::Rejected => 1,
    });
    writer.push_optional_i64(fact.credit_budget().map(WorkCreditBudget::value));
    writer.push_uuid(fact.reviewer_agent_id().into_uuid());
    writer.push_optional_uuid(fact.reviewer_session_id().map(AgentSessionId::into_uuid));
    writer.push_optional_digest(fact.result_digest());
    writer.push_i64(fact.observed_at().get());
}

fn decode_assignment_reviewed(
    reader: &mut SliceReader<'_>,
    expected_workspace_id: WorkspaceId,
) -> Result<AssignmentReviewedEffectFact, EffectFactOutboxError> {
    let assignment_id =
        AgentAssignmentId::from_uuid(reader.read_uuid("effect_fact.assignment_id")?);
    let workspace_id = WorkspaceId::from_uuid(reader.read_uuid("effect_fact.workspace_id")?);
    if workspace_id != expected_workspace_id {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.workspace_id",
        ));
    }
    let activity_id = ActivityId::from_uuid(reader.read_uuid("effect_fact.activity_id")?);
    let goal_id = GoalId::from_uuid(reader.read_uuid("effect_fact.goal_id")?);
    let node_id = DagNodeId::from_uuid(reader.read_uuid("effect_fact.node_id")?);
    let target_agent_id =
        AgentInstanceId::from_uuid(reader.read_uuid("effect_fact.target_agent_id")?);
    let target_session_id = reader
        .read_optional_uuid(
            "effect_fact.target_session_flag",
            "effect_fact.target_session_id",
        )?
        .map(AgentSessionId::from_uuid);
    let outcome = match reader.read_u8("effect_fact.assignment_review_outcome")? {
        0 => AssignmentReviewedOutcome::Accepted,
        1 => AssignmentReviewedOutcome::Rejected,
        _ => {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.assignment_review_outcome",
            ));
        }
    };
    let credit_budget = reader
        .read_optional_i64(
            "effect_fact.credit_budget_flag",
            "effect_fact.credit_budget",
        )?
        .map(WorkCreditBudget::try_from_i64)
        .transpose()
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.credit_budget"))?;
    let reviewer_agent_id =
        AgentInstanceId::from_uuid(reader.read_uuid("effect_fact.reviewer_agent_id")?);
    let reviewer_session_id = reader
        .read_optional_uuid(
            "effect_fact.reviewer_session_flag",
            "effect_fact.reviewer_session_id",
        )?
        .map(AgentSessionId::from_uuid);
    let result_digest = reader.read_optional_digest(
        "effect_fact.result_digest_flag",
        "effect_fact.result_digest",
    )?;
    let observed_at = TimestampMillis::new(reader.read_i64("effect_fact.observed_at")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.observed_at"))?;
    Ok(AssignmentReviewedEffectFact::from_persisted_parts(
        assignment_id,
        workspace_id,
        activity_id,
        goal_id,
        node_id,
        target_agent_id,
        target_session_id,
        outcome,
        credit_budget,
        reviewer_agent_id,
        reviewer_session_id,
        result_digest,
        observed_at,
    ))
}

fn encode_assignment_offered(writer: &mut VecWriter, fact: &AssignmentOfferedEffectFact) {
    writer.push_uuid(fact.assignment_id().into_uuid());
    writer.push_uuid(fact.workspace_id().into_uuid());
    writer.push_uuid(fact.activity_id().into_uuid());
    writer.push_uuid(fact.goal_id().into_uuid());
    writer.push_uuid(fact.node_id().into_uuid());
    writer.push_uuid(fact.target_agent_id().into_uuid());
    writer.push_optional_uuid(fact.target_session_id().map(AgentSessionId::into_uuid));
    writer.push_optional_i64(fact.credit_budget().map(WorkCreditBudget::value));
    writer.push_i64(fact.offered_at().get());
}

fn decode_assignment_offered(
    reader: &mut SliceReader<'_>,
    expected_workspace_id: WorkspaceId,
) -> Result<AssignmentOfferedEffectFact, EffectFactOutboxError> {
    let assignment_id =
        AgentAssignmentId::from_uuid(reader.read_uuid("effect_fact.assignment_id")?);
    let workspace_id = WorkspaceId::from_uuid(reader.read_uuid("effect_fact.workspace_id")?);
    if workspace_id != expected_workspace_id {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.workspace_id",
        ));
    }
    let activity_id = ActivityId::from_uuid(reader.read_uuid("effect_fact.activity_id")?);
    let goal_id = GoalId::from_uuid(reader.read_uuid("effect_fact.goal_id")?);
    let node_id = DagNodeId::from_uuid(reader.read_uuid("effect_fact.node_id")?);
    let target_agent_id =
        AgentInstanceId::from_uuid(reader.read_uuid("effect_fact.target_agent_id")?);
    let target_session_id = reader
        .read_optional_uuid(
            "effect_fact.target_session_flag",
            "effect_fact.target_session_id",
        )?
        .map(AgentSessionId::from_uuid);
    let credit_budget = reader
        .read_optional_i64(
            "effect_fact.credit_budget_flag",
            "effect_fact.credit_budget",
        )?
        .map(WorkCreditBudget::try_from_i64)
        .transpose()
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.credit_budget"))?;
    let offered_at = TimestampMillis::new(reader.read_i64("effect_fact.offered_at")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.offered_at"))?;
    Ok(AssignmentOfferedEffectFact::from_persisted_parts(
        assignment_id,
        workspace_id,
        activity_id,
        goal_id,
        node_id,
        target_agent_id,
        target_session_id,
        credit_budget,
        offered_at,
    ))
}

fn encode_assignment_submitted(
    writer: &mut VecWriter,
    fact: &AssignmentSubmittedEffectFact,
    source_refs: Option<&[AssignmentSubmittedSourceRef]>,
) -> Result<(), EffectFactOutboxError> {
    writer.push_uuid(fact.assignment_id().into_uuid());
    writer.push_uuid(fact.workspace_id().into_uuid());
    writer.push_uuid(fact.activity_id().into_uuid());
    writer.push_uuid(fact.goal_id().into_uuid());
    writer.push_uuid(fact.node_id().into_uuid());
    writer.push_uuid(fact.target_agent_id().into_uuid());
    writer.push_optional_uuid(fact.target_session_id().map(AgentSessionId::into_uuid));
    writer.push_u8(fact.source_count());
    writer.push_optional_digest(fact.source_digests());
    if let Some(kinds) = fact.source_kinds() {
        writer.push(kinds);
    }
    writer.push_optional_digest(fact.result_digest());
    writer.push_i64(fact.submitted_at().get());
    if let Some(refs) = source_refs {
        writer.push_u8(1);
        let count = u8::try_from(refs.len())
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.source_refs"))?;
        writer.push_u8(count);
        for source_ref in refs {
            writer.push_u8(source_ref.ordinal());
            let (kind, id) = match source_ref.evidence() {
                GoalEvidenceRef::ChangeSet(id) => (0_u8, id.into_uuid()),
                GoalEvidenceRef::Execution(id) => (1_u8, id.into_uuid()),
                GoalEvidenceRef::Approval(id) => (2_u8, id.into_uuid()),
                GoalEvidenceRef::Checkpoint(id) => (3_u8, id.into_uuid()),
            };
            writer.push_u8(kind);
            writer.push_uuid(id);
        }
    } else {
        writer.push_u8(0);
    }
    Ok(())
}

type DecodedAssignmentSubmitted = (
    AssignmentSubmittedEffectFact,
    Option<Box<[AssignmentSubmittedSourceRef]>>,
);

fn decode_assignment_submitted(
    reader: &mut SliceReader<'_>,
    expected_workspace_id: WorkspaceId,
) -> Result<DecodedAssignmentSubmitted, EffectFactOutboxError> {
    let assignment_id =
        AgentAssignmentId::from_uuid(reader.read_uuid("effect_fact.assignment_id")?);
    let workspace_id = WorkspaceId::from_uuid(reader.read_uuid("effect_fact.workspace_id")?);
    if workspace_id != expected_workspace_id {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.workspace_id",
        ));
    }
    let activity_id = ActivityId::from_uuid(reader.read_uuid("effect_fact.activity_id")?);
    let goal_id = GoalId::from_uuid(reader.read_uuid("effect_fact.goal_id")?);
    let node_id = DagNodeId::from_uuid(reader.read_uuid("effect_fact.node_id")?);
    let target_agent_id =
        AgentInstanceId::from_uuid(reader.read_uuid("effect_fact.target_agent_id")?);
    let target_session_id = reader
        .read_optional_uuid(
            "effect_fact.target_session_flag",
            "effect_fact.target_session_id",
        )?
        .map(AgentSessionId::from_uuid);
    let source_count = reader.read_u8("effect_fact.source_count")?;
    let source_digests = reader.read_optional_digest(
        "effect_fact.source_digests_flag",
        "effect_fact.source_digests",
    )?;
    let source_kinds = if source_count > 0 {
        Some(reader.read_slice(usize::from(source_count), "effect_fact.sources")?)
    } else {
        None
    };
    let sources = SubmissionSources::decode(
        i64::from(source_count),
        source_kinds,
        source_digests.as_ref().map(<[u8; DIGEST_BYTES]>::as_slice),
    )?;
    let result_digest = reader.read_optional_digest(
        "effect_fact.result_digest_flag",
        "effect_fact.result_digest",
    )?;
    let submitted_at = TimestampMillis::new(reader.read_i64("effect_fact.submitted_at")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.submitted_at"))?;
    let fact = AssignmentSubmittedEffectFact::from_persisted_parts(
        assignment_id,
        workspace_id,
        activity_id,
        goal_id,
        node_id,
        target_agent_id,
        target_session_id,
        sources,
        result_digest,
        submitted_at,
    );
    let refs_recorded = reader.read_bool("effect_fact.source_refs_recorded")?;
    let source_refs = if refs_recorded {
        let count = usize::from(reader.read_u8("effect_fact.source_refs")?);
        if count > MAX_AGENT_ASSIGNMENT_SOURCES {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.source_refs",
            ));
        }
        let mut refs = Vec::with_capacity(count);
        for _ in 0..count {
            let ordinal = reader.read_u8("effect_fact.source_ref.ordinal")?;
            let kind = reader.read_u8("effect_fact.source_ref.kind")?;
            let evidence_id = reader.read_uuid("effect_fact.source_ref.id")?;
            let evidence = match kind {
                0 => GoalEvidenceRef::ChangeSet(ChangeSetId::from_uuid(evidence_id)),
                1 => GoalEvidenceRef::Execution(ExecutionId::from_uuid(evidence_id)),
                2 => GoalEvidenceRef::Approval(ApprovalRequestId::from_uuid(evidence_id)),
                3 => GoalEvidenceRef::Checkpoint(CheckpointId::from_uuid(evidence_id)),
                _ => {
                    return Err(EffectFactOutboxError::CorruptRecord(
                        "effect_fact.source_ref.kind",
                    ));
                }
            };
            refs.push(
                AssignmentSubmittedSourceRef::new(ordinal, evidence).map_err(|_| {
                    EffectFactOutboxError::CorruptRecord("effect_fact.source_ref.ordinal")
                })?,
            );
        }
        validate_source_refs_for_fact(&fact, &refs)?;
        Some(refs.into_boxed_slice())
    } else {
        None
    };
    Ok((fact, source_refs))
}

fn encode_dag_settled(writer: &mut VecWriter, fact: &DagSettledEffectFact) {
    writer.push_uuid(fact.settlement_id());
    writer.push_uuid(fact.activity_id().into_uuid());
    writer.push_uuid(fact.goal_id().into_uuid());
    writer.push_i64(fact.goal_revision().get());
    writer.push_i64(fact.dag_revision().get());
    writer.push_u64(fact.settled_file_count());
    writer.push(&fact.settled_tree_digest());
    writer.push_uuid(fact.coordinator_agent_id().into_uuid());
    writer.push_optional_uuid(fact.coordinator_session_id().map(AgentSessionId::into_uuid));
    writer.push_i64(fact.settled_at().get());
}

fn decode_dag_settled(
    reader: &mut SliceReader<'_>,
    expected_workspace_id: WorkspaceId,
) -> Result<DagSettledEffectFact, EffectFactOutboxError> {
    let settlement_id = reader.read_uuid("effect_fact.settlement_id")?;
    let activity_id = ActivityId::from_uuid(reader.read_uuid("effect_fact.activity_id")?);
    let goal_id = GoalId::from_uuid(reader.read_uuid("effect_fact.goal_id")?);
    let goal_revision = GoalRevision::new(reader.read_i64("effect_fact.goal_revision")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.goal_revision"))?;
    let dag_revision = DagRevisionNumber::new(reader.read_i64("effect_fact.dag_revision")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.dag_revision"))?;
    let settled_file_count = reader.read_u64("effect_fact.settled_file_count")?;
    let settled_tree_digest = reader.read_digest("effect_fact.settled_tree_digest")?;
    let coordinator_agent_id =
        AgentInstanceId::from_uuid(reader.read_uuid("effect_fact.coordinator_agent_id")?);
    let coordinator_session_id = reader
        .read_optional_uuid(
            "effect_fact.coordinator_session_flag",
            "effect_fact.coordinator_session_id",
        )?
        .map(AgentSessionId::from_uuid);
    let settled_at = TimestampMillis::new(reader.read_i64("effect_fact.settled_at")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.settled_at"))?;
    Ok(DagSettledEffectFact::from_parts(
        DagSettledEffectFactParts {
            settlement_id,
            workspace_id: expected_workspace_id,
            activity_id,
            goal_id,
            goal_revision,
            dag_revision,
            settled_file_count,
            settled_tree_digest,
            coordinator_agent_id,
            coordinator_session_id,
            settled_at,
        },
    )?)
}

fn encode_dag_run_settled(writer: &mut VecWriter, fact: &DagRunSettledEffectFact) {
    writer.push_uuid(fact.settlement_id());
    writer.push_optional_uuid(fact.activity_id().map(ActivityId::into_uuid));
    writer.push_uuid(fact.dag_run_id().into_uuid());
    writer.push_u64(fact.settled_file_count());
    writer.push(&fact.settled_tree_digest());
    writer.push(&fact.converged_diff_digest());
    writer.push_uuid(fact.coordinator_agent_id().into_uuid());
    writer.push_optional_uuid(fact.coordinator_session_id().map(AgentSessionId::into_uuid));
    writer.push_i64(fact.settled_at().get());
}

fn decode_dag_run_settled(
    reader: &mut SliceReader<'_>,
    expected_workspace_id: WorkspaceId,
) -> Result<DagRunSettledEffectFact, EffectFactOutboxError> {
    let settlement_id = reader.read_uuid("effect_fact.dag_run_settlement_id")?;
    let activity_id = reader
        .read_optional_uuid("effect_fact.activity_flag", "effect_fact.activity_id")?
        .map(ActivityId::from_uuid);
    let dag_run_id = DagRunId::from_uuid(reader.read_uuid("effect_fact.dag_run_id")?);
    let settled_file_count = reader.read_u64("effect_fact.settled_file_count")?;
    let settled_tree_digest = reader.read_digest("effect_fact.settled_tree_digest")?;
    let converged_diff_digest = reader.read_digest("effect_fact.converged_diff_digest")?;
    let coordinator_agent_id =
        AgentInstanceId::from_uuid(reader.read_uuid("effect_fact.coordinator_agent_id")?);
    let coordinator_session_id = reader
        .read_optional_uuid(
            "effect_fact.coordinator_session_flag",
            "effect_fact.coordinator_session_id",
        )?
        .map(AgentSessionId::from_uuid);
    let settled_at = TimestampMillis::new(reader.read_i64("effect_fact.settled_at")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.settled_at"))?;
    Ok(DagRunSettledEffectFact::from_parts(
        DagRunSettledEffectFactParts {
            settlement_id,
            workspace_id: expected_workspace_id,
            activity_id,
            dag_run_id,
            settled_file_count,
            settled_tree_digest,
            converged_diff_digest,
            coordinator_agent_id,
            coordinator_session_id,
            settled_at,
        },
    )?)
}

fn encode_execution_state_byte(state: ExecutionState) -> Result<u8, EffectFactOutboxError> {
    match state {
        ExecutionState::Completed => Ok(2),
        ExecutionState::Failed => Ok(3),
        ExecutionState::TimedOut => Ok(4),
        ExecutionState::Cancelled => Ok(5),
        ExecutionState::Interrupted => Ok(6),
        ExecutionState::Starting | ExecutionState::Running => {
            Err(EffectFactOutboxError::ExecutionNotTerminal)
        }
    }
}

fn decode_execution_state_byte(value: u8) -> Result<ExecutionState, EffectFactOutboxError> {
    match value {
        2 => Ok(ExecutionState::Completed),
        3 => Ok(ExecutionState::Failed),
        4 => Ok(ExecutionState::TimedOut),
        5 => Ok(ExecutionState::Cancelled),
        6 => Ok(ExecutionState::Interrupted),
        _ => Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.execution_state",
        )),
    }
}

const fn encode_disposition_byte(value: VerificationRunDisposition) -> u8 {
    match value {
        VerificationRunDisposition::Accepted => 0,
        VerificationRunDisposition::Rejected => 1,
        VerificationRunDisposition::Incomplete => 2,
        VerificationRunDisposition::RecoveryRequired => 3,
    }
}

fn decode_disposition_byte(value: u8) -> Result<VerificationRunDisposition, EffectFactOutboxError> {
    match value {
        0 => Ok(VerificationRunDisposition::Accepted),
        1 => Ok(VerificationRunDisposition::Rejected),
        2 => Ok(VerificationRunDisposition::Incomplete),
        3 => Ok(VerificationRunDisposition::RecoveryRequired),
        _ => Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.verification_disposition",
        )),
    }
}

const fn encode_integrity_byte(value: VerificationOutputIntegrity) -> u8 {
    match value {
        VerificationOutputIntegrity::Complete => 0,
        VerificationOutputIntegrity::Gapped => 1,
        VerificationOutputIntegrity::Truncated => 2,
        VerificationOutputIntegrity::GappedAndTruncated => 3,
    }
}

fn decode_integrity_byte(value: u8) -> Result<VerificationOutputIntegrity, EffectFactOutboxError> {
    match value {
        0 => Ok(VerificationOutputIntegrity::Complete),
        1 => Ok(VerificationOutputIntegrity::Gapped),
        2 => Ok(VerificationOutputIntegrity::Truncated),
        3 => Ok(VerificationOutputIntegrity::GappedAndTruncated),
        _ => Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.verification_output_integrity",
        )),
    }
}

const fn encode_change_set_state_byte(state: ChangeSetState) -> Result<u8, EffectFactOutboxError> {
    match state {
        ChangeSetState::Applied => Ok(1),
        ChangeSetState::Failed => Ok(2),
        ChangeSetState::Starting => Err(EffectFactOutboxError::ChangeSetNotTerminal),
    }
}

fn decode_change_set_state_byte(value: u8) -> Result<ChangeSetState, EffectFactOutboxError> {
    match value {
        1 => Ok(ChangeSetState::Applied),
        2 => Ok(ChangeSetState::Failed),
        _ => Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.change_set_state",
        )),
    }
}

const fn encode_failure_code_byte(value: FileMutationFailureCode) -> u8 {
    match value {
        FileMutationFailureCode::InvalidPath => 0,
        FileMutationFailureCode::ProtectedPath => 1,
        FileMutationFailureCode::PathConflict => 2,
        FileMutationFailureCode::StaleWrite => 3,
        FileMutationFailureCode::CapacityExceeded => 4,
        FileMutationFailureCode::IoFailure => 5,
    }
}

fn decode_failure_code_byte(value: u8) -> Result<FileMutationFailureCode, EffectFactOutboxError> {
    match value {
        0 => Ok(FileMutationFailureCode::InvalidPath),
        1 => Ok(FileMutationFailureCode::ProtectedPath),
        2 => Ok(FileMutationFailureCode::PathConflict),
        3 => Ok(FileMutationFailureCode::StaleWrite),
        4 => Ok(FileMutationFailureCode::CapacityExceeded),
        5 => Ok(FileMutationFailureCode::IoFailure),
        _ => Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.failure_code",
        )),
    }
}

const fn encode_diff_state_byte(value: DiffEvidenceState) -> Result<u8, EffectFactOutboxError> {
    match value {
        DiffEvidenceState::Ready => Ok(0),
        DiffEvidenceState::SummaryOnly => Ok(1),
        DiffEvidenceState::Abandoned => Ok(2),
        DiffEvidenceState::Intent
        | DiffEvidenceState::PurgePending
        | DiffEvidenceState::Tombstoned => Err(EffectFactOutboxError::DiffNotTerminal),
    }
}

fn decode_diff_state_byte(value: u8) -> Result<DiffEvidenceState, EffectFactOutboxError> {
    match value {
        0 => Ok(DiffEvidenceState::Ready),
        1 => Ok(DiffEvidenceState::SummaryOnly),
        2 => Ok(DiffEvidenceState::Abandoned),
        _ => Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.diff_state",
        )),
    }
}

struct VecWriter {
    buf: Vec<u8>,
}

impl VecWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn push_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    fn push_i64(&mut self, value: i64) {
        self.push(&value.to_be_bytes());
    }

    fn push_u64(&mut self, value: u64) {
        self.push(&value.to_be_bytes());
    }

    fn push_uuid(&mut self, value: Uuid) {
        self.push(value.as_bytes());
    }

    fn push_optional_uuid(&mut self, value: Option<Uuid>) {
        if let Some(id) = value {
            self.push_u8(1);
            self.push_uuid(id);
        } else {
            self.push_u8(0);
        }
    }

    fn push_optional_i64(&mut self, value: Option<i64>) {
        if let Some(value) = value {
            self.push_u8(1);
            self.push_i64(value);
        } else {
            self.push_u8(0);
        }
    }

    fn push_optional_digest(&mut self, value: Option<[u8; DIGEST_BYTES]>) {
        if let Some(digest) = value {
            self.push_u8(1);
            self.push(&digest);
        } else {
            self.push_u8(0);
        }
    }
}

pub(super) struct SliceReader<'a> {
    buf: &'a [u8],
    cursor: usize,
}

impl<'a> SliceReader<'a> {
    pub(super) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, cursor: 0 }
    }

    pub(super) fn read_slice(
        &mut self,
        len: usize,
        field: &'static str,
    ) -> Result<&'a [u8], EffectFactOutboxError> {
        let end = self
            .cursor
            .checked_add(len)
            .ok_or(EffectFactOutboxError::CorruptRecord(field))?;
        let slice = self
            .buf
            .get(self.cursor..end)
            .ok_or(EffectFactOutboxError::CorruptRecord(field))?;
        self.cursor = end;
        Ok(slice)
    }

    pub(super) fn read_exact<const N: usize>(
        &mut self,
        field: &'static str,
    ) -> Result<[u8; N], EffectFactOutboxError> {
        let slice = self.read_slice(N, field)?;
        slice
            .try_into()
            .map_err(|_| EffectFactOutboxError::CorruptRecord(field))
    }

    pub(super) fn read_u8(&mut self, field: &'static str) -> Result<u8, EffectFactOutboxError> {
        Ok(self.read_exact::<1>(field)?[0])
    }

    pub(super) fn read_bool(&mut self, field: &'static str) -> Result<bool, EffectFactOutboxError> {
        match self.read_u8(field)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(EffectFactOutboxError::CorruptRecord(field)),
        }
    }

    pub(super) fn read_i64(&mut self, field: &'static str) -> Result<i64, EffectFactOutboxError> {
        Ok(i64::from_be_bytes(self.read_exact::<8>(field)?))
    }

    pub(super) fn read_u64(&mut self, field: &'static str) -> Result<u64, EffectFactOutboxError> {
        Ok(u64::from_be_bytes(self.read_exact::<8>(field)?))
    }

    pub(super) fn read_uuid(&mut self, field: &'static str) -> Result<Uuid, EffectFactOutboxError> {
        let bytes = self.read_exact::<UUID_BYTES>(field)?;
        let uuid = Uuid::from_bytes(bytes);
        if uuid.is_nil() {
            return Err(EffectFactOutboxError::CorruptRecord(field));
        }
        Ok(uuid)
    }

    pub(super) fn read_optional_uuid(
        &mut self,
        flag_field: &'static str,
        value_field: &'static str,
    ) -> Result<Option<Uuid>, EffectFactOutboxError> {
        if self.read_bool(flag_field)? {
            self.read_uuid(value_field).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) fn read_optional_i64(
        &mut self,
        flag_field: &'static str,
        value_field: &'static str,
    ) -> Result<Option<i64>, EffectFactOutboxError> {
        if self.read_bool(flag_field)? {
            self.read_i64(value_field).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) fn read_digest(
        &mut self,
        field: &'static str,
    ) -> Result<[u8; DIGEST_BYTES], EffectFactOutboxError> {
        self.read_exact::<DIGEST_BYTES>(field)
    }

    pub(super) fn read_optional_digest(
        &mut self,
        flag_field: &'static str,
        value_field: &'static str,
    ) -> Result<Option<[u8; DIGEST_BYTES]>, EffectFactOutboxError> {
        if self.read_bool(flag_field)? {
            self.read_digest(value_field).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) fn ensure_exhausted(
        &self,
        field: &'static str,
    ) -> Result<(), EffectFactOutboxError> {
        if self.cursor == self.buf.len() {
            Ok(())
        } else {
            Err(EffectFactOutboxError::CorruptRecord(field))
        }
    }
}
