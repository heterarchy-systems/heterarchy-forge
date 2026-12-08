//! Bounded, ordered submission evidence. URLs remain in assignment storage.

use forge_domain::{
    AgentAssignmentSourceRef, AgentAssignmentState, MAX_AGENT_ASSIGNMENT_SOURCES,
    RegisteredAgentAssignment, WorkspaceId,
};
use rusqlite::{Connection, OptionalExtension, params};

use super::codec::{decode_payload, encode_payload};
use super::{
    ASSIGNMENT_SUBMITTED_KIND, EffectFact, EffectFactOutboxEntry, EffectFactOutboxError,
    decode_sequence, decode_uuid, source_delegation,
};

pub(super) use forge_wire::persistence::SubmissionSources;
pub use forge_wire::{
    AssignmentSourceRefError, AssignmentSubmittedEffectFact, AssignmentSubmittedSourceRef,
};

fn checked_source_count(count: usize) -> Result<u8, EffectFactOutboxError> {
    if count > MAX_AGENT_ASSIGNMENT_SOURCES {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.source_count",
        ));
    }
    u8::try_from(count)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.source_count"))
}

fn source_refs_from_sources(
    sources: &[AgentAssignmentSourceRef],
) -> Result<Box<[AssignmentSubmittedSourceRef]>, EffectFactOutboxError> {
    checked_source_count(sources.len())?;
    let mut refs = Vec::new();
    for (ordinal, source) in sources.iter().enumerate() {
        let AgentAssignmentSourceRef::Provenance(evidence) = source else {
            continue;
        };
        let ordinal = u8::try_from(ordinal).map_err(|_| {
            EffectFactOutboxError::CorruptRecord("effect_fact.source_ref.ordinal()")
        })?;
        refs.push(
            AssignmentSubmittedSourceRef::new(ordinal, *evidence).map_err(|_| {
                EffectFactOutboxError::CorruptRecord("effect_fact.source_ref.ordinal()")
            })?,
        );
    }
    Ok(refs.into_boxed_slice())
}

pub(super) fn validate_source_refs_for_fact(
    fact: &AssignmentSubmittedEffectFact,
    refs: &[AssignmentSubmittedSourceRef],
) -> Result<(), EffectFactOutboxError> {
    for window in refs.windows(2) {
        if window[0].ordinal() >= window[1].ordinal() {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.source_ref.ordinal()",
            ));
        }
    }
    let source_kinds = fact.source_kinds().unwrap_or(&[]);
    let expected_count = source_kinds
        .iter()
        .fold(0_usize, |count, &kind| count + usize::from(kind == 1));
    if refs.len() != expected_count {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.source_refs",
        ));
    }
    let mut ref_index = 0;
    for (ordinal, &kind) in source_kinds.iter().enumerate() {
        if kind != 1 {
            continue;
        }
        let source_ref = refs
            .get(ref_index)
            .ok_or(EffectFactOutboxError::CorruptRecord(
                "effect_fact.source_refs",
            ))?;
        if usize::from(source_ref.ordinal()) != ordinal {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.source_refs",
            ));
        }
        ref_index += 1;
    }
    if ref_index != refs.len() {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.source_refs",
        ));
    }
    Ok(())
}

fn ensure_submitted(assignment: &RegisteredAgentAssignment) -> Result<(), EffectFactOutboxError> {
    match assignment.state() {
        AgentAssignmentState::Submitted
        | AgentAssignmentState::Accepted
        | AgentAssignmentState::Rejected => Ok(()),
        AgentAssignmentState::Offered
        | AgentAssignmentState::Running
        | AgentAssignmentState::Cancelled
        | AgentAssignmentState::Interrupted => Err(EffectFactOutboxError::AssignmentNotSubmitted),
    }
}

pub(crate) fn append_assignment_submitted(
    connection: &Connection,
    assignment: &RegisteredAgentAssignment,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    ensure_submitted(assignment)?;
    let Some(delegation) = source_delegation(connection, assignment.workspace_id())? else {
        return Ok(());
    };
    let entity_id = assignment.id().into_uuid();
    let existing_row = connection
        .query_row(
            "SELECT sequence, substr(migration_id,1,17), substr(destination_id,1,17), substr(workspace_id,1,17), payload FROM effect_fact_outbox_entries WHERE fact_kind=?1 AND entity_id=?2",
            params![ASSIGNMENT_SUBMITTED_KIND, entity_id.as_bytes()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?;
    if let Some((sequence, raw_migration, raw_destination, raw_workspace, payload)) = existing_row {
        let migration_id = decode_uuid(&raw_migration, "effect_fact.migration_id")?;
        let destination_id = decode_uuid(&raw_destination, "effect_fact.destination_id")?;
        let workspace_id =
            WorkspaceId::from_uuid(decode_uuid(&raw_workspace, "effect_fact.workspace_id")?);
        let (existing_fact, existing_refs) =
            decode_payload(&payload, ASSIGNMENT_SUBMITTED_KIND, workspace_id, entity_id)?;
        let existing = EffectFactOutboxEntry::from_persisted_parts(
            decode_sequence(sequence)?,
            migration_id,
            destination_id,
            workspace_id,
            existing_fact,
            existing_refs,
        );
        // A review changes updated_at. Only the already recorded submission
        // timestamp can identify a reviewed-row replay; never backfill history.
        let submitted_at = if assignment.state() == AgentAssignmentState::Submitted {
            assignment.updated_at()
        } else if let EffectFact::AssignmentSubmitted(fact) = existing.fact() {
            fact.submitted_at()
        } else {
            return Err(EffectFactOutboxError::ReplayConflict);
        };
        let fact = AssignmentSubmittedEffectFact::from_assignment_submit(assignment, submitted_at)?;
        let source_refs = if existing.submitted_source_refs().is_some() {
            let result = assignment
                .result()
                .ok_or(EffectFactOutboxError::AssignmentNotSubmitted)?;
            Some(source_refs_from_sources(result.sources())?)
        } else {
            None
        };
        let expected = EffectFactOutboxEntry::from_persisted_parts(
            decode_sequence(sequence)?,
            delegation.migration_id(),
            delegation.destination_id(),
            delegation.workspace_id(),
            EffectFact::AssignmentSubmitted(Box::new(fact)),
            source_refs,
        );
        return if existing == expected {
            Ok(())
        } else {
            Err(EffectFactOutboxError::ReplayConflict)
        };
    }

    if assignment.state() != AgentAssignmentState::Submitted {
        return Err(EffectFactOutboxError::AssignmentNotSubmitted);
    }
    let fact =
        AssignmentSubmittedEffectFact::from_assignment_submit(assignment, assignment.updated_at())?;
    let result = assignment
        .result()
        .ok_or(EffectFactOutboxError::AssignmentNotSubmitted)?;
    let source_refs = source_refs_from_sources(result.sources())?;
    let wrapped = EffectFact::AssignmentSubmitted(Box::new(fact));
    let payload = encode_payload(&wrapped, Some(source_refs.as_ref()))?;
    connection.execute(
        "INSERT INTO effect_fact_outbox_entries(migration_id,destination_id,workspace_id,fact_kind,entity_id,payload) VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            delegation.migration_id().as_bytes(),
            delegation.destination_id().as_bytes(),
            delegation.workspace_id().into_uuid().as_bytes(),
            ASSIGNMENT_SUBMITTED_KIND,
            entity_id.as_bytes(),
            payload.as_slice(),
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_domain::GoalEvidenceRef;

    fn mixed_sources() -> Result<Vec<AgentAssignmentSourceRef>, Box<dyn std::error::Error>> {
        Ok(vec![
            AgentAssignmentSourceRef::Url(forge_domain::AgentAssignmentSourceUrl::new(
                "https://example.com/artifact".to_owned(),
            )?),
            AgentAssignmentSourceRef::Provenance(GoalEvidenceRef::ChangeSet(
                forge_domain::ChangeSetId::from_uuid(uuid::Uuid::from_u128(7)),
            )),
        ])
    }

    #[test]
    fn source_commitment_preserves_order_identity_and_domain()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut input = mixed_sources()?;
        let sources = SubmissionSources::from_sources(&input)?;
        assert_eq!(sources.kinds(), Some([0, 1].as_slice()));
        assert_eq!(
            sources.digests(),
            Some([
                0x65, 0x70, 0xd1, 0x2a, 0xa8, 0xc1, 0xd8, 0x2e, 0x0e, 0x73, 0x79, 0x26, 0x7e, 0x29,
                0xe1, 0x44, 0xa8, 0xba, 0xa5, 0x1a, 0xe0, 0xe4, 0x49, 0xb4, 0x43, 0xc9, 0x88, 0x93,
                0x61, 0x8c, 0x25, 0xe9,
            ])
        );
        input.reverse();
        assert_ne!(
            SubmissionSources::from_sources(&input)?.digests(),
            sources.digests()
        );
        Ok(())
    }
}
