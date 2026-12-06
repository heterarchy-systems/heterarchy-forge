//! Bounded, ordered submission evidence. URLs remain in assignment storage.

use forge_domain::{
    ActivityId, AgentAssignmentId, AgentAssignmentSourceRef, AgentAssignmentState, AgentInstanceId,
    AgentSessionId, DagNodeId, GoalEvidenceRef, GoalId, MAX_AGENT_ASSIGNMENT_SOURCES,
    RegisteredAgentAssignment, TimestampMillis, WorkspaceId,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use super::codec::{decode_payload, encode_payload};
use super::{
    ASSIGNMENT_SUBMITTED_KIND, DIGEST_BYTES, EffectFact, EffectFactOutboxEntry,
    EffectFactOutboxError, decode_sequence, decode_uuid, source_delegation,
};

/// One immutable, ordered provenance reference carried by a submitted fact.
/// The ordinal is the position in the complete source list, including URL
/// entries that are intentionally not retained here.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssignmentSubmittedSourceRef {
    ordinal: u8,
    evidence: GoalEvidenceRef,
}

impl AssignmentSubmittedSourceRef {
    /// Construct one bounded evidence reference value, without asserting that
    /// any source receipt or referenced evidence exists.
    ///
    /// # Errors
    /// Rejects an out-of-range ordinal or a nil evidence identity.
    pub fn new(ordinal: u8, evidence: GoalEvidenceRef) -> Result<Self, AssignmentSourceRefError> {
        if usize::from(ordinal) >= MAX_AGENT_ASSIGNMENT_SOURCES {
            return Err(AssignmentSourceRefError::Ordinal);
        }
        let id = match evidence {
            GoalEvidenceRef::ChangeSet(id) => id.into_uuid(),
            GoalEvidenceRef::Execution(id) => id.into_uuid(),
            GoalEvidenceRef::Approval(id) => id.into_uuid(),
            GoalEvidenceRef::Checkpoint(id) => id.into_uuid(),
        };
        if id.is_nil() {
            return Err(AssignmentSourceRefError::EvidenceIdentity);
        }
        Ok(Self { ordinal, evidence })
    }

    pub const fn ordinal(self) -> u8 {
        self.ordinal
    }

    pub const fn evidence(self) -> GoalEvidenceRef {
        self.evidence
    }
}

/// Invalid shape of a provenance reference value, before receipt admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AssignmentSourceRefError {
    #[error("source reference ordinal is outside the bounded source list")]
    Ordinal,
    #[error("source reference evidence identity must be non-nil")]
    EvidenceIdentity,
}

const SOURCE_DIGEST_DOMAIN: &[u8] = b"heterarchy-forge.assignment-submitted.sources.v1\0";

/// Immutable submission evidence, with at most 32 ordered source kinds.
///
/// `source_digests` commits to the complete ordered source list. Its SHA-256
/// preimage is the domain `heterarchy-forge.assignment-submitted.sources.v1\0`,
/// followed by the source count (u64 big endian), then each source: kind byte,
/// payload length (u64 big endian), payload. Kind 0 uses exact URL UTF-8 bytes.
/// Kind 1 uses a provenance tag (0 `ChangeSet`, 1 Execution, 2 Approval,
/// 3 Checkpoint) and its 16 UUID bytes. Empty sources use `None`.
/// `result_digest` follows kind 2: SHA-256 of the exact report UTF-8 bytes.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssignmentSubmittedEffectFact {
    assignment_id: AgentAssignmentId,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_id: GoalId,
    node_id: DagNodeId,
    target_agent_id: AgentInstanceId,
    target_session_id: Option<AgentSessionId>,
    sources: SubmissionSources,
    result_digest: Option<[u8; DIGEST_BYTES]>,
    submitted_at: TimestampMillis,
}

impl AssignmentSubmittedEffectFact {
    #[allow(clippy::too_many_arguments)]
    pub(super) const fn from_parts(
        assignment_id: AgentAssignmentId,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        goal_id: GoalId,
        node_id: DagNodeId,
        target_agent_id: AgentInstanceId,
        target_session_id: Option<AgentSessionId>,
        sources: SubmissionSources,
        result_digest: Option<[u8; DIGEST_BYTES]>,
        submitted_at: TimestampMillis,
    ) -> Self {
        Self {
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
        }
    }

    fn from_assignment_submit(
        assignment: &RegisteredAgentAssignment,
        submitted_at: TimestampMillis,
    ) -> Result<Self, EffectFactOutboxError> {
        ensure_submitted(assignment)?;
        let result = assignment
            .result()
            .ok_or(EffectFactOutboxError::AssignmentNotSubmitted)?;
        Ok(Self {
            assignment_id: assignment.id(),
            workspace_id: assignment.workspace_id(),
            activity_id: assignment.activity_id(),
            goal_id: assignment.goal_id(),
            node_id: assignment.node_id(),
            target_agent_id: assignment.target().agent_id(),
            target_session_id: Some(assignment.target().session_id()),
            sources: SubmissionSources::from_sources(result.sources())?,
            result_digest: Some(Sha256::digest(result.report().as_bytes()).into()),
            submitted_at,
        })
    }

    pub const fn assignment_id(&self) -> AgentAssignmentId {
        self.assignment_id
    }
    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }
    pub const fn activity_id(&self) -> ActivityId {
        self.activity_id
    }
    pub const fn goal_id(&self) -> GoalId {
        self.goal_id
    }
    pub const fn node_id(&self) -> DagNodeId {
        self.node_id
    }
    pub const fn target_agent_id(&self) -> AgentInstanceId {
        self.target_agent_id
    }
    pub const fn target_session_id(&self) -> Option<AgentSessionId> {
        self.target_session_id
    }
    pub const fn source_count(&self) -> u8 {
        self.sources.count
    }

    /// SHA-256 of the ordered source listing, or `None` when empty.
    pub fn source_digests(&self) -> Option<[u8; DIGEST_BYTES]> {
        self.sources.digests()
    }

    /// Ordered one-byte source tags: 0 URL, 1 provenance; `None` when empty.
    pub fn source_kinds(&self) -> Option<&[u8]> {
        self.sources.kinds()
    }
    pub const fn result_digest(&self) -> Option<[u8; DIGEST_BYTES]> {
        self.result_digest
    }
    pub const fn submitted_at(&self) -> TimestampMillis {
        self.submitted_at
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct SubmissionSources {
    count: u8,
    kinds: [u8; MAX_AGENT_ASSIGNMENT_SOURCES],
    digest: Option<[u8; DIGEST_BYTES]>,
}

impl SubmissionSources {
    fn empty() -> Self {
        Self {
            count: 0,
            kinds: [0; MAX_AGENT_ASSIGNMENT_SOURCES],
            digest: None,
        }
    }

    fn from_sources(sources: &[AgentAssignmentSourceRef]) -> Result<Self, EffectFactOutboxError> {
        let mut encoded = Self::empty();
        encoded.count = checked_source_count(sources.len())?;
        if sources.is_empty() {
            return Ok(encoded);
        }
        let mut hash = Sha256::new();
        hash.update(SOURCE_DIGEST_DOMAIN);
        hash.update(u64::from(encoded.count).to_be_bytes());
        for (ordinal, source) in sources.iter().enumerate() {
            match source {
                AgentAssignmentSourceRef::Url(url) => {
                    hash.update([0]);
                    let length = u64::try_from(url.as_str().len()).map_err(|_| {
                        EffectFactOutboxError::CorruptRecord("effect_fact.source_length")
                    })?;
                    hash.update(length.to_be_bytes());
                    hash.update(url.as_str().as_bytes());
                }
                AgentAssignmentSourceRef::Provenance(evidence) => {
                    encoded.kinds[ordinal] = 1;
                    hash.update([1]);
                    hash.update(17_u64.to_be_bytes());
                    let (tag, id) = match evidence {
                        GoalEvidenceRef::ChangeSet(id) => (0, id.into_uuid()),
                        GoalEvidenceRef::Execution(id) => (1, id.into_uuid()),
                        GoalEvidenceRef::Approval(id) => (2, id.into_uuid()),
                        GoalEvidenceRef::Checkpoint(id) => (3, id.into_uuid()),
                    };
                    hash.update([tag]);
                    hash.update(id.as_bytes());
                }
            }
        }
        encoded.digest = Some(hash.finalize().into());
        Ok(encoded)
    }

    pub(super) fn decode(
        count: i64,
        kinds: Option<&[u8]>,
        digests: Option<&[u8]>,
    ) -> Result<Self, EffectFactOutboxError> {
        let count = usize::try_from(count)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.source_count"))?;
        let mut sources = Self::empty();
        sources.count = checked_source_count(count)?;
        if count == 0 && kinds.is_none() && digests.is_none() {
            return Ok(sources);
        }
        let (Some(kinds), Some(digests)) = (kinds, digests) else {
            return Err(EffectFactOutboxError::CorruptRecord("effect_fact.sources"));
        };
        if count == 0
            || kinds.len() != count
            || digests.len() != DIGEST_BYTES
            || kinds.iter().any(|&kind| kind > 1)
        {
            return Err(EffectFactOutboxError::CorruptRecord("effect_fact.sources"));
        }
        sources.kinds[..count].copy_from_slice(kinds);
        sources.digest = Some(
            digests
                .try_into()
                .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.source_digests"))?,
        );
        Ok(sources)
    }

    fn kinds(&self) -> Option<&[u8]> {
        (self.count != 0).then(|| &self.kinds[..usize::from(self.count)])
    }

    fn digests(&self) -> Option<[u8; DIGEST_BYTES]> {
        self.digest
    }
}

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
        refs.push(AssignmentSubmittedSourceRef {
            ordinal: u8::try_from(ordinal).map_err(|_| {
                EffectFactOutboxError::CorruptRecord("effect_fact.source_ref.ordinal")
            })?,
            evidence: *evidence,
        });
    }
    Ok(refs.into_boxed_slice())
}

pub(super) fn validate_source_refs_for_fact(
    fact: &AssignmentSubmittedEffectFact,
    refs: &[AssignmentSubmittedSourceRef],
) -> Result<(), EffectFactOutboxError> {
    for window in refs.windows(2) {
        if window[0].ordinal >= window[1].ordinal {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.source_ref.ordinal",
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
        if usize::from(source_ref.ordinal) != ordinal {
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
        let existing = EffectFactOutboxEntry::from_parts(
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
        let expected = EffectFactOutboxEntry::from_parts(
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
            sources.digest,
            Some([
                0x65, 0x70, 0xd1, 0x2a, 0xa8, 0xc1, 0xd8, 0x2e, 0x0e, 0x73, 0x79, 0x26, 0x7e, 0x29,
                0xe1, 0x44, 0xa8, 0xba, 0xa5, 0x1a, 0xe0, 0xe4, 0x49, 0xb4, 0x43, 0xc9, 0x88, 0x93,
                0x61, 0x8c, 0x25, 0xe9,
            ])
        );
        input.reverse();
        assert_ne!(
            SubmissionSources::from_sources(&input)?.digest,
            sources.digest
        );
        Ok(())
    }
}
