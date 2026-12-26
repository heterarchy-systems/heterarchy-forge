//! Deterministic evidence for one verification run.
//!
//! A verification run is deliberately keyed by the execution that produced
//! it.  The domain retains only bounded identities, fingerprints, counters,
//! and terminal evidence; output bytes and all effectful observation remain
//! outside this module.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

use crate::{
    ExecutionId, FileByteCount, FileContentHash, FileContentHashParseError, GoalId, GoalRevision,
    MAX_GOAL_VERIFICATION_REQUIREMENTS, MAX_VERIFICATION_INPUT_BYTES, MAX_VERIFICATION_INPUT_FILES,
    ProjectCommandCatalogFingerprint, VerificationInputFingerprint, VerificationInputId,
    VerificationInputPolicy, WorkspaceId,
};

/// Fixed-width digest of the output evidence associated with one verification
/// run.
///
/// The output itself is owned by an effect boundary.  This type carries only
/// its canonical BLAKE3-256 identity.
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerificationOutputFingerprint([u8; Self::BYTE_LEN]);

impl VerificationOutputFingerprint {
    pub const BYTE_LEN: usize = 32;
    pub const HEX_LEN: usize = Self::BYTE_LEN * 2;
    pub const ALGORITHM: &str = "blake3-256";
    pub const ENCODED_LEN: usize = Self::ALGORITHM.len() + 1 + Self::HEX_LEN;

    pub const fn from_bytes(value: [u8; Self::BYTE_LEN]) -> Self {
        Self(value)
    }

    pub const fn as_bytes(&self) -> &[u8; Self::BYTE_LEN] {
        &self.0
    }

    pub const fn from_hash(value: FileContentHash) -> Self {
        Self::from_bytes(value.into_bytes())
    }

    pub const fn hash(self) -> FileContentHash {
        FileContentHash::from_bytes(self.0)
    }
}

impl fmt::Debug for VerificationOutputFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("VerificationOutputFingerprint")
            .field(&"<redacted>")
            .finish()
    }
}

impl fmt::Display for VerificationOutputFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        FileContentHash::from_bytes(self.0).fmt(formatter)
    }
}

impl FromStr for VerificationOutputFingerprint {
    type Err = VerificationOutputFingerprintError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let hash = FileContentHash::from_str(value)
            .map_err(VerificationOutputFingerprintError::InvalidEncoding)?;
        Ok(Self::from_hash(hash))
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum VerificationOutputFingerprintError {
    #[error("verification output fingerprint is invalid")]
    InvalidEncoding(#[source] FileContentHashParseError),
}

impl From<VerificationOutputFingerprint> for FileContentHash {
    fn from(value: VerificationOutputFingerprint) -> Self {
        value.hash()
    }
}

impl From<FileContentHash> for VerificationOutputFingerprint {
    fn from(value: FileContentHash) -> Self {
        Self::from_hash(value)
    }
}

/// Integrity of the retained output evidence.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationOutputIntegrity {
    /// Every output event was observed and no output bound was reached.
    Complete,
    /// One or more output events were missing from the evidence stream.
    Gapped,
    /// The output was cut off by a retained-output bound.
    Truncated,
    /// Output events were missing and the retained output was bounded.
    GappedAndTruncated,
}

/// Terminal interpretation of one verification run.
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerificationRunTerminalStatus {
    disposition: VerificationRunDisposition,
    output_fingerprint: Option<VerificationOutputFingerprint>,
    output_integrity: Option<VerificationOutputIntegrity>,
}

impl fmt::Debug for VerificationRunTerminalStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerificationRunTerminalStatus")
            .field("disposition", &self.disposition)
            .field(
                "output_fingerprint_present",
                &self.output_fingerprint.is_some(),
            )
            .field("output_integrity", &self.output_integrity)
            .finish()
    }
}

impl VerificationRunTerminalStatus {
    /// Construct terminal status after validating the disposition/evidence
    /// relationship.
    pub fn new(
        disposition: VerificationRunDisposition,
        output_fingerprint: Option<VerificationOutputFingerprint>,
        output_integrity: Option<VerificationOutputIntegrity>,
    ) -> Result<Self, VerificationRunTerminalStatusError> {
        if disposition != VerificationRunDisposition::RecoveryRequired
            && (output_fingerprint.is_none() || output_integrity.is_none())
        {
            return Err(VerificationRunTerminalStatusError::OutputEvidenceRequired { disposition });
        }

        if output_fingerprint.is_some() != output_integrity.is_some() {
            return Err(VerificationRunTerminalStatusError::PartialOutputEvidence);
        }

        if disposition == VerificationRunDisposition::Accepted
            && output_integrity != Some(VerificationOutputIntegrity::Complete)
        {
            return Err(VerificationRunTerminalStatusError::AcceptedRequiresCompleteOutput);
        }

        Ok(Self {
            disposition,
            output_fingerprint,
            output_integrity,
        })
    }

    /// Construct recovery-required status.  Recovery may have no output
    /// evidence when the producer's terminal outcome is uncertain.
    pub fn recovery_required(
        output_fingerprint: Option<VerificationOutputFingerprint>,
        output_integrity: Option<VerificationOutputIntegrity>,
    ) -> Result<Self, VerificationRunTerminalStatusError> {
        Self::new(
            VerificationRunDisposition::RecoveryRequired,
            output_fingerprint,
            output_integrity,
        )
    }

    pub const fn disposition(self) -> VerificationRunDisposition {
        self.disposition
    }

    pub const fn output_fingerprint(self) -> Option<VerificationOutputFingerprint> {
        self.output_fingerprint
    }

    pub const fn output_integrity(self) -> Option<VerificationOutputIntegrity> {
        self.output_integrity
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum VerificationRunTerminalStatusError {
    #[error("{disposition:?} verification requires output fingerprint and integrity evidence")]
    OutputEvidenceRequired {
        disposition: VerificationRunDisposition,
    },
    #[error("verification output fingerprint and integrity must be present together")]
    PartialOutputEvidence,
    #[error("accepted verification requires complete output integrity")]
    AcceptedRequiresCompleteOutput,
}

/// Disposition of a terminal verification run.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationRunDisposition {
    Accepted,
    Rejected,
    Incomplete,
    RecoveryRequired,
}

/// Lifecycle state for one verification run.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationRunState {
    Starting,
    Terminal(VerificationRunTerminalStatus),
}

impl VerificationRunState {
    pub const fn terminal(status: VerificationRunTerminalStatus) -> Self {
        Self::Terminal(status)
    }

    pub const fn disposition(self) -> Option<VerificationRunDisposition> {
        match self {
            Self::Starting => None,
            Self::Terminal(status) => Some(status.disposition()),
        }
    }
}

/// Bounded immutable evidence binding one frozen input snapshot to a run.
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerificationInputEvidence {
    input_id: VerificationInputId,
    fingerprint: VerificationInputFingerprint,
    policy: VerificationInputPolicy,
    file_count: u32,
    total_bytes: FileByteCount,
}

impl fmt::Debug for VerificationInputEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerificationInputEvidence")
            .field("input_id", &self.input_id)
            .field("policy", &self.policy)
            .field("file_count", &self.file_count)
            .field("total_bytes", &self.total_bytes)
            .field("fingerprint_present", &true)
            .finish_non_exhaustive()
    }
}

impl VerificationInputEvidence {
    /// Rehydrate scalar evidence after an adapter validates persisted integer
    /// widths and policy values.
    pub fn from_parts(
        input_id: VerificationInputId,
        fingerprint: VerificationInputFingerprint,
        policy: VerificationInputPolicy,
        file_count: u32,
        total_bytes: FileByteCount,
    ) -> Result<Self, VerificationInputEvidenceError> {
        let file_count_usize = usize::try_from(file_count)
            .map_err(|_| VerificationInputEvidenceError::FileCountWidth { actual: usize::MAX })?;
        if file_count_usize > MAX_VERIFICATION_INPUT_FILES {
            return Err(VerificationInputEvidenceError::FileCountOutOfRange {
                actual: file_count,
                maximum: MAX_VERIFICATION_INPUT_FILES,
            });
        }
        if total_bytes.get() > MAX_VERIFICATION_INPUT_BYTES {
            return Err(VerificationInputEvidenceError::ByteCountOutOfRange {
                actual: total_bytes.get(),
                maximum: MAX_VERIFICATION_INPUT_BYTES,
            });
        }
        Ok(Self {
            input_id,
            fingerprint,
            policy,
            file_count,
            total_bytes,
        })
    }

    pub const fn input_id(self) -> VerificationInputId {
        self.input_id
    }

    pub const fn id(self) -> VerificationInputId {
        self.input_id()
    }

    pub const fn fingerprint(self) -> VerificationInputFingerprint {
        self.fingerprint
    }

    pub const fn policy(self) -> VerificationInputPolicy {
        self.policy
    }

    pub const fn file_count(self) -> u32 {
        self.file_count
    }

    pub const fn total_bytes(self) -> FileByteCount {
        self.total_bytes
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum VerificationInputEvidenceError {
    #[error("verification input file count cannot be represented as u32: {actual}")]
    FileCountWidth { actual: usize },
    #[error("verification input file count {actual} exceeds the maximum of {maximum}")]
    FileCountOutOfRange { actual: u32, maximum: usize },
    #[error("verification input byte count {actual} exceeds the maximum of {maximum}")]
    ByteCountOutOfRange { actual: u64, maximum: u64 },
}

/// Immutable evidence record for one execution's verification.
///
/// `execution_id` is the canonical one-to-one run identity.  A separate
/// `VerificationRunId` would create a second identity authority without
/// adding any semantic value.
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerificationRun {
    execution_id: ExecutionId,
    workspace_id: WorkspaceId,
    input: VerificationInputEvidence,
    catalog_fingerprint: Option<ProjectCommandCatalogFingerprint>,
    state: VerificationRunState,
}

impl fmt::Debug for VerificationRun {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerificationRun")
            .field("execution_id", &self.execution_id)
            .field("workspace_id", &self.workspace_id)
            .field("input", &self.input)
            .field(
                "catalog_fingerprint_present",
                &self.catalog_fingerprint.is_some(),
            )
            .field("state", &self.state)
            .finish()
    }
}

impl VerificationRun {
    /// Begin a run with no terminal output evidence yet.
    pub const fn starting(
        execution_id: ExecutionId,
        workspace_id: WorkspaceId,
        input: VerificationInputEvidence,
        catalog_fingerprint: Option<ProjectCommandCatalogFingerprint>,
    ) -> Self {
        Self {
            execution_id,
            workspace_id,
            input,
            catalog_fingerprint,
            state: VerificationRunState::Starting,
        }
    }

    /// Construct or rehydrate a run after validating the terminal state.
    pub fn from_parts(
        execution_id: ExecutionId,
        workspace_id: WorkspaceId,
        input: VerificationInputEvidence,
        catalog_fingerprint: Option<ProjectCommandCatalogFingerprint>,
        state: VerificationRunState,
    ) -> Result<Self, VerificationRunError> {
        if let VerificationRunState::Terminal(status) = state {
            // `VerificationRunTerminalStatus` is normally constructed through
            // its validator.  Re-running the invariant here makes the state
            // boundary robust if a status was obtained from a future decoder.
            let _validated = VerificationRunTerminalStatus::new(
                status.disposition(),
                status.output_fingerprint(),
                status.output_integrity(),
            )?;
        }
        Ok(Self {
            execution_id,
            workspace_id,
            input,
            catalog_fingerprint,
            state,
        })
    }

    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn input(&self) -> VerificationInputEvidence {
        self.input
    }

    pub const fn catalog_fingerprint(&self) -> Option<ProjectCommandCatalogFingerprint> {
        self.catalog_fingerprint
    }

    pub const fn state(&self) -> VerificationRunState {
        self.state
    }

    pub const fn disposition(&self) -> Option<VerificationRunDisposition> {
        self.state.disposition()
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum VerificationRunError {
    #[error(transparent)]
    TerminalStatus(#[from] VerificationRunTerminalStatusError),
}

/// Exact association between an execution and one Goal verification
/// requirement.  The Goal revision is retained so a later revision cannot
/// reinterpret the requirement index.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerificationRequirementAssociation {
    execution_id: ExecutionId,
    goal_id: GoalId,
    goal_revision: GoalRevision,
    requirement_index: u16,
}

impl VerificationRequirementAssociation {
    pub fn new(
        execution_id: ExecutionId,
        goal_id: GoalId,
        goal_revision: GoalRevision,
        requirement_index: u16,
    ) -> Result<Self, VerificationRequirementAssociationError> {
        if usize::from(requirement_index) >= MAX_GOAL_VERIFICATION_REQUIREMENTS {
            return Err(VerificationRequirementAssociationError::IndexOutOfRange {
                actual: requirement_index,
                maximum: MAX_GOAL_VERIFICATION_REQUIREMENTS,
            });
        }
        Ok(Self {
            execution_id,
            goal_id,
            goal_revision,
            requirement_index,
        })
    }

    pub const fn execution_id(self) -> ExecutionId {
        self.execution_id
    }

    pub const fn goal_id(self) -> GoalId {
        self.goal_id
    }

    pub const fn goal_revision(self) -> GoalRevision {
        self.goal_revision
    }

    pub const fn requirement_index(self) -> u16 {
        self.requirement_index
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum VerificationRequirementAssociationError {
    #[error("verification requirement index {actual} exceeds the maximum count of {maximum}")]
    IndexOutOfRange { actual: u16, maximum: usize },
}
