//! Pure evaluation-evidence mutation selector and T1 closure outcome DTOs.

use forge_domain::{
    AgentAssignmentId, AgentAssignmentRevision, EvaluationAdmissionTiming, EvaluationCutId,
    EvaluationDigest, EvaluationManifestId, EvaluationReviewCutId, EvaluationRevision,
    EvaluationT1CloseRequest, EvaluationT1CoverageCut,
};

/// Exact durable selector for resolving an uncertain evaluation mutation.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationEvidenceMutationIdentity {
    /// Immutable manifest creation or exact replay.
    Manifest {
        /// Stable manifest identity.
        manifest_id: EvaluationManifestId,
        /// Immutable manifest revision.
        revision: EvaluationRevision,
        /// Canonical payload digest from the exact proposal.
        digest: EvaluationDigest,
    },
    /// One assignment submission revision and its optional source receipt.
    Submission {
        /// Stable Forge assignment identity.
        assignment_id: AgentAssignmentId,
        /// Exact submitted assignment revision.
        submitted_revision: AgentAssignmentRevision,
    },
    /// One review of one exact submitted assignment revision.
    Review {
        /// Stable Forge assignment identity.
        assignment_id: AgentAssignmentId,
        /// Exact submitted assignment revision under review.
        submitted_revision: AgentAssignmentRevision,
        /// Exact review assignment revision.
        review_revision: AgentAssignmentRevision,
    },
    /// One exact T1 closure request. An absent cut does not prove no clock state changed.
    T1Closure {
        /// Complete checked request, including the frozen manifest and deadline fences.
        request: EvaluationT1CloseRequest,
    },
    /// One review cut over an exact T1 coverage cut.
    ReviewCut {
        /// Stable review-cut identity.
        review_cut_id: EvaluationReviewCutId,
        /// Exact T1 cut identity.
        t1_cut_id: EvaluationCutId,
    },
}

/// T1 closure result. `NotClosed` may still commit clock-health uncertainty.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationT1ClosureOutcome {
    /// Closure was not yet certified; source-clock uncertainty may be durable.
    NotClosed(EvaluationAdmissionTiming),
    /// Exact immutable T1 coverage cut was created or replayed.
    Closed(EvaluationT1CoverageCut),
}
