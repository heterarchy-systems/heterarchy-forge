//! Pure request DTOs for Forge-owned evaluation source evidence.

use forge_domain::{
    AgentAssignmentId, AgentAssignmentRevision, EvaluationDigest, EvaluationManifestId,
    EvaluationManifestProposal, EvaluationReviewCutId, EvaluationRevision,
    EvaluationSourceIdentity, EvaluationT1CloseRequest,
};

use crate::persistence::EvaluationEvidenceMutationIdentity;

use super::scope::ResolvedWorkspaceScope;

/// Exact operation identity for one source-evidence command.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationEvidenceOperation {
    SealManifest {
        proposal: EvaluationManifestProposal,
    },
    GetManifest {
        manifest_id: EvaluationManifestId,
        revision: EvaluationRevision,
        digest: EvaluationDigest,
    },
    CloseT1 {
        request: EvaluationT1CloseRequest,
    },
    GetT1Cut {
        request: EvaluationT1CloseRequest,
    },
    CreateReviewCut {
        review_cut_id: EvaluationReviewCutId,
        t1_request: EvaluationT1CloseRequest,
    },
    GetReviewCut {
        review_cut_id: EvaluationReviewCutId,
        t1_request: EvaluationT1CloseRequest,
    },
    GetSubmissionReceipt {
        manifest_id: EvaluationManifestId,
        manifest_revision: EvaluationRevision,
        manifest_digest: EvaluationDigest,
        assignment_id: AgentAssignmentId,
        submitted_revision: AgentAssignmentRevision,
    },
    GetReviewReceipt {
        manifest_id: EvaluationManifestId,
        manifest_revision: EvaluationRevision,
        manifest_digest: EvaluationDigest,
        assignment_id: AgentAssignmentId,
        submitted_revision: AgentAssignmentRevision,
        review_revision: AgentAssignmentRevision,
    },
}

/// Workspace and delegation identity carried by every evaluation command.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationEvidenceRequest {
    pub scope: ResolvedWorkspaceScope,
    pub source: EvaluationSourceIdentity,
    pub operation: EvaluationEvidenceOperation,
}

impl EvaluationEvidenceRequest {
    pub const fn new(
        scope: ResolvedWorkspaceScope,
        source: EvaluationSourceIdentity,
        operation: EvaluationEvidenceOperation,
    ) -> Self {
        Self {
            scope,
            source,
            operation,
        }
    }

    /// The durable identity to use if an admitted mutation response is lost.
    pub fn mutation_identity(&self) -> Option<EvaluationEvidenceMutationIdentity> {
        match &self.operation {
            EvaluationEvidenceOperation::SealManifest { proposal } => {
                Some(EvaluationEvidenceMutationIdentity::Manifest {
                    manifest_id: proposal.manifest_id(),
                    revision: proposal.revision(),
                    digest: proposal.digest(),
                })
            }
            EvaluationEvidenceOperation::CloseT1 { request } => {
                Some(EvaluationEvidenceMutationIdentity::T1Closure { request: *request })
            }
            EvaluationEvidenceOperation::CreateReviewCut {
                review_cut_id,
                t1_request,
                ..
            } => Some(EvaluationEvidenceMutationIdentity::ReviewCut {
                review_cut_id: *review_cut_id,
                t1_cut_id: t1_request.cut_id(),
            }),
            EvaluationEvidenceOperation::GetManifest { .. }
            | EvaluationEvidenceOperation::GetT1Cut { .. }
            | EvaluationEvidenceOperation::GetReviewCut { .. }
            | EvaluationEvidenceOperation::GetSubmissionReceipt { .. }
            | EvaluationEvidenceOperation::GetReviewReceipt { .. } => None,
        }
    }
}
