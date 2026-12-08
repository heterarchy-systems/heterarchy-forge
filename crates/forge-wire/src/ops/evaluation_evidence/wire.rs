//! Bounded serialized form of exact evaluation source evidence.

use forge_domain::{
    EvaluationAdmissionTiming, EvaluationClockUncertainty, EvaluationCoverageUnknownReason,
    EvaluationDigest, EvaluationManifestMember, EvaluationManifestProposal,
    EvaluationOriginalBindingStatus, EvaluationRegisteredManifest, EvaluationReviewCut,
    EvaluationReviewCutMember, EvaluationReviewOutcome, EvaluationReviewReceipt,
    EvaluationReviewState, EvaluationSourceIdentity, EvaluationSubmissionReceipt,
    EvaluationT1Coverage, EvaluationT1CoverageCut, EvaluationT1CoverageMember,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationRecordReadStatus {
    Found,
    Missing,
}

/// Tagged, operation-specific response. `Missing` is an observation only and
/// never asserts that an earlier nonterminal mutation had no durable effect.
#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvaluationEvidenceResponseWire {
    ManifestSealed {
        source: EvaluationSourceIdentityWire,
        manifest: EvaluationRegisteredManifestWire,
    },
    ManifestRead {
        source: EvaluationSourceIdentityWire,
        status: EvaluationRecordReadStatus,
        manifest: Option<EvaluationRegisteredManifestWire>,
    },
    T1Closed {
        source: EvaluationSourceIdentityWire,
        outcome: EvaluationT1ClosureWire,
    },
    T1Read {
        source: EvaluationSourceIdentityWire,
        status: EvaluationRecordReadStatus,
        cut: Option<EvaluationT1CoverageCutWire>,
    },
    ReviewCutCreated {
        source: EvaluationSourceIdentityWire,
        review_cut: EvaluationReviewCutWire,
    },
    ReviewCutRead {
        source: EvaluationSourceIdentityWire,
        status: EvaluationRecordReadStatus,
        review_cut: Option<EvaluationReviewCutWire>,
    },
    SubmissionReceiptRead {
        source: EvaluationSourceIdentityWire,
        status: EvaluationRecordReadStatus,
        receipt: Option<EvaluationSubmissionReceiptWire>,
    },
    ReviewReceiptRead {
        source: EvaluationSourceIdentityWire,
        status: EvaluationRecordReadStatus,
        receipt: Option<EvaluationReviewReceiptWire>,
    },
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationSourceIdentityWire {
    pub backend_id: Uuid,
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub delegation_migration_id: Uuid,
    pub delegation_destination_id: Uuid,
    pub delegation_freeze_revision: i64,
    pub delegation_manifest_digest: String,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationPlanBindingWire {
    pub plan_id: Uuid,
    pub revision: i64,
    pub digest: String,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationManifestMemberWire {
    pub work_unit_id: Uuid,
    pub obligation_id: Uuid,
    pub assignment_id: Uuid,
    pub assignment_revision: i64,
    pub target_agent_id: Uuid,
    pub target_session_id: Uuid,
    pub criteria_digest: String,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationManifestProposalWire {
    pub manifest_id: Uuid,
    pub revision: i64,
    pub source: EvaluationSourceIdentityWire,
    pub plan: EvaluationPlanBindingWire,
    pub deadline_ms: i64,
    pub digest: String,
    pub members: Vec<EvaluationManifestMemberWire>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvaluationOriginalBindingWire {
    Bound {
        digest: String,
        assignment_revision: i64,
        source_sequence: i64,
    },
    UnknownHistorical,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationRegisteredManifestMemberWire {
    pub declaration: EvaluationManifestMemberWire,
    pub binding: EvaluationOriginalBindingWire,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationRegisteredManifestWire {
    pub proposal: EvaluationManifestProposalWire,
    pub members: Vec<EvaluationRegisteredManifestMemberWire>,
    pub source_sequence: i64,
    pub seal_timing: EvaluationAdmissionTimingWire,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvaluationAdmissionTimingWire {
    Trusted {
        observed_at_ms: i64,
    },
    Unknown {
        reason: EvaluationClockUncertaintyWire,
    },
}

#[must_use]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationClockUncertaintyWire {
    Unknown,
    Regressed,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvaluationT1ClosureWire {
    Closed {
        cut: EvaluationT1CoverageCutWire,
    },
    NotClosed {
        timing: EvaluationAdmissionTimingWire,
    },
}

#[must_use]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationCoverageUnknownReasonWire {
    OriginalBindingMissing,
    LegacySubmissionWithoutReceipt,
    SubmissionTimingUnknown,
    ClockHistoryUncertain,
    ReceiptBindingMismatch,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvaluationT1CoverageWire {
    Eligible {
        submitted_revision: i64,
        receipt_sequence: i64,
        admitted_at_ms: i64,
        result_digest: String,
        sources_digest: Option<String>,
    },
    NoEligibleSubmission,
    Unknown {
        reason: EvaluationCoverageUnknownReasonWire,
    },
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationT1CoverageMemberWire {
    pub member: EvaluationManifestMemberWire,
    pub coverage: EvaluationT1CoverageWire,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationT1CoverageCutWire {
    pub cut_id: Uuid,
    pub manifest_id: Uuid,
    pub manifest_revision: i64,
    pub manifest_digest: String,
    pub deadline_ms: i64,
    pub closed_at_ms: i64,
    pub source_high_water: i64,
    pub members: Vec<EvaluationT1CoverageMemberWire>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationReviewOutcomeWire {
    Accepted,
    Rejected,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationSubmissionReceiptWire {
    pub assignment_id: Uuid,
    pub submitted_revision: i64,
    pub author_agent_id: Uuid,
    pub author_session_id: Uuid,
    pub original_binding_digest: Option<String>,
    pub criteria_digest: Option<String>,
    pub source_sequence: i64,
    pub timing: EvaluationAdmissionTimingWire,
    pub result_digest: String,
    pub sources_digest: Option<String>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationReviewReceiptWire {
    pub assignment_id: Uuid,
    pub submitted_revision: i64,
    pub review_revision: i64,
    pub source_sequence: i64,
    pub outcome: EvaluationReviewOutcomeWire,
    pub author_agent_id: Uuid,
    pub author_session_id: Uuid,
    pub reviewer_agent_id: Uuid,
    pub reviewer_session_id: Uuid,
    pub result_digest: String,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvaluationReviewStateWire {
    NotApplicable,
    Pending {
        submitted_revision: i64,
        receipt_sequence: i64,
    },
    Reviewed {
        receipt: EvaluationReviewReceiptWire,
    },
    Unknown {
        reason: EvaluationCoverageUnknownReasonWire,
    },
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationReviewCutMemberWire {
    pub member: EvaluationManifestMemberWire,
    pub coverage: EvaluationT1CoverageWire,
    pub submission: Option<EvaluationSubmissionReceiptWire>,
    pub review: EvaluationReviewStateWire,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationReviewCutWire {
    pub review_cut_id: Uuid,
    pub t1_cut_id: Uuid,
    pub source_high_water: i64,
    pub members: Vec<EvaluationReviewCutMemberWire>,
}

pub fn source_identity_wire(source: EvaluationSourceIdentity) -> EvaluationSourceIdentityWire {
    EvaluationSourceIdentityWire {
        backend_id: source.backend_id().into_uuid(),
        workspace_id: source.workspace_id().into_uuid(),
        activity_id: source.activity_id().into_uuid(),
        delegation_migration_id: source.delegation_migration_id(),
        delegation_destination_id: source.delegation_destination_id(),
        delegation_freeze_revision: source.delegation_freeze_revision().get(),
        delegation_manifest_digest: digest_hex(source.delegation_manifest_digest()),
    }
}

pub fn proposal_wire(proposal: &EvaluationManifestProposal) -> EvaluationManifestProposalWire {
    EvaluationManifestProposalWire {
        manifest_id: proposal.manifest_id().into_uuid(),
        revision: proposal.revision().get(),
        source: source_identity_wire(proposal.source()),
        plan: EvaluationPlanBindingWire {
            plan_id: proposal.plan().plan_id().into_uuid(),
            revision: proposal.plan().revision().get(),
            digest: digest_hex(proposal.plan().digest()),
        },
        deadline_ms: proposal.deadline().get(),
        digest: digest_hex(proposal.digest()),
        members: proposal.members().iter().map(member_wire).collect(),
    }
}

pub fn registered_manifest_wire(
    manifest: &EvaluationRegisteredManifest,
) -> EvaluationRegisteredManifestWire {
    EvaluationRegisteredManifestWire {
        proposal: proposal_wire(manifest.proposal()),
        members: manifest
            .members()
            .iter()
            .map(|member| EvaluationRegisteredManifestMemberWire {
                declaration: member_wire(&member.declaration()),
                binding: match member.binding() {
                    EvaluationOriginalBindingStatus::Bound(binding) => {
                        EvaluationOriginalBindingWire::Bound {
                            digest: digest_hex(binding.digest()),
                            assignment_revision: binding.assignment_revision().get(),
                            source_sequence: binding.source_sequence().get(),
                        }
                    }
                    EvaluationOriginalBindingStatus::UnknownHistorical => {
                        EvaluationOriginalBindingWire::UnknownHistorical
                    }
                },
            })
            .collect(),
        source_sequence: manifest.source_sequence().get(),
        seal_timing: timing_wire(manifest.seal_timing()),
    }
}

fn member_wire(member: &EvaluationManifestMember) -> EvaluationManifestMemberWire {
    EvaluationManifestMemberWire {
        work_unit_id: member.work_unit_id().into_uuid(),
        obligation_id: member.obligation_id().into_uuid(),
        assignment_id: member.assignment_id().into_uuid(),
        assignment_revision: member.assignment_revision().get(),
        target_agent_id: member.target_agent_id().into_uuid(),
        target_session_id: member.target_session_id().into_uuid(),
        criteria_digest: digest_hex(member.criteria_digest()),
    }
}

pub fn timing_wire(timing: EvaluationAdmissionTiming) -> EvaluationAdmissionTimingWire {
    match timing {
        EvaluationAdmissionTiming::Trusted(observed_at) => EvaluationAdmissionTimingWire::Trusted {
            observed_at_ms: observed_at.get(),
        },
        EvaluationAdmissionTiming::Unknown(reason) => EvaluationAdmissionTimingWire::Unknown {
            reason: match reason {
                EvaluationClockUncertainty::Unknown => EvaluationClockUncertaintyWire::Unknown,
                EvaluationClockUncertainty::Regressed => EvaluationClockUncertaintyWire::Regressed,
            },
        },
    }
}

pub fn t1_cut_wire(cut: &EvaluationT1CoverageCut) -> EvaluationT1CoverageCutWire {
    EvaluationT1CoverageCutWire {
        cut_id: cut.cut_id().into_uuid(),
        manifest_id: cut.manifest_id().into_uuid(),
        manifest_revision: cut.manifest_revision().get(),
        manifest_digest: digest_hex(cut.manifest_digest()),
        deadline_ms: cut.deadline().get(),
        closed_at_ms: cut.closed_at().get(),
        source_high_water: cut.source_high_water().get(),
        members: cut.members().iter().map(t1_member_wire).collect(),
    }
}

fn t1_member_wire(member: &EvaluationT1CoverageMember) -> EvaluationT1CoverageMemberWire {
    EvaluationT1CoverageMemberWire {
        member: member_wire(&member.member()),
        coverage: coverage_wire(member.coverage()),
    }
}

fn coverage_wire(coverage: EvaluationT1Coverage) -> EvaluationT1CoverageWire {
    match coverage {
        EvaluationT1Coverage::Eligible {
            submitted_revision,
            receipt_sequence,
            admitted_at,
            result_digest,
            sources_digest,
        } => EvaluationT1CoverageWire::Eligible {
            submitted_revision: submitted_revision.get(),
            receipt_sequence: receipt_sequence.get(),
            admitted_at_ms: admitted_at.get(),
            result_digest: digest_hex(result_digest),
            sources_digest: sources_digest.map(digest_hex),
        },
        EvaluationT1Coverage::NoEligibleSubmission => {
            EvaluationT1CoverageWire::NoEligibleSubmission
        }
        EvaluationT1Coverage::Unknown { reason } => EvaluationT1CoverageWire::Unknown {
            reason: coverage_unknown_wire(reason),
        },
    }
}

fn coverage_unknown_wire(
    reason: EvaluationCoverageUnknownReason,
) -> EvaluationCoverageUnknownReasonWire {
    match reason {
        EvaluationCoverageUnknownReason::OriginalBindingMissing => {
            EvaluationCoverageUnknownReasonWire::OriginalBindingMissing
        }
        EvaluationCoverageUnknownReason::LegacySubmissionWithoutReceipt => {
            EvaluationCoverageUnknownReasonWire::LegacySubmissionWithoutReceipt
        }
        EvaluationCoverageUnknownReason::SubmissionTimingUnknown => {
            EvaluationCoverageUnknownReasonWire::SubmissionTimingUnknown
        }
        EvaluationCoverageUnknownReason::ClockHistoryUncertain => {
            EvaluationCoverageUnknownReasonWire::ClockHistoryUncertain
        }
        EvaluationCoverageUnknownReason::ReceiptBindingMismatch => {
            EvaluationCoverageUnknownReasonWire::ReceiptBindingMismatch
        }
    }
}

pub fn submission_receipt_wire(
    receipt: &EvaluationSubmissionReceipt,
) -> EvaluationSubmissionReceiptWire {
    EvaluationSubmissionReceiptWire {
        assignment_id: receipt.assignment_id().into_uuid(),
        submitted_revision: receipt.submitted_revision().get(),
        author_agent_id: receipt.author_agent_id().into_uuid(),
        author_session_id: receipt.author_session_id().into_uuid(),
        original_binding_digest: receipt.original_binding_digest().map(digest_hex),
        criteria_digest: receipt.criteria_digest().map(digest_hex),
        source_sequence: receipt.source_sequence().get(),
        timing: timing_wire(receipt.timing()),
        result_digest: digest_hex(receipt.result_digest()),
        sources_digest: receipt.sources_digest().map(digest_hex),
    }
}

pub fn review_receipt_wire(receipt: &EvaluationReviewReceipt) -> EvaluationReviewReceiptWire {
    EvaluationReviewReceiptWire {
        assignment_id: receipt.assignment_id().into_uuid(),
        submitted_revision: receipt.submitted_revision().get(),
        review_revision: receipt.review_revision().get(),
        source_sequence: receipt.source_sequence().get(),
        outcome: match receipt.outcome() {
            EvaluationReviewOutcome::Accepted => EvaluationReviewOutcomeWire::Accepted,
            EvaluationReviewOutcome::Rejected => EvaluationReviewOutcomeWire::Rejected,
        },
        author_agent_id: receipt.author_agent_id().into_uuid(),
        author_session_id: receipt.author_session_id().into_uuid(),
        reviewer_agent_id: receipt.reviewer_agent_id().into_uuid(),
        reviewer_session_id: receipt.reviewer_session_id().into_uuid(),
        result_digest: digest_hex(receipt.result_digest()),
    }
}

pub fn review_cut_wire(cut: &EvaluationReviewCut) -> EvaluationReviewCutWire {
    EvaluationReviewCutWire {
        review_cut_id: cut.review_cut_id().into_uuid(),
        t1_cut_id: cut.t1_cut_id().into_uuid(),
        source_high_water: cut.source_high_water().get(),
        members: cut.members().iter().map(review_member_wire).collect(),
    }
}

fn review_member_wire(member: &EvaluationReviewCutMember) -> EvaluationReviewCutMemberWire {
    EvaluationReviewCutMemberWire {
        member: member_wire(&member.member()),
        coverage: coverage_wire(member.coverage()),
        submission: member.submission().as_ref().map(submission_receipt_wire),
        review: match member.review() {
            EvaluationReviewState::NotApplicable => EvaluationReviewStateWire::NotApplicable,
            EvaluationReviewState::Pending {
                submitted_revision,
                receipt_sequence,
            } => EvaluationReviewStateWire::Pending {
                submitted_revision: submitted_revision.get(),
                receipt_sequence: receipt_sequence.get(),
            },
            EvaluationReviewState::Reviewed(receipt) => EvaluationReviewStateWire::Reviewed {
                receipt: review_receipt_wire(&receipt),
            },
            EvaluationReviewState::Unknown(reason) => EvaluationReviewStateWire::Unknown {
                reason: coverage_unknown_wire(reason),
            },
        },
    }
}

fn digest_hex(digest: EvaluationDigest) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for byte in digest.as_bytes() {
        let _ignored = write!(output, "{byte:02x}");
    }
    output
}
