//! Bounded serialized form of exact evaluation source evidence.

use forge_control::EvaluationEvidenceResponse;

use crate::error::ForgeError;

use super::EvaluationEvidenceCommand;

pub use forge_wire::ops::evaluation_evidence::wire::*;

pub(super) fn project_response(
    command: &EvaluationEvidenceCommand,
    response: EvaluationEvidenceResponse,
) -> Result<EvaluationEvidenceResponseWire, ForgeError> {
    let source = source_identity_wire(command.request.source);
    match (&command.request.operation, response) {
        (
            forge_control::EvaluationEvidenceOperation::SealManifest { .. },
            EvaluationEvidenceResponse::ManifestSealed(manifest),
        ) => Ok(EvaluationEvidenceResponseWire::ManifestSealed {
            source,
            manifest: registered_manifest_wire(&manifest),
        }),
        (
            forge_control::EvaluationEvidenceOperation::GetManifest { .. },
            EvaluationEvidenceResponse::ManifestRead(manifest),
        ) => Ok(EvaluationEvidenceResponseWire::ManifestRead {
            source,
            status: read_status(manifest.is_some()),
            manifest: manifest.as_ref().map(registered_manifest_wire),
        }),
        (
            forge_control::EvaluationEvidenceOperation::CloseT1 { .. },
            EvaluationEvidenceResponse::T1Closed(outcome),
        ) => {
            let outcome = match outcome {
                forge_persistence::EvaluationT1ClosureOutcome::Closed(cut) => {
                    EvaluationT1ClosureWire::Closed {
                        cut: t1_cut_wire(&cut),
                    }
                }
                forge_persistence::EvaluationT1ClosureOutcome::NotClosed(timing) => {
                    EvaluationT1ClosureWire::NotClosed {
                        timing: timing_wire(timing),
                    }
                }
            };
            Ok(EvaluationEvidenceResponseWire::T1Closed { source, outcome })
        }
        (
            forge_control::EvaluationEvidenceOperation::GetT1Cut { .. },
            EvaluationEvidenceResponse::T1Read(cut),
        ) => Ok(EvaluationEvidenceResponseWire::T1Read {
            source,
            status: read_status(cut.is_some()),
            cut: cut.as_ref().map(t1_cut_wire),
        }),
        (
            forge_control::EvaluationEvidenceOperation::CreateReviewCut { .. },
            EvaluationEvidenceResponse::ReviewCutCreated(review_cut),
        ) => Ok(EvaluationEvidenceResponseWire::ReviewCutCreated {
            source,
            review_cut: review_cut_wire(&review_cut),
        }),
        (
            forge_control::EvaluationEvidenceOperation::GetReviewCut { .. },
            EvaluationEvidenceResponse::ReviewCutRead(review_cut),
        ) => Ok(EvaluationEvidenceResponseWire::ReviewCutRead {
            source,
            status: read_status(review_cut.is_some()),
            review_cut: review_cut.as_ref().map(review_cut_wire),
        }),
        (
            forge_control::EvaluationEvidenceOperation::GetSubmissionReceipt { .. },
            EvaluationEvidenceResponse::SubmissionReceiptRead(receipt),
        ) => Ok(EvaluationEvidenceResponseWire::SubmissionReceiptRead {
            source,
            status: read_status(receipt.is_some()),
            receipt: receipt.as_ref().map(submission_receipt_wire),
        }),
        (
            forge_control::EvaluationEvidenceOperation::GetReviewReceipt { .. },
            EvaluationEvidenceResponse::ReviewReceiptRead(receipt),
        ) => Ok(EvaluationEvidenceResponseWire::ReviewReceiptRead {
            source,
            status: read_status(receipt.is_some()),
            receipt: receipt.as_ref().map(review_receipt_wire),
        }),
        _ => Err(ForgeError::internal()),
    }
}

fn read_status(found: bool) -> EvaluationRecordReadStatus {
    if found {
        EvaluationRecordReadStatus::Found
    } else {
        EvaluationRecordReadStatus::Missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_domain::{
        ActivityId, AgentAssignmentId, AgentAssignmentRevision, AgentInstanceId, AgentSessionId,
        EvaluationAdmissionTiming, EvaluationCutId, EvaluationDigest, EvaluationManifestId,
        EvaluationManifestMember, EvaluationManifestProposal, EvaluationObligationId,
        EvaluationOriginalAssignmentBinding, EvaluationOriginalBindingStatus,
        EvaluationPlanBinding, EvaluationPlanId, EvaluationRegisteredManifest,
        EvaluationRegisteredManifestMember, EvaluationReviewCut, EvaluationReviewCutId,
        EvaluationReviewCutMember, EvaluationReviewOutcome, EvaluationReviewReceipt,
        EvaluationReviewState, EvaluationRevision, EvaluationSourceIdentity,
        EvaluationSourceSequence, EvaluationSubmissionReceipt, EvaluationT1CloseRequest,
        EvaluationT1CoverageCut, EvaluationT1CoverageMember, EvaluationWorkUnitId, ForgeBackendId,
        TimestampMillis, WorkspaceId,
    };
    use uuid::Uuid;

    #[test]
    fn maximum_valid_readback_shapes_fit_the_bounded_http_response()
    -> Result<(), Box<dyn std::error::Error>> {
        let (source, proposal) = maximum_proposal()?;
        assert_eq!(proposal.members().len(), 256);
        let source_wire = source_identity_wire(source);
        let registered = maximum_registered_manifest(&proposal)?;
        let registered_wire = registered_manifest_wire(&registered);
        let manifest_sealed = EvaluationEvidenceResponseWire::ManifestSealed {
            source: source_wire.clone(),
            manifest: registered_wire.clone(),
        };
        let manifest_sealed_size = serialized_success_response_size(manifest_sealed)?;
        let manifest_response = EvaluationEvidenceResponseWire::ManifestRead {
            source: source_wire.clone(),
            status: EvaluationRecordReadStatus::Found,
            manifest: Some(registered_wire),
        };
        let manifest_size = serialized_success_response_size(manifest_response)?;

        let t1 = maximum_t1_cut(&proposal)?;
        let t1_closed = EvaluationEvidenceResponseWire::T1Closed {
            source: source_wire.clone(),
            outcome: EvaluationT1ClosureWire::Closed {
                cut: t1_cut_wire(&t1),
            },
        };
        let t1_closed_size = serialized_success_response_size(t1_closed)?;
        let t1_response = EvaluationEvidenceResponseWire::T1Read {
            source: source_wire.clone(),
            status: EvaluationRecordReadStatus::Found,
            cut: Some(t1_cut_wire(&t1)),
        };
        let t1_size = serialized_success_response_size(t1_response)?;

        let review_cut = maximum_review_cut(&proposal, &t1)?;
        let review_cut_wire_value = review_cut_wire(&review_cut);
        let review_created = EvaluationEvidenceResponseWire::ReviewCutCreated {
            source: source_wire.clone(),
            review_cut: review_cut_wire_value.clone(),
        };
        let review_created_size = serialized_success_response_size(review_created)?;
        let review_response = EvaluationEvidenceResponseWire::ReviewCutRead {
            source: source_wire,
            status: EvaluationRecordReadStatus::Found,
            review_cut: Some(review_cut_wire_value),
        };
        let review_size = serialized_success_response_size(review_response)?;
        let unknown_outcome_size = serialized_t1_unknown_outcome_size()?;

        assert_eq!(manifest_sealed_size, 261_876);
        assert_eq!(manifest_size, 261_891);
        assert_eq!(t1_closed_size, 189_099);
        assert_eq!(t1_size, 189_084);
        assert_eq!(review_created_size, 503_264);
        assert_eq!(review_size, 503_278);
        assert!(unknown_outcome_size < review_size);
        assert!(review_size <= crate::client::MAX_CLIENT_RESPONSE_BYTES);
        Ok(())
    }

    fn maximum_proposal()
    -> Result<(EvaluationSourceIdentity, EvaluationManifestProposal), Box<dyn std::error::Error>>
    {
        let source = EvaluationSourceIdentity::new(
            ForgeBackendId::from_uuid(Uuid::from_u128(3)),
            WorkspaceId::from_uuid(Uuid::from_u128(2)),
            ActivityId::from_uuid(Uuid::from_u128(4)),
            Uuid::from_u128(5),
            Uuid::from_u128(6),
            EvaluationRevision::new(i64::MAX)?,
            EvaluationDigest::new([0x11; 32])?,
        )?;
        let criteria_digest = EvaluationDigest::new([0x33; 32])?;
        let assignment_revision = AgentAssignmentRevision::new(i64::MAX - 2)?;
        let members = (0..forge_domain::MAX_EVALUATION_MANIFEST_MEMBERS)
            .map(|index| -> Result<_, Box<dyn std::error::Error>> {
                let index = u128::try_from(index)?;
                Ok(EvaluationManifestMember::new(
                    EvaluationWorkUnitId::new(Uuid::from_u128(0x1000 + index))?,
                    EvaluationObligationId::new(Uuid::from_u128(0x2000 + index))?,
                    AgentAssignmentId::from_uuid(Uuid::from_u128(0x3000 + index)),
                    assignment_revision,
                    AgentInstanceId::from_uuid(Uuid::from_u128(14)),
                    AgentSessionId::from_uuid(Uuid::from_u128(15)),
                    criteria_digest,
                )?)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let proposal = EvaluationManifestProposal::new(
            EvaluationManifestId::new(Uuid::from_u128(9))?,
            EvaluationRevision::new(i64::MAX)?,
            source,
            EvaluationPlanBinding::new(
                EvaluationPlanId::new(Uuid::from_u128(10))?,
                EvaluationRevision::new(i64::MAX)?,
                EvaluationDigest::new([0x22; 32])?,
            ),
            TimestampMillis::new(i64::MAX - 1)?,
            members,
        )?;
        Ok((source, proposal))
    }

    fn maximum_registered_manifest(
        proposal: &EvaluationManifestProposal,
    ) -> Result<EvaluationRegisteredManifest, Box<dyn std::error::Error>> {
        let members = proposal
            .members()
            .iter()
            .enumerate()
            .map(
                |(index, declaration)| -> Result<_, Box<dyn std::error::Error>> {
                    let index = i64::try_from(index)?;
                    let binding = EvaluationOriginalAssignmentBinding::new(
                        EvaluationDigest::new([0x55; 32])?,
                        declaration.assignment_revision(),
                        EvaluationSourceSequence::new(i64::MAX - 513 + index)?,
                    );
                    Ok(EvaluationRegisteredManifestMember::new(
                        *declaration,
                        EvaluationOriginalBindingStatus::Bound(binding),
                    ))
                },
            )
            .collect::<Result<Vec<_>, _>>()?;
        Ok(EvaluationRegisteredManifest::from_source_records(
            proposal.clone(),
            members,
            EvaluationSourceSequence::new(i64::MAX - 1)?,
            EvaluationAdmissionTiming::Trusted(TimestampMillis::new(i64::MAX - 1)?),
        )?)
    }

    fn maximum_t1_cut(
        proposal: &EvaluationManifestProposal,
    ) -> Result<EvaluationT1CoverageCut, Box<dyn std::error::Error>> {
        let binding_digest = EvaluationDigest::new([0x55; 32])?;
        let result_digest = EvaluationDigest::new([0x66; 32])?;
        let sources_digest = EvaluationDigest::new([0x77; 32])?;
        let deadline = proposal.deadline();
        let members = proposal
            .members()
            .iter()
            .enumerate()
            .map(|(index, member)| -> Result<_, Box<dyn std::error::Error>> {
                let receipt = maximum_submission_receipt(
                    *member,
                    index,
                    binding_digest,
                    result_digest,
                    sources_digest,
                    deadline,
                )?;
                let coverage = forge_domain::classify_t1_coverage(
                    *member,
                    Some(binding_digest),
                    false,
                    false,
                    Some(receipt),
                    deadline,
                );
                Ok(EvaluationT1CoverageMember::new(*member, coverage))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(EvaluationT1CoverageCut::from_source_records(
            EvaluationCutId::new(Uuid::from_u128(11))?,
            proposal,
            deadline,
            TimestampMillis::new(i64::MAX)?,
            EvaluationSourceSequence::new(i64::MAX - 1)?,
            members,
        )?)
    }

    fn maximum_review_cut(
        proposal: &EvaluationManifestProposal,
        t1: &EvaluationT1CoverageCut,
    ) -> Result<EvaluationReviewCut, Box<dyn std::error::Error>> {
        let binding_digest = EvaluationDigest::new([0x55; 32])?;
        let result_digest = EvaluationDigest::new([0x66; 32])?;
        let sources_digest = EvaluationDigest::new([0x77; 32])?;
        let deadline = proposal.deadline();
        let members = t1
            .members()
            .iter()
            .enumerate()
            .map(
                |(index, t1_member)| -> Result<_, Box<dyn std::error::Error>> {
                    let member = t1_member.member();
                    let submission = maximum_submission_receipt(
                        member,
                        index,
                        binding_digest,
                        result_digest,
                        sources_digest,
                        deadline,
                    )?;
                    let index = i64::try_from(index)?;
                    let review = EvaluationReviewReceipt::from_source_record(
                        member.assignment_id(),
                        submission.submitted_revision(),
                        AgentAssignmentRevision::new(i64::MAX)?,
                        EvaluationSourceSequence::new(i64::MAX - 511 + 2 * index)?,
                        EvaluationReviewOutcome::Accepted,
                        member.target_agent_id(),
                        member.target_session_id(),
                        AgentInstanceId::from_uuid(Uuid::from_u128(16)),
                        AgentSessionId::from_uuid(Uuid::from_u128(17)),
                        result_digest,
                    )?;
                    Ok(EvaluationReviewCutMember::new(
                        member,
                        t1_member.coverage(),
                        Some(submission),
                        EvaluationReviewState::Reviewed(review),
                    ))
                },
            )
            .collect::<Result<Vec<_>, _>>()?;
        Ok(EvaluationReviewCut::from_source_records(
            EvaluationReviewCutId::new(Uuid::from_u128(18))?,
            t1,
            EvaluationSourceSequence::new(i64::MAX)?,
            members,
        )?)
    }

    fn maximum_submission_receipt(
        member: EvaluationManifestMember,
        index: usize,
        binding_digest: EvaluationDigest,
        result_digest: EvaluationDigest,
        sources_digest: EvaluationDigest,
        deadline: TimestampMillis,
    ) -> Result<EvaluationSubmissionReceipt, Box<dyn std::error::Error>> {
        let index = i64::try_from(index)?;
        Ok(EvaluationSubmissionReceipt::from_source_record(
            member.assignment_id(),
            AgentAssignmentRevision::new(i64::MAX - 1)?,
            member.target_agent_id(),
            member.target_session_id(),
            Some(binding_digest),
            Some(member.criteria_digest()),
            EvaluationSourceSequence::new(i64::MAX - 512 + 2 * index)?,
            EvaluationAdmissionTiming::Trusted(deadline),
            result_digest,
            Some(sources_digest),
        )?)
    }

    fn serialized_success_response_size(
        response: EvaluationEvidenceResponseWire,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        let result = serde_json::to_value(response)?;
        let reply = crate::envelope::Reply::success(Uuid::from_u128(20), result);
        Ok(serde_json::to_vec(&reply)?.len())
    }

    fn serialized_t1_unknown_outcome_size() -> Result<usize, Box<dyn std::error::Error>> {
        let identity = forge_persistence::EvaluationEvidenceMutationIdentity::T1Closure {
            request: EvaluationT1CloseRequest::new(
                EvaluationCutId::new(Uuid::from_u128(21))?,
                EvaluationManifestId::new(Uuid::from_u128(22))?,
                EvaluationRevision::new(i64::MAX)?,
                EvaluationDigest::new([0x55; 32])?,
                TimestampMillis::new(i64::MAX)?,
            ),
        };
        let error = crate::error::ForgeError::unknown_outcome(Some(
            crate::error::ReadbackHint::evaluation_evidence(Uuid::from_u128(2), &identity),
        ));
        let reply = crate::envelope::Reply::failure(Uuid::from_u128(20), &error);
        Ok(serde_json::to_vec(&reply)?.len())
    }
}
