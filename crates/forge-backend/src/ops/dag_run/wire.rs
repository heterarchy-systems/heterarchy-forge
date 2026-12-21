//! Typed wire projections shared between Forge backend DAG run command responses
//! and the official `ForgeHttpClient` DAG run adapter.

use forge_control::{
    DagRunCandidateAdmissionReceipt, DagRunCandidateSettlementPathState,
    DagRunCandidateSettlementReceipt, DagRunCandidateSettlementView, DagRunConvergenceOutcome,
    DagRunMemberOutputReceipt, DagRunSettleOutcome, DagRunSettlementReceipt, DagRunSettlementView,
    DagRunWorkspaceReceipt, SettlementJournalState,
};
use uuid::Uuid;

use super::super::encode_hex;
use crate::error::ForgeError;

pub use forge_wire::ops::dag_run::wire::{
    DagRunCandidateAdmissionGetWire, DagRunCandidateAdmissionReceiptWire,
    DagRunCandidateSettlementGetWire, DagRunCandidateSettlementPathReceiptWire,
    DagRunCandidateSettlementPathStateWire, DagRunCandidateSettlementReceiptWire,
    DagRunConvergenceCandidateDto, DagRunConvergenceOutcomeWire, DagRunMemberOutputWire,
    DagRunPurgeWire, DagRunScopedSourceWire, DagRunSettleWire, DagRunSettledOutboxEntryWire,
    DagRunSettlementGetWire, DagRunSettlementReceiptWire, DagRunWorkspaceGetWire,
    DagRunWorkspaceModeWire, DagRunWorkspaceReceiptWire, SettlementJournalStateWire,
};

pub(crate) fn candidate_admission_from_domain(
    receipt: &DagRunCandidateAdmissionReceipt,
) -> Result<DagRunCandidateAdmissionReceiptWire, ForgeError> {
    let candidate_worktree_path = receipt
        .candidate_worktree_path()
        .to_str()
        .ok_or_else(|| ForgeError::invalid_input("candidate worktree path is not valid UTF-8"))?;
    Ok(DagRunCandidateAdmissionReceiptWire {
        workspace_id: receipt.workspace_id().into_uuid(),
        activity_id: receipt.activity_id().into_uuid(),
        dag_run_id: receipt.dag_run_id().into_uuid(),
        member_id: receipt.member_id().into_uuid(),
        admission_id: receipt.admission_id().into_uuid(),
        request_digest: encode_hex(&receipt.request_digest()),
        source_scope_digest: encode_hex(&receipt.source_scope_digest()),
        baseline_tree_blake3: receipt.baseline_tree_blake3().to_owned(),
        proposal_digest: encode_hex(&receipt.proposal_digest()),
        authorized_paths: receipt.authorized_paths().to_vec(),
        candidate_worktree_path: candidate_worktree_path.to_owned(),
        output: member_output_from_domain(receipt.output()),
        admitted_at_ms: receipt.admitted_at().get(),
    })
}

fn candidate_settlement_path_state_from_domain(
    state: &DagRunCandidateSettlementPathState,
) -> DagRunCandidateSettlementPathStateWire {
    match state {
        DagRunCandidateSettlementPathState::Absent => {
            DagRunCandidateSettlementPathStateWire::Absent
        }
        DagRunCandidateSettlementPathState::Present {
            content_digest,
            mode,
        } => DagRunCandidateSettlementPathStateWire::Present {
            content_digest: content_digest.clone(),
            mode: *mode,
        },
    }
}

pub(crate) fn candidate_settlement_from_domain(
    receipt: &DagRunCandidateSettlementReceipt,
) -> DagRunCandidateSettlementReceiptWire {
    DagRunCandidateSettlementReceiptWire {
        workspace_id: receipt.workspace_id().into_uuid(),
        dag_run_id: receipt.dag_run_id().into_uuid(),
        member_id: receipt.member_id().into_uuid(),
        admission_id: receipt.admission_id().into_uuid(),
        settlement_id: receipt.settlement_id().into_uuid(),
        request_digest: encode_hex(&receipt.request_digest()),
        admission_request_digest: encode_hex(&receipt.admission_request_digest()),
        source_scope_digest: encode_hex(&receipt.source_scope_digest()),
        baseline_tree_blake3: receipt.baseline_tree_blake3().to_owned(),
        baseline_commit_oid: receipt.baseline_commit_oid().to_owned(),
        candidate_tree_blake3: receipt.candidate_tree_blake3().to_owned(),
        candidate_commit_oid: receipt.candidate_commit_oid().to_owned(),
        proposal_digest: encode_hex(&receipt.proposal_digest()),
        candidate_diff_digest: encode_hex(&receipt.candidate_diff_digest()),
        state: settlement_journal_state_from_domain(receipt.state()),
        settled_at_ms: receipt.settled_at().get(),
        approved_paths: receipt.approved_paths().to_vec(),
        path_states: receipt
            .path_states()
            .iter()
            .map(|path| DagRunCandidateSettlementPathReceiptWire {
                path: path.path().to_owned(),
                preimage: candidate_settlement_path_state_from_domain(path.preimage()),
                postimage: candidate_settlement_path_state_from_domain(path.postimage()),
            })
            .collect(),
        upserted_paths: receipt.upserted_paths().to_vec(),
        deleted_paths: receipt.deleted_paths().to_vec(),
        settled_file_count: receipt.settled_file_count(),
        recovery_paths: receipt.recovery_paths().to_vec(),
    }
}

pub(crate) fn candidate_settlement_get_from_domain(
    workspace_id: Uuid,
    dag_run_id: Uuid,
    member_id: Uuid,
    settlement_id: Uuid,
    view: &DagRunCandidateSettlementView,
) -> DagRunCandidateSettlementGetWire {
    DagRunCandidateSettlementGetWire {
        workspace_id,
        dag_run_id,
        member_id,
        settlement_id,
        found: view.receipt.is_some(),
        receipt: view.receipt.as_ref().map(candidate_settlement_from_domain),
    }
}

pub(crate) const fn settlement_journal_state_from_domain(
    state: SettlementJournalState,
) -> SettlementJournalStateWire {
    match state {
        SettlementJournalState::Prepared => SettlementJournalStateWire::Prepared,
        SettlementJournalState::Applied => SettlementJournalStateWire::Applied,
        SettlementJournalState::RecoveryRequired => SettlementJournalStateWire::RecoveryRequired,
    }
}

pub(crate) fn member_output_from_domain(
    receipt: &DagRunMemberOutputReceipt,
) -> DagRunMemberOutputWire {
    DagRunMemberOutputWire {
        dag_run_id: receipt.dag_run_id().into_uuid(),
        member_id: receipt.member_id().into_uuid(),
        mode: DagRunWorkspaceModeWire::from_domain(receipt.mode()),
        input_commit_oid: receipt.input_commit_oid().to_owned(),
        output_commit_oid: receipt.output_commit_oid().to_owned(),
        initial_tree_blake3: receipt.initial_tree_blake3().to_owned(),
        final_tree_blake3: receipt.final_tree_blake3().to_owned(),
        final_file_count: receipt.final_file_count(),
        changed_paths: receipt.changed_paths().to_vec(),
        diff_digest: encode_hex(&receipt.diff_digest()),
        captured_at_ms: receipt.captured_at().get(),
    }
}

pub(crate) fn workspace_receipt_from_domain(
    receipt: &DagRunWorkspaceReceipt,
) -> DagRunWorkspaceReceiptWire {
    DagRunWorkspaceReceiptWire {
        dag_run_id: receipt.dag_run_id().into_uuid(),
        member_id: receipt.member_id().into_uuid(),
        mode: DagRunWorkspaceModeWire::from_domain(receipt.mode()),
        worktree_path: receipt.worktree_path().to_string_lossy().into_owned(),
        provisioned_at_ms: receipt.provisioned_at().get(),
        initial_tree_blake3: receipt.initial_tree_blake3().to_owned(),
        initial_file_count: receipt.initial_file_count(),
        input_commit_oid: receipt.input_commit_oid().to_owned(),
        source_scope_digest: receipt
            .source_scope_digest()
            .map(|digest| encode_hex(&digest)),
        completed: receipt.completed().map(member_output_from_domain),
    }
}

pub(crate) fn convergence_outcome_from_domain(
    dag_run_id: Uuid,
    outcome: &DagRunConvergenceOutcome,
) -> DagRunConvergenceOutcomeWire {
    match outcome {
        DagRunConvergenceOutcome::Converged {
            converged_commit_oid,
            converged_tree_blake3,
            converged_diff_digest,
            changed_files,
        } => DagRunConvergenceOutcomeWire::Converged {
            dag_run_id,
            converged_commit_oid: converged_commit_oid.clone(),
            converged_tree_blake3: converged_tree_blake3.clone(),
            converged_diff_digest: encode_hex(converged_diff_digest),
            changed_files: changed_files.clone(),
        },
        DagRunConvergenceOutcome::Conflict {
            conflicting_member_id,
            details,
        } => DagRunConvergenceOutcomeWire::Conflict {
            dag_run_id,
            conflicting_member_id: conflicting_member_id.into_uuid(),
            details: details.clone(),
        },
    }
}

pub(crate) fn settlement_receipt_from_domain(
    receipt: &DagRunSettlementReceipt,
) -> DagRunSettlementReceiptWire {
    DagRunSettlementReceiptWire {
        settlement_id: receipt.settlement_id().to_owned(),
        dag_run_id: receipt.dag_run_id().into_uuid(),
        state: settlement_journal_state_from_domain(receipt.state()),
        settled_at_ms: receipt.settled_at().get(),
        baseline_commit_oid: receipt.baseline_commit_oid().to_owned(),
        converged_commit_oid: receipt.converged_commit_oid().to_owned(),
        baseline_tree_blake3: receipt.baseline_tree_blake3().to_owned(),
        settled_tree_blake3: receipt.settled_tree_blake3().to_owned(),
        converged_diff_digest: encode_hex(&receipt.converged_diff_digest()),
        settled_file_count: receipt.settled_file_count(),
        upserted_paths: receipt.upserted_paths().to_vec(),
        deleted_paths: receipt.deleted_paths().to_vec(),
    }
}

pub(crate) fn settle_from_domain(outcome: &DagRunSettleOutcome) -> DagRunSettleWire {
    DagRunSettleWire {
        receipt: settlement_receipt_from_domain(&outcome.receipt),
        outbox_sequence: outcome.outbox_sequence,
    }
}

pub(crate) fn settlement_get_from_domain(
    workspace_id: Uuid,
    dag_run_id: Uuid,
    view: &DagRunSettlementView,
) -> DagRunSettlementGetWire {
    DagRunSettlementGetWire {
        workspace_id,
        dag_run_id,
        receipt: view.receipt.as_ref().map(settlement_receipt_from_domain),
        outbox_entry: view
            .outbox_entry
            .as_ref()
            .map(DagRunSettledOutboxEntryWire::from_domain),
    }
}
