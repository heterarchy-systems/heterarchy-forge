//! Typed wire projections shared between Forge backend DAG run command responses
//! and the official `ForgeHttpClient` DAG run adapter.

use forge_control::{
    DagRunConvergenceOutcome, DagRunMemberOutputReceipt, DagRunSettleOutcome,
    DagRunSettlementReceipt, DagRunSettlementView, DagRunWorkspaceReceipt, SettlementJournalState,
};
use uuid::Uuid;

use super::super::encode_hex;

pub use forge_wire::ops::dag_run::wire::{
    DagRunConvergenceCandidateDto, DagRunConvergenceOutcomeWire, DagRunMemberOutputWire,
    DagRunPurgeWire, DagRunSettleWire, DagRunSettledOutboxEntryWire, DagRunSettlementGetWire,
    DagRunSettlementReceiptWire, DagRunWorkspaceGetWire, DagRunWorkspaceModeWire,
    DagRunWorkspaceReceiptWire, SettlementJournalStateWire,
};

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
