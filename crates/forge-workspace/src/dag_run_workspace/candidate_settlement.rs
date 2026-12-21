//! Per-path prepare/apply/readback for explicitly approved scoped candidates.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use forge_domain::{
    DagRunCandidateAdmissionId, DagRunCandidateSettlementId, DagRunId, DagRunMemberId,
    TimestampMillis,
};

use crate::dag_git_store::MANIFEST_VERSION;
use crate::dag_git_store::TreeManifest;
use crate::dag_git_store::{
    SettlementJournalState, apply_candidate_to_dir, commit_manifest_store_path,
    compute_manifest_delta, decode_hex_32, diff_manifest_paths, encode_hex, parse_i64_header,
    parse_tree_manifest_file, parse_u64_header, required_header, split_headers_and_entries,
    validate_relative_path, write_atomic_file,
};
use crate::{ConfinedWorkspace, ExistingWorkspaceStateLayout};

use super::{
    DagRunCandidateAdmissionReceipt, DagRunCandidateSettlementPathReceipt,
    DagRunCandidateSettlementPathState, DagRunCandidateSettlementReceipt, DagRunWorkspaceError,
    compute_transition_diff_digest_for_paths,
};

const CANDIDATE_SETTLEMENT_JOURNAL_NAME: &str = "candidate-settlement.journal";
const MAX_CANDIDATE_SETTLEMENT_JOURNAL_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateSettlementJournal {
    receipt: DagRunCandidateSettlementReceipt,
    unaffected_source_digest: [u8; 32],
}

fn journal_path(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
) -> PathBuf {
    layout
        .recovery()
        .join("dag-run-candidate-settlements")
        .join(dag_run_id.to_string())
        .join(format!("{member_id}.{CANDIDATE_SETTLEMENT_JOURNAL_NAME}"))
}

fn same_journal_binding(
    left: &CandidateSettlementJournal,
    right: &CandidateSettlementJournal,
) -> bool {
    let left = &left.receipt;
    let right = &right.receipt;
    left.workspace_id() == right.workspace_id()
        && left.dag_run_id() == right.dag_run_id()
        && left.member_id() == right.member_id()
        && left.admission_id() == right.admission_id()
        && left.settlement_id() == right.settlement_id()
        && left.request_digest() == right.request_digest()
        && left.admission_request_digest() == right.admission_request_digest()
        && left.source_scope_digest() == right.source_scope_digest()
        && left.baseline_tree_blake3() == right.baseline_tree_blake3()
        && left.baseline_commit_oid() == right.baseline_commit_oid()
        && left.candidate_tree_blake3() == right.candidate_tree_blake3()
        && left.candidate_commit_oid() == right.candidate_commit_oid()
        && left.proposal_digest() == right.proposal_digest()
        && left.candidate_diff_digest() == right.candidate_diff_digest()
        && left.approved_paths() == right.approved_paths()
        && left.path_states() == right.path_states()
        && left.upserted_paths() == right.upserted_paths()
        && left.deleted_paths() == right.deleted_paths()
        && left.recovery_paths().iter().all(|path| {
            right
                .approved_paths()
                .iter()
                .any(|approved| approved == path)
        })
        && right.recovery_paths().iter().all(|path| {
            left.approved_paths()
                .iter()
                .any(|approved| approved == path)
        })
}

#[derive(Debug)]
pub(super) struct PreparedCandidateSettlement {
    journal: CandidateSettlementJournal,
    candidate: TreeManifest,
    upserted_paths: Vec<String>,
    deleted_paths: Vec<String>,
    had_journal: bool,
    source_matches: bool,
}

// Keep the complete preflight together so source and path evidence cannot be
// separated from the Prepared/RecoveryRequired replay decision.
#[allow(clippy::too_many_lines)]
pub(super) fn prepare_candidate_settlement(
    layout: &ExistingWorkspaceStateLayout,
    admission: &DagRunCandidateAdmissionReceipt,
    settlement_id: DagRunCandidateSettlementId,
    request_digest: [u8; 32],
    approved_paths: &[String],
) -> Result<PreparedCandidateSettlement, DagRunWorkspaceError> {
    if approved_paths.is_empty() || approved_paths != admission.output().changed_paths() {
        return Err(DagRunWorkspaceError::CandidateSettlementApprovalMismatch);
    }
    for path in approved_paths {
        validate_relative_path(path)?;
    }

    let current_admission = super::inspect_dag_run_candidate_admission(
        layout,
        admission.dag_run_id(),
        admission.member_id(),
    )?
    .ok_or(DagRunWorkspaceError::CandidateAdmissionBaselineMismatch)?;
    if current_admission != *admission {
        return Err(DagRunWorkspaceError::CandidateAdmissionBaselineMismatch);
    }
    let baseline = parse_tree_manifest_file(&commit_manifest_store_path(
        layout,
        admission.output().input_commit_oid(),
    ))?;
    let candidate = parse_tree_manifest_file(&commit_manifest_store_path(
        layout,
        admission.output().output_commit_oid(),
    ))?;
    if baseline.tree_blake3 != admission.baseline_tree_blake3()
        || candidate.tree_blake3 != admission.output().final_tree_blake3()
    {
        return Err(DagRunWorkspaceError::CandidateSettlementBaselineMismatch);
    }
    let changed_paths = diff_manifest_paths(&baseline, &candidate);
    let candidate_diff_digest =
        compute_transition_diff_digest_for_paths(&baseline, &candidate, &changed_paths);
    if changed_paths != admission.output().changed_paths()
        || candidate_diff_digest != admission.output().diff_digest()
        || changed_paths != approved_paths
    {
        return Err(DagRunWorkspaceError::CandidateSettlementApprovalMismatch);
    }
    let (upserted_paths, deleted_paths) = compute_manifest_delta(&baseline, &candidate);
    let path_states = approved_paths
        .iter()
        .map(|path| {
            Ok(DagRunCandidateSettlementPathReceipt {
                path: path.clone(),
                preimage: manifest_state(&baseline, path)?,
                postimage: manifest_state(&candidate, path)?,
            })
        })
        .collect::<Result<Vec<_>, DagRunWorkspaceError>>()?;

    if let Some(existing) = read_journal(layout, admission.dag_run_id(), admission.member_id())? {
        let receipt = &existing.receipt;
        if receipt.settlement_id() != settlement_id
            || receipt.request_digest() != request_digest
            || receipt.admission_id() != admission.admission_id()
            || receipt.admission_request_digest() != admission.request_digest()
            || receipt.source_scope_digest() != admission.source_scope_digest()
            || receipt.baseline_tree_blake3() != admission.baseline_tree_blake3()
            || receipt.baseline_commit_oid() != admission.output().input_commit_oid()
            || receipt.candidate_tree_blake3() != admission.output().final_tree_blake3()
            || receipt.candidate_commit_oid() != admission.output().output_commit_oid()
            || receipt.proposal_digest() != admission.proposal_digest()
            || receipt.candidate_diff_digest() != candidate_diff_digest
            || receipt.approved_paths() != approved_paths
            || receipt.path_states() != path_states
            || receipt.upserted_paths() != upserted_paths
            || receipt.deleted_paths() != deleted_paths
        {
            return Err(DagRunWorkspaceError::CandidateSettlementConflict);
        }
        let source_matches = if receipt.state() == SettlementJournalState::Applied {
            true
        } else {
            super::read_source_manifest(
                layout,
                admission.dag_run_id(),
                admission.baseline_tree_blake3(),
            )?
            .is_some_and(|source| {
                source.scope.digest() == admission.source_scope_digest()
                    && super::scoped_source::unaffected_source_digest(
                        layout,
                        &source,
                        approved_paths,
                    )
                    .is_ok_and(|digest| digest == existing.unaffected_source_digest)
            })
        };
        return Ok(PreparedCandidateSettlement {
            journal: existing,
            candidate,
            upserted_paths,
            deleted_paths,
            had_journal: true,
            source_matches,
        });
    }

    super::verify_dag_run_scoped_source_unchanged(layout, admission.dag_run_id())?;
    let source = super::read_source_manifest(
        layout,
        admission.dag_run_id(),
        admission.baseline_tree_blake3(),
    )?
    .ok_or(DagRunWorkspaceError::ScopedSourceMismatch)?;
    if source.scope.digest() != admission.source_scope_digest() {
        return Err(DagRunWorkspaceError::CandidateSettlementBaselineMismatch);
    }
    let unaffected_source_digest =
        super::scoped_source::unaffected_source_digest(layout, &source, approved_paths)?;
    let filesystem = ConfinedWorkspace::open(layout)?;
    let _write_guard = filesystem.acquire_write_guard()?;
    for path in &path_states {
        if read_path_state(&filesystem, &path.path)? != path.preimage {
            return Err(DagRunWorkspaceError::CandidateSettlementBaselineMismatch);
        }
    }

    Ok(PreparedCandidateSettlement {
        journal: CandidateSettlementJournal {
            receipt: DagRunCandidateSettlementReceipt {
                workspace_id: admission.workspace_id(),
                dag_run_id: admission.dag_run_id(),
                member_id: admission.member_id(),
                admission_id: admission.admission_id(),
                settlement_id,
                request_digest,
                admission_request_digest: admission.request_digest(),
                source_scope_digest: admission.source_scope_digest(),
                baseline_tree_blake3: admission.baseline_tree_blake3().to_owned(),
                baseline_commit_oid: admission.output().input_commit_oid().to_owned(),
                candidate_tree_blake3: admission.output().final_tree_blake3().to_owned(),
                candidate_commit_oid: admission.output().output_commit_oid().to_owned(),
                proposal_digest: admission.proposal_digest(),
                candidate_diff_digest,
                state: SettlementJournalState::Prepared,
                settled_at: TimestampMillis::new(0)
                    .map_err(|_| DagRunWorkspaceError::CandidateSettlementBaselineMismatch)?,
                approved_paths: approved_paths.to_vec(),
                path_states,
                upserted_paths: upserted_paths.clone(),
                deleted_paths: deleted_paths.clone(),
                settled_file_count: 0,
                recovery_paths: Vec::new(),
            },
            unaffected_source_digest,
        },
        candidate,
        upserted_paths,
        deleted_paths,
        had_journal: false,
        source_matches: true,
    })
}

// The ordered journal, path CAS, replay, and readback checks form one
// synchronous effect boundary and must remain visibly ordered.
#[allow(clippy::too_many_lines)]
pub(super) fn publish_candidate_settlement(
    layout: &ExistingWorkspaceStateLayout,
    preparation: PreparedCandidateSettlement,
    settled_at: TimestampMillis,
) -> Result<DagRunCandidateSettlementReceipt, DagRunWorkspaceError> {
    let mut journal = preparation.journal;
    let path = journal_path(
        layout,
        journal.receipt.dag_run_id(),
        journal.receipt.member_id(),
    );
    let filesystem = ConfinedWorkspace::open(layout)?;
    let _write_guard = filesystem.acquire_write_guard()?;

    let mut had_journal = preparation.had_journal;
    if let Some(current) = read_journal(
        layout,
        journal.receipt.dag_run_id(),
        journal.receipt.member_id(),
    )? {
        if !same_journal_binding(&current, &journal)
            || current.unaffected_source_digest != journal.unaffected_source_digest
        {
            return Err(DagRunWorkspaceError::CandidateSettlementConflict);
        }
        had_journal = true;
        journal = current;
    } else if had_journal {
        return Err(DagRunWorkspaceError::CandidateSettlementBaselineMismatch);
    }

    if journal.receipt.state() == SettlementJournalState::Applied {
        verify_path_states(layout, &journal.receipt, false)?;
        return Ok(journal.receipt);
    }

    let source_matches = preparation.source_matches
        && super::read_source_manifest(
            layout,
            journal.receipt.dag_run_id(),
            journal.receipt.baseline_tree_blake3(),
        )?
        .is_some_and(|source| {
            source.scope.digest() == journal.receipt.source_scope_digest()
                && super::scoped_source::unaffected_source_digest(
                    layout,
                    &source,
                    journal.receipt.approved_paths(),
                )
                .is_ok_and(|digest| digest == journal.unaffected_source_digest)
        });

    let mut pending = BTreeSet::new();
    let mut has_postimage = false;
    let mut unexpected = Vec::new();
    for path_state in &journal.receipt.path_states {
        match read_path_state(&filesystem, &path_state.path) {
            Ok(current) if current == path_state.preimage => {
                pending.insert(path_state.path.clone());
            }
            Ok(current) if current == path_state.postimage => has_postimage = true,
            Ok(_) | Err(_) => unexpected.push(path_state.path.clone()),
        }
    }

    if !source_matches || !unexpected.is_empty() {
        if !had_journal {
            return Err(DagRunWorkspaceError::CandidateSettlementBaselineMismatch);
        }
        journal.receipt.state = SettlementJournalState::RecoveryRequired;
        journal.receipt.recovery_paths = if unexpected.is_empty() {
            journal.receipt.approved_paths.clone()
        } else {
            unexpected
        };
        write_journal(&path, &journal)?;
        return Err(DagRunWorkspaceError::CandidateSettlementRecoveryRequired {
            settlement_id: journal.receipt.settlement_id.to_string(),
            drifted_paths: journal.receipt.recovery_paths.clone(),
        });
    }
    if !had_journal && has_postimage {
        return Err(DagRunWorkspaceError::CandidateSettlementBaselineMismatch);
    }

    if !had_journal {
        journal.receipt.settled_at = settled_at;
    }
    journal.receipt.state = SettlementJournalState::Prepared;
    journal.receipt.recovery_paths.clear();
    write_journal(&path, &journal)?;

    let pending_upserts = preparation
        .upserted_paths
        .iter()
        .filter(|path| pending.contains(*path))
        .cloned()
        .collect::<Vec<_>>();
    let pending_deletes = preparation
        .deleted_paths
        .iter()
        .filter(|path| pending.contains(*path))
        .cloned()
        .collect::<Vec<_>>();
    let settlement_dir = path
        .parent()
        .ok_or_else(|| corrupt(&path, "candidate settlement journal parent is missing"))?;
    if (!pending_upserts.is_empty() || !pending_deletes.is_empty())
        && apply_candidate_to_dir(
            layout,
            settlement_dir,
            layout.workspace_root(),
            &journal.receipt.candidate_commit_oid,
            &preparation.candidate,
            &pending_upserts,
            &pending_deletes,
        )
        .is_err()
    {
        journal.receipt.state = SettlementJournalState::RecoveryRequired;
        journal.receipt.recovery_paths = journal
            .receipt
            .path_states
            .iter()
            .filter_map(
                |path_state| match read_path_state(&filesystem, &path_state.path) {
                    Ok(current) if current == path_state.postimage => None,
                    _ => Some(path_state.path.clone()),
                },
            )
            .collect();
        write_journal(&path, &journal)?;
        return Err(DagRunWorkspaceError::CandidateSettlementRecoveryRequired {
            settlement_id: journal.receipt.settlement_id.to_string(),
            drifted_paths: journal.receipt.recovery_paths.clone(),
        });
    }

    let mut recovery_paths = Vec::new();
    for path_state in &journal.receipt.path_states {
        if read_path_state(&filesystem, &path_state.path)? != path_state.postimage {
            recovery_paths.push(path_state.path.clone());
        }
    }
    let source_after_apply_matches = super::read_source_manifest(
        layout,
        journal.receipt.dag_run_id(),
        journal.receipt.baseline_tree_blake3(),
    )?
    .is_some_and(|source| {
        source.scope.digest() == journal.receipt.source_scope_digest()
            && super::scoped_source::unaffected_source_digest(
                layout,
                &source,
                journal.receipt.approved_paths(),
            )
            .is_ok_and(|digest| digest == journal.unaffected_source_digest)
    });
    if !source_after_apply_matches {
        recovery_paths.clone_from(&journal.receipt.approved_paths);
    }
    if !recovery_paths.is_empty() {
        journal.receipt.state = SettlementJournalState::RecoveryRequired;
        journal.receipt.recovery_paths.clone_from(&recovery_paths);
        write_journal(&path, &journal)?;
        return Err(DagRunWorkspaceError::CandidateSettlementRecoveryRequired {
            settlement_id: journal.receipt.settlement_id.to_string(),
            drifted_paths: recovery_paths,
        });
    }

    let settled_file_count = preparation.candidate.entries.len();
    journal.receipt.settled_file_count = u64::try_from(settled_file_count).unwrap_or(u64::MAX);
    journal.receipt.state = SettlementJournalState::Applied;
    journal.receipt.recovery_paths.clear();
    write_journal(&path, &journal)?;
    Ok(journal.receipt)
}

pub(super) fn inspect_candidate_settlement(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    settlement_id: DagRunCandidateSettlementId,
) -> Result<Option<DagRunCandidateSettlementReceipt>, DagRunWorkspaceError> {
    let Some(record) = read_journal(layout, dag_run_id, member_id)? else {
        return Ok(None);
    };
    if record.receipt.settlement_id() != settlement_id {
        return Err(DagRunWorkspaceError::CandidateSettlementConflict);
    }
    if record.receipt.state() == SettlementJournalState::Applied {
        verify_path_states(layout, &record.receipt, false)?;
    } else {
        let source =
            super::read_source_manifest(layout, dag_run_id, record.receipt.baseline_tree_blake3())?
                .ok_or(DagRunWorkspaceError::ScopedSourceMismatch)?;
        let current_digest = super::scoped_source::unaffected_source_digest(
            layout,
            &source,
            record.receipt.approved_paths(),
        )?;
        if current_digest != record.unaffected_source_digest {
            return Err(DagRunWorkspaceError::CandidateSettlementRecoveryRequired {
                settlement_id: settlement_id.to_string(),
                drifted_paths: record.receipt.approved_paths().to_vec(),
            });
        }
        verify_path_states(layout, &record.receipt, true)?;
    }
    Ok(Some(record.receipt))
}

fn verify_path_states(
    layout: &ExistingWorkspaceStateLayout,
    receipt: &DagRunCandidateSettlementReceipt,
    accept_preimage: bool,
) -> Result<(), DagRunWorkspaceError> {
    let filesystem = ConfinedWorkspace::open(layout)?;
    let mut drifted_paths = Vec::new();
    for path in &receipt.path_states {
        let current = read_path_state(&filesystem, &path.path)?;
        let matches_postimage = current == path.postimage;
        if !(matches_postimage || accept_preimage && current == path.preimage) {
            drifted_paths.push(path.path.clone());
        }
    }
    if drifted_paths.is_empty() {
        Ok(())
    } else {
        Err(DagRunWorkspaceError::CandidateSettlementRecoveryRequired {
            settlement_id: receipt.settlement_id().to_string(),
            drifted_paths,
        })
    }
}

fn read_journal(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
) -> Result<Option<CandidateSettlementJournal>, DagRunWorkspaceError> {
    let path = journal_path(layout, dag_run_id, member_id);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(DagRunWorkspaceError::Io {
                context: "statting candidate settlement journal",
                source,
            });
        }
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_CANDIDATE_SETTLEMENT_JOURNAL_BYTES
    {
        return Err(corrupt(
            &path,
            "candidate settlement journal is not a bounded regular file",
        ));
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        return Err(corrupt(&path, "candidate settlement journal is hardlinked"));
    }
    let bytes = fs::read(&path).map_err(|source| DagRunWorkspaceError::Io {
        context: "reading candidate settlement journal",
        source,
    })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != metadata.len() {
        return Err(corrupt(
            &path,
            "candidate settlement journal changed while reading",
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| corrupt(&path, "candidate settlement journal is not UTF-8"))?;
    parse_journal(&path, &text, dag_run_id, member_id).map(Some)
}

fn write_journal(
    path: &Path,
    journal: &CandidateSettlementJournal,
) -> Result<(), DagRunWorkspaceError> {
    let bytes = encode_journal(journal);
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CANDIDATE_SETTLEMENT_JOURNAL_BYTES {
        return Err(DagRunWorkspaceError::CandidateSettlementJournalCapacity);
    }
    write_atomic_file(path, &bytes)?;
    let parent = path
        .parent()
        .ok_or_else(|| corrupt(path, "candidate settlement journal parent missing"))?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| DagRunWorkspaceError::Io {
            context: "syncing candidate settlement journal directory",
            source,
        })
}

fn read_path_state(
    filesystem: &ConfinedWorkspace,
    path: &str,
) -> Result<DagRunCandidateSettlementPathState, DagRunWorkspaceError> {
    let path = forge_domain::WorkspaceRelativePath::new(PathBuf::from(path))
        .map_err(|_| DagRunWorkspaceError::CandidateAdmissionPathDenied)?;
    Ok(match filesystem.read_checkpoint(&path)? {
        None => DagRunCandidateSettlementPathState::Absent,
        Some(file) => DagRunCandidateSettlementPathState::Present {
            content_digest: encode_hex(file.hash().as_bytes()),
            mode: u32::from(file.mode().get()),
        },
    })
}

fn manifest_state(
    manifest: &crate::dag_git_store::TreeManifest,
    path: &str,
) -> Result<DagRunCandidateSettlementPathState, DagRunWorkspaceError> {
    let Some(entry) = manifest.entries.get(path) else {
        return Ok(DagRunCandidateSettlementPathState::Absent);
    };
    let digest = decode_hex_32(
        &entry.blake3_hex,
        Path::new(path),
        "candidate tree file digest is invalid",
    )?;
    let mode = if entry.mode & 0o111 == 0 {
        0o644
    } else {
        0o755
    };
    Ok(DagRunCandidateSettlementPathState::Present {
        content_digest: encode_hex(&digest),
        mode,
    })
}

fn encode_journal(journal: &CandidateSettlementJournal) -> Vec<u8> {
    let receipt = &journal.receipt;
    let mut output = String::new();
    let _ = writeln!(output, "version={MANIFEST_VERSION}");
    let _ = writeln!(output, "workspace_id={}", receipt.workspace_id());
    let _ = writeln!(output, "dag_run_id={}", receipt.dag_run_id());
    let _ = writeln!(output, "member_id={}", receipt.member_id());
    let _ = writeln!(output, "admission_id={}", receipt.admission_id());
    let _ = writeln!(output, "settlement_id={}", receipt.settlement_id());
    let _ = writeln!(
        output,
        "request_digest={}",
        encode_hex(&receipt.request_digest())
    );
    let _ = writeln!(
        output,
        "admission_request_digest={}",
        encode_hex(&receipt.admission_request_digest())
    );
    let _ = writeln!(
        output,
        "source_scope_digest={}",
        encode_hex(&receipt.source_scope_digest())
    );
    let _ = writeln!(
        output,
        "unaffected_source_digest={}",
        encode_hex(&journal.unaffected_source_digest)
    );
    let _ = writeln!(
        output,
        "baseline_tree_blake3={}",
        receipt.baseline_tree_blake3()
    );
    let _ = writeln!(
        output,
        "baseline_commit_oid={}",
        receipt.baseline_commit_oid()
    );
    let _ = writeln!(
        output,
        "candidate_tree_blake3={}",
        receipt.candidate_tree_blake3()
    );
    let _ = writeln!(
        output,
        "candidate_commit_oid={}",
        receipt.candidate_commit_oid()
    );
    let _ = writeln!(
        output,
        "proposal_digest={}",
        encode_hex(&receipt.proposal_digest())
    );
    let _ = writeln!(
        output,
        "candidate_diff_digest={}",
        encode_hex(&receipt.candidate_diff_digest())
    );
    let _ = writeln!(output, "state={}", receipt.state().as_str());
    let _ = writeln!(output, "settled_at_ms={}", receipt.settled_at().get());
    let _ = writeln!(
        output,
        "settled_file_count={}",
        receipt.settled_file_count()
    );
    let _ = writeln!(output, "---");
    for path in receipt.approved_paths() {
        let _ = writeln!(output, "A\t{}", encode_hex(path.as_bytes()));
    }
    for path in receipt.upserted_paths() {
        let _ = writeln!(output, "U\t{}", encode_hex(path.as_bytes()));
    }
    for path in receipt.deleted_paths() {
        let _ = writeln!(output, "D\t{}", encode_hex(path.as_bytes()));
    }
    for path in receipt.path_states() {
        let _ = writeln!(
            output,
            "P\t{}\t{}\t{}",
            encode_hex(path.path().as_bytes()),
            encode_path_state(path.preimage()),
            encode_path_state(path.postimage()),
        );
    }
    for path in &receipt.recovery_paths {
        let _ = writeln!(output, "R\t{}", encode_hex(path.as_bytes()));
    }
    output.into_bytes()
}

fn encode_path_state(state: &DagRunCandidateSettlementPathState) -> String {
    match state {
        DagRunCandidateSettlementPathState::Absent => "A".to_owned(),
        DagRunCandidateSettlementPathState::Present {
            content_digest,
            mode,
        } => {
            format!("P:{mode}:{content_digest}")
        }
    }
}

// Header identity and path-row validation are one fail-closed journal parse.
#[allow(clippy::too_many_lines)]
fn parse_journal(
    path: &Path,
    text: &str,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
) -> Result<CandidateSettlementJournal, DagRunWorkspaceError> {
    let (headers, entries) = split_headers_and_entries(path, text)?;
    let workspace_id =
        forge_domain::WorkspaceId::from_str(required_header(&headers, path, "workspace_id")?)
            .map_err(|_| corrupt(path, "candidate settlement Workspace ID is invalid"))?;
    let parsed_run = DagRunId::from_str(required_header(&headers, path, "dag_run_id")?)
        .map_err(|_| corrupt(path, "candidate settlement DAG run ID is invalid"))?;
    let parsed_member = DagRunMemberId::from_str(required_header(&headers, path, "member_id")?)
        .map_err(|_| corrupt(path, "candidate settlement member ID is invalid"))?;
    if parsed_run != dag_run_id || parsed_member != member_id {
        return Err(corrupt(
            path,
            "candidate settlement journal identity does not match its path",
        ));
    }
    let admission_id =
        DagRunCandidateAdmissionId::from_str(required_header(&headers, path, "admission_id")?)
            .map_err(|_| corrupt(path, "candidate settlement admission ID is invalid"))?;
    let settlement_id =
        DagRunCandidateSettlementId::from_str(required_header(&headers, path, "settlement_id")?)
            .map_err(|_| corrupt(path, "candidate settlement ID is invalid"))?;
    let request_digest = decode_digest(path, required_header(&headers, path, "request_digest")?)?;
    let admission_request_digest = decode_digest(
        path,
        required_header(&headers, path, "admission_request_digest")?,
    )?;
    let source_scope_digest = decode_digest(
        path,
        required_header(&headers, path, "source_scope_digest")?,
    )?;
    let unaffected_source_digest = decode_digest(
        path,
        required_header(&headers, path, "unaffected_source_digest")?,
    )?;
    let baseline_tree_blake3 = required_header(&headers, path, "baseline_tree_blake3")?.to_owned();
    let baseline_commit_oid = required_header(&headers, path, "baseline_commit_oid")?.to_owned();
    let candidate_tree_blake3 =
        required_header(&headers, path, "candidate_tree_blake3")?.to_owned();
    let candidate_commit_oid = required_header(&headers, path, "candidate_commit_oid")?.to_owned();
    let proposal_digest = decode_digest(path, required_header(&headers, path, "proposal_digest")?)?;
    let candidate_diff_digest = decode_digest(
        path,
        required_header(&headers, path, "candidate_diff_digest")?,
    )?;
    let state = SettlementJournalState::parse(required_header(&headers, path, "state")?)
        .ok_or_else(|| corrupt(path, "candidate settlement state is invalid"))?;
    let settled_at = TimestampMillis::new(parse_i64_header(&headers, path, "settled_at_ms")?)
        .map_err(|_| corrupt(path, "candidate settlement time is invalid"))?;
    let settled_file_count = parse_u64_header(&headers, path, "settled_file_count")?;
    let mut approved_paths = Vec::new();
    let mut upserted_paths = Vec::new();
    let mut deleted_paths = Vec::new();
    let mut path_states = Vec::new();
    let mut recovery_paths = Vec::new();
    for line in entries {
        let mut fields = line.split('\t');
        let kind = fields
            .next()
            .ok_or_else(|| corrupt(path, "candidate settlement path row is empty"))?;
        match kind {
            "A" | "U" | "D" | "R" => {
                let encoded = fields
                    .next()
                    .ok_or_else(|| corrupt(path, "candidate settlement path row is incomplete"))?;
                if fields.next().is_some() {
                    return Err(corrupt(
                        path,
                        "candidate settlement path row has extra fields",
                    ));
                }
                let decoded = decode_path(path, encoded)?;
                validate_relative_path(&decoded)
                    .map_err(|_| corrupt(path, "candidate settlement path is invalid"))?;
                match kind {
                    "A" => approved_paths.push(decoded),
                    "U" => upserted_paths.push(decoded),
                    "D" => deleted_paths.push(decoded),
                    "R" => recovery_paths.push(decoded),
                    _ => {}
                }
            }
            "P" => {
                let encoded = fields.next().ok_or_else(|| {
                    corrupt(path, "candidate settlement preimage row is incomplete")
                })?;
                let preimage = fields.next().ok_or_else(|| {
                    corrupt(path, "candidate settlement preimage row is incomplete")
                })?;
                let postimage = fields.next().ok_or_else(|| {
                    corrupt(path, "candidate settlement preimage row is incomplete")
                })?;
                if fields.next().is_some() {
                    return Err(corrupt(
                        path,
                        "candidate settlement preimage row has extra fields",
                    ));
                }
                let decoded = decode_path(path, encoded)?;
                validate_relative_path(&decoded)
                    .map_err(|_| corrupt(path, "candidate settlement path is invalid"))?;
                path_states.push(DagRunCandidateSettlementPathReceipt {
                    path: decoded,
                    preimage: decode_path_state(path, preimage)?,
                    postimage: decode_path_state(path, postimage)?,
                });
            }
            _ => return Err(corrupt(path, "candidate settlement row kind is invalid")),
        }
    }
    let mut delta_paths = BTreeSet::new();
    for changed_path in upserted_paths.iter().chain(deleted_paths.iter()) {
        if !delta_paths.insert(changed_path.as_str())
            || !approved_paths
                .iter()
                .any(|approved| approved == changed_path)
        {
            return Err(corrupt(
                path,
                "candidate settlement delta paths are invalid",
            ));
        }
    }
    if approved_paths.is_empty()
        || approved_paths.windows(2).any(|pair| pair[0] >= pair[1])
        || upserted_paths.windows(2).any(|pair| pair[0] >= pair[1])
        || deleted_paths.windows(2).any(|pair| pair[0] >= pair[1])
        || recovery_paths.windows(2).any(|pair| pair[0] >= pair[1])
        || recovery_paths
            .iter()
            .any(|recovery| !approved_paths.iter().any(|approved| approved == recovery))
        || delta_paths.len() != approved_paths.len()
        || path_states
            .iter()
            .any(|state| state.preimage() == state.postimage())
        || (state != SettlementJournalState::RecoveryRequired && !recovery_paths.is_empty())
        || path_states
            .iter()
            .map(DagRunCandidateSettlementPathReceipt::path)
            .ne(approved_paths.iter().map(String::as_str))
    {
        return Err(corrupt(
            path,
            "candidate settlement paths are empty, duplicated, or unordered",
        ));
    }
    Ok(CandidateSettlementJournal {
        unaffected_source_digest,
        receipt: DagRunCandidateSettlementReceipt {
            workspace_id,
            dag_run_id,
            member_id,
            admission_id,
            settlement_id,
            request_digest,
            admission_request_digest,
            source_scope_digest,
            baseline_tree_blake3,
            baseline_commit_oid,
            candidate_tree_blake3,
            candidate_commit_oid,
            proposal_digest,
            candidate_diff_digest,
            state,
            settled_at,
            approved_paths,
            path_states,
            upserted_paths,
            deleted_paths,
            settled_file_count,
            recovery_paths,
        },
    })
}

fn decode_path(path: &Path, encoded: &str) -> Result<String, DagRunWorkspaceError> {
    let bytes = decode_hex_bytes(path, encoded)?;
    String::from_utf8(bytes).map_err(|_| corrupt(path, "candidate settlement path is not UTF-8"))
}

fn decode_path_state(
    path: &Path,
    encoded: &str,
) -> Result<DagRunCandidateSettlementPathState, DagRunWorkspaceError> {
    if encoded == "A" {
        return Ok(DagRunCandidateSettlementPathState::Absent);
    }
    let mut fields = encoded.split(':');
    if fields.next() != Some("P") {
        return Err(corrupt(
            path,
            "candidate settlement path state kind is invalid",
        ));
    }
    let mode = fields
        .next()
        .ok_or_else(|| corrupt(path, "candidate settlement path mode is missing"))?
        .parse::<u32>()
        .map_err(|_| corrupt(path, "candidate settlement path mode is invalid"))?;
    let content_digest = fields
        .next()
        .ok_or_else(|| corrupt(path, "candidate settlement path digest is missing"))?;
    if fields.next().is_some() || !is_digest(content_digest) || !matches!(mode, 0o644 | 0o755) {
        return Err(corrupt(path, "candidate settlement path digest is invalid"));
    }
    Ok(DagRunCandidateSettlementPathState::Present {
        content_digest: content_digest.to_owned(),
        mode,
    })
}

fn decode_hex_bytes(path: &Path, encoded: &str) -> Result<Vec<u8>, DagRunWorkspaceError> {
    let (pairs, remainder) = encoded.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(corrupt(
            path,
            "candidate settlement path encoding is invalid",
        ));
    }
    pairs
        .iter()
        .map(|pair| {
            let decode = |byte| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                _ => None,
            };
            let high = decode(pair[0])
                .ok_or_else(|| corrupt(path, "candidate settlement path hex is invalid"))?;
            let low = decode(pair[1])
                .ok_or_else(|| corrupt(path, "candidate settlement path hex is invalid"))?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn decode_digest(path: &Path, encoded: &str) -> Result<[u8; 32], DagRunWorkspaceError> {
    if !is_digest(encoded) {
        return Err(corrupt(path, "candidate settlement digest is invalid"));
    }
    crate::dag_git_store::decode_hex_32(encoded, path, "candidate settlement digest is invalid")
        .map_err(Into::into)
}

fn is_digest(value: &str) -> bool {
    if value.len() != 64 {
        return false;
    }
    value
        .as_bytes()
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn corrupt(path: &Path, reason: &'static str) -> DagRunWorkspaceError {
    DagRunWorkspaceError::CorruptManifest {
        path: path.to_path_buf(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::WorkspaceStateLayout;
    use forge_domain::{
        ActivityId, DagRunCandidateFileChange, DagRunCandidateProposal, DagRunScopedRepository,
        DagRunScopedSource, DagRunWorkspaceMode, GitCommitId, GitObjectId, WorkspaceId,
    };
    use uuid::Uuid;

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

    struct CandidateFixture {
        root: PathBuf,
        workspace_root: PathBuf,
        layout: ExistingWorkspaceStateLayout,
        dag_run_id: DagRunId,
        member_id: DagRunMemberId,
        admission: DagRunCandidateAdmissionReceipt,
    }

    impl Drop for CandidateFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    impl CandidateFixture {
        fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let serial = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let root = PathBuf::from(format!(
                "/var/tmp/heterarchy-forge-candidate-settlement-{label}-{}-{serial}",
                std::process::id()
            ));
            let workspace_root = root.join("workspace");
            let worktrees_root = root.join("external-worktrees");
            let repository_root = workspace_root.join("repo");
            fs::create_dir_all(repository_root.join("src"))?;
            fs::create_dir_all(&worktrees_root)?;
            fs::write(repository_root.join("src/lib.rs"), "committed baseline\n")?;
            fs::write(repository_root.join("src/keep.rs"), "unaffected file\n")?;
            run_git(&repository_root, &["init", "--quiet"])?;
            run_git(
                &repository_root,
                &["config", "user.name", "Settlement Fixture"],
            )?;
            run_git(
                &repository_root,
                &["config", "user.email", "settlement-fixture@localhost"],
            )?;
            run_git(&repository_root, &["add", "src/lib.rs", "src/keep.rs"])?;
            run_git(&repository_root, &["commit", "--quiet", "-m", "baseline"])?;
            let head = GitObjectId::from_str(&format!(
                "sha1:{}",
                run_git(&repository_root, &["rev-parse", "HEAD"])?.trim()
            ))?;
            fs::write(repository_root.join("src/lib.rs"), "dirty baseline\n")?;
            fs::write(
                repository_root.join("new.rs"),
                "selected untracked baseline\n",
            )?;
            let _ = WorkspaceStateLayout::initialize(&workspace_root)?;
            let layout = WorkspaceStateLayout::inspect_existing(&workspace_root)?
                .ok_or("workspace layout missing")?;
            let workspace_id = WorkspaceId::from_uuid(Uuid::now_v7());
            let dag_run_id = DagRunId::from_uuid(Uuid::now_v7());
            let member_id = DagRunMemberId::from_uuid(Uuid::now_v7());
            let source = DagRunScopedSource::new(vec![DagRunScopedRepository::new(
                forge_domain::WorkspaceRelativePath::new(PathBuf::from("repo"))?,
                GitCommitId::from_sha1_bytes(*head.as_bytes()),
                vec![forge_domain::WorkspaceRelativePath::new(PathBuf::from(
                    "repo/new.rs",
                ))?],
            )?])?;
            let member = super::super::provision_dag_run_member_workspace_scoped_in(
                &layout,
                Some(&worktrees_root),
                Some(workspace_id),
                dag_run_id,
                member_id,
                DagRunWorkspaceMode::Inherit,
                None,
                timestamp(10)?,
                Some(&source),
            )?;
            let proposal = DagRunCandidateProposal::new(vec![
                DagRunCandidateFileChange::Write {
                    path: forge_domain::WorkspaceRelativePath::new(PathBuf::from(
                        "repo/src/lib.rs",
                    ))?,
                    bytes: b"candidate contents\n".to_vec(),
                    executable: false,
                },
                DagRunCandidateFileChange::Delete {
                    path: forge_domain::WorkspaceRelativePath::new(PathBuf::from("repo/new.rs"))?,
                },
            ])?;
            let admission_id = DagRunCandidateAdmissionId::from_uuid(Uuid::now_v7());
            let prepared = super::super::prepare_dag_run_member_candidate(
                &layout,
                workspace_id,
                ActivityId::from_uuid(Uuid::now_v7()),
                dag_run_id,
                member_id,
                admission_id,
                source.digest(),
                member.initial_tree_blake3(),
                [0xA1; 32],
                &proposal,
            )?;
            let admission =
                super::super::publish_dag_run_member_candidate(&layout, prepared, timestamp(11)?)?;
            Ok(Self {
                root,
                workspace_root,
                layout,
                dag_run_id,
                member_id,
                admission,
            })
        }
    }

    fn timestamp(value: i64) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
        Ok(TimestampMillis::new(value)?)
    }

    fn run_git(
        repository: &Path,
        arguments: &[&str],
    ) -> Result<String, Box<dyn std::error::Error>> {
        let output = Command::new(crate::FORGE_GIT_PROGRAM)
            .current_dir(repository)
            .args(arguments)
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()?;
        if !output.status.success() {
            return Err(std::io::Error::other(format!(
                "git command failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ))
            .into());
        }
        Ok(String::from_utf8(output.stdout)?)
    }

    fn approved_paths(fixture: &CandidateFixture) -> Vec<String> {
        fixture.admission.output().changed_paths().to_vec()
    }

    #[test]
    fn interrupted_path_apply_replays_only_preimages_and_skips_exact_postimages()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = CandidateFixture::new("partial-replay")?;
        let paths = approved_paths(&fixture);
        let settlement_id = DagRunCandidateSettlementId::from_uuid(Uuid::now_v7());
        let request_digest = [0xB2; 32];
        let preparation = prepare_candidate_settlement(
            &fixture.layout,
            &fixture.admission,
            settlement_id,
            request_digest,
            &paths,
        )?;
        assert_eq!(preparation.upserted_paths, ["repo/src/lib.rs"]);
        assert_eq!(preparation.deleted_paths, ["repo/new.rs"]);

        let mut journal = preparation.journal.clone();
        journal.receipt.settled_at = timestamp(20)?;
        let path = journal_path(&fixture.layout, fixture.dag_run_id, fixture.member_id);
        write_journal(&path, &journal)?;
        let settlement_dir = path.parent().ok_or("candidate journal parent missing")?;
        apply_candidate_to_dir(
            &fixture.layout,
            settlement_dir,
            &fixture.workspace_root,
            fixture.admission.output().output_commit_oid(),
            &preparation.candidate,
            &preparation.upserted_paths,
            &[],
        )?;
        let source = super::super::read_source_manifest(
            &fixture.layout,
            fixture.dag_run_id,
            fixture.admission.baseline_tree_blake3(),
        )?
        .ok_or("scoped source manifest missing")?;
        let observed_unaffected_digest = super::super::scoped_source::unaffected_source_digest(
            &fixture.layout,
            &source,
            &paths,
        )?;
        assert_eq!(
            observed_unaffected_digest,
            preparation.journal.unaffected_source_digest
        );
        let filesystem = ConfinedWorkspace::open(&fixture.layout)?;
        for path_state in &preparation.journal.receipt.path_states {
            let current = read_path_state(&filesystem, &path_state.path)?;
            assert!(
                current == path_state.preimage || current == path_state.postimage,
                "path {} current state {:?}, expected pre {:?} or post {:?}",
                path_state.path,
                current,
                path_state.preimage,
                path_state.postimage
            );
        }

        let result = publish_candidate_settlement(&fixture.layout, preparation, timestamp(21)?)?;
        assert_eq!(result.state(), SettlementJournalState::Applied);
        assert_eq!(
            fs::read_to_string(fixture.workspace_root.join("repo/src/lib.rs"))?,
            "candidate contents\n"
        );
        assert_eq!(
            fs::read_to_string(fixture.workspace_root.join("repo/src/keep.rs"))?,
            "unaffected file\n"
        );
        assert!(!fixture.workspace_root.join("repo/new.rs").exists());
        let readback = inspect_candidate_settlement(
            &fixture.layout,
            fixture.dag_run_id,
            fixture.member_id,
            settlement_id,
        )?
        .ok_or("applied settlement readback missing")?;
        assert_eq!(readback, result);
        Ok(())
    }

    #[test]
    fn third_path_state_marks_recovery_without_applying_sibling_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = CandidateFixture::new("third-state")?;
        let paths = approved_paths(&fixture);
        let settlement_id = DagRunCandidateSettlementId::from_uuid(Uuid::now_v7());
        let preparation = prepare_candidate_settlement(
            &fixture.layout,
            &fixture.admission,
            settlement_id,
            [0xB3; 32],
            &paths,
        )?;
        let mut journal = preparation.journal.clone();
        journal.receipt.settled_at = timestamp(30)?;
        let path = journal_path(&fixture.layout, fixture.dag_run_id, fixture.member_id);
        write_journal(&path, &journal)?;
        fs::write(
            fixture.workspace_root.join("repo/src/lib.rs"),
            "third-party state\n",
        )?;

        let error = publish_candidate_settlement(&fixture.layout, preparation, timestamp(31)?)
            .err()
            .ok_or("third path state must require recovery")?;
        assert!(matches!(
            error,
            DagRunWorkspaceError::CandidateSettlementRecoveryRequired { .. }
        ));
        assert_eq!(
            fs::read_to_string(fixture.workspace_root.join("repo/src/lib.rs"))?,
            "third-party state\n"
        );
        assert_eq!(
            fs::read_to_string(fixture.workspace_root.join("repo/new.rs"))?,
            "selected untracked baseline\n"
        );
        let journal = read_journal(&fixture.layout, fixture.dag_run_id, fixture.member_id)?
            .ok_or("recovery journal missing")?;
        assert_eq!(
            journal.receipt.state(),
            SettlementJournalState::RecoveryRequired
        );
        assert_eq!(
            journal.receipt.recovery_paths(),
            &["repo/src/lib.rs".to_owned()]
        );
        Ok(())
    }
}
