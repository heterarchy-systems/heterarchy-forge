//! Exact scoped candidate admission and immutable readback.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use forge_domain::{
    ActivityId, DagRunCandidateAdmissionId, DagRunCandidateFileChange, DagRunCandidateProposal,
    DagRunId, DagRunMemberId, DagRunWorkspaceMode, TimestampMillis, WorkspaceId,
};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use crate::dag_git_store::{
    MANIFEST_VERSION, commit_manifest_from_dir, commit_manifest_store_path, decode_hex_32,
    diff_manifest_paths, encode_hex, parse_i64_header, parse_tree_manifest_file, parse_u64_header,
    required_header, scan_tree_entries, split_headers_and_entries, validate_relative_path,
    write_atomic_file,
};
use crate::{CanonicalVerificationWorktree, VerificationFileChange};

use super::{
    DagRunCandidateAdmissionReceipt, DagRunMemberOutputReceipt, DagRunWorkspaceError,
    DagRunWorkspaceReceipt, compute_transition_diff_digest_for_paths, dag_run_member_ref,
    member_metadata_dir, parse_handoff_manifest,
};

const CANDIDATE_ADMISSION_MANIFEST_NAME: &str = "candidate-admission.manifest";
const MAX_CANDIDATE_ADMISSION_MANIFEST_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CandidateAdmissionRecord {
    pub(super) receipt: DagRunCandidateAdmissionReceipt,
}

impl CandidateAdmissionRecord {
    pub(super) const fn receipt(&self) -> &DagRunCandidateAdmissionReceipt {
        &self.receipt
    }
}

#[derive(Debug)]
pub(super) struct PreparedCandidate {
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    admission_id: DagRunCandidateAdmissionId,
    request_digest: [u8; 32],
    source_scope_digest: [u8; 32],
    baseline_tree_blake3: String,
    proposal_digest: [u8; 32],
    authorized_paths: Vec<String>,
    candidate_path: PathBuf,
    input_commit_oid: String,
    initial_tree_blake3: String,
    final_manifest: crate::dag_git_store::TreeManifest,
    changed_paths: Vec<String>,
    diff_digest: [u8; 32],
    staging: CandidateStageGuard,
}

pub(super) fn admission_manifest_path(
    layout: &crate::ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
) -> PathBuf {
    member_metadata_dir(layout, dag_run_id, member_id).join(CANDIDATE_ADMISSION_MANIFEST_NAME)
}

pub(super) fn read_candidate_admission(
    layout: &crate::ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
) -> Result<Option<CandidateAdmissionRecord>, DagRunWorkspaceError> {
    let path = admission_manifest_path(layout, dag_run_id, member_id);
    let handoff_path =
        member_metadata_dir(layout, dag_run_id, member_id).join(super::HANDOFF_MANIFEST_NAME);
    let (member, _) = match parse_handoff_manifest(&handoff_path) {
        Ok(value) => value,
        Err(DagRunWorkspaceError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(DagRunWorkspaceError::Io {
                context: "statting candidate admission manifest",
                source,
            });
        }
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_CANDIDATE_ADMISSION_MANIFEST_BYTES
    {
        return Err(corrupt(
            &path,
            "candidate admission manifest is not a bounded regular file",
        ));
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        return Err(corrupt(&path, "candidate admission manifest is hardlinked"));
    }
    let bytes = fs::read(&path).map_err(|source| DagRunWorkspaceError::Io {
        context: "reading candidate admission manifest",
        source,
    })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != metadata.len() {
        return Err(corrupt(
            &path,
            "candidate admission manifest changed while reading",
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| corrupt(&path, "candidate admission manifest is not UTF-8"))?;
    parse_candidate_admission(&path, &text, &member, dag_run_id, member_id).map(Some)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_candidate(
    layout: &crate::ExistingWorkspaceStateLayout,
    workspace_id: forge_domain::WorkspaceId,
    activity_id: ActivityId,
    member: &DagRunWorkspaceReceipt,
    admission_id: DagRunCandidateAdmissionId,
    request_digest: [u8; 32],
    source_scope_digest: [u8; 32],
    baseline_tree_blake3: &str,
    proposal: &DagRunCandidateProposal,
) -> Result<PreparedCandidate, DagRunWorkspaceError> {
    let dag_run_id = member.dag_run_id;
    let member_id = member.member_id;
    if read_candidate_admission(layout, dag_run_id, member_id)?.is_some() {
        return Err(DagRunWorkspaceError::CandidateAdmissionConflict);
    }

    let input = parse_tree_manifest_file(&commit_manifest_store_path(
        layout,
        &member.input_commit_oid,
    ))?;
    if input.tree_blake3 != baseline_tree_blake3
        || member.initial_tree_blake3 != baseline_tree_blake3
    {
        return Err(DagRunWorkspaceError::CandidateAdmissionBaselineMismatch);
    }
    let initial = scan_tree_entries(&member.worktree_path)?;
    if initial != input {
        return Err(DagRunWorkspaceError::InheritWorkspaceMutated {
            dag_run_id,
            member_id,
            changed_paths: diff_manifest_paths(&input, &initial),
        });
    }

    let staged = prepare_candidate_tree(layout, member, admission_id, proposal, &input)?;
    let source = super::read_source_manifest(layout, dag_run_id, baseline_tree_blake3)?
        .ok_or(DagRunWorkspaceError::ScopedSourceMismatch)?;
    super::verify_source_unchanged(layout, &source)?;
    let original = scan_tree_entries(&member.worktree_path)?;
    if original != input {
        return Err(DagRunWorkspaceError::InheritWorkspaceMutated {
            dag_run_id,
            member_id,
            changed_paths: diff_manifest_paths(&input, &original),
        });
    }

    let authorized_paths = proposal
        .changes()
        .iter()
        .map(|change| {
            change
                .path()
                .as_path()
                .to_str()
                .map(str::to_owned)
                .ok_or(DagRunWorkspaceError::CandidateAdmissionPathDenied)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PreparedCandidate {
        workspace_id,
        activity_id,
        dag_run_id,
        member_id,
        admission_id,
        request_digest,
        source_scope_digest,
        baseline_tree_blake3: baseline_tree_blake3.to_owned(),
        proposal_digest: proposal.digest(),
        authorized_paths,
        candidate_path: staged.candidate_path,
        input_commit_oid: member.input_commit_oid.clone(),
        initial_tree_blake3: member.initial_tree_blake3.clone(),
        final_manifest: staged.final_manifest,
        changed_paths: staged.changed_paths,
        diff_digest: staged.diff_digest,
        staging: staged.staging,
    })
}

struct PreparedCandidateTree {
    candidate_path: PathBuf,
    final_manifest: crate::dag_git_store::TreeManifest,
    changed_paths: Vec<String>,
    diff_digest: [u8; 32],
    staging: CandidateStageGuard,
}

fn prepare_candidate_tree(
    layout: &crate::ExistingWorkspaceStateLayout,
    member: &DagRunWorkspaceReceipt,
    admission_id: DagRunCandidateAdmissionId,
    proposal: &DagRunCandidateProposal,
    input: &crate::dag_git_store::TreeManifest,
) -> Result<PreparedCandidateTree, DagRunWorkspaceError> {
    let candidate_path = candidate_worktree_path(member, admission_id)?;
    if candidate_path.to_str().is_none() {
        return Err(DagRunWorkspaceError::InvalidExternalWorktreeRoot {
            path: candidate_path,
            reason: "candidate worktree path is not valid UTF-8",
        });
    }
    super::validate_external_worktree_path(&candidate_path, layout.workspace_root())?;
    super::reject_external_worktree_scratch_target(&candidate_path, layout.workspace_root())?;
    let parent = candidate_path.parent().ok_or_else(|| {
        DagRunWorkspaceError::InvalidExternalWorktreeRoot {
            path: candidate_path.clone(),
            reason: "candidate worktree path has no parent",
        }
    })?;
    let nonce = super::next_staging_nonce();
    let staging_path = parent.join(format!(
        ".dag-run-candidate-stage-{}-{nonce}",
        std::process::id()
    ));
    let mut staging = CandidateStageGuard::new(staging_path.clone());
    let verification =
        CanonicalVerificationWorktree::prepare_from_baseline(&member.worktree_path, &staging_path)?;
    let changes = proposal
        .changes()
        .iter()
        .map(to_verification_change)
        .collect::<Result<Vec<_>, _>>()?;
    let preimage = verification.capture_preimage_for_changes(&changes)?;
    if let Err(apply_error) = verification.apply_candidate_changes(&changes) {
        if let Err(rollback_error) = verification.rollback_to_preimage(&preimage) {
            staging.preserve();
            return Err(DagRunWorkspaceError::CandidateAdmissionRecoveryRequired {
                source: rollback_error,
            });
        }
        return Err(DagRunWorkspaceError::CandidateFilesystem(apply_error));
    }
    let final_manifest = scan_tree_entries(&staging_path)?;
    let changed_paths = diff_manifest_paths(input, &final_manifest);
    if changed_paths.is_empty() {
        return Err(DagRunWorkspaceError::CandidateAdmissionNoEffect);
    }
    let diff_digest =
        compute_transition_diff_digest_for_paths(input, &final_manifest, &changed_paths);
    Ok(PreparedCandidateTree {
        candidate_path,
        final_manifest,
        changed_paths,
        diff_digest,
        staging,
    })
}

pub(super) fn publish_candidate(
    layout: &crate::ExistingWorkspaceStateLayout,
    mut prepared: PreparedCandidate,
    admitted_at: TimestampMillis,
) -> Result<CandidateAdmissionRecord, DagRunWorkspaceError> {
    let parent = prepared.candidate_path.parent().ok_or_else(|| {
        DagRunWorkspaceError::InvalidExternalWorktreeRoot {
            path: prepared.candidate_path.clone(),
            reason: "candidate worktree path has no parent",
        }
    })?;
    let staging_path = prepared.staging.path.clone();
    match fs::symlink_metadata(&prepared.candidate_path) {
        Ok(metadata) if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() => {
            let existing = scan_tree_entries(&prepared.candidate_path)?;
            if existing != prepared.final_manifest {
                return Err(DagRunWorkspaceError::CandidateAdmissionConflict);
            }
            fs::remove_dir_all(&staging_path).map_err(|source| DagRunWorkspaceError::Io {
                context: "removing duplicate candidate staging worktree",
                source,
            })?;
            prepared.staging.disarm();
        }
        Ok(_) => return Err(DagRunWorkspaceError::CandidateAdmissionConflict),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::rename(&staging_path, &prepared.candidate_path).map_err(|source| {
                DagRunWorkspaceError::Io {
                    context: "publishing admitted candidate worktree",
                    source,
                }
            })?;
            prepared.staging.disarm();
            fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|source| DagRunWorkspaceError::Io {
                    context: "syncing admitted candidate worktree directory",
                    source,
                })?;
        }
        Err(source) => {
            return Err(DagRunWorkspaceError::Io {
                context: "inspecting candidate worktree target",
                source,
            });
        }
    }
    let output_commit_oid = commit_manifest_from_dir(
        layout,
        &prepared.candidate_path,
        &prepared.final_manifest,
        std::slice::from_ref(&prepared.input_commit_oid),
        Some(&dag_run_member_ref(prepared.dag_run_id, prepared.member_id)),
        &format!(
            "forge dag-run {} member {} scoped candidate",
            prepared.dag_run_id, prepared.member_id
        ),
        admitted_at,
    )?;
    let output = DagRunMemberOutputReceipt {
        dag_run_id: prepared.dag_run_id,
        member_id: prepared.member_id,
        mode: DagRunWorkspaceMode::Branch,
        input_commit_oid: prepared.input_commit_oid,
        output_commit_oid,
        initial_tree_blake3: prepared.initial_tree_blake3,
        final_tree_blake3: prepared.final_manifest.tree_blake3,
        final_file_count: u64::try_from(prepared.final_manifest.entries.len()).unwrap_or(u64::MAX),
        changed_paths: prepared.changed_paths,
        diff_digest: prepared.diff_digest,
        captured_at: admitted_at,
    };
    let receipt = DagRunCandidateAdmissionReceipt {
        workspace_id: prepared.workspace_id,
        activity_id: prepared.activity_id,
        dag_run_id: prepared.dag_run_id,
        member_id: prepared.member_id,
        admission_id: prepared.admission_id,
        request_digest: prepared.request_digest,
        source_scope_digest: prepared.source_scope_digest,
        baseline_tree_blake3: prepared.baseline_tree_blake3,
        proposal_digest: prepared.proposal_digest,
        authorized_paths: prepared.authorized_paths,
        candidate_worktree_path: prepared.candidate_path,
        output,
        admitted_at,
    };
    write_atomic_file(
        &admission_manifest_path(layout, receipt.dag_run_id, receipt.member_id),
        &encode_candidate_admission(&receipt),
    )?;
    Ok(CandidateAdmissionRecord { receipt })
}

pub(super) fn validate_admitted_candidate(
    layout: &crate::ExistingWorkspaceStateLayout,
    member: &DagRunWorkspaceReceipt,
    record: &CandidateAdmissionRecord,
) -> Result<(), DagRunWorkspaceError> {
    let receipt = &record.receipt;
    if member.mode != DagRunWorkspaceMode::Inherit
        || member.initial_tree_blake3 != receipt.baseline_tree_blake3
        || member.source_scope_digest != Some(receipt.source_scope_digest)
        || receipt.output.mode != DagRunWorkspaceMode::Branch
        || receipt.output.initial_tree_blake3 != receipt.baseline_tree_blake3
    {
        return Err(DagRunWorkspaceError::CandidateAdmissionBaselineMismatch);
    }
    let source =
        super::read_source_manifest(layout, receipt.dag_run_id, &receipt.baseline_tree_blake3)?
            .ok_or(DagRunWorkspaceError::ScopedSourceMismatch)?;
    if source.scope.digest() != receipt.source_scope_digest
        || receipt.authorized_paths.iter().any(|raw_path| {
            let path = Path::new(raw_path);
            super::scoped_source::is_denied_path(path)
                || !source.scope.repositories().iter().any(|repository| {
                    path.starts_with(repository.root().as_path())
                        && path != repository.root().as_path()
                })
        })
    {
        return Err(DagRunWorkspaceError::CandidateAdmissionPathDenied);
    }
    super::validate_external_worktree_path(
        &receipt.candidate_worktree_path,
        layout.workspace_root(),
    )?;
    super::reject_external_worktree_scratch_target(
        &receipt.candidate_worktree_path,
        layout.workspace_root(),
    )?;
    let input = parse_tree_manifest_file(&commit_manifest_store_path(
        layout,
        &member.input_commit_oid,
    ))?;
    let original = scan_tree_entries(&member.worktree_path)?;
    if input != original {
        return Err(DagRunWorkspaceError::InheritWorkspaceMutated {
            dag_run_id: member.dag_run_id,
            member_id: member.member_id,
            changed_paths: diff_manifest_paths(&input, &original),
        });
    }
    let candidate = scan_tree_entries(&receipt.candidate_worktree_path)?;
    if candidate.tree_blake3 != receipt.output.final_tree_blake3
        || u64::try_from(candidate.entries.len()).unwrap_or(u64::MAX)
            != receipt.output.final_file_count
    {
        return Err(DagRunWorkspaceError::CandidateAdmissionChanged);
    }
    let committed = parse_tree_manifest_file(&commit_manifest_store_path(
        layout,
        &receipt.output.output_commit_oid,
    ))?;
    if committed != candidate {
        return Err(DagRunWorkspaceError::CandidateAdmissionChanged);
    }
    Ok(())
}

fn candidate_worktree_path(
    member: &DagRunWorkspaceReceipt,
    admission_id: DagRunCandidateAdmissionId,
) -> Result<PathBuf, DagRunWorkspaceError> {
    let parent = member.worktree_path.parent().ok_or_else(|| {
        DagRunWorkspaceError::InvalidExternalWorktreeRoot {
            path: member.worktree_path.clone(),
            reason: "member worktree path has no parent",
        }
    })?;
    Ok(parent.join(format!("{}.candidate.{admission_id}", member.member_id)))
}

fn to_verification_change(
    change: &DagRunCandidateFileChange,
) -> Result<VerificationFileChange, DagRunWorkspaceError> {
    let path = change
        .path()
        .as_path()
        .to_str()
        .ok_or(DagRunWorkspaceError::CandidateAdmissionPathDenied)?;
    Ok(match change {
        DagRunCandidateFileChange::Write {
            bytes, executable, ..
        } => VerificationFileChange::write(path, bytes.clone(), *executable),
        DagRunCandidateFileChange::Delete { .. } => VerificationFileChange::delete(path),
    })
}

fn encode_candidate_admission(receipt: &DagRunCandidateAdmissionReceipt) -> Vec<u8> {
    let mut output = String::new();
    let _ = writeln!(output, "version={MANIFEST_VERSION}");
    let _ = writeln!(output, "workspace_id={}", receipt.workspace_id);
    let _ = writeln!(output, "activity_id={}", receipt.activity_id);
    let _ = writeln!(output, "dag_run_id={}", receipt.dag_run_id);
    let _ = writeln!(output, "member_id={}", receipt.member_id);
    let _ = writeln!(output, "admission_id={}", receipt.admission_id);
    let _ = writeln!(
        output,
        "request_digest={}",
        encode_hex(&receipt.request_digest)
    );
    let _ = writeln!(
        output,
        "source_scope_digest={}",
        encode_hex(&receipt.source_scope_digest)
    );
    let _ = writeln!(
        output,
        "baseline_tree_blake3={}",
        receipt.baseline_tree_blake3
    );
    let _ = writeln!(
        output,
        "proposal_digest={}",
        encode_hex(&receipt.proposal_digest)
    );
    let _ = writeln!(
        output,
        "input_commit_oid={}",
        receipt.output.input_commit_oid
    );
    let _ = writeln!(
        output,
        "output_commit_oid={}",
        receipt.output.output_commit_oid
    );
    let _ = writeln!(
        output,
        "candidate_tree_blake3={}",
        receipt.output.final_tree_blake3
    );
    let _ = writeln!(
        output,
        "candidate_file_count={}",
        receipt.output.final_file_count
    );
    let _ = writeln!(
        output,
        "diff_digest={}",
        encode_hex(&receipt.output.diff_digest)
    );
    let _ = writeln!(output, "admitted_at_ms={}", receipt.admitted_at.get());
    let _ = writeln!(output, "---");
    for path in &receipt.authorized_paths {
        let _ = writeln!(output, "A\t{path}");
    }
    for path in &receipt.output.changed_paths {
        let _ = writeln!(output, "C\t{path}");
    }
    output.into_bytes()
}

fn parse_candidate_admission(
    path: &Path,
    text: &str,
    member: &DagRunWorkspaceReceipt,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
) -> Result<CandidateAdmissionRecord, DagRunWorkspaceError> {
    let (headers, entries) = split_headers_and_entries(path, text)?;
    if required_header(&headers, path, "dag_run_id")? != dag_run_id.to_string()
        || required_header(&headers, path, "member_id")? != member_id.to_string()
    {
        return Err(corrupt(
            path,
            "candidate admission identity does not match its path",
        ));
    }
    let admission_id =
        DagRunCandidateAdmissionId::from_str(required_header(&headers, path, "admission_id")?)
            .map_err(|_| corrupt(path, "candidate admission UUID is invalid"))?;
    let workspace_id = WorkspaceId::from_str(required_header(&headers, path, "workspace_id")?)
        .map_err(|_| corrupt(path, "candidate admission Workspace UUID is invalid"))?;
    let activity_id = ActivityId::from_str(required_header(&headers, path, "activity_id")?)
        .map_err(|_| corrupt(path, "candidate admission Activity ID is invalid"))?;
    let request_digest = decode_digest(path, required_header(&headers, path, "request_digest")?)?;
    let source_scope_digest = decode_digest(
        path,
        required_header(&headers, path, "source_scope_digest")?,
    )?;
    let proposal_digest = decode_digest(path, required_header(&headers, path, "proposal_digest")?)?;
    let baseline_tree_blake3 = required_header(&headers, path, "baseline_tree_blake3")?.to_owned();
    validate_blake3(path, &baseline_tree_blake3)?;
    let input_commit_oid = required_header(&headers, path, "input_commit_oid")?.to_owned();
    let output_commit_oid = required_header(&headers, path, "output_commit_oid")?.to_owned();
    validate_commit_oid(path, &input_commit_oid)?;
    validate_commit_oid(path, &output_commit_oid)?;
    let candidate_tree_blake3 =
        required_header(&headers, path, "candidate_tree_blake3")?.to_owned();
    validate_blake3(path, &candidate_tree_blake3)?;
    let candidate_file_count = parse_u64_header(&headers, path, "candidate_file_count")?;
    let diff_digest = decode_digest(path, required_header(&headers, path, "diff_digest")?)?;
    let admitted_at = TimestampMillis::new(parse_i64_header(&headers, path, "admitted_at_ms")?)
        .map_err(|_| corrupt(path, "candidate admission time is invalid"))?;
    let mut authorized_paths = Vec::new();
    let mut changed_paths = Vec::new();
    for line in entries {
        if let Some(value) = line.strip_prefix("A\t") {
            validate_relative_path(value)
                .map_err(|_| corrupt(path, "authorized path is invalid"))?;
            authorized_paths.push(value.to_owned());
        } else if let Some(value) = line.strip_prefix("C\t") {
            validate_relative_path(value).map_err(|_| corrupt(path, "changed path is invalid"))?;
            changed_paths.push(value.to_owned());
        } else {
            return Err(corrupt(path, "candidate admission path row is invalid"));
        }
    }
    if authorized_paths.is_empty()
        || authorized_paths.windows(2).any(|pair| pair[0] >= pair[1])
        || changed_paths.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(corrupt(
            path,
            "candidate admission paths are empty, duplicated, or unordered",
        ));
    }
    let candidate_worktree_path = candidate_worktree_path(member, admission_id)?;
    let output = DagRunMemberOutputReceipt {
        dag_run_id,
        member_id,
        mode: DagRunWorkspaceMode::Branch,
        input_commit_oid,
        output_commit_oid,
        initial_tree_blake3: baseline_tree_blake3.clone(),
        final_tree_blake3: candidate_tree_blake3,
        final_file_count: candidate_file_count,
        changed_paths,
        diff_digest,
        captured_at: admitted_at,
    };
    Ok(CandidateAdmissionRecord {
        receipt: DagRunCandidateAdmissionReceipt {
            workspace_id,
            activity_id,
            dag_run_id,
            member_id,
            admission_id,
            request_digest,
            source_scope_digest,
            baseline_tree_blake3,
            proposal_digest,
            authorized_paths,
            candidate_worktree_path,
            output,
            admitted_at,
        },
    })
}

fn validate_commit_oid(path: &Path, oid: &str) -> Result<(), DagRunWorkspaceError> {
    if oid.len() != 40
        || !oid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(corrupt(path, "candidate commit OID is invalid"));
    }
    Ok(())
}

fn validate_blake3(path: &Path, digest: &str) -> Result<(), DagRunWorkspaceError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(corrupt(path, "candidate tree digest is invalid"));
    }
    Ok(())
}

fn decode_digest(path: &Path, value: &str) -> Result<[u8; 32], DagRunWorkspaceError> {
    Ok(decode_hex_32(
        value,
        path,
        "candidate admission digest is invalid",
    )?)
}

fn corrupt(path: &Path, reason: &'static str) -> DagRunWorkspaceError {
    DagRunWorkspaceError::CorruptManifest {
        path: path.to_path_buf(),
        reason,
    }
}

#[derive(Debug)]
struct CandidateStageGuard {
    path: PathBuf,
    remove: bool,
}

impl CandidateStageGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, remove: true }
    }

    fn preserve(&mut self) {
        self.remove = false;
    }

    fn disarm(&mut self) {
        self.remove = false;
    }
}

impl Drop for CandidateStageGuard {
    fn drop(&mut self) {
        if self.remove {
            let _ignored = fs::remove_dir_all(&self.path);
        }
    }
}
