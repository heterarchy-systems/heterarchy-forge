//! Isolated DAG run member workspace provisioning (`Inherit`, `Share`, `Branch`),
//! deterministic 3-way merge convergence, and crash-safe Preimage-CAS workspace
//! settlement.
//!
//! Architecture & Isolation Boundaries:
//! - **Bare Git Store (`dag-store.git`)**:
//!   Reuses `<workspace_root>/.heterarchy-forge/artifacts/node-workspaces/dag-store.git`
//!   with DAG-run-scoped refs `refs/forge/dag-run/<dag_run_id>/base`,
//!   `refs/forge/dag-run/<dag_run_id>/member/<member_id>`, and
//!   `refs/forge/dag-run/<dag_run_id>/converged`.
//! - **External Runtime Worktrees**:
//!   Always materialized outside `<workspace_root>` and strictly forbidden under
//!   `/Volumes/256.SSD/RustBuild` (checked lexically, normalized, and across symlinks).
//! - **Modes**:
//!   - `Inherit`: read/verify-only view pinned to a baseline or candidate tree; refuses
//!     `capture_dag_run_member_output` if any file mutated and never emits divergent output commits.
//!   - `Share`: isolated external worktree backed by `dag-store.git` member ref.
//!   - `Branch`: isolated standalone Git clone with independent `.git` metadata outside
//!     `<workspace_root>`, importing the resulting tree into `dag-store.git` on capture.
//! - **Settlement**:
//!   Enforces `Preimage CAS` against `baseline_tree_blake3`, writes a crash-safe
//!   `Prepared -> Applied` journal at
//!   `.heterarchy-forge/recovery/dag-run-settlements/<dag_run_id>/settlement.journal`,
//!   and atomically applies the converged tree to `<workspace_root>`.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use forge_domain::{
    DagRunCandidateAdmissionId, DagRunCandidateProposal, DagRunCandidateSettlementId,
    DagRunScopedSource, TimestampMillis, WorkspaceId,
};
pub use forge_domain::{DagRunId, DagRunMemberId, DagRunWorkspaceMode};
use thiserror::Error;

pub use crate::dag_git_store::SettlementJournalState;
use crate::dag_git_store::{
    GitTreeStoreError, PinnedBaseline, SETTLEMENT_JOURNAL_NAME, TreeManifest,
    apply_candidate_to_dir, checkout_commit_to_dir, commit_manifest_from_dir,
    commit_manifest_store_path, compute_manifest_delta, create_git_commit, dag_git_store_dir,
    delete_git_ref, diff_manifest_paths, encode_tree_manifest_file, ensure_dag_git_store,
    find_drifted_paths, next_staging_nonce, parse_tree_manifest_file,
    reject_external_worktree_scratch_target, run_git_in_workdir, run_git_merge_base_all,
    run_git_merge_tree, scan_tree_entries, three_way_merge_manifests, update_git_ref,
    write_atomic_file,
};
use crate::{ExistingWorkspaceStateLayout, FORGE_GIT_PROGRAM, StateLayoutError};

mod candidate_admission;
mod candidate_settlement;
mod manifests;
mod path_policy;
mod scoped_source;
mod sha256;
#[cfg(test)]
mod tests;

use candidate_admission::{
    admission_manifest_path, read_candidate_admission, validate_admitted_candidate,
};
use manifests::{
    COMPLETED_MANIFEST_NAME, HANDOFF_MANIFEST_NAME, baseline_manifest_path,
    compute_transition_diff_digest_for_paths, dag_run_base_ref, dag_run_converged_ref,
    dag_run_member_ref, dag_run_metadata_dir, dag_run_settlement_dir, encode_baseline_manifest,
    encode_completed_manifest, encode_handoff_manifest, encode_settlement_journal,
    member_metadata_dir, parse_baseline_manifest, parse_completed_manifest, parse_handoff_manifest,
    parse_settlement_journal,
};
use path_policy::{
    resolve_dag_run_external_worktree_path, resolve_dag_run_scope_dir,
    validate_external_worktree_path,
};
use scoped_source::{
    ScopedSourceManifest, prepare_scoped_baseline, read_source_manifest, verify_source_unchanged,
};

/// Durable receipt describing a provisioned isolated workspace for one DAG run member.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunWorkspaceReceipt {
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    mode: DagRunWorkspaceMode,
    worktree_path: PathBuf,
    provisioned_at: TimestampMillis,
    initial_tree_blake3: String,
    initial_file_count: u64,
    input_commit_oid: String,
    source_scope_digest: Option<[u8; 32]>,
    completed: Option<DagRunMemberOutputReceipt>,
}

impl DagRunWorkspaceReceipt {
    pub const fn dag_run_id(&self) -> DagRunId {
        self.dag_run_id
    }

    pub const fn member_id(&self) -> DagRunMemberId {
        self.member_id
    }

    pub const fn mode(&self) -> DagRunWorkspaceMode {
        self.mode
    }

    pub fn worktree_path(&self) -> &Path {
        &self.worktree_path
    }

    pub const fn provisioned_at(&self) -> TimestampMillis {
        self.provisioned_at
    }

    pub fn initial_tree_blake3(&self) -> &str {
        &self.initial_tree_blake3
    }

    pub const fn initial_file_count(&self) -> u64 {
        self.initial_file_count
    }

    pub fn input_commit_oid(&self) -> &str {
        &self.input_commit_oid
    }

    pub const fn source_scope_digest(&self) -> Option<[u8; 32]> {
        self.source_scope_digest
    }

    pub const fn completed(&self) -> Option<&DagRunMemberOutputReceipt> {
        self.completed.as_ref()
    }
}

/// Sealed capture receipt for one DAG run member's isolated workspace output.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunMemberOutputReceipt {
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    mode: DagRunWorkspaceMode,
    input_commit_oid: String,
    output_commit_oid: String,
    initial_tree_blake3: String,
    final_tree_blake3: String,
    final_file_count: u64,
    changed_paths: Vec<String>,
    diff_digest: [u8; 32],
    captured_at: TimestampMillis,
}

impl DagRunMemberOutputReceipt {
    pub const fn dag_run_id(&self) -> DagRunId {
        self.dag_run_id
    }

    pub const fn member_id(&self) -> DagRunMemberId {
        self.member_id
    }

    pub const fn mode(&self) -> DagRunWorkspaceMode {
        self.mode
    }

    pub fn input_commit_oid(&self) -> &str {
        &self.input_commit_oid
    }

    pub fn output_commit_oid(&self) -> &str {
        &self.output_commit_oid
    }

    pub fn initial_tree_blake3(&self) -> &str {
        &self.initial_tree_blake3
    }

    pub fn final_tree_blake3(&self) -> &str {
        &self.final_tree_blake3
    }

    pub const fn final_file_count(&self) -> u64 {
        self.final_file_count
    }

    pub fn changed_paths(&self) -> &[String] {
        &self.changed_paths
    }

    pub const fn diff_digest(&self) -> [u8; 32] {
        self.diff_digest
    }

    pub const fn captured_at(&self) -> TimestampMillis {
        self.captured_at
    }
}

/// Durable receipt for one exact scoped candidate admitted into an isolated Branch slot.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunCandidateAdmissionReceipt {
    workspace_id: WorkspaceId,
    activity_id: forge_domain::ActivityId,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    admission_id: DagRunCandidateAdmissionId,
    request_digest: [u8; 32],
    source_scope_digest: [u8; 32],
    baseline_tree_blake3: String,
    proposal_digest: [u8; 32],
    authorized_paths: Vec<String>,
    candidate_worktree_path: PathBuf,
    output: DagRunMemberOutputReceipt,
    admitted_at: TimestampMillis,
}

impl DagRunCandidateAdmissionReceipt {
    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn activity_id(&self) -> forge_domain::ActivityId {
        self.activity_id
    }

    pub const fn dag_run_id(&self) -> DagRunId {
        self.dag_run_id
    }

    pub const fn member_id(&self) -> DagRunMemberId {
        self.member_id
    }

    pub const fn admission_id(&self) -> DagRunCandidateAdmissionId {
        self.admission_id
    }

    pub const fn request_digest(&self) -> [u8; 32] {
        self.request_digest
    }

    pub const fn source_scope_digest(&self) -> [u8; 32] {
        self.source_scope_digest
    }

    pub fn baseline_tree_blake3(&self) -> &str {
        &self.baseline_tree_blake3
    }

    pub const fn proposal_digest(&self) -> [u8; 32] {
        self.proposal_digest
    }

    pub fn authorized_paths(&self) -> &[String] {
        &self.authorized_paths
    }

    pub fn candidate_worktree_path(&self) -> &Path {
        &self.candidate_worktree_path
    }

    pub const fn output(&self) -> &DagRunMemberOutputReceipt {
        &self.output
    }

    pub const fn admitted_at(&self) -> TimestampMillis {
        self.admitted_at
    }
}

/// Unpublished candidate staging state that must be consumed by the Forge control owner.
#[must_use]
#[derive(Debug)]
pub struct DagRunCandidatePreparation {
    prepared: candidate_admission::PreparedCandidate,
}

/// Read-only validation result published only after the owning Forge control
/// worker rechecks the exact Coordinator and member authority.
#[must_use]
#[derive(Debug)]
pub struct DagRunCandidateSettlementPreparation {
    prepared: candidate_settlement::PreparedCandidateSettlement,
}

/// Typed outcome of deterministic 3-way merge convergence across DAG run member outputs.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagRunConvergenceOutcome {
    Converged {
        converged_commit_oid: String,
        converged_tree_blake3: String,
        converged_diff_digest: [u8; 32],
        changed_files: Vec<String>,
    },
    Conflict {
        conflicting_member_id: DagRunMemberId,
        details: Vec<String>,
    },
}

/// Return whether `path` resolves inside the forbidden `/Volumes/256.SSD/RustBuild` root.
pub fn is_forbidden_ssd_worktree_path(path: &Path) -> bool {
    path_policy::is_forbidden_ssd_path(path)
}

/// Durable per-path settlement receipt for one explicitly approved scoped candidate.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagRunCandidateSettlementPathState {
    Absent,
    Present { content_digest: String, mode: u32 },
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunCandidateSettlementPathReceipt {
    path: String,
    preimage: DagRunCandidateSettlementPathState,
    postimage: DagRunCandidateSettlementPathState,
}

impl DagRunCandidateSettlementPathReceipt {
    pub fn path(&self) -> &str {
        &self.path
    }

    pub const fn preimage(&self) -> &DagRunCandidateSettlementPathState {
        &self.preimage
    }

    pub const fn postimage(&self) -> &DagRunCandidateSettlementPathState {
        &self.postimage
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunCandidateSettlementReceipt {
    workspace_id: WorkspaceId,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    admission_id: DagRunCandidateAdmissionId,
    settlement_id: DagRunCandidateSettlementId,
    request_digest: [u8; 32],
    admission_request_digest: [u8; 32],
    source_scope_digest: [u8; 32],
    baseline_tree_blake3: String,
    baseline_commit_oid: String,
    candidate_tree_blake3: String,
    candidate_commit_oid: String,
    proposal_digest: [u8; 32],
    candidate_diff_digest: [u8; 32],
    state: SettlementJournalState,
    settled_at: TimestampMillis,
    approved_paths: Vec<String>,
    path_states: Vec<DagRunCandidateSettlementPathReceipt>,
    upserted_paths: Vec<String>,
    deleted_paths: Vec<String>,
    settled_file_count: u64,
    recovery_paths: Vec<String>,
}

impl DagRunCandidateSettlementReceipt {
    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn dag_run_id(&self) -> DagRunId {
        self.dag_run_id
    }

    pub const fn member_id(&self) -> DagRunMemberId {
        self.member_id
    }

    pub const fn admission_id(&self) -> DagRunCandidateAdmissionId {
        self.admission_id
    }

    pub const fn settlement_id(&self) -> DagRunCandidateSettlementId {
        self.settlement_id
    }

    pub const fn request_digest(&self) -> [u8; 32] {
        self.request_digest
    }

    pub const fn admission_request_digest(&self) -> [u8; 32] {
        self.admission_request_digest
    }

    pub const fn source_scope_digest(&self) -> [u8; 32] {
        self.source_scope_digest
    }

    pub fn baseline_tree_blake3(&self) -> &str {
        &self.baseline_tree_blake3
    }

    pub fn baseline_commit_oid(&self) -> &str {
        &self.baseline_commit_oid
    }

    pub fn candidate_tree_blake3(&self) -> &str {
        &self.candidate_tree_blake3
    }

    pub fn candidate_commit_oid(&self) -> &str {
        &self.candidate_commit_oid
    }

    pub const fn proposal_digest(&self) -> [u8; 32] {
        self.proposal_digest
    }

    pub const fn candidate_diff_digest(&self) -> [u8; 32] {
        self.candidate_diff_digest
    }

    pub const fn state(&self) -> SettlementJournalState {
        self.state
    }

    pub const fn settled_at(&self) -> TimestampMillis {
        self.settled_at
    }

    pub fn approved_paths(&self) -> &[String] {
        &self.approved_paths
    }

    pub fn path_states(&self) -> &[DagRunCandidateSettlementPathReceipt] {
        &self.path_states
    }

    pub fn upserted_paths(&self) -> &[String] {
        &self.upserted_paths
    }

    pub fn deleted_paths(&self) -> &[String] {
        &self.deleted_paths
    }

    pub fn recovery_paths(&self) -> &[String] {
        &self.recovery_paths
    }

    pub const fn settled_file_count(&self) -> u64 {
        self.settled_file_count
    }
}

/// Receipt emitted by `settle_dag_run_workspace` and read back by `inspect_dag_run_settlement`.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRunSettlementReceipt {
    settlement_id: String,
    dag_run_id: DagRunId,
    state: SettlementJournalState,
    settled_at: TimestampMillis,
    baseline_commit_oid: String,
    converged_commit_oid: String,
    baseline_tree_blake3: String,
    settled_tree_blake3: String,
    converged_diff_digest: [u8; 32],
    settled_file_count: u64,
    upserted_paths: Vec<String>,
    deleted_paths: Vec<String>,
}

impl DagRunSettlementReceipt {
    pub fn settlement_id(&self) -> &str {
        &self.settlement_id
    }

    pub const fn dag_run_id(&self) -> DagRunId {
        self.dag_run_id
    }

    pub const fn state(&self) -> SettlementJournalState {
        self.state
    }

    pub const fn settled_at(&self) -> TimestampMillis {
        self.settled_at
    }

    pub fn baseline_commit_oid(&self) -> &str {
        &self.baseline_commit_oid
    }

    pub fn converged_commit_oid(&self) -> &str {
        &self.converged_commit_oid
    }

    pub fn baseline_tree_blake3(&self) -> &str {
        &self.baseline_tree_blake3
    }

    pub fn settled_tree_blake3(&self) -> &str {
        &self.settled_tree_blake3
    }

    pub const fn converged_diff_digest(&self) -> [u8; 32] {
        self.converged_diff_digest
    }

    pub const fn settled_file_count(&self) -> u64 {
        self.settled_file_count
    }

    pub fn upserted_paths(&self) -> &[String] {
        &self.upserted_paths
    }

    pub fn deleted_paths(&self) -> &[String] {
        &self.deleted_paths
    }
}

/// Typed failure modes for DAG run workspace isolation, capture, convergence, and settlement.
#[derive(Debug, Error)]
pub enum DagRunWorkspaceError {
    #[error("DAG run workspace I/O failed during {context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("DAG run workspace Git operation failed during {context}: {detail}")]
    GitCommandFailed {
        context: &'static str,
        detail: String,
    },
    #[error("DAG run workspace manifest at {} is corrupt: {reason}", path.display())]
    CorruptManifest { path: PathBuf, reason: &'static str },
    #[error("DAG run workspace relative path {path:?} is invalid")]
    InvalidRelativePath { path: String },
    #[error("DAG run scoped source input is invalid: {reason}")]
    InvalidScopedSource { reason: &'static str },
    #[error("DAG run scoped source exceeds its file or byte bounds")]
    ScopedSourceBounds,
    #[error("DAG run scoped source changed after its baseline was captured")]
    ScopedSourceChanged,
    #[error("DAG run scoped source does not match the pinned baseline")]
    ScopedSourceMismatch,
    #[error(
        "scoped DAG run workspaces are read-only until a per-member Forge lease fence is available"
    )]
    ScopedWriteModeDenied,
    #[error("DAG run candidate admission conflicts with a prior receipt or candidate tree")]
    CandidateAdmissionConflict,
    #[error(
        "DAG run candidate admission baseline or source scope does not match the pinned member"
    )]
    CandidateAdmissionBaselineMismatch,
    #[error("DAG run candidate admission proposal has no effective tree change")]
    CandidateAdmissionNoEffect,
    #[error("DAG run candidate admission path is outside the scoped repositories or is protected")]
    CandidateAdmissionPathDenied,
    #[error("DAG run candidate worktree changed after Forge admission")]
    CandidateAdmissionChanged,
    #[error("DAG run candidate admission rollback could not restore its exact preimage: {source}")]
    CandidateAdmissionRecoveryRequired {
        #[source]
        source: crate::CanonicalVerificationError,
    },
    #[error(transparent)]
    CandidateFilesystem(#[from] crate::CanonicalVerificationError),
    #[error("candidate settlement request conflicts with its durable path journal")]
    CandidateSettlementConflict,
    #[error("candidate settlement source or member baseline has drifted")]
    CandidateSettlementBaselineMismatch,
    #[error("candidate settlement approval paths or digests do not match the sealed candidate")]
    CandidateSettlementApprovalMismatch,
    #[error("candidate settlement journal exceeds its configured capacity")]
    CandidateSettlementJournalCapacity,
    #[error("candidate settlement needs recovery for paths {drifted_paths:?}")]
    CandidateSettlementRecoveryRequired {
        settlement_id: String,
        drifted_paths: Vec<String>,
    },
    #[error(transparent)]
    CandidateSettlementFilesystem(#[from] crate::ConfinedFilesystemError),
    #[error(
        "unsupported filesystem entry {path:?} in DAG run workspace tree (symlinks, hardlinks, cross-device, oversized, reserved, and special entries are forbidden)"
    )]
    UnsupportedWorkspaceEntry { path: String },
    #[error("DAG run runtime worktree root {} is forbidden under /Volumes/256.SSD/RustBuild", path.display())]
    ForbiddenSsdWorktreeRoot { path: PathBuf },
    #[error(
        "DAG run runtime worktree path {} must remain outside workspace root {}",
        path.display(),
        workspace_root.display()
    )]
    WorktreeInsideWorkspaceRoot {
        path: PathBuf,
        workspace_root: PathBuf,
    },
    #[error("DAG run external worktree root {} is invalid: {reason}", path.display())]
    InvalidExternalWorktreeRoot { path: PathBuf, reason: &'static str },
    #[error("DAG run {dag_run_id} has no pinned baseline")]
    BaselineNotPinned { dag_run_id: DagRunId },
    #[error("DAG run member {member_id} for run {dag_run_id} was not provisioned")]
    MemberWorkspaceNotProvisioned {
        dag_run_id: DagRunId,
        member_id: DagRunMemberId,
    },
    #[error(
        "DAG run member {member_id} for run {dag_run_id} was provisioned as {expected}, cannot re-provision as {actual}"
    )]
    MemberModeMismatch {
        dag_run_id: DagRunId,
        member_id: DagRunMemberId,
        expected: DagRunWorkspaceMode,
        actual: DagRunWorkspaceMode,
    },
    #[error(
        "DAG run Inherit member {member_id} for run {dag_run_id} mutated read-only view on paths {changed_paths:?}"
    )]
    InheritWorkspaceMutated {
        dag_run_id: DagRunId,
        member_id: DagRunMemberId,
        changed_paths: Vec<String>,
    },
    #[error(
        "DAG run Inherit member {member_id} for run {dag_run_id} cannot contribute candidate commits to convergence"
    )]
    InheritCannotContributeCandidate {
        dag_run_id: DagRunId,
        member_id: DagRunMemberId,
    },
    #[error(
        "DAG run convergence for run {dag_run_id} requires at least one Share or Branch candidate"
    )]
    EmptyConvergenceCandidates { dag_run_id: DagRunId },
    #[error(
        "DAG run convergence for run {dag_run_id} received duplicate candidate member {member_id}"
    )]
    DuplicateConvergenceMember {
        dag_run_id: DagRunId,
        member_id: DagRunMemberId,
    },
    #[error("DAG run convergence candidate {member_id} for run {dag_run_id} is invalid: {reason}")]
    ConvergenceCandidateMismatch {
        dag_run_id: DagRunId,
        member_id: DagRunMemberId,
        reason: &'static str,
    },
    #[error("DAG run settlement for run {dag_run_id} failed converged diff digest verification")]
    SettlementDiffDigestMismatch { dag_run_id: DagRunId },
    #[error("scoped DAG run candidates require explicit approved per-path settlement")]
    ScopedSettlementRequiresApproval,
    #[error(
        "DAG run settlement target drifted from pinned baseline for run {dag_run_id} on paths {modified_paths:?}"
    )]
    SettlementBaselineConflict {
        dag_run_id: DagRunId,
        modified_paths: Vec<String>,
    },
    #[error(
        "DAG run settlement {settlement_id} for run {dag_run_id} requires recovery due to drifted paths {drifted_paths:?}"
    )]
    SettlementRecoveryRequired {
        dag_run_id: DagRunId,
        settlement_id: String,
        drifted_paths: Vec<String>,
    },
    #[error(transparent)]
    StateLayout(#[from] StateLayoutError),
}

impl From<GitTreeStoreError> for DagRunWorkspaceError {
    fn from(error: GitTreeStoreError) -> Self {
        match error {
            GitTreeStoreError::Io { context, source } => Self::Io { context, source },
            GitTreeStoreError::GitCommandFailed { context, detail } => {
                Self::GitCommandFailed { context, detail }
            }
            GitTreeStoreError::CorruptManifest { path, reason } => {
                Self::CorruptManifest { path, reason }
            }
            GitTreeStoreError::InvalidRelativePath { path } => Self::InvalidRelativePath { path },
            GitTreeStoreError::UnsupportedWorkspaceEntry { path } => {
                Self::UnsupportedWorkspaceEntry { path }
            }
            GitTreeStoreError::StateLayout(err) => Self::StateLayout(err),
        }
    }
}

struct TempDirGuard(Option<PathBuf>);

impl TempDirGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Provision an isolated DAG run member workspace using the default non-SSD external worktree root.
pub fn provision_dag_run_member_workspace(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    mode: DagRunWorkspaceMode,
    candidate_commit_oid: Option<&str>,
    observed_at: TimestampMillis,
) -> Result<DagRunWorkspaceReceipt, DagRunWorkspaceError> {
    provision_dag_run_member_workspace_in(
        layout,
        None,
        None,
        dag_run_id,
        member_id,
        mode,
        candidate_commit_oid,
        observed_at,
    )
}

/// Provision an isolated DAG run member workspace under an explicit external worktrees root.
///
/// Rejects any path resolving inside `/Volumes/256.SSD/RustBuild` or inside `<workspace_root>`.
#[allow(clippy::too_many_arguments)]
pub fn provision_dag_run_member_workspace_in(
    layout: &ExistingWorkspaceStateLayout,
    external_worktrees_root: Option<&Path>,
    workspace_id: Option<WorkspaceId>,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    mode: DagRunWorkspaceMode,
    candidate_commit_oid: Option<&str>,
    observed_at: TimestampMillis,
) -> Result<DagRunWorkspaceReceipt, DagRunWorkspaceError> {
    provision_dag_run_member_workspace_scoped_in(
        layout,
        external_worktrees_root,
        workspace_id,
        dag_run_id,
        member_id,
        mode,
        candidate_commit_oid,
        observed_at,
        None,
    )
}

/// Provision a DAG-run member from an explicitly scoped multi-repository input.
/// Scoped workspaces are read-only until Forge can bind each writer to a durable
/// member-owned Writer Lease fence.
#[allow(clippy::too_many_arguments)]
pub fn provision_dag_run_member_workspace_scoped_in(
    layout: &ExistingWorkspaceStateLayout,
    external_worktrees_root: Option<&Path>,
    workspace_id: Option<WorkspaceId>,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    mode: DagRunWorkspaceMode,
    candidate_commit_oid: Option<&str>,
    observed_at: TimestampMillis,
    scoped_source: Option<&DagRunScopedSource>,
) -> Result<DagRunWorkspaceReceipt, DagRunWorkspaceError> {
    if scoped_source.is_some() && mode != DagRunWorkspaceMode::Inherit {
        return Err(DagRunWorkspaceError::ScopedWriteModeDenied);
    }
    let worktree_dir = resolve_dag_run_external_worktree_path(
        layout,
        external_worktrees_root,
        workspace_id,
        dag_run_id,
        member_id,
    )?;

    ensure_dag_git_store(layout)?;
    let (pinned, source_manifest) =
        pin_or_load_dag_run_baseline(layout, dag_run_id, observed_at, scoped_source)?;
    if source_manifest.is_some() && mode != DagRunWorkspaceMode::Inherit {
        return Err(DagRunWorkspaceError::ScopedWriteModeDenied);
    }

    let (input_commit_oid, input_manifest) = match candidate_commit_oid {
        Some(oid) => {
            let manifest = parse_tree_manifest_file(&commit_manifest_store_path(layout, oid))?;
            (oid.to_owned(), manifest)
        }
        None => (pinned.base_commit_oid, pinned.manifest),
    };

    if let Some(existing) = reuse_existing_member_workspace(
        layout,
        dag_run_id,
        member_id,
        mode,
        &input_commit_oid,
        source_manifest.as_ref().map(|source| source.scope.digest()),
    )? {
        return Ok(existing);
    }

    materialize_member_worktree(
        layout,
        dag_run_id,
        member_id,
        mode,
        &input_commit_oid,
        &input_manifest,
        &worktree_dir,
        observed_at,
    )?;

    if matches!(
        mode,
        DagRunWorkspaceMode::Share | DagRunWorkspaceMode::Branch
    ) {
        let git_dir = dag_git_store_dir(layout);
        let member_ref = dag_run_member_ref(dag_run_id, member_id);
        update_git_ref(&git_dir, &member_ref, &input_commit_oid, observed_at)?;
    }

    let member_meta_dir = member_metadata_dir(layout, dag_run_id, member_id);
    fs::create_dir_all(&member_meta_dir).map_err(|source| DagRunWorkspaceError::Io {
        context: "creating DAG run member metadata directory",
        source,
    })?;

    let initial_file_count = u64::try_from(input_manifest.entries.len()).unwrap_or(u64::MAX);
    let receipt = DagRunWorkspaceReceipt {
        dag_run_id,
        member_id,
        mode,
        worktree_path: worktree_dir,
        provisioned_at: observed_at,
        initial_tree_blake3: input_manifest.tree_blake3.clone(),
        initial_file_count,
        input_commit_oid,
        source_scope_digest: source_manifest.map(|source| source.scope.digest()),
        completed: None,
    };

    let manifest_bytes = encode_handoff_manifest(&receipt, &input_manifest);
    write_atomic_file(
        &member_meta_dir.join(HANDOFF_MANIFEST_NAME),
        &manifest_bytes,
    )?;
    Ok(receipt)
}

fn reuse_existing_member_workspace(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    mode: DagRunWorkspaceMode,
    input_commit_oid: &str,
    source_scope_digest: Option<[u8; 32]>,
) -> Result<Option<DagRunWorkspaceReceipt>, DagRunWorkspaceError> {
    let Some(existing) = inspect_dag_run_member_workspace(layout, dag_run_id, member_id)? else {
        return Ok(None);
    };
    if existing.mode != mode {
        return Err(DagRunWorkspaceError::MemberModeMismatch {
            dag_run_id,
            member_id,
            expected: existing.mode,
            actual: mode,
        });
    }
    if existing.input_commit_oid != input_commit_oid {
        return Err(DagRunWorkspaceError::CorruptManifest {
            path: member_metadata_dir(layout, dag_run_id, member_id).join(HANDOFF_MANIFEST_NAME),
            reason: "member input commit OID differs from existing handoff receipt",
        });
    }
    if existing.source_scope_digest != source_scope_digest {
        return Err(DagRunWorkspaceError::ScopedSourceMismatch);
    }
    if !existing.worktree_path.is_dir() {
        return Ok(None);
    }
    validate_external_worktree_path(&existing.worktree_path, layout.workspace_root())?;
    Ok(Some(existing))
}

#[allow(clippy::too_many_arguments)]
fn materialize_member_worktree(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    mode: DagRunWorkspaceMode,
    input_commit_oid: &str,
    input_manifest: &TreeManifest,
    worktree_dir: &Path,
    observed_at: TimestampMillis,
) -> Result<(), DagRunWorkspaceError> {
    let worktree_parent =
        worktree_dir
            .parent()
            .ok_or_else(|| DagRunWorkspaceError::CorruptManifest {
                path: worktree_dir.to_path_buf(),
                reason: "worktree path has no parent directory",
            })?;
    fs::create_dir_all(worktree_parent).map_err(|source| DagRunWorkspaceError::Io {
        context: "creating external DAG run worktree parent directory",
        source,
    })?;

    let nonce = next_staging_nonce();
    let staging_dir = worktree_parent.join(format!(
        ".dag-run-worktree.staging.{}.{nonce}",
        std::process::id()
    ));
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir).map_err(|source| DagRunWorkspaceError::Io {
            context: "cleaning stale DAG run staging worktree",
            source,
        })?;
    }
    fs::create_dir_all(&staging_dir).map_err(|source| DagRunWorkspaceError::Io {
        context: "creating DAG run staging worktree directory",
        source,
    })?;
    let mut staging_guard = TempDirGuard(Some(staging_dir.clone()));

    match mode {
        DagRunWorkspaceMode::Inherit | DagRunWorkspaceMode::Share => {
            if !input_manifest.entries.is_empty() {
                checkout_commit_to_dir(layout, input_commit_oid, &staging_dir)?;
            }
        }
        DagRunWorkspaceMode::Branch => initialize_standalone_branch_clone(
            layout,
            dag_run_id,
            member_id,
            input_commit_oid,
            &staging_dir,
            observed_at,
        )?,
    }

    let materialized_manifest = scan_tree_entries(&staging_dir)?;
    if materialized_manifest.tree_blake3 != input_manifest.tree_blake3 {
        return Err(DagRunWorkspaceError::CorruptManifest {
            path: staging_dir,
            reason: "materialized DAG run worktree digest did not match input commit manifest",
        });
    }

    if worktree_dir.exists() {
        fs::remove_dir_all(worktree_dir).map_err(|source| DagRunWorkspaceError::Io {
            context: "replacing partial DAG run worktree directory",
            source,
        })?;
    }
    fs::rename(&staging_dir, worktree_dir).map_err(|source| DagRunWorkspaceError::Io {
        context: "promoting DAG run staging worktree directory",
        source,
    })?;
    staging_guard.disarm();
    Ok(())
}

/// Inspect the durable receipt for one DAG run member workspace.
pub fn inspect_dag_run_member_workspace(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
) -> Result<Option<DagRunWorkspaceReceipt>, DagRunWorkspaceError> {
    let member_meta_dir = member_metadata_dir(layout, dag_run_id, member_id);
    let handoff_path = member_meta_dir.join(HANDOFF_MANIFEST_NAME);
    if !handoff_path.exists() {
        return Ok(None);
    }
    let (mut receipt, _) = parse_handoff_manifest(&handoff_path)?;
    if receipt.dag_run_id != dag_run_id || receipt.member_id != member_id {
        return Err(DagRunWorkspaceError::CorruptManifest {
            path: handoff_path,
            reason: "DAG run member handoff identity does not match directory path",
        });
    }
    let admission = read_candidate_admission(layout, dag_run_id, member_id)?;
    let completed_path = member_meta_dir.join(COMPLETED_MANIFEST_NAME);
    if completed_path.exists() {
        let completed = parse_completed_manifest(&completed_path)?;
        if completed.dag_run_id != dag_run_id
            || completed.member_id != member_id
            || (completed.mode != receipt.mode
                && admission
                    .as_ref()
                    .is_none_or(|record| record.receipt().output.mode != completed.mode))
        {
            return Err(DagRunWorkspaceError::CorruptManifest {
                path: completed_path,
                reason: "DAG run member completed receipt does not match handoff identity",
            });
        }
        receipt.completed = Some(completed);
    }
    if let Some(admission) = admission {
        validate_admitted_candidate(layout, &receipt, &admission)?;
        if receipt
            .completed
            .as_ref()
            .is_some_and(|completed| completed != &admission.receipt().output)
        {
            return Err(DagRunWorkspaceError::CorruptManifest {
                path: admission_manifest_path(layout, dag_run_id, member_id),
                reason: "completed member output does not match candidate admission",
            });
        }
        receipt.completed = Some(admission.receipt().output.clone());
    }
    Ok(Some(receipt))
}

/// Read the exact scoped source identity frozen for one DAG run, if present.
pub fn inspect_dag_run_scoped_source(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
) -> Result<Option<DagRunScopedSource>, DagRunWorkspaceError> {
    let baseline = load_dag_run_baseline(layout, dag_run_id)?;
    Ok(
        read_source_manifest(layout, dag_run_id, &baseline.manifest.tree_blake3)?
            .map(|source| source.scope),
    )
}

/// Read the immutable receipt for one admitted scoped candidate, if present.
pub fn inspect_dag_run_candidate_admission(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
) -> Result<Option<DagRunCandidateAdmissionReceipt>, DagRunWorkspaceError> {
    let Some(record) = read_candidate_admission(layout, dag_run_id, member_id)? else {
        return Ok(None);
    };
    let member = inspect_dag_run_member_workspace(layout, dag_run_id, member_id)?.ok_or(
        DagRunWorkspaceError::MemberWorkspaceNotProvisioned {
            dag_run_id,
            member_id,
        },
    )?;
    validate_admitted_candidate(layout, &member, &record)?;
    Ok(Some(record.receipt().clone()))
}

/// Admit an exact provider proposal into a separate Branch candidate slot.
/// The original `Inherit` member worktree remains immutable.
#[allow(clippy::too_many_arguments)]
pub fn prepare_dag_run_member_candidate(
    layout: &ExistingWorkspaceStateLayout,
    workspace_id: WorkspaceId,
    activity_id: forge_domain::ActivityId,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    admission_id: DagRunCandidateAdmissionId,
    expected_source_scope_digest: [u8; 32],
    expected_baseline_tree_blake3: &str,
    request_digest: [u8; 32],
    proposal: &DagRunCandidateProposal,
) -> Result<DagRunCandidatePreparation, DagRunWorkspaceError> {
    let member = inspect_dag_run_member_workspace(layout, dag_run_id, member_id)?.ok_or(
        DagRunWorkspaceError::MemberWorkspaceNotProvisioned {
            dag_run_id,
            member_id,
        },
    )?;
    if member.mode != DagRunWorkspaceMode::Inherit
        || member.source_scope_digest != Some(expected_source_scope_digest)
        || member.initial_tree_blake3 != expected_baseline_tree_blake3
    {
        return Err(DagRunWorkspaceError::CandidateAdmissionBaselineMismatch);
    }
    let source = read_source_manifest(layout, dag_run_id, &member.initial_tree_blake3)?
        .ok_or(DagRunWorkspaceError::ScopedSourceMismatch)?;
    if source.scope.digest() != expected_source_scope_digest {
        return Err(DagRunWorkspaceError::CandidateAdmissionBaselineMismatch);
    }
    verify_source_unchanged(layout, &source)?;
    let baseline = parse_tree_manifest_file(&commit_manifest_store_path(
        layout,
        &member.input_commit_oid,
    ))?;
    let current = scan_tree_entries(&member.worktree_path)?;
    if current.tree_blake3 != member.initial_tree_blake3 {
        return Err(DagRunWorkspaceError::InheritWorkspaceMutated {
            dag_run_id,
            member_id,
            changed_paths: diff_manifest_paths(&baseline, &current),
        });
    }
    for change in proposal.changes() {
        let path = change.path().as_path();
        if scoped_source::is_denied_path(path)
            || !source.scope.repositories().iter().any(|repository| {
                path.starts_with(repository.root().as_path()) && path != repository.root().as_path()
            })
        {
            return Err(DagRunWorkspaceError::CandidateAdmissionPathDenied);
        }
    }
    let prepared = candidate_admission::prepare_candidate(
        layout,
        workspace_id,
        activity_id,
        &member,
        admission_id,
        request_digest,
        expected_source_scope_digest,
        expected_baseline_tree_blake3,
        proposal,
    )?;
    Ok(DagRunCandidatePreparation { prepared })
}

/// Publish a prepared Branch candidate after Forge has freshly revalidated its authority.
pub fn publish_dag_run_member_candidate(
    layout: &ExistingWorkspaceStateLayout,
    preparation: DagRunCandidatePreparation,
    admitted_at: TimestampMillis,
) -> Result<DagRunCandidateAdmissionReceipt, DagRunWorkspaceError> {
    candidate_admission::publish_candidate(layout, preparation.prepared, admitted_at)
        .map(|record| record.receipt)
}

/// Prepare exact candidate settlement path CAS and source evidence without
/// writing the Workspace files.
pub fn prepare_dag_run_candidate_settlement(
    layout: &ExistingWorkspaceStateLayout,
    admission: &DagRunCandidateAdmissionReceipt,
    settlement_id: DagRunCandidateSettlementId,
    request_digest: [u8; 32],
    approved_paths: &[String],
) -> Result<DagRunCandidateSettlementPreparation, DagRunWorkspaceError> {
    candidate_settlement::prepare_candidate_settlement(
        layout,
        admission,
        settlement_id,
        request_digest,
        approved_paths,
    )
    .map(|prepared| DagRunCandidateSettlementPreparation { prepared })
}

/// Publish a prepared exact candidate settlement after Forge has freshly
/// revalidated Coordinator, session, Activity, source, and Writer Lease state.
pub fn publish_dag_run_candidate_settlement(
    layout: &ExistingWorkspaceStateLayout,
    preparation: DagRunCandidateSettlementPreparation,
    settled_at: TimestampMillis,
) -> Result<DagRunCandidateSettlementReceipt, DagRunWorkspaceError> {
    candidate_settlement::publish_candidate_settlement(layout, preparation.prepared, settled_at)
}

/// Inspect one exact candidate settlement journal without applying any file effects.
pub fn inspect_dag_run_candidate_settlement(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    settlement_id: DagRunCandidateSettlementId,
) -> Result<Option<DagRunCandidateSettlementReceipt>, DagRunWorkspaceError> {
    candidate_settlement::inspect_candidate_settlement(layout, dag_run_id, member_id, settlement_id)
}

/// Revalidate every declared repository HEAD and selected tracked/untracked
/// input against the immutable scoped baseline.
pub fn verify_dag_run_scoped_source_unchanged(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
) -> Result<(), DagRunWorkspaceError> {
    let baseline = load_dag_run_baseline(layout, dag_run_id)?;
    if let Some(source) = read_source_manifest(layout, dag_run_id, &baseline.manifest.tree_blake3)?
    {
        verify_source_unchanged(layout, &source)?;
    }
    Ok(())
}

/// Capture and seal the output state of a DAG run member's external workspace.
///
/// - `Inherit`: refuses capture with `InheritWorkspaceMutated` if any file was added,
///   modified, or deleted, and never creates a divergent commit or `member/<id>` ref.
/// - `Share`: commits resulting tree into `dag-store.git` under
///   `refs/forge/dag-run/<dag_run_id>/member/<member_id>` and computes canonical `diff_digest`.
/// - `Branch`: imports the standalone clone's working tree back into `dag-store.git` under
///   `refs/forge/dag-run/<dag_run_id>/member/<member_id>`.
pub fn capture_dag_run_member_output(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    captured_at: TimestampMillis,
) -> Result<DagRunMemberOutputReceipt, DagRunWorkspaceError> {
    let active_receipt = inspect_dag_run_member_workspace(layout, dag_run_id, member_id)?.ok_or(
        DagRunWorkspaceError::MemberWorkspaceNotProvisioned {
            dag_run_id,
            member_id,
        },
    )?;
    if active_receipt.source_scope_digest.is_some() {
        let source = read_source_manifest(layout, dag_run_id, &active_receipt.initial_tree_blake3)?
            .ok_or(DagRunWorkspaceError::ScopedSourceMismatch)?;
        verify_source_unchanged(layout, &source)?;
        if active_receipt.mode != DagRunWorkspaceMode::Inherit {
            return Err(DagRunWorkspaceError::ScopedWriteModeDenied);
        }
    }
    if let Some(admission) = read_candidate_admission(layout, dag_run_id, member_id)? {
        validate_admitted_candidate(layout, &active_receipt, &admission)?;
        return Ok(admission.receipt().output.clone());
    }
    validate_external_worktree_path(&active_receipt.worktree_path, layout.workspace_root())?;
    reject_external_worktree_scratch_target(
        &active_receipt.worktree_path,
        layout.workspace_root(),
    )?;
    ensure_dag_git_store(layout)?;

    let input_manifest = parse_tree_manifest_file(&commit_manifest_store_path(
        layout,
        &active_receipt.input_commit_oid,
    ))?;
    let final_manifest = scan_tree_entries(&active_receipt.worktree_path)?;
    let changed_paths = diff_manifest_paths(&input_manifest, &final_manifest);
    let diff_digest =
        compute_transition_diff_digest_for_paths(&input_manifest, &final_manifest, &changed_paths);

    let output_commit_oid = match active_receipt.mode {
        DagRunWorkspaceMode::Inherit => {
            if !changed_paths.is_empty()
                || final_manifest.tree_blake3 != active_receipt.initial_tree_blake3
            {
                return Err(DagRunWorkspaceError::InheritWorkspaceMutated {
                    dag_run_id,
                    member_id,
                    changed_paths,
                });
            }
            active_receipt.input_commit_oid.clone()
        }
        DagRunWorkspaceMode::Share | DagRunWorkspaceMode::Branch => {
            let member_ref = dag_run_member_ref(dag_run_id, member_id);
            if changed_paths.is_empty()
                && final_manifest.tree_blake3 == active_receipt.initial_tree_blake3
            {
                let git_dir = dag_git_store_dir(layout);
                update_git_ref(
                    &git_dir,
                    &member_ref,
                    &active_receipt.input_commit_oid,
                    captured_at,
                )?;
                active_receipt.input_commit_oid.clone()
            } else {
                commit_manifest_from_dir(
                    layout,
                    &active_receipt.worktree_path,
                    &final_manifest,
                    std::slice::from_ref(&active_receipt.input_commit_oid),
                    Some(&member_ref),
                    &format!("forge dag-run {dag_run_id} member {member_id} output"),
                    captured_at,
                )?
            }
        }
    };

    let output_receipt = DagRunMemberOutputReceipt {
        dag_run_id,
        member_id,
        mode: active_receipt.mode,
        input_commit_oid: active_receipt.input_commit_oid,
        output_commit_oid,
        initial_tree_blake3: active_receipt.initial_tree_blake3,
        final_tree_blake3: final_manifest.tree_blake3,
        final_file_count: u64::try_from(final_manifest.entries.len()).unwrap_or(u64::MAX),
        changed_paths,
        diff_digest,
        captured_at,
    };

    let completed_path =
        member_metadata_dir(layout, dag_run_id, member_id).join(COMPLETED_MANIFEST_NAME);
    write_atomic_file(&completed_path, &encode_completed_manifest(&output_receipt))?;
    Ok(output_receipt)
}

/// Deterministically 3-way merge ordered `Share`/`Branch` member `output_commit_oid`s
/// in `dag-store.git` starting from `baseline_commit_oid`.
///
/// Rejects any `Inherit` candidate, empty candidate list, duplicate member IDs, or
/// cross-run receipts. Returns `DagRunConvergenceOutcome::Conflict` on merge conflict.
pub fn converge_dag_run_candidates(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    candidates: &[DagRunMemberOutputReceipt],
    observed_at: TimestampMillis,
) -> Result<DagRunConvergenceOutcome, DagRunWorkspaceError> {
    if candidates.is_empty() {
        return Err(DagRunWorkspaceError::EmptyConvergenceCandidates { dag_run_id });
    }
    ensure_dag_git_store(layout)?;
    let pinned = load_dag_run_baseline(layout, dag_run_id)?;
    let verified_candidates = validate_convergence_candidates(layout, dag_run_id, candidates)?;

    let git_dir = dag_git_store_dir(layout);
    let base_oid = pinned.base_commit_oid.as_str();
    let mut acc_commit_oid = base_oid.to_owned();
    let mut acc_manifest: Cow<'_, TreeManifest> = Cow::Borrowed(&pinned.manifest);

    for (candidate, right_manifest) in verified_candidates {
        if candidate.output_commit_oid == acc_commit_oid || candidate.output_commit_oid == base_oid
        {
            continue;
        }
        if acc_commit_oid == base_oid && candidate.input_commit_oid == base_oid {
            acc_commit_oid.clone_from(&candidate.output_commit_oid);
            acc_manifest = Cow::Owned(right_manifest);
            continue;
        }
        match merge_candidate_into_accumulator(
            layout,
            &git_dir,
            dag_run_id,
            &acc_commit_oid,
            acc_manifest.as_ref(),
            candidate,
            &right_manifest,
            observed_at,
        )? {
            CandidateMergeStep::Merged {
                commit_oid,
                manifest,
            } => {
                acc_commit_oid = commit_oid;
                acc_manifest = Cow::Owned(manifest);
            }
            CandidateMergeStep::Conflict(details) => {
                return Ok(DagRunConvergenceOutcome::Conflict {
                    conflicting_member_id: candidate.member_id,
                    details,
                });
            }
        }
    }

    let converged_ref = dag_run_converged_ref(dag_run_id);
    update_git_ref(&git_dir, &converged_ref, &acc_commit_oid, observed_at)?;

    let changed_files = diff_manifest_paths(&pinned.manifest, acc_manifest.as_ref());
    let converged_diff_digest = compute_transition_diff_digest_for_paths(
        &pinned.manifest,
        acc_manifest.as_ref(),
        &changed_files,
    );
    let converged_tree_blake3 = match acc_manifest {
        Cow::Borrowed(manifest) => manifest.tree_blake3.clone(),
        Cow::Owned(manifest) => manifest.tree_blake3,
    };

    Ok(DagRunConvergenceOutcome::Converged {
        converged_commit_oid: acc_commit_oid,
        converged_tree_blake3,
        converged_diff_digest,
        changed_files,
    })
}

fn validate_convergence_candidates<'a>(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    candidates: &'a [DagRunMemberOutputReceipt],
) -> Result<Vec<(&'a DagRunMemberOutputReceipt, TreeManifest)>, DagRunWorkspaceError> {
    let mut seen_members = BTreeSet::new();
    let mut verified = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if candidate.dag_run_id != dag_run_id {
            return Err(DagRunWorkspaceError::ConvergenceCandidateMismatch {
                dag_run_id,
                member_id: candidate.member_id,
                reason: "candidate belongs to a different DAG run",
            });
        }
        if !seen_members.insert(candidate.member_id) {
            return Err(DagRunWorkspaceError::DuplicateConvergenceMember {
                dag_run_id,
                member_id: candidate.member_id,
            });
        }
        if candidate.mode == DagRunWorkspaceMode::Inherit {
            return Err(DagRunWorkspaceError::InheritCannotContributeCandidate {
                dag_run_id,
                member_id: candidate.member_id,
            });
        }
        let manifest = parse_tree_manifest_file(&commit_manifest_store_path(
            layout,
            &candidate.output_commit_oid,
        ))?;
        if manifest.tree_blake3 != candidate.final_tree_blake3 {
            return Err(DagRunWorkspaceError::ConvergenceCandidateMismatch {
                dag_run_id,
                member_id: candidate.member_id,
                reason: "candidate commit manifest digest does not match output receipt",
            });
        }
        verified.push((candidate, manifest));
    }
    Ok(verified)
}

enum CandidateMergeStep {
    Merged {
        commit_oid: String,
        manifest: TreeManifest,
    },
    Conflict(Vec<String>),
}

#[allow(clippy::too_many_arguments)]
fn merge_candidate_into_accumulator(
    layout: &ExistingWorkspaceStateLayout,
    git_dir: &Path,
    dag_run_id: DagRunId,
    acc_commit_oid: &str,
    acc_manifest: &TreeManifest,
    candidate: &DagRunMemberOutputReceipt,
    right_manifest: &TreeManifest,
    observed_at: TimestampMillis,
) -> Result<CandidateMergeStep, DagRunWorkspaceError> {
    let merge_bases = run_git_merge_base_all(
        git_dir,
        acc_commit_oid,
        &candidate.output_commit_oid,
        observed_at,
    )?;
    if merge_bases.len() != 1 {
        return Ok(CandidateMergeStep::Conflict(vec![
            "<ambiguous-merge-base>".to_owned(),
        ]));
    }
    let base_manifest =
        parse_tree_manifest_file(&commit_manifest_store_path(layout, &merge_bases[0]))?;

    let merged_tree_oid =
        match run_git_merge_tree(git_dir, acc_commit_oid, &candidate.output_commit_oid)? {
            Ok(tree_oid) => tree_oid,
            Err(details) => return Ok(CandidateMergeStep::Conflict(details)),
        };

    let (merged_manifest, manifest_conflicts) = three_way_merge_manifests(
        git_dir,
        &merged_tree_oid,
        &base_manifest,
        acc_manifest,
        right_manifest,
    )?;
    if !manifest_conflicts.is_empty() {
        return Ok(CandidateMergeStep::Conflict(manifest_conflicts));
    }

    let parents = [acc_commit_oid, candidate.output_commit_oid.as_str()];
    let merged_commit_oid = create_git_commit(
        git_dir,
        &merged_tree_oid,
        &parents,
        &format!(
            "forge dag-run {dag_run_id} 3-way merge member {}",
            candidate.member_id
        ),
        observed_at,
    )?;
    write_atomic_file(
        &commit_manifest_store_path(layout, &merged_commit_oid),
        &encode_tree_manifest_file(&merged_manifest),
    )?;
    Ok(CandidateMergeStep::Merged {
        commit_oid: merged_commit_oid,
        manifest: merged_manifest,
    })
}

/// Settle a DAG run converged tree into `<workspace_root>` with strict `Preimage CAS`
/// and a crash-safe `Prepared -> Applied` settlement journal under
/// `.heterarchy-forge/recovery/dag-run-settlements/<dag_run_id>/settlement.journal`.
pub fn settle_dag_run_workspace(
    layout: &ExistingWorkspaceStateLayout,
    settlement_id: &str,
    dag_run_id: DagRunId,
    converged_commit_oid: &str,
    expected_diff_digest: Option<[u8; 32]>,
    settled_at: TimestampMillis,
) -> Result<DagRunSettlementReceipt, DagRunWorkspaceError> {
    let pinned = load_dag_run_baseline(layout, dag_run_id)?;
    if read_source_manifest(layout, dag_run_id, &pinned.manifest.tree_blake3)?.is_some() {
        return Err(DagRunWorkspaceError::ScopedSettlementRequiresApproval);
    }
    settle_dag_run_to_directory(
        layout,
        &pinned,
        settlement_id,
        dag_run_id,
        layout.workspace_root(),
        converged_commit_oid,
        expected_diff_digest,
        settled_at,
    )
}

/// Inspect the durable settlement receipt for `dag_run_id`, if present.
pub fn inspect_dag_run_settlement(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
) -> Result<Option<DagRunSettlementReceipt>, DagRunWorkspaceError> {
    let journal_path = dag_run_settlement_dir(layout, dag_run_id).join(SETTLEMENT_JOURNAL_NAME);
    if !journal_path.exists() {
        return Ok(None);
    }
    parse_settlement_journal(&journal_path).map(Some)
}

/// Remove all DAG run workspace manifests, baselines, settlement journals, git refs,
/// and external worktrees for `dag_run_id`.
pub fn purge_dag_run_workspaces(
    layout: &ExistingWorkspaceStateLayout,
    external_worktrees_root: Option<&Path>,
    workspace_id: Option<WorkspaceId>,
    dag_run_id: DagRunId,
) -> Result<(), DagRunWorkspaceError> {
    let run_meta_dir = dag_run_metadata_dir(layout, dag_run_id);
    if run_meta_dir.exists() {
        fs::remove_dir_all(&run_meta_dir).map_err(|source| DagRunWorkspaceError::Io {
            context: "removing DAG run workspace metadata",
            source,
        })?;
    }
    let settlement_dir = dag_run_settlement_dir(layout, dag_run_id);
    if settlement_dir.exists() {
        fs::remove_dir_all(&settlement_dir).map_err(|source| DagRunWorkspaceError::Io {
            context: "removing DAG run settlement journal",
            source,
        })?;
    }
    if let Ok(scope_root) = resolve_dag_run_scope_dir(layout, external_worktrees_root, workspace_id)
    {
        let external_run_dir = scope_root.join(dag_run_id.to_string());
        if external_run_dir.exists() {
            let _ = fs::remove_dir_all(&external_run_dir);
        }
    }
    let git_dir = dag_git_store_dir(layout);
    if git_dir.join("HEAD").exists() {
        let prefix = format!("refs/forge/dag-run/{dag_run_id}/");
        if let Ok(dummy_ts) = TimestampMillis::new(1)
            && let Ok(refs_raw) = run_git_in_workdir(
                &git_dir,
                &["for-each-ref", "--format=%(refname)", &prefix],
                dummy_ts,
            )
        {
            for ref_name in refs_raw.lines().map(str::trim).filter(|r| !r.is_empty()) {
                let _ = delete_git_ref(&git_dir, ref_name, dummy_ts);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn settle_dag_run_to_directory(
    layout: &ExistingWorkspaceStateLayout,
    pinned: &PinnedBaseline,
    settlement_id: &str,
    dag_run_id: DagRunId,
    target_dir: &Path,
    converged_commit_oid: &str,
    expected_diff_digest: Option<[u8; 32]>,
    settled_at: TimestampMillis,
) -> Result<DagRunSettlementReceipt, DagRunWorkspaceError> {
    ensure_dag_git_store(layout)?;
    let candidate_manifest =
        parse_tree_manifest_file(&commit_manifest_store_path(layout, converged_commit_oid))?;
    let changed_paths = diff_manifest_paths(&pinned.manifest, &candidate_manifest);
    let converged_diff_digest = compute_transition_diff_digest_for_paths(
        &pinned.manifest,
        &candidate_manifest,
        &changed_paths,
    );
    if let Some(expected) = expected_diff_digest
        && expected != converged_diff_digest
    {
        return Err(DagRunWorkspaceError::SettlementDiffDigestMismatch { dag_run_id });
    }

    let (upserted_paths, deleted_paths) =
        compute_manifest_delta(&pinned.manifest, &candidate_manifest);
    let settlement_dir = dag_run_settlement_dir(layout, dag_run_id);
    fs::create_dir_all(&settlement_dir).map_err(|source| DagRunWorkspaceError::Io {
        context: "creating DAG run settlement recovery directory",
        source,
    })?;
    let journal_path = settlement_dir.join(SETTLEMENT_JOURNAL_NAME);

    if let Some(applied) = verify_settlement_journal_or_preimage(
        &journal_path,
        pinned,
        &candidate_manifest,
        dag_run_id,
        target_dir,
        converged_commit_oid,
    )? {
        return Ok(applied);
    }

    let prepared_receipt = DagRunSettlementReceipt {
        settlement_id: settlement_id.to_owned(),
        dag_run_id,
        state: SettlementJournalState::Prepared,
        settled_at,
        baseline_commit_oid: pinned.base_commit_oid.clone(),
        converged_commit_oid: converged_commit_oid.to_owned(),
        baseline_tree_blake3: pinned.manifest.tree_blake3.clone(),
        settled_tree_blake3: candidate_manifest.tree_blake3.clone(),
        converged_diff_digest,
        settled_file_count: u64::try_from(candidate_manifest.entries.len()).unwrap_or(u64::MAX),
        upserted_paths,
        deleted_paths,
    };
    write_atomic_file(&journal_path, &encode_settlement_journal(&prepared_receipt))?;

    apply_candidate_to_dir(
        layout,
        &settlement_dir,
        target_dir,
        converged_commit_oid,
        &candidate_manifest,
        &prepared_receipt.upserted_paths,
        &prepared_receipt.deleted_paths,
    )?;

    let post_tree = scan_tree_entries(target_dir)?;
    if post_tree.tree_blake3 != candidate_manifest.tree_blake3 {
        let drifted_paths = diff_manifest_paths(&candidate_manifest, &post_tree);
        let recovery_receipt = DagRunSettlementReceipt {
            state: SettlementJournalState::RecoveryRequired,
            ..prepared_receipt
        };
        let _ = write_atomic_file(&journal_path, &encode_settlement_journal(&recovery_receipt));
        return Err(DagRunWorkspaceError::SettlementRecoveryRequired {
            dag_run_id,
            settlement_id: recovery_receipt.settlement_id,
            drifted_paths,
        });
    }

    let applied_receipt = DagRunSettlementReceipt {
        state: SettlementJournalState::Applied,
        ..prepared_receipt
    };
    write_atomic_file(&journal_path, &encode_settlement_journal(&applied_receipt))?;
    Ok(applied_receipt)
}

fn verify_settlement_journal_or_preimage(
    journal_path: &Path,
    pinned: &PinnedBaseline,
    candidate_manifest: &TreeManifest,
    dag_run_id: DagRunId,
    target_dir: &Path,
    converged_commit_oid: &str,
) -> Result<Option<DagRunSettlementReceipt>, DagRunWorkspaceError> {
    let current_tree = scan_tree_entries(target_dir)?;
    if !journal_path.exists() {
        if current_tree.tree_blake3 != pinned.manifest.tree_blake3 {
            let modified_paths = diff_manifest_paths(&pinned.manifest, &current_tree);
            return Err(DagRunWorkspaceError::SettlementBaselineConflict {
                dag_run_id,
                modified_paths,
            });
        }
        return Ok(None);
    }

    let existing = parse_settlement_journal(journal_path)?;
    match existing.state {
        SettlementJournalState::Applied => {
            if current_tree.tree_blake3 != existing.settled_tree_blake3 {
                let modified_paths = diff_manifest_paths(candidate_manifest, &current_tree);
                return Err(DagRunWorkspaceError::SettlementBaselineConflict {
                    dag_run_id,
                    modified_paths,
                });
            }
            if existing.converged_commit_oid != converged_commit_oid {
                return Err(DagRunWorkspaceError::SettlementDiffDigestMismatch { dag_run_id });
            }
            Ok(Some(existing))
        }
        SettlementJournalState::RecoveryRequired => {
            let drifted_paths =
                find_drifted_paths(&pinned.manifest, candidate_manifest, &current_tree);
            Err(DagRunWorkspaceError::SettlementRecoveryRequired {
                dag_run_id,
                settlement_id: existing.settlement_id,
                drifted_paths,
            })
        }
        SettlementJournalState::Prepared => {
            if existing.converged_commit_oid != converged_commit_oid {
                return Err(DagRunWorkspaceError::SettlementDiffDigestMismatch { dag_run_id });
            }
            let drifted_paths =
                find_drifted_paths(&pinned.manifest, candidate_manifest, &current_tree);
            if !drifted_paths.is_empty() {
                let recovery_receipt = DagRunSettlementReceipt {
                    state: SettlementJournalState::RecoveryRequired,
                    ..existing
                };
                let _ =
                    write_atomic_file(journal_path, &encode_settlement_journal(&recovery_receipt));
                return Err(DagRunWorkspaceError::SettlementRecoveryRequired {
                    dag_run_id,
                    settlement_id: recovery_receipt.settlement_id,
                    drifted_paths,
                });
            }
            Ok(None)
        }
    }
}

fn initialize_standalone_branch_clone(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
    input_commit_oid: &str,
    staging_dir: &Path,
    observed_at: TimestampMillis,
) -> Result<(), DagRunWorkspaceError> {
    let git_dir = dag_git_store_dir(layout);
    let staging_arg =
        staging_dir
            .to_str()
            .ok_or_else(|| DagRunWorkspaceError::InvalidExternalWorktreeRoot {
                path: staging_dir.to_path_buf(),
                reason: "staging path is not valid UTF-8",
            })?;
    let init_out = Command::new(FORGE_GIT_PROGRAM)
        .args([
            "init",
            "--quiet",
            "--initial-branch=dag-run-member",
            staging_arg,
        ])
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .map_err(|source| DagRunWorkspaceError::Io {
            context: "spawning git init for DAG run Branch clone",
            source,
        })?;
    if !init_out.status.success() {
        return Err(DagRunWorkspaceError::GitCommandFailed {
            context: "git init branch clone",
            detail: String::from_utf8_lossy(&init_out.stderr).trim().to_owned(),
        });
    }

    run_git_in_workdir(staging_dir, &["config", "user.name", "Forge"], observed_at)?;
    run_git_in_workdir(
        staging_dir,
        &["config", "user.email", "forge@heterarchy.local"],
        observed_at,
    )?;

    let input_ref = format!("refs/forge/dag-run/{dag_run_id}/member-input/{member_id}");
    update_git_ref(&git_dir, &input_ref, input_commit_oid, observed_at)?;
    let git_dir_str =
        git_dir
            .to_str()
            .ok_or_else(|| DagRunWorkspaceError::InvalidExternalWorktreeRoot {
                path: git_dir.clone(),
                reason: "dag-store.git path is not valid UTF-8",
            })?;
    let refspec = format!("+{input_ref}:refs/remotes/forge/member-input");
    let fetch_res = run_git_in_workdir(
        staging_dir,
        &["fetch", "--quiet", "--no-tags", git_dir_str, &refspec],
        observed_at,
    );
    let _ = delete_git_ref(&git_dir, &input_ref, observed_at);
    fetch_res?;

    run_git_in_workdir(
        staging_dir,
        &[
            "checkout",
            "--quiet",
            "-B",
            "dag-run-member",
            "refs/remotes/forge/member-input",
        ],
        observed_at,
    )?;
    run_git_in_workdir(
        staging_dir,
        &["update-ref", "-d", "refs/remotes/forge/member-input"],
        observed_at,
    )?;
    Ok(())
}

fn pin_or_load_dag_run_baseline(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    observed_at: TimestampMillis,
    scoped_source: Option<&DagRunScopedSource>,
) -> Result<(PinnedBaseline, Option<ScopedSourceManifest>), DagRunWorkspaceError> {
    let path = baseline_manifest_path(layout, dag_run_id);
    if path.exists() {
        let (pinned, baseline_scope_digest) = parse_baseline_manifest(&path)?;
        let source = read_source_manifest(layout, dag_run_id, &pinned.manifest.tree_blake3)?;
        if baseline_scope_digest != source.as_ref().map(|value| value.scope.digest()) {
            return Err(DagRunWorkspaceError::ScopedSourceMismatch);
        }
        match (scoped_source, source.as_ref()) {
            (Some(requested), Some(existing)) if requested.digest() == existing.scope.digest() => {
                verify_source_unchanged(layout, existing)?;
            }
            (Some(_), _) => return Err(DagRunWorkspaceError::ScopedSourceMismatch),
            (None, Some(existing)) => verify_source_unchanged(layout, existing)?,
            (None, None) => {}
        }
        return Ok((pinned, source));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| DagRunWorkspaceError::Io {
            context: "creating DAG run baseline manifest directory",
            source,
        })?;
    }
    if scoped_source.is_none() && scoped_source::source_manifest_path(layout, dag_run_id).exists() {
        return Err(DagRunWorkspaceError::ScopedSourceMismatch);
    }

    let (pinned, source) = if let Some(scoped_source) = scoped_source {
        let sidecar = scoped_source::source_manifest_path(layout, dag_run_id);
        if sidecar.exists() {
            return Err(DagRunWorkspaceError::ScopedSourceMismatch);
        }
        let (pinned, source) =
            prepare_scoped_baseline(layout, dag_run_id, observed_at, scoped_source)?;
        (pinned, Some(source))
    } else {
        let source_dir = layout.workspace_root();
        let manifest = scan_tree_entries(source_dir)?;
        let base_ref = dag_run_base_ref(dag_run_id);
        let base_commit_oid = commit_manifest_from_dir(
            layout,
            source_dir,
            &manifest,
            &[],
            Some(&base_ref),
            &format!("forge dag-run baseline {dag_run_id}"),
            observed_at,
        )?;
        (
            PinnedBaseline {
                base_commit_oid,
                manifest,
            },
            None,
        )
    };
    let bytes = encode_baseline_manifest(
        dag_run_id,
        observed_at,
        &pinned,
        source.as_ref().map(|value| value.scope.digest()),
    );
    write_atomic_file(&path, &bytes)?;
    Ok((pinned, source))
}

fn load_dag_run_baseline(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
) -> Result<PinnedBaseline, DagRunWorkspaceError> {
    let path = baseline_manifest_path(layout, dag_run_id);
    if !path.exists() {
        return Err(DagRunWorkspaceError::BaselineNotPinned { dag_run_id });
    }
    let (pinned, expected_scope_digest) = parse_baseline_manifest(&path)?;
    let source = read_source_manifest(layout, dag_run_id, &pinned.manifest.tree_blake3)?;
    if expected_scope_digest != source.as_ref().map(|value| value.scope.digest()) {
        return Err(DagRunWorkspaceError::ScopedSourceMismatch);
    }
    Ok(pinned)
}
