//! Typed wire projections shared between Forge backend DAG run command responses
//! and the official `ForgeHttpClient` DAG run adapter.

use forge_domain::{DagRunScopedSource, DagRunWorkspaceMode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ops::effect_facts::wire::{EffectFactWire, dag_run_settled_wire};
use crate::persistence::DagRunSettledOutboxEntry;

/// Serializable repository scope used to launch an immutable scoped DAG-run input.
#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunScopedRepositoryWire {
    pub root: String,
    pub expected_head_commit_oid: String,
    #[serde(default)]
    pub untracked_paths: Vec<String>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunScopedSourceWire {
    pub repositories: Vec<DagRunScopedRepositoryWire>,
}

impl DagRunScopedSourceWire {
    pub fn from_domain(source: &DagRunScopedSource) -> Option<Self> {
        Some(Self {
            repositories: source
                .repositories()
                .iter()
                .map(|repository| {
                    Some(DagRunScopedRepositoryWire {
                        root: repository.root().as_path().to_str()?.to_owned(),
                        expected_head_commit_oid: crate::ops::encode_hex(
                            repository.expected_head().object_id().as_bytes(),
                        ),
                        untracked_paths: repository
                            .untracked_paths()
                            .iter()
                            .map(|path| path.as_path().to_str().map(str::to_owned))
                            .collect::<Option<Vec<_>>>()?,
                    })
                })
                .collect::<Option<Vec<_>>>()?,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunConvergenceCandidateDto {
    pub member_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_output_commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_diff_digest: Option<String>,
}

#[must_use]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DagRunWorkspaceModeWire {
    Inherit,
    Share,
    Branch,
}

impl DagRunWorkspaceModeWire {
    pub const fn from_domain(mode: DagRunWorkspaceMode) -> Self {
        match mode {
            DagRunWorkspaceMode::Inherit => Self::Inherit,
            DagRunWorkspaceMode::Share => Self::Share,
            DagRunWorkspaceMode::Branch => Self::Branch,
        }
    }

    pub const fn into_domain(self) -> DagRunWorkspaceMode {
        match self {
            Self::Inherit => DagRunWorkspaceMode::Inherit,
            Self::Share => DagRunWorkspaceMode::Share,
            Self::Branch => DagRunWorkspaceMode::Branch,
        }
    }
}

#[must_use]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SettlementJournalStateWire {
    Prepared,
    Applied,
    RecoveryRequired,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunMemberOutputWire {
    pub dag_run_id: Uuid,
    pub member_id: Uuid,
    pub mode: DagRunWorkspaceModeWire,
    pub input_commit_oid: String,
    pub output_commit_oid: String,
    pub initial_tree_blake3: String,
    pub final_tree_blake3: String,
    pub final_file_count: u64,
    pub changed_paths: Vec<String>,
    pub diff_digest: String,
    pub captured_at_ms: i64,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunCandidateAdmissionReceiptWire {
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub dag_run_id: Uuid,
    pub member_id: Uuid,
    pub admission_id: Uuid,
    pub request_digest: String,
    pub source_scope_digest: String,
    pub baseline_tree_blake3: String,
    pub proposal_digest: String,
    pub authorized_paths: Vec<String>,
    pub candidate_worktree_path: String,
    pub output: DagRunMemberOutputWire,
    pub admitted_at_ms: i64,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunCandidateAdmissionGetWire {
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub dag_run_id: Uuid,
    pub member_id: Uuid,
    pub admission_id: Uuid,
    pub found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<DagRunCandidateAdmissionReceiptWire>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum DagRunCandidateSettlementPathStateWire {
    Absent,
    Present { content_digest: String, mode: u32 },
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunCandidateSettlementPathReceiptWire {
    pub path: String,
    pub preimage: DagRunCandidateSettlementPathStateWire,
    pub postimage: DagRunCandidateSettlementPathStateWire,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunCandidateSettlementReceiptWire {
    pub workspace_id: Uuid,
    pub dag_run_id: Uuid,
    pub member_id: Uuid,
    pub admission_id: Uuid,
    pub settlement_id: Uuid,
    pub request_digest: String,
    pub admission_request_digest: String,
    pub source_scope_digest: String,
    pub baseline_tree_blake3: String,
    pub baseline_commit_oid: String,
    pub candidate_tree_blake3: String,
    pub candidate_commit_oid: String,
    pub proposal_digest: String,
    pub candidate_diff_digest: String,
    pub state: SettlementJournalStateWire,
    pub settled_at_ms: i64,
    pub approved_paths: Vec<String>,
    pub path_states: Vec<DagRunCandidateSettlementPathReceiptWire>,
    pub upserted_paths: Vec<String>,
    pub deleted_paths: Vec<String>,
    pub settled_file_count: u64,
    pub recovery_paths: Vec<String>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunCandidateSettlementGetWire {
    pub workspace_id: Uuid,
    pub dag_run_id: Uuid,
    pub member_id: Uuid,
    pub settlement_id: Uuid,
    pub found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<DagRunCandidateSettlementReceiptWire>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunWorkspaceReceiptWire {
    pub dag_run_id: Uuid,
    pub member_id: Uuid,
    pub mode: DagRunWorkspaceModeWire,
    pub worktree_path: String,
    pub provisioned_at_ms: i64,
    pub initial_tree_blake3: String,
    pub initial_file_count: u64,
    pub input_commit_oid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_scope_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed: Option<DagRunMemberOutputWire>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunWorkspaceGetWire {
    pub workspace_id: Uuid,
    pub dag_run_id: Uuid,
    pub member_id: Uuid,
    pub found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<DagRunWorkspaceReceiptWire>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum DagRunConvergenceOutcomeWire {
    Converged {
        dag_run_id: Uuid,
        converged_commit_oid: String,
        converged_tree_blake3: String,
        converged_diff_digest: String,
        changed_files: Vec<String>,
    },
    Conflict {
        dag_run_id: Uuid,
        conflicting_member_id: Uuid,
        details: Vec<String>,
    },
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunSettlementReceiptWire {
    pub settlement_id: String,
    pub dag_run_id: Uuid,
    pub state: SettlementJournalStateWire,
    pub settled_at_ms: i64,
    pub baseline_commit_oid: String,
    pub converged_commit_oid: String,
    pub baseline_tree_blake3: String,
    pub settled_tree_blake3: String,
    pub converged_diff_digest: String,
    pub settled_file_count: u64,
    pub upserted_paths: Vec<String>,
    pub deleted_paths: Vec<String>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunSettleWire {
    pub receipt: DagRunSettlementReceiptWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbox_sequence: Option<u64>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunSettledOutboxEntryWire {
    pub sequence: u64,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
    pub workspace_id: Uuid,
    pub fact: EffectFactWire,
}

impl DagRunSettledOutboxEntryWire {
    pub fn from_domain(entry: &DagRunSettledOutboxEntry) -> Self {
        Self {
            sequence: entry.sequence(),
            migration_id: entry.migration_id(),
            destination_id: entry.destination_id(),
            workspace_id: entry.workspace_id().into_uuid(),
            fact: dag_run_settled_wire(entry.fact()),
        }
    }
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunSettlementGetWire {
    pub workspace_id: Uuid,
    pub dag_run_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<DagRunSettlementReceiptWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbox_entry: Option<DagRunSettledOutboxEntryWire>,
}

#[must_use]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagRunPurgeWire {
    pub workspace_id: Uuid,
    pub dag_run_id: Uuid,
    pub purged: bool,
}
