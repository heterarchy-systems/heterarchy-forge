//! Typed wire projections shared between Forge backend DAG run command responses
//! and the official `ForgeHttpClient` DAG run adapter.

use forge_domain::DagRunWorkspaceMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ops::effect_facts::wire::{EffectFactWire, dag_run_settled_wire};
use crate::persistence::DagRunSettledOutboxEntry;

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
