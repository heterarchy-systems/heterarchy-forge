//! Source-owned, immutable candidate selection and verification binding for
//! declared DAG-node gates.

use forge_domain::{
    ActivityId, AgentSessionId, AuthenticatedPrincipal, DagNodeId, DagNodeRevision,
    DagRevisionNumber, ExecutionCommandId, ExecutionId, GoalId, GoalRevision,
    ProjectCommandCatalogFingerprint, TimestampMillis, VerificationInputId, WorkspaceRelativePath,
};

use uuid::Uuid;

use crate::service::ResolvedWorkspaceScope;

/// Request to seal an active declared DAG node's isolated output into an
/// unverified candidate without handing off to downstream nodes.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeSealCandidateRequest {
    pub request_id: Uuid,
    pub scope: ResolvedWorkspaceScope,
    pub activity_id: ActivityId,
    pub session_id: AgentSessionId,
    pub principal: AuthenticatedPrincipal,
    pub goal_id: GoalId,
    pub expected_goal_revision: GoalRevision,
    pub expected_dag_revision: DagRevisionNumber,
    pub node_id: DagNodeId,
    pub expected_revision: DagNodeRevision,
    pub provider_snapshot_id: Option<Uuid>,
    pub observed_at: TimestampMillis,
}

impl DagNodeSealCandidateRequest {
    pub fn request_digest(&self, goal_created_at: TimestampMillis) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"forge.dag.node.seal_candidate.v1\0");
        hasher.update(self.request_id.as_bytes());
        hasher.update(self.scope.workspace_id().into_uuid().as_bytes());
        hasher.update(&self.scope.workspace_revision().get().to_le_bytes());
        hasher.update(self.scope.locator().location_id().into_uuid().as_bytes());
        hasher.update(&self.scope.locator().expected_revision().get().to_le_bytes());
        let relative_root = self
            .scope
            .locator()
            .relative_root()
            .as_os_str()
            .as_encoded_bytes();
        hasher.update(
            &i64::try_from(relative_root.len())
                .unwrap_or(i64::MAX)
                .to_le_bytes(),
        );
        hasher.update(relative_root);
        hasher.update(self.activity_id.into_uuid().as_bytes());
        hasher.update(self.session_id.into_uuid().as_bytes());
        match self.principal {
            AuthenticatedPrincipal::TrustedStdio => {
                hasher.update(&[0]);
            }
            AuthenticatedPrincipal::DirectToken(id) => {
                hasher.update(&[1]);
                hasher.update(id.into_uuid().as_bytes());
            }
            AuthenticatedPrincipal::OAuthGrant(id) => {
                hasher.update(&[2]);
                hasher.update(id.into_uuid().as_bytes());
            }
        }
        hasher.update(self.goal_id.into_uuid().as_bytes());
        hasher.update(&goal_created_at.get().to_le_bytes());
        hasher.update(&self.expected_goal_revision.get().to_le_bytes());
        hasher.update(&self.expected_dag_revision.get().to_le_bytes());
        hasher.update(self.node_id.into_uuid().as_bytes());
        hasher.update(&self.expected_revision.get().to_le_bytes());
        hasher.update(&self.observed_at.get().to_le_bytes());
        match self.provider_snapshot_id {
            Some(value) => {
                hasher.update(&[1]);
                hasher.update(value.as_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        *hasher.finalize().as_bytes()
    }
}

/// Authoritative node-scoped acceptance state returned in `dag.node_receipt.get`.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagNodeAcceptanceSnapshot {
    Unknown {
        reason: &'static str,
    },
    Pending {
        reason: &'static str,
        candidate_commit_oid: String,
        candidate_tree_blake3: String,
        candidate_file_count: u64,
        gate_command_id: ExecutionCommandId,
        catalog_fingerprint: ProjectCommandCatalogFingerprint,
    },
    Rejected {
        reason: String,
        candidate_commit_oid: String,
        candidate_tree_blake3: String,
        candidate_file_count: u64,
        gate_command_id: ExecutionCommandId,
        catalog_fingerprint: ProjectCommandCatalogFingerprint,
        execution_id: Option<ExecutionId>,
        violation_path: Option<String>,
    },
    Verified {
        declaration_version: u8,
        gate_command_id: ExecutionCommandId,
        catalog_fingerprint: ProjectCommandCatalogFingerprint,
        execution_id: ExecutionId,
        verification_input_id: VerificationInputId,
        verification_input_fingerprint: String,
        input_commit_oid: String,
        input_tree_blake3: String,
        candidate_commit_oid: String,
        candidate_tree_blake3: String,
        candidate_file_count: u64,
        declared_write_paths: Vec<WorkspaceRelativePath>,
        accepted_at: TimestampMillis,
    },
}
