//! Source-owned, immutable candidate selection and verification binding for
//! declared DAG-node gates.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use forge_domain::{
    ActivityId, AgentSessionId, AuthenticatedPrincipal, DagNodeId, DagNodeLifecycle,
    DagNodeRevision, DagRevisionNumber, ExecutionCommandId, ExecutionId, GoalId,
    GoalNodeAttribution, GoalRevision, ProjectCommandCatalogFingerprint, TimestampMillis,
    VerificationInputId, WorkspaceId, WorkspaceRelativePath, WorkspaceRevision,
};
use forge_persistence::DagNodeCandidateVerificationBinding;
use forge_workspace::{
    ConfinedWorkspace, PublishedVerificationInput, checkout_node_workspace_candidate_to_dir,
};
use uuid::Uuid;

use crate::dag::{map_dag_store_error, map_node_workspace_error};
use crate::error::{ControlError, ControlErrorCode};
use crate::service::{ForgeControl, ResolvedWorkspaceScope};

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

/// Exact identity and content selector for one private sealed node candidate.
/// This type has no caller-supplied paths or argv.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedDagNodeCandidate {
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    node_created_at: TimestampMillis,
    node_revision: DagNodeRevision,
    completion_request_id: Uuid,
    execution_id: ExecutionId,
    provider_snapshot_id: Option<Uuid>,
    declaration_version: u16,
    gate_command_id: ExecutionCommandId,
    catalog_fingerprint: ProjectCommandCatalogFingerprint,
    read_paths: Vec<WorkspaceRelativePath>,
    write_paths: Vec<WorkspaceRelativePath>,
    input_commit_oid: String,
    candidate_commit_oid: String,
    input_tree_blake3: String,
    input_file_count: u64,
    candidate_tree_blake3: String,
    candidate_file_count: u64,
}

impl SealedDagNodeCandidate {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        workspace_id: WorkspaceId,
        workspace_revision: WorkspaceRevision,
        activity_id: ActivityId,
        goal_id: GoalId,
        goal_created_at: TimestampMillis,
        goal_revision: GoalRevision,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
        node_created_at: TimestampMillis,
        node_revision: DagNodeRevision,
        completion_request_id: Uuid,
        execution_id: ExecutionId,
        provider_snapshot_id: Option<Uuid>,
        declaration_version: u16,
        gate_command_id: ExecutionCommandId,
        catalog_fingerprint: ProjectCommandCatalogFingerprint,
        read_paths: Vec<WorkspaceRelativePath>,
        write_paths: Vec<WorkspaceRelativePath>,
        input_commit_oid: String,
        candidate_commit_oid: String,
        input_tree_blake3: String,
        input_file_count: u64,
        candidate_tree_blake3: String,
        candidate_file_count: u64,
    ) -> Self {
        Self {
            workspace_id,
            workspace_revision,
            activity_id,
            goal_id,
            goal_created_at,
            goal_revision,
            dag_revision,
            node_id,
            node_created_at,
            node_revision,
            completion_request_id,
            execution_id,
            provider_snapshot_id,
            declaration_version,
            gate_command_id,
            catalog_fingerprint,
            read_paths,
            write_paths,
            input_commit_oid,
            candidate_commit_oid,
            input_tree_blake3,
            input_file_count,
            candidate_tree_blake3,
            candidate_file_count,
        }
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn workspace_revision(&self) -> WorkspaceRevision {
        self.workspace_revision
    }

    pub const fn activity_id(&self) -> ActivityId {
        self.activity_id
    }

    pub const fn goal_id(&self) -> GoalId {
        self.goal_id
    }

    pub const fn goal_created_at(&self) -> TimestampMillis {
        self.goal_created_at
    }

    pub const fn goal_revision(&self) -> GoalRevision {
        self.goal_revision
    }

    pub const fn dag_revision(&self) -> DagRevisionNumber {
        self.dag_revision
    }

    pub const fn node_id(&self) -> DagNodeId {
        self.node_id
    }

    pub const fn node_created_at(&self) -> TimestampMillis {
        self.node_created_at
    }

    pub const fn node_revision(&self) -> DagNodeRevision {
        self.node_revision
    }

    pub const fn completion_request_id(&self) -> Uuid {
        self.completion_request_id
    }

    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    pub const fn provider_snapshot_id(&self) -> Option<Uuid> {
        self.provider_snapshot_id
    }

    pub const fn declaration_version(&self) -> u16 {
        self.declaration_version
    }

    pub fn gate_command_id(&self) -> &ExecutionCommandId {
        &self.gate_command_id
    }

    pub fn catalog_fingerprint(&self) -> &ProjectCommandCatalogFingerprint {
        &self.catalog_fingerprint
    }

    pub fn read_paths(&self) -> &[WorkspaceRelativePath] {
        &self.read_paths
    }

    pub fn write_paths(&self) -> &[WorkspaceRelativePath] {
        &self.write_paths
    }

    pub fn input_commit_oid(&self) -> &str {
        &self.input_commit_oid
    }

    pub fn candidate_commit_oid(&self) -> &str {
        &self.candidate_commit_oid
    }

    pub fn input_tree_blake3(&self) -> &str {
        &self.input_tree_blake3
    }

    pub const fn input_file_count(&self) -> u64 {
        self.input_file_count
    }

    pub fn candidate_tree_blake3(&self) -> &str {
        &self.candidate_tree_blake3
    }

    pub const fn candidate_file_count(&self) -> u64 {
        self.candidate_file_count
    }
}

/// Candidate plus its already-published, immutable input descriptor.
#[must_use]
#[derive(Debug)]
pub struct SealedDagNodeCandidateInput {
    candidate: SealedDagNodeCandidate,
    input: PublishedVerificationInput,
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
}

impl SealedDagNodeCandidateInput {
    pub(crate) fn new(
        candidate: SealedDagNodeCandidate,
        input: PublishedVerificationInput,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
    ) -> Self {
        Self {
            candidate,
            input,
            scope,
            activity_id,
        }
    }

    pub const fn candidate(&self) -> &SealedDagNodeCandidate {
        &self.candidate
    }

    pub const fn input(&self) -> &PublishedVerificationInput {
        &self.input
    }

    pub const fn scope(&self) -> &ResolvedWorkspaceScope {
        &self.scope
    }

    pub const fn activity_id(&self) -> ActivityId {
        self.activity_id
    }

    pub fn into_parts(
        self,
    ) -> (
        SealedDagNodeCandidate,
        PublishedVerificationInput,
        ResolvedWorkspaceScope,
        ActivityId,
    ) {
        (self.candidate, self.input, self.scope, self.activity_id)
    }
}

/// Source-owner lookup result. A declaration without a sealed candidate fails closed.
#[derive(Debug)]
#[must_use]
pub enum DagNodeCandidateLookup {
    NotDeclared,
    Present(Box<SealedDagNodeCandidateInput>),
    DeclaredButMissing,
}

struct TempCheckoutCleanup(PathBuf);

impl Drop for TempCheckoutCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl ForgeControl {
    /// Resolve whether an execution targets a declared DAG node and, if so,
    /// publish an immutable verification input directly from that node's exact
    /// sealed candidate commit (never falling back to the canonical workspace).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn lookup_sealed_dag_node_candidate_for_execution(
        &self,
        expected_scope: &ResolvedWorkspaceScope,
        activity_id: ActivityId,
        node_attribution: Option<GoalNodeAttribution>,
        execution_id: ExecutionId,
        bound_at: TimestampMillis,
        cancellation: &AtomicBool,
    ) -> Result<DagNodeCandidateLookup, ControlError> {
        let Some(attribution) = node_attribution else {
            return Ok(DagNodeCandidateLookup::NotDeclared);
        };
        let (scope, layout, mut store) = self.open_exact_workspace_with_layout(expected_scope)?;
        let Some(goal) = store
            .get_goal(attribution.goal_id())
            .map_err(map_dag_store_error)?
        else {
            return Ok(DagNodeCandidateLookup::NotDeclared);
        };
        if goal.workspace_id() != scope.workspace_id()
            || goal.activity_id() != activity_id
            || goal.revision() != attribution.expected_goal_revision()
        {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }
        let goal_created_at = goal.timestamps().created_at();
        let Some(stored_dag) = store
            .get_dag_revision(attribution.goal_id(), attribution.dag_revision())
            .map_err(map_dag_store_error)?
        else {
            return Ok(DagNodeCandidateLookup::NotDeclared);
        };
        let Some(node) = stored_dag
            .nodes()
            .iter()
            .find(|node| node.id() == attribution.node_id())
        else {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        };
        let Some(declaration) = node.definition().verification().cloned() else {
            return Ok(DagNodeCandidateLookup::NotDeclared);
        };
        if *node.lifecycle() != DagNodeLifecycle::Active
            || node.revision() != attribution.expected_node_revision()
        {
            return Err(ControlError::new(ControlErrorCode::DagConflict));
        }

        let Some(candidate_record) = store
            .latest_dag_node_candidate(
                scope.workspace_id(),
                scope.workspace_revision(),
                activity_id,
                attribution.goal_id(),
                goal_created_at,
                attribution.expected_goal_revision(),
                attribution.dag_revision(),
                attribution.node_id(),
                node.created_at(),
                attribution.expected_node_revision(),
            )
            .map_err(map_dag_store_error)?
        else {
            return Ok(DagNodeCandidateLookup::DeclaredButMissing);
        };

        let checkout_dir = layout.artifacts().join("node-workspaces").join(format!(
            ".candidate-verify-{}-{}",
            std::process::id(),
            execution_id.into_uuid()
        ));
        let _cleanup = TempCheckoutCleanup(checkout_dir.clone());
        checkout_node_workspace_candidate_to_dir(
            &layout,
            attribution.goal_id(),
            attribution.dag_revision(),
            attribution.node_id(),
            candidate_record.input_commit_oid(),
            candidate_record.candidate_commit_oid(),
            candidate_record.candidate_tree_blake3(),
            candidate_record.candidate_file_count(),
            &checkout_dir,
        )
        .map_err(map_node_workspace_error)?;

        let input_id = VerificationInputId::from_uuid(execution_id.into_uuid());
        let filesystem =
            ConfinedWorkspace::open(&layout).map_err(crate::filesystem::map_filesystem_error)?;
        let staged = filesystem
            .stage_verification_input_from_source_dir(input_id, &checkout_dir, cancellation)
            .map_err(crate::command::map_verification_input_error)?;
        let published = staged
            .publish()
            .map_err(crate::command::map_verification_input_error)?;
        published
            .validate_node_workspace_manifest(
                candidate_record.candidate_tree_blake3(),
                candidate_record.candidate_file_count(),
            )
            .map_err(crate::command::map_verification_input_error)?;

        let binding = DagNodeCandidateVerificationBinding::new(
            execution_id,
            candidate_record.candidate_request_id(),
            published.id(),
            published.manifest().fingerprint(),
            candidate_record.candidate_commit_oid().to_owned(),
            candidate_record.candidate_tree_blake3().to_owned(),
            candidate_record.candidate_file_count(),
            bound_at,
        )
        .map_err(|error| ControlError::with_source(ControlErrorCode::ExecutionConflict, error))?;
        let _stored_binding = store
            .bind_dag_node_candidate_verification(&binding)
            .map_err(map_dag_store_error)?;
        if !self.committed_scope_matches_with_store(&scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }

        let candidate = SealedDagNodeCandidate::new(
            candidate_record.workspace_id(),
            candidate_record.workspace_revision(),
            candidate_record.activity_id(),
            candidate_record.goal_id(),
            candidate_record.goal_created_at(),
            candidate_record.goal_revision(),
            candidate_record.dag_revision(),
            candidate_record.node_id(),
            candidate_record.node_created_at(),
            candidate_record.expected_node_revision(),
            candidate_record.candidate_request_id(),
            execution_id,
            candidate_record.provider_snapshot_id(),
            u16::from(declaration.version()),
            declaration.command_id().clone(),
            declaration.catalog_fingerprint(),
            declaration.read_paths().to_vec(),
            declaration.write_paths().to_vec(),
            candidate_record.input_commit_oid().to_owned(),
            candidate_record.candidate_commit_oid().to_owned(),
            candidate_record.input_tree_blake3().to_owned(),
            candidate_record.input_file_count(),
            candidate_record.candidate_tree_blake3().to_owned(),
            candidate_record.candidate_file_count(),
        );
        Ok(DagNodeCandidateLookup::Present(Box::new(
            SealedDagNodeCandidateInput::new(candidate, published, scope, activity_id),
        )))
    }
}
