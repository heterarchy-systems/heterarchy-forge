//! Owner-approved Location discovery and explicit Workspace resolution.

mod confinement;
mod dag_git_store;
mod diff_artifact;
mod discovery;
mod git_safety;
mod node_workspace;
mod service;
mod state_gate;
mod state_layout;
mod swarm_workspace;

pub use confinement::{
    CapturedDiffSource, ConfinedFileRead, ConfinedFilesystemError, ConfinedWorkspace,
    ConfinedWorkspaceWriteGuard, FilesystemOperation, HarnessDirectoryObservation,
    MAX_DIFF_SOURCE_BYTES, MAX_FILE_PATH_COMPONENTS, MAX_FILE_READ_BYTES, MAX_HASHED_FILE_BYTES,
    MAX_VERIFICATION_INPUT_MANIFEST_BYTES, MAX_WORKSPACE_HARNESS_AGENTS_ROOTS,
    MAX_WORKSPACE_HARNESS_DIRECTORIES, MAX_WORKSPACE_HARNESS_DIRECTORY_SCAN_ENTRIES,
    MAX_WORKSPACE_HARNESS_PATH_BYTES, MAX_WORKSPACE_HARNESS_PATH_COMPONENTS,
    MAX_WORKSPACE_HARNESS_SCAN_ENTRIES, MAX_WORKSPACE_HARNESS_TREE_ENTRIES,
    PublishedVerificationInput, StagedVerificationInput, VerificationInputError,
    WorkspaceHarnessObservation, WorkspaceHarnessObservationError, WorkspaceHarnessTree,
    WorkspaceHarnessTreeEntry, WorkspaceStateRemoval, inspect_workspace_harness_directories,
    inspect_workspace_harness_tree,
};
pub use diff_artifact::{
    DIFF_REDACTION_POLICY_VERSION, DIFF_RENDERER_VERSION, DIFF_ZSTD_LEVEL,
    DiffArtifactDeleteStatus, DiffArtifactExpectation, DiffArtifactInventory,
    DiffArtifactOperation, DiffArtifactStore, DiffArtifactStoreError, DiffRenderError,
    MAX_DIFF_COMPRESSED_BYTES, MAX_DIFF_RENDERED_BYTES, MAX_DIFF_SOURCE_LINES,
    PublishedDiffArtifact, RenderedDiffEvidence, RenderedTextDiff, StagedDiffArtifact,
    diff_path_label, render_diff_evidence,
};
pub use discovery::{
    WorkspaceCandidate, WorkspaceCandidateKey, WorkspaceCandidateKind, WorkspaceDiscovery,
    WorkspaceDiscoveryDisposition, WorkspaceDiscoveryError, WorkspaceDiscoveryObservation,
    WorkspaceDiscoveryReason, WorkspaceKeyResolveError, WorkspaceLocator, WorkspaceLocatorError,
    WorkspaceResolveError, WorkspaceSelector, WorkspaceSelectorError, WorkspaceSignals,
};
pub use git_safety::{
    CheckpointSide, FORGE_GIT_PROGRAM, GIT_CHECKPOINT_MAX_FILE_BYTES,
    GIT_CHECKPOINT_MAX_OUTPUT_BYTES, GIT_CHECKPOINT_OBJECT_VERIFY_MAX,
    GIT_CHECKPOINT_REF_INVENTORY_MAX, GIT_CHECKPOINT_REF_PREFIX, GitCheckpointAdapter,
    GitCheckpointObjectExpectation, GitCheckpointObjectVerification,
    GitCheckpointObjectVerificationStatus, GitCheckpointRefInventory,
    GitCheckpointRefInventoryEntry, GitCheckpointRefInventoryLimit, GitCheckpointStore,
    GitCheckpointStoreIntegrity, GitRetainedSnapshot, GitSafetyError,
    HOME_ARTIFACT_REF_INVENTORY_MAX, HOME_ARTIFACT_REF_PREFIX, HomeArtifactPathRead,
    HomeArtifactRefInventory, HomeArtifactRefInventoryEntry, HomeArtifactRefInventoryLimit,
    HomeArtifactRefIssue, HomeArtifactStore, HomeArtifactStoreError,
};
pub use node_workspace::{
    DagSettlementJournalState, DagSettlementReceipt, MAX_NODE_WORKSPACE_MANIFEST_DELTA_PATHS,
    NodeWorkspaceCandidateReceipt, NodeWorkspaceCompletedState, NodeWorkspaceCompletionReceipt,
    NodeWorkspaceError, NodeWorkspaceManifestDelta, NodeWorkspaceManifestFileChange,
    NodeWorkspaceManifestFileState, NodeWorkspaceReceipt, NodeWorkspaceWriteScopeCheck,
    checkout_node_workspace_candidate_to_dir, complete_and_handoff_node_workspace,
    complete_and_handoff_node_workspace_in, handoff_verified_node_downstreams_in,
    inspect_dag_settlement, inspect_node_workspace, inspect_node_workspace_candidate_delta,
    inspect_node_workspace_manifest_delta, promote_verified_candidate_manifest_in,
    provision_node_workspace, provision_node_workspace_in, purge_goal_node_workspaces,
    seal_node_workspace_candidate_in, settle_dag_revision_workspace,
    validate_node_workspace_candidate_write_scope, verify_dag_revision_settled,
};
pub use service::{
    BoxedRepositoryError, LocationRepository, LocationRepositoryError, LocationService,
    LocationServiceError,
};
pub use state_gate::{
    WorkspaceStateExclusiveGate, WorkspaceStateGateError, WorkspaceStateSharedGate,
};
pub use state_layout::{
    ExistingWorkspaceStateLayout, GitLocalState, GitLocalStateDoctor, StateLayoutError,
    WorkspaceStateLayout,
};
pub use swarm_workspace::{
    SettlementJournalState, SwarmConvergenceOutcome, SwarmMemberId, SwarmMemberOutputReceipt,
    SwarmRunId, SwarmSettlementReceipt, SwarmSettlementTarget, SwarmWorkspaceError,
    SwarmWorkspaceMode, SwarmWorkspaceReceipt, capture_member_output, converge_swarm_candidates,
    inspect_swarm_member_workspace, inspect_swarm_settlement, is_forbidden_ssd_worktree_path,
    materialize_dag_node_hybrid_swarm_workspace, provision_swarm_member_workspace,
    provision_swarm_member_workspace_in, purge_swarm_workspaces, settle_standalone_swarm_workspace,
};
