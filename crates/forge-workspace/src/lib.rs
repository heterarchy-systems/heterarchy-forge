//! Owner-approved Location discovery and explicit Workspace resolution.

mod canonical_verification;
mod confinement;
mod dag_git_store;
mod dag_run_workspace;
mod diff_artifact;
mod discovery;
mod git_safety;
mod node_workspace;
mod root_fingerprint;
mod service;
mod state_gate;
mod state_layout;

pub use canonical_verification::{
    CanonicalVerificationError, CanonicalVerificationWorktree, MAX_VERIFICATION_SLOT_FILE_BYTES,
    VerificationFileChange, VerificationFileState, VerificationManifestEntry, VerificationPreimage,
};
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
pub use dag_run_workspace::{
    DagRunCandidateAdmissionReceipt, DagRunCandidatePreparation,
    DagRunCandidateSettlementPathReceipt, DagRunCandidateSettlementPathState,
    DagRunCandidateSettlementPreparation, DagRunCandidateSettlementReceipt,
    DagRunConvergenceOutcome, DagRunId, DagRunMemberId, DagRunMemberOutputReceipt,
    DagRunSettlementReceipt, DagRunWorkspaceError, DagRunWorkspaceMode, DagRunWorkspaceReceipt,
    SettlementJournalState, capture_dag_run_member_output, converge_dag_run_candidates,
    inspect_dag_run_candidate_admission, inspect_dag_run_candidate_settlement,
    inspect_dag_run_member_workspace, inspect_dag_run_scoped_source, inspect_dag_run_settlement,
    is_forbidden_ssd_worktree_path, prepare_dag_run_candidate_settlement,
    prepare_dag_run_member_candidate, provision_dag_run_member_workspace,
    provision_dag_run_member_workspace_in, provision_dag_run_member_workspace_scoped_in,
    publish_dag_run_candidate_settlement, publish_dag_run_member_candidate,
    purge_dag_run_workspaces, settle_dag_run_workspace, verify_dag_run_scoped_source_unchanged,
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
pub use root_fingerprint::{
    ObservedRootBinding, RootFingerprintError, VolumeIdentity, VolumeIdentityKind,
    derive_legacy_root_fingerprint, derive_stable_root_fingerprint, observe_root_binding,
    observe_root_binding_from_fd, observe_root_fingerprint, observe_root_fingerprint_from_fd,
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
