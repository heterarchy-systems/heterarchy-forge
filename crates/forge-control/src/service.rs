use std::fmt;

use forge_domain::{
    ActivityId, ActivityLeaseBatchLimit, ActivityLeaseProjection, ActivityLeaseRevision,
    ActivityListLimit, ActivityProjection, BootstrapActivity as BootstrapActivityCommand,
    BootstrapActivityDecision, CloseActivity, LocationId, LocationListLimit, LocationRevision,
    RegisteredActivity, RegisteredLocation, ReleaseActivityLease, RenewActivityLease,
    RuntimeInstanceId, SetLocationState, TimestampMillis, WorkspaceId, WorkspaceRevision,
};
use forge_persistence::{GlobalRegistry, WorkspaceStore, WorkspaceStoreError};
use forge_workspace::{
    ExistingWorkspaceStateLayout, LocationRepositoryError, LocationService, LocationServiceError,
    WorkspaceCandidateKey, WorkspaceCandidateKind, WorkspaceDiscoveryDisposition,
    WorkspaceDiscoveryObservation, WorkspaceDiscoveryReason, WorkspaceLocator, WorkspaceSignals,
    WorkspaceStateLayout,
};

use crate::error::{ControlError, ControlErrorCode};

pub use forge_wire::{MAX_WORKSPACE_CATALOG_ENTRIES, ResolvedWorkspaceScope};

/// Maximum Activity projections/reconciliation rows emitted by one request.
pub const MAX_ACTIVITY_PROJECTION_RESULTS: usize = 256;

/// Maximum commands accepted by one atomic lease/lifecycle batch.
pub const MAX_ACTIVITY_LEASE_BATCH: usize = 256;
/// Maximum Activity identities accepted by one exact durable lease observation.
pub const MAX_ACTIVITY_LEASE_OBSERVATION_IDS: usize = 128;

/// Typed request to register one exact root path as a Location identity.
///
/// The selected path is validated and canonicalized by the Location service;
/// only the canonical root is durably registered.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterLocationRequest {
    pub id: LocationId,
    pub name: String,
    pub selected_path: std::path::PathBuf,
    pub observed_at: TimestampMillis,
}

/// Bounded remote-safe durable Workspace catalog entry.
///
/// `workspace_list` emits only registered durable Workspace identities. Filesystem
/// discovery state is deliberately absent from this projection.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceCatalogEntry {
    locator: WorkspaceLocator,
    display_name: String,
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
}

impl WorkspaceCatalogEntry {
    fn from_registered(
        location_id: LocationId,
        expected_revision: LocationRevision,
        display_name: String,
        workspace_id: WorkspaceId,
        workspace_revision: WorkspaceRevision,
    ) -> Result<Self, ControlError> {
        let locator = WorkspaceCandidateKey::location_root(location_id)
            .locator(expected_revision)
            .map_err(|source| ControlError::with_source(ControlErrorCode::InvalidInput, source))?;
        Ok(Self {
            locator,
            display_name,
            workspace_id,
            workspace_revision,
        })
    }

    pub const fn locator(&self) -> &WorkspaceLocator {
        &self.locator
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn workspace_revision(&self) -> WorkspaceRevision {
        self.workspace_revision
    }
}

/// Bounded read-only filesystem observation returned by `workspace_discover`.
/// This projection is correlation/evidence only and never grants registration
/// or effect authority.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDiscoveryEntry {
    locator: WorkspaceLocator,
    kind: WorkspaceCandidateKind,
    display_name: String,
    signals: WorkspaceSignals,
    disposition: WorkspaceDiscoveryDisposition,
    reason: WorkspaceDiscoveryReason,
}

impl WorkspaceDiscoveryEntry {
    fn from_observation(
        observation: &WorkspaceDiscoveryObservation,
        expected_revision: LocationRevision,
    ) -> Result<Self, ControlError> {
        let locator = observation
            .key()
            .locator(expected_revision)
            .map_err(|source| ControlError::with_source(ControlErrorCode::InvalidInput, source))?;
        Ok(Self {
            locator,
            kind: observation.kind(),
            display_name: observation.display_label().into_owned(),
            signals: observation.signals(),
            disposition: observation.disposition(),
            reason: observation.reason(),
        })
    }

    pub const fn locator(&self) -> &WorkspaceLocator {
        &self.locator
    }

    pub const fn kind(&self) -> WorkspaceCandidateKind {
        self.kind
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub const fn signals(&self) -> WorkspaceSignals {
        self.signals
    }

    pub const fn disposition(&self) -> WorkspaceDiscoveryDisposition {
        self.disposition
    }

    pub const fn reason(&self) -> WorkspaceDiscoveryReason {
        self.reason
    }
}

/// Bounded, transport/UI-neutral projection returned by the desktop refresh
/// action.  The explicit scope is carried alongside the caller-time Activity
/// projections so a stale UI refresh cannot be mistaken for another Workspace.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceActivityProjection {
    scope: ResolvedWorkspaceScope,
    activities: Vec<ActivityProjection>,
}

/// Explicit desktop refresh request.  Keeping the full identity tuple in one
/// value avoids stringly-typed/argument-order mistakes at UI call sites.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceActivityProjectionRequest {
    pub location_id: LocationId,
    pub expected_location_revision: LocationRevision,
    pub locator: WorkspaceLocator,
    pub expected_workspace_id: WorkspaceId,
    pub expected_workspace_revision: WorkspaceRevision,
    pub now: TimestampMillis,
    pub limit: ActivityListLimit,
}

impl WorkspaceActivityProjection {
    fn new(scope: ResolvedWorkspaceScope, activities: Vec<ActivityProjection>) -> Self {
        Self { scope, activities }
    }

    pub const fn scope(&self) -> &ResolvedWorkspaceScope {
        &self.scope
    }

    pub fn activities(&self) -> &[ActivityProjection] {
        &self.activities
    }
}

/// Result status for durable Activity bootstrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActivityBootstrapStatus {
    Created,
    Resumed,
    ExpiredRecoveryRequired,
    UnleasedRecoveryRequired,
    AlreadyOwned,
    AlreadyLive,
    Terminal,
    /// `SQLite` committed the request but a fresh post-commit filesystem or
    /// Location revalidation could not confirm the resulting projection.
    CommittedButUnconfirmed,
}

impl ActivityBootstrapStatus {
    pub const fn is_committed(self) -> bool {
        matches!(
            self,
            Self::Created | Self::Resumed | Self::AlreadyOwned | Self::CommittedButUnconfirmed
        )
    }

    pub const fn requires_recovery(self) -> bool {
        matches!(self, Self::CommittedButUnconfirmed)
    }
}

/// Result status for one durable Activity lease/lifecycle operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActivityOperationStatus {
    Renewed,
    Closed,
    Released,
    AlreadyTerminal,
    /// The transaction committed, but fresh scope revalidation could not
    /// confirm the resulting projection.
    CommittedButUnconfirmed,
}

impl ActivityOperationStatus {
    pub const fn is_committed(self) -> bool {
        matches!(
            self,
            Self::Renewed
                | Self::Closed
                | Self::Released
                | Self::AlreadyTerminal
                | Self::CommittedButUnconfirmed
        )
    }

    pub const fn is_committed_but_unconfirmed(self) -> bool {
        matches!(self, Self::CommittedButUnconfirmed)
    }
}

/// Remote/UI-neutral result shared by single and batch lease/lifecycle
/// operations. Single and batch payloads are mutually exclusive by variant.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivityOperation {
    Single {
        scope: ResolvedWorkspaceScope,
        activity: Option<RegisteredActivity>,
        status: ActivityOperationStatus,
    },
    Batch {
        scope: ResolvedWorkspaceScope,
        activities: Vec<RegisteredActivity>,
        status: ActivityOperationStatus,
    },
}

impl ActivityOperation {
    const fn batch(
        scope: ResolvedWorkspaceScope,
        activities: Vec<RegisteredActivity>,
        status: ActivityOperationStatus,
    ) -> Self {
        Self::Batch {
            scope,
            activities,
            status,
        }
    }

    const fn uncertain_batch(
        scope: ResolvedWorkspaceScope,
        activities: Vec<RegisteredActivity>,
    ) -> Self {
        Self::Batch {
            scope,
            activities,
            status: ActivityOperationStatus::CommittedButUnconfirmed,
        }
    }

    fn into_single(self, target_status: ActivityOperationStatus) -> Result<Self, ControlError> {
        let Self::Batch {
            scope,
            mut activities,
            status,
        } = self
        else {
            return Err(ControlError::new(ControlErrorCode::Internal));
        };
        if activities.len() > 1 {
            return Err(ControlError::new(ControlErrorCode::Internal));
        }
        if status.is_committed_but_unconfirmed() {
            return Ok(Self::Single {
                scope,
                activity: activities.pop(),
                status,
            });
        }
        let Some(activity) = activities.pop() else {
            return Err(ControlError::new(ControlErrorCode::Internal));
        };
        Ok(Self::Single {
            scope,
            activity: Some(activity),
            status: target_status,
        })
    }

    pub const fn scope(&self) -> &ResolvedWorkspaceScope {
        match self {
            Self::Single { scope, .. } | Self::Batch { scope, .. } => scope,
        }
    }

    pub const fn activity(&self) -> Option<&RegisteredActivity> {
        match self {
            Self::Single { activity, .. } => activity.as_ref(),
            Self::Batch { .. } => None,
        }
    }

    pub fn lease(&self) -> Option<&ActivityLeaseProjection> {
        self.activity().map(RegisteredActivity::lease)
    }

    pub fn activities(&self) -> &[RegisteredActivity] {
        match self {
            Self::Single { .. } => &[],
            Self::Batch { activities, .. } => activities,
        }
    }

    pub const fn status(&self) -> ActivityOperationStatus {
        match self {
            Self::Single { status, .. } | Self::Batch { status, .. } => *status,
        }
    }

    pub const fn is_committed(&self) -> bool {
        self.status().is_committed()
    }

    pub const fn is_committed_but_unconfirmed(&self) -> bool {
        self.status().is_committed_but_unconfirmed()
    }
}

/// Typed lease operation alias used by adapters that prefer lease terminology.
pub type ActivityLeaseOperation = ActivityOperation;

/// Caller-supplied lease ownership evidence used for graceful shutdown.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedActivityLease {
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
    runtime_instance_id: RuntimeInstanceId,
    expected_lease_revision: ActivityLeaseRevision,
    observed_at: TimestampMillis,
}

impl OwnedActivityLease {
    pub const fn new(
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
        observed_at: TimestampMillis,
    ) -> Self {
        Self {
            scope,
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            observed_at,
        }
    }

    pub const fn scope(&self) -> &ResolvedWorkspaceScope {
        &self.scope
    }

    pub const fn activity_id(&self) -> ActivityId {
        self.activity_id
    }

    pub const fn runtime_instance_id(&self) -> RuntimeInstanceId {
        self.runtime_instance_id
    }

    pub const fn expected_lease_revision(&self) -> ActivityLeaseRevision {
        self.expected_lease_revision
    }

    pub const fn observed_at(&self) -> TimestampMillis {
        self.observed_at
    }
}

/// Remote/UI-neutral result of bootstrapping one Activity lease.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityBootstrap {
    scope: ResolvedWorkspaceScope,
    activity: Option<RegisteredActivity>,
    status: ActivityBootstrapStatus,
}

impl ActivityBootstrap {
    fn new(
        scope: ResolvedWorkspaceScope,
        activity: Option<RegisteredActivity>,
        status: ActivityBootstrapStatus,
    ) -> Self {
        Self {
            scope,
            activity,
            status,
        }
    }

    pub const fn scope(&self) -> &ResolvedWorkspaceScope {
        &self.scope
    }

    pub const fn activity(&self) -> Option<&RegisteredActivity> {
        self.activity.as_ref()
    }

    pub fn lease(&self) -> Option<&ActivityLeaseProjection> {
        self.activity.as_ref().map(RegisteredActivity::lease)
    }

    /// Derive caller-time liveness without reading a clock or mutating the
    /// durable row.
    pub fn projection(
        &self,
        observed_at: TimestampMillis,
    ) -> Option<forge_domain::ActivityProjection> {
        self.activity
            .clone()
            .map(|activity| forge_domain::ActivityProjection::from_activity(activity, observed_at))
    }

    pub const fn status(&self) -> ActivityBootstrapStatus {
        self.status
    }

    pub const fn is_committed(&self) -> bool {
        self.status.is_committed()
    }

    pub const fn is_committed_but_unconfirmed(&self) -> bool {
        self.status.requires_recovery()
    }
}

/// Explicit external worktrees roots required by [`ForgeControl::new`].
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreesConfig {
    pub node_worktrees_root: std::path::PathBuf,
    pub dag_run_worktrees_root: std::path::PathBuf,
}

/// Synchronous application service used by HTTP adapters.
///
/// `LocationService<GlobalRegistry>` is the sole owner of the global
/// repository handle.  Workspace stores are opened for one operation and are
/// never retained as a process-global active Workspace.
pub struct ForgeControl {
    pub(crate) locations: LocationService<GlobalRegistry>,
    pub(crate) session_authority: Box<dyn crate::AgentSessionAuthority>,
    pub(crate) node_worktrees_root: std::path::PathBuf,
    pub(crate) dag_run_worktrees_root: std::path::PathBuf,
    pub(crate) verification_timeouts: std::sync::Mutex<forge_execution::VerificationTimeoutPolicy>,
}

impl fmt::Debug for ForgeControl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tracked_windows = self
            .verification_timeouts
            .lock()
            .map_or(0, |policy| policy.tracked_window_count());
        formatter
            .debug_struct("ForgeControl")
            .field("locations", &self.locations)
            .field("session_authority", &"<injected>")
            .field("node_worktrees_root", &self.node_worktrees_root)
            .field("dag_run_worktrees_root", &self.dag_run_worktrees_root)
            .field("verification_timeout_windows", &tracked_windows)
            .finish()
    }
}

impl ForgeControl {
    /// Compose control around an explicit logical Agent session authority and
    /// explicit external worktrees roots.
    ///
    /// The injected authority is used directly. Its errors are returned to
    /// callers and never fall back to any local `SQLite` catalog.
    pub fn new(
        locations: LocationService<GlobalRegistry>,
        authority: Box<dyn crate::AgentSessionAuthority>,
        worktrees: WorktreesConfig,
    ) -> Self {
        Self {
            locations,
            session_authority: authority,
            node_worktrees_root: worktrees.node_worktrees_root,
            dag_run_worktrees_root: worktrees.dag_run_worktrees_root,
            verification_timeouts: std::sync::Mutex::new(
                forge_execution::VerificationTimeoutPolicy::new(),
            ),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(registry: GlobalRegistry) -> Self {
        let session_catalog_path = registry
            .database_path()
            .with_file_name("agent-sessions.sqlite3");
        Self::from_location_service_for_test(LocationService::new(registry), session_catalog_path)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_location_service_for_test(
        locations: LocationService<GlobalRegistry>,
        session_catalog_path: std::path::PathBuf,
    ) -> Self {
        let parent = session_catalog_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        let node_worktrees_root = parent.join("node-worktrees");
        let dag_run_worktrees_root = parent.join("dag-run-worktrees");
        Self::new(
            locations,
            crate::agent_session::local_session_authority(session_catalog_path),
            WorktreesConfig {
                node_worktrees_root,
                dag_run_worktrees_root,
            },
        )
    }

    /// Override the external worktrees root used for DAG node isolation.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_node_worktrees_root(mut self, root: std::path::PathBuf) -> Self {
        self.node_worktrees_root = root;
        self
    }

    /// Override the external worktrees root used for DAG run member isolation.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_dag_run_worktrees_root(mut self, root: std::path::PathBuf) -> Self {
        self.dag_run_worktrees_root = root;
        self
    }

    /// List the bounded registered Location identities needed to begin a
    /// remote-safe Workspace discovery sequence. Native roots remain private.
    pub fn location_list(&self) -> Result<Vec<RegisteredLocation>, ControlError> {
        self.locations
            .list_locations(LocationListLimit::DEFAULT)
            .map_err(map_location_error)
    }

    /// Register one exact root path as a bounded Location identity.
    ///
    /// The path is inspected and canonicalized by the existing Location
    /// service; the canonical root is the only registered form. Duplicate
    /// roots and duplicate identities stay explicit, typed conflicts.
    pub fn register_location(
        &mut self,
        request: RegisterLocationRequest,
    ) -> Result<RegisteredLocation, ControlError> {
        self.locations
            .register_selected_path(
                request.id,
                request.name,
                &request.selected_path,
                request.observed_at,
            )
            .map_err(map_register_location_error)
    }

    /// Apply one explicit Location enable/disable transition through the
    /// optimistic-concurrency repository contract. Disabled Locations stay
    /// registered but reject discovery and resolution.
    pub fn set_location_state(
        &mut self,
        command: &SetLocationState,
    ) -> Result<RegisteredLocation, ControlError> {
        self.locations
            .set_location_state(command)
            .map_err(map_location_error)
    }

    /// List durable Workspace identities registered at the exact Location root.
    /// No filesystem candidate scan participates in this authority projection.
    pub fn workspace_list(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<Vec<WorkspaceCatalogEntry>, ControlError> {
        let location = self
            .locations
            .get_current_location(location_id, expected_revision)
            .map_err(map_location_error)?;
        let Some(layout) = WorkspaceStateLayout::inspect_existing(location.root().as_path())
            .map_err(map_state_layout_error)?
        else {
            return Ok(Vec::new());
        };
        let workspace = WorkspaceStore::inspect_existing_identity_live_read_only(&layout)
            .map_err(map_store_error)?;
        if workspace.location_id() != location_id {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceIdentityConflict,
            ));
        }
        Ok(vec![WorkspaceCatalogEntry::from_registered(
            location_id,
            expected_revision,
            location.name().as_str().to_owned(),
            workspace.id(),
            workspace.revision(),
        )?])
    }

    /// Discover bounded filesystem observations without registering a Workspace
    /// or granting effect authority.
    pub fn workspace_discover(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<Vec<WorkspaceDiscoveryEntry>, ControlError> {
        let discovery = self
            .locations
            .discover_current(location_id, expected_revision)
            .map_err(map_location_error)?;
        if discovery.observations().len() > MAX_WORKSPACE_CATALOG_ENTRIES {
            return Err(ControlError::new(ControlErrorCode::CapacityExceeded));
        }
        discovery
            .observations()
            .iter()
            .map(|observation| {
                WorkspaceDiscoveryEntry::from_observation(observation, expected_revision)
            })
            .collect()
    }

    /// Resolve a durable Workspace locator with a fresh Location revision,
    /// exact confined root, current `SQLite` identity, and fingerprint checks.
    ///
    /// The locator's embedded revision must exactly match the explicit input;
    /// no stale/default/active Workspace fallback exists.
    pub fn resolve_workspace(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: &WorkspaceLocator,
    ) -> Result<ResolvedWorkspaceScope, ControlError> {
        let (scope, _, _) =
            self.inspect_resolved_workspace(location_id, expected_revision, locator)?;
        Ok(scope)
    }

    /// Durable-first Activity bootstrap with a fresh post-commit revalidation.
    ///
    /// The caller supplies all time and runtime identity observations.  This
    /// service never reads a clock, creates an ID, or infers an Activity from
    /// transport/UI state.
    pub fn bootstrap_activity(
        &self,
        scope: &ResolvedWorkspaceScope,
        caller_activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
    ) -> Result<ActivityBootstrap, ControlError> {
        self.bootstrap_activity_impl(
            scope,
            caller_activity_id,
            runtime_instance_id,
            observed_at,
            lease_until,
            || {},
        )
    }

    fn bootstrap_activity_impl<F>(
        &self,
        scope: &ResolvedWorkspaceScope,
        caller_activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
        after_commit: F,
    ) -> Result<ActivityBootstrap, ControlError>
    where
        F: FnOnce(),
    {
        let (fresh_scope, mut store) = self.open_resolved_workspace(
            scope.locator().location_id(),
            scope.locator().expected_revision(),
            scope.locator(),
        )?;
        if fresh_scope != *scope {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceRevisionConflict,
            ));
        }
        let command = BootstrapActivityCommand::new(
            caller_activity_id,
            scope.workspace_id(),
            scope.workspace_revision(),
            runtime_instance_id,
            lease_until,
            observed_at,
        );

        let existing = store
            .get_activity(caller_activity_id)
            .map_err(map_store_error)?;
        let status =
            match forge_domain::decide_bootstrap_activity(existing.as_ref(), &command, observed_at)
            {
                BootstrapActivityDecision::Create => ActivityBootstrapStatus::Created,
                BootstrapActivityDecision::ResumeReleased => ActivityBootstrapStatus::Resumed,
                BootstrapActivityDecision::ExpiredRecoveryRequired => {
                    ActivityBootstrapStatus::ExpiredRecoveryRequired
                }
                BootstrapActivityDecision::UnleasedRecoveryRequired => {
                    ActivityBootstrapStatus::UnleasedRecoveryRequired
                }
                BootstrapActivityDecision::AlreadyOwned => ActivityBootstrapStatus::AlreadyOwned,
                BootstrapActivityDecision::AlreadyLive => ActivityBootstrapStatus::AlreadyLive,
                BootstrapActivityDecision::Terminal => ActivityBootstrapStatus::Terminal,
            };

        let activity = match store.bootstrap_activity(&command) {
            Ok(activity) => activity,
            Err(source) => {
                if is_post_commit_store_error(&source) {
                    return Ok(ActivityBootstrap::new(
                        scope.clone(),
                        None,
                        ActivityBootstrapStatus::CommittedButUnconfirmed,
                    ));
                }
                return Err(map_bootstrap_store_error(source));
            }
        };

        after_commit();

        if self.committed_scope_matches_with_store(scope, &store) {
            Ok(ActivityBootstrap::new(
                scope.clone(),
                Some(activity),
                status,
            ))
        } else {
            Ok(ActivityBootstrap::new(
                scope.clone(),
                Some(activity),
                ActivityBootstrapStatus::CommittedButUnconfirmed,
            ))
        }
    }

    pub(crate) fn inspect_resolved_workspace(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: &WorkspaceLocator,
    ) -> Result<
        (
            ResolvedWorkspaceScope,
            ExistingWorkspaceStateLayout,
            forge_domain::RegisteredWorkspace,
        ),
        ControlError,
    > {
        if locator.location_id() != location_id || locator.expected_revision() != expected_revision
        {
            return Err(ControlError::new(
                ControlErrorCode::LocationRevisionConflict,
            ));
        }
        let candidate = self
            .locations
            .resolve_locator_current(locator)
            .map_err(map_location_error)?;
        let layout = WorkspaceStateLayout::inspect_existing(candidate.absolute_root())
            .map_err(map_state_layout_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::WorkspaceNotInitialized))?;
        let observed_binding = layout.root_binding().map_err(map_state_layout_error)?;
        let workspace = WorkspaceStore::inspect_existing_identity_live_read_only(&layout)
            .map_err(map_store_error)?;
        if workspace.location_id() != location_id {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceIdentityConflict,
            ));
        }
        if workspace.root().as_path() != candidate.absolute_root()
            || (workspace.root_fingerprint() != observed_binding.stable_fingerprint()
                && workspace.root_fingerprint() != observed_binding.legacy_fingerprint())
        {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok((
            ResolvedWorkspaceScope::from_observation(
                workspace.id(),
                workspace.revision(),
                locator.clone(),
            ),
            layout,
            workspace,
        ))
    }

    pub(crate) fn open_resolved_workspace(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: &WorkspaceLocator,
    ) -> Result<(ResolvedWorkspaceScope, WorkspaceStore), ControlError> {
        self.open_resolved_workspace_with_layout(location_id, expected_revision, locator)
            .map(|(scope, _, store)| (scope, store))
    }

    pub(crate) fn open_resolved_workspace_with_layout(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: &WorkspaceLocator,
    ) -> Result<
        (
            ResolvedWorkspaceScope,
            ExistingWorkspaceStateLayout,
            WorkspaceStore,
        ),
        ControlError,
    > {
        if locator.location_id() != location_id || locator.expected_revision() != expected_revision
        {
            return Err(ControlError::new(
                ControlErrorCode::LocationRevisionConflict,
            ));
        }
        let candidate = self
            .locations
            .resolve_locator_current(locator)
            .map_err(map_location_error)?;
        let layout = WorkspaceStateLayout::inspect_existing(candidate.absolute_root())
            .map_err(map_state_layout_error)?
            .ok_or_else(|| ControlError::new(ControlErrorCode::WorkspaceNotInitialized))?;
        let observed_fingerprint = layout.root_fingerprint().map_err(map_state_layout_error)?;
        let store = WorkspaceStore::open_existing(&layout).map_err(map_store_error)?;
        let workspace = store.workspace().map_err(map_store_error)?;

        if workspace.location_id() != location_id {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceIdentityConflict,
            ));
        }
        if workspace.root().as_path() != candidate.absolute_root()
            || workspace.root_fingerprint() != observed_fingerprint
        {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }

        Ok((
            ResolvedWorkspaceScope::from_observation(
                workspace.id(),
                workspace.revision(),
                locator.clone(),
            ),
            layout,
            store,
        ))
    }

    pub(crate) fn committed_scope_matches_with_store(
        &self,
        scope: &ResolvedWorkspaceScope,
        store: &WorkspaceStore,
    ) -> bool {
        let Ok(workspace) = store.workspace() else {
            return false;
        };
        let Ok(candidate) = self.locations.resolve_locator_current(scope.locator()) else {
            return false;
        };
        workspace.id() == scope.workspace_id()
            && workspace.revision() == scope.workspace_revision()
            && workspace.location_id() == scope.locator().location_id()
            && workspace.root().as_path() == candidate.absolute_root()
    }

    pub(crate) fn open_exact_workspace_with_layout(
        &self,
        scope: &ResolvedWorkspaceScope,
    ) -> Result<
        (
            ResolvedWorkspaceScope,
            ExistingWorkspaceStateLayout,
            WorkspaceStore,
        ),
        ControlError,
    > {
        let (fresh_scope, layout, store) = self.open_resolved_workspace_with_layout(
            scope.locator().location_id(),
            scope.locator().expected_revision(),
            scope.locator(),
        )?;
        if fresh_scope != *scope {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceRevisionConflict,
            ));
        }
        Ok((fresh_scope, layout, store))
    }

    pub(crate) fn confirm_scope_write(
        &self,
        scope: &ResolvedWorkspaceScope,
        store: &WorkspaceStore,
    ) -> Result<(), ControlError> {
        if self.committed_scope_matches_with_store(scope, store) {
            Ok(())
        } else {
            Err(ControlError::committed())
        }
    }
    fn run_activity_lease_batch(
        &self,
        scope: &ResolvedWorkspaceScope,
        command_count: usize,
        confirmed_status: ActivityOperationStatus,
        apply: impl FnOnce(&mut WorkspaceStore) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError>,
    ) -> Result<ActivityLeaseOperation, ControlError> {
        validate_lease_batch_len(command_count)?;
        let (fresh_scope, mut store) = self.open_resolved_workspace(
            scope.locator().location_id(),
            scope.locator().expected_revision(),
            scope.locator(),
        )?;
        if fresh_scope != *scope {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceRevisionConflict,
            ));
        }
        let activities = match apply(&mut store) {
            Ok(activities) => activities,
            Err(error) if is_post_commit_store_error(&error) => {
                return Ok(ActivityOperation::uncertain_batch(
                    scope.clone(),
                    Vec::new(),
                ));
            }
            Err(error) => return Err(map_activity_store_error(error)),
        };
        if !self.committed_scope_matches_with_store(scope, &store) {
            return Ok(ActivityOperation::uncertain_batch(
                scope.clone(),
                activities,
            ));
        }
        Ok(ActivityOperation::batch(
            scope.clone(),
            activities,
            confirmed_status,
        ))
    }

    /// Renew caller-owned Activity leases in one atomic, deterministic batch.
    pub fn renew_activity_lease_batch(
        &self,
        scope: &ResolvedWorkspaceScope,
        commands: &[RenewActivityLease],
    ) -> Result<ActivityLeaseOperation, ControlError> {
        self.run_activity_lease_batch(
            scope,
            commands.len(),
            ActivityOperationStatus::Renewed,
            |store| store.renew_activity_leases(commands),
        )
    }

    /// Renew one caller-owned Activity lease after fresh scope revalidation.
    pub fn renew_activity_lease(
        &self,
        scope: &ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
    ) -> Result<ActivityLeaseOperation, ControlError> {
        let command = RenewActivityLease::new(
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            lease_until,
            observed_at,
        );
        let operation = self.renew_activity_lease_batch(scope, std::slice::from_ref(&command))?;
        operation.into_single(ActivityOperationStatus::Renewed)
    }

    /// Close caller-owned Activities in one atomic, deterministic batch.
    pub fn close_owned_activity_batch(
        &self,
        scope: &ResolvedWorkspaceScope,
        commands: &[CloseActivity],
    ) -> Result<ActivityLeaseOperation, ControlError> {
        self.run_activity_lease_batch(
            scope,
            commands.len(),
            ActivityOperationStatus::Closed,
            |store| store.close_owned_activities(commands),
        )
    }

    /// Close one caller-owned Activity and release its lease atomically.
    pub fn close_activity(
        &self,
        scope: &ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
        observed_at: TimestampMillis,
    ) -> Result<ActivityLeaseOperation, ControlError> {
        let command = CloseActivity::new(
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            observed_at,
        );
        let operation = self.close_owned_activity_batch(scope, std::slice::from_ref(&command))?;
        operation.into_single(ActivityOperationStatus::Closed)
    }

    /// Release caller-owned leases in one atomic, deterministic batch.
    pub fn release_activity_lease_batch(
        &self,
        scope: &ResolvedWorkspaceScope,
        commands: &[ReleaseActivityLease],
    ) -> Result<ActivityLeaseOperation, ControlError> {
        self.run_activity_lease_batch(
            scope,
            commands.len(),
            ActivityOperationStatus::Released,
            |store| store.release_activity_leases(commands),
        )
    }

    /// Release one caller-owned lease while keeping the Activity Open.
    pub fn release_activity_lease(
        &self,
        scope: &ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
        observed_at: TimestampMillis,
    ) -> Result<ActivityLeaseOperation, ControlError> {
        let command = ReleaseActivityLease::new(
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            observed_at,
        );
        let operation = self.release_activity_lease_batch(scope, std::slice::from_ref(&command))?;
        operation.into_single(ActivityOperationStatus::Released)
    }

    /// Read exact Activity rows for tracker reconciliation without mutating
    /// lifecycle or lease state. The scope is revalidated before and after
    /// every bounded observation batch; callers must treat the returned rows
    /// as an observational snapshot and fence any subsequent CAS separately.
    pub fn observe_activity_leases(
        &self,
        scope: &ResolvedWorkspaceScope,
        activity_ids: &[ActivityId],
    ) -> Result<Vec<RegisteredActivity>, ControlError> {
        validate_activity_observation_ids(activity_ids)?;
        let (fresh_scope, store) = self.open_resolved_workspace(
            scope.locator().location_id(),
            scope.locator().expected_revision(),
            scope.locator(),
        )?;
        if fresh_scope != *scope {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceRevisionConflict,
            ));
        }
        let activities = store
            .get_activities_by_ids(activity_ids)
            .map_err(map_activity_store_error)?;
        if !self.committed_scope_matches_with_store(scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(activities)
    }

    /// Return caller-time Activity liveness projections without mutating
    /// expired rows.  Reconciliation remains an explicit supervisor action.
    pub fn list_activity_projections(
        &self,
        scope: &ResolvedWorkspaceScope,
        now: TimestampMillis,
        limit: ActivityListLimit,
    ) -> Result<Vec<ActivityProjection>, ControlError> {
        validate_activity_limit(limit)?;
        let (fresh_scope, store) = self.open_resolved_workspace(
            scope.locator().location_id(),
            scope.locator().expected_revision(),
            scope.locator(),
        )?;
        if fresh_scope != *scope {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceRevisionConflict,
            ));
        }
        let projections = store
            .list_activity_projections(limit, now)
            .map_err(map_activity_store_error)?;
        if self.committed_scope_matches_with_store(scope, &store) {
            Ok(projections)
        } else {
            Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict))
        }
    }

    /// Desktop/UI refresh action. The scope is first resolved through the
    /// immutable read-only path, expected Workspace identity/revision are
    /// checked, and the existing store is used only to project durable rows at
    /// the supplied observation time. Expired leases remain explicit
    /// `ActivityLiveness::Expired` evidence until a dedicated recovery owner
    /// invokes the separate reconcile operation.
    pub fn list_workspace_activity_projections(
        &self,
        request: &WorkspaceActivityProjectionRequest,
    ) -> Result<WorkspaceActivityProjection, ControlError> {
        validate_activity_limit(request.limit)?;
        let (scope, layout, workspace) = self.inspect_resolved_workspace(
            request.location_id,
            request.expected_location_revision,
            &request.locator,
        )?;
        if scope.workspace_id() != request.expected_workspace_id {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceIdentityConflict,
            ));
        }
        if scope.workspace_revision() != request.expected_workspace_revision {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceRevisionConflict,
            ));
        }
        if workspace.id() != request.expected_workspace_id
            || workspace.revision() != request.expected_workspace_revision
        {
            return Err(ControlError::new(
                ControlErrorCode::WorkspaceIdentityConflict,
            ));
        }

        let store = WorkspaceStore::open_existing(&layout).map_err(map_store_error)?;
        let activities = store
            .list_activity_projections(request.limit, request.now)
            .map_err(map_activity_store_error)?;
        if !self.committed_scope_matches_with_store(&scope, &store) {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        Ok(WorkspaceActivityProjection::new(scope, activities))
    }
}

pub(crate) fn map_location_error(error: LocationServiceError) -> ControlError {
    if matches!(
        &error,
        LocationServiceError::Repository(LocationRepositoryError::CommittedUnconfirmed { .. })
    ) {
        return ControlError::committed();
    }
    let code = match &error {
        LocationServiceError::Repository(LocationRepositoryError::NotFound(_)) => {
            ControlErrorCode::LocationNotFound
        }
        LocationServiceError::Repository(LocationRepositoryError::RevisionConflict { .. }) => {
            ControlErrorCode::LocationRevisionConflict
        }
        LocationServiceError::Discovery(_) => ControlErrorCode::LocationUnavailable,
        LocationServiceError::WorkspaceKey(_)
        | LocationServiceError::WorkspaceResolve(_)
        | LocationServiceError::WorkspaceLocator(_)
        | LocationServiceError::InvalidName(_)
        | LocationServiceError::InvalidRoot(_)
        | LocationServiceError::InspectSelectedPath { .. }
        | LocationServiceError::SelectedPathIsNotDirectory(_)
        | LocationServiceError::CanonicalizeSelectedPath { .. }
        | LocationServiceError::Repository(_) => ControlErrorCode::InvalidInput,
    };
    ControlError::with_source(code, error)
}

/// Registration-specific projection: duplicate roots/identities are durable
/// identity conflicts, not generic invalid input.
fn map_register_location_error(error: LocationServiceError) -> ControlError {
    let code = match &error {
        LocationServiceError::Repository(LocationRepositoryError::AlreadyRegistered { .. }) => {
            ControlErrorCode::WorkspaceRootConflict
        }
        LocationServiceError::Repository(LocationRepositoryError::IdentityConflict(_)) => {
            ControlErrorCode::WorkspaceIdentityConflict
        }
        _ => return map_location_error(error),
    };
    ControlError::with_source(code, error)
}

fn map_state_layout_code(error: &forge_workspace::StateLayoutError) -> ControlErrorCode {
    match error {
        forge_workspace::StateLayoutError::WorkspaceFingerprintRootIsSymlink(_)
        | forge_workspace::StateLayoutError::WorkspaceFingerprintRootNotDirectory(_)
        | forge_workspace::StateLayoutError::WorkspaceFingerprintRootMoved { .. }
        | forge_workspace::StateLayoutError::WorkspaceIsNotDirectory(_)
        | forge_workspace::StateLayoutError::StateRootIsNotDirectory(_)
        | forge_workspace::StateLayoutError::StatePathIsSymlink(_)
        | forge_workspace::StateLayoutError::StateSubpathIsNotDirectory(_)
        | forge_workspace::StateLayoutError::StateSubpathMissing(_) => {
            ControlErrorCode::WorkspaceRootConflict
        }
        _ => ControlErrorCode::WorkspaceStateUnavailable,
    }
}

pub(crate) fn map_state_layout_error(error: forge_workspace::StateLayoutError) -> ControlError {
    let code = map_state_layout_code(&error);
    ControlError::with_source(code, error)
}

pub(crate) fn map_store_error(error: WorkspaceStoreError) -> ControlError {
    if matches!(
        &error,
        WorkspaceStoreError::ExecutionJournalCommittedUnconfirmed { .. }
            | WorkspaceStoreError::ApprovalCleanupCommittedUnconfirmed { .. }
            | WorkspaceStoreError::Approval(
                forge_persistence::ApprovalStoreError::CleanupCommittedUnconfirmed { .. }
                    | forge_persistence::ApprovalStoreError::CleanupRollbackUnconfirmed { .. }
            )
            | WorkspaceStoreError::Execution(
                forge_persistence::ExecutionStoreError::CommittedUnconfirmed { .. }
            )
    ) {
        return ControlError::committed();
    }
    let code = match &error {
        WorkspaceStoreError::OutdatedSchema { .. }
        | WorkspaceStoreError::UnsupportedForReadOnly { .. } => {
            ControlErrorCode::WorkspaceSchemaOutdated
        }
        WorkspaceStoreError::ReadOnlyWalActive { .. }
        | WorkspaceStoreError::DatabaseSidecarPairMismatch { .. }
        | WorkspaceStoreError::MissingDatabase(_)
        | WorkspaceStoreError::FreshDatabase
        | WorkspaceStoreError::UnownedDatabase
        | WorkspaceStoreError::DamagedSchema { .. }
        | WorkspaceStoreError::DatabaseOwnershipMismatch { .. } => {
            ControlErrorCode::WorkspaceStateUnavailable
        }
        WorkspaceStoreError::WorkspaceRevisionConflict { .. } => {
            ControlErrorCode::WorkspaceRevisionConflict
        }
        WorkspaceStoreError::WorkspaceRootBindingConflict { .. }
        | WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. }
        | WorkspaceStoreError::WorkspaceRootFingerprintChanged { .. }
        | WorkspaceStoreError::LayoutRootMismatch { .. }
        | WorkspaceStoreError::LayoutFingerprintMismatch { .. }
        | WorkspaceStoreError::WorkspaceRootSymlink(_)
        | WorkspaceStoreError::WorkspaceRootNotDirectory(_)
        | WorkspaceStoreError::WorkspaceRootCanonicalPathChanged { .. } => {
            ControlErrorCode::WorkspaceRootConflict
        }
        WorkspaceStoreError::LocationBindingConflict { .. } => {
            ControlErrorCode::WorkspaceIdentityConflict
        }
        WorkspaceStoreError::ActivityNotFound(_) => ControlErrorCode::ActivityNotFound,
        WorkspaceStoreError::ActivityIdConflict(_) => ControlErrorCode::ActivityConflict,
        WorkspaceStoreError::ActivityWorkspaceMismatch { .. }
        | WorkspaceStoreError::ActivityRevisionConflict { .. } => {
            ControlErrorCode::ActivityConflict
        }
        _ => ControlErrorCode::PersistenceFailure,
    };
    ControlError::with_source(code, error)
}

fn validate_activity_limit(limit: ActivityListLimit) -> Result<(), ControlError> {
    if usize::try_from(limit.get()).is_ok_and(|value| value <= MAX_ACTIVITY_PROJECTION_RESULTS) {
        Ok(())
    } else {
        Err(ControlError::new(ControlErrorCode::CapacityExceeded))
    }
}

fn validate_lease_batch_len(len: usize) -> Result<(), ControlError> {
    if len > MAX_ACTIVITY_LEASE_BATCH {
        return Err(ControlError::new(ControlErrorCode::CapacityExceeded));
    }
    let Ok(value) = u32::try_from(len) else {
        return Err(ControlError::new(ControlErrorCode::CapacityExceeded));
    };
    ActivityLeaseBatchLimit::new(value)
        .map(|_| ())
        .map_err(|_| ControlError::new(ControlErrorCode::CapacityExceeded))
}

fn validate_activity_observation_ids(ids: &[ActivityId]) -> Result<(), ControlError> {
    if ids.len() <= MAX_ACTIVITY_LEASE_OBSERVATION_IDS {
        Ok(())
    } else {
        Err(ControlError::new(ControlErrorCode::CapacityExceeded))
    }
}

pub(crate) fn map_activity_store_error(error: WorkspaceStoreError) -> ControlError {
    match error {
        WorkspaceStoreError::GoalDeletionCommittedUnconfirmed { .. }
        | WorkspaceStoreError::ApprovalCleanupCommittedUnconfirmed { .. }
        | WorkspaceStoreError::Approval(
            forge_persistence::ApprovalStoreError::CleanupCommittedUnconfirmed { .. }
            | forge_persistence::ApprovalStoreError::CleanupRollbackUnconfirmed { .. },
        )
        | WorkspaceStoreError::ExecutionJournalCommittedUnconfirmed { .. }
        | WorkspaceStoreError::Execution(
            forge_persistence::ExecutionStoreError::CommittedUnconfirmed { .. },
        ) => ControlError::committed(),
        WorkspaceStoreError::GoalDeletion(source) => {
            crate::goal_deletion::map_goal_deletion_store_error(source)
        }
        WorkspaceStoreError::Dag(source)
        | WorkspaceStoreError::Approval(forge_persistence::ApprovalStoreError::Dag(source)) => {
            crate::dag::map_dag_store_error(WorkspaceStoreError::Dag(source))
        }
        WorkspaceStoreError::Approval(forge_persistence::ApprovalStoreError::Goal(source)) => {
            crate::goal::map_goal_store_error(WorkspaceStoreError::Goal(source))
        }
        WorkspaceStoreError::Approval(forge_persistence::ApprovalStoreError::Execution(source)) => {
            map_activity_store_error(WorkspaceStoreError::Execution(source))
        }
        error => map_activity_store_code(error),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one closed error-family mapping preserves conflict, expiry and unknown-outcome distinctions"
)]
fn map_activity_store_code(error: WorkspaceStoreError) -> ControlError {
    let code = match &error {
        WorkspaceStoreError::Approval(forge_persistence::ApprovalStoreError::HomeTransfer(
            source,
        )) if matches!(
            source.as_ref(),
            forge_persistence::HomeTransferStoreError::Fenced { .. }
        ) =>
        {
            ControlErrorCode::HomeTransferFenced
        }
        WorkspaceStoreError::Execution(forge_persistence::ExecutionStoreError::HomeTransfer(
            source,
        )) if matches!(
            source.as_ref(),
            forge_persistence::HomeTransferStoreError::Fenced { .. }
        ) =>
        {
            ControlErrorCode::HomeTransferFenced
        }
        WorkspaceStoreError::Approval(
            forge_persistence::ApprovalStoreError::ApprovalMissing
            | forge_persistence::ApprovalStoreError::GrantMissing
            | forge_persistence::ApprovalStoreError::AutoScopeMissing,
        ) => ControlErrorCode::ApprovalNotFound,
        WorkspaceStoreError::Approval(forge_persistence::ApprovalStoreError::InvalidExpiry) => {
            ControlErrorCode::ApprovalExpired
        }
        WorkspaceStoreError::Approval(
            forge_persistence::ApprovalStoreError::IdentityConflict
            | forge_persistence::ApprovalStoreError::WorkspaceMismatch
            | forge_persistence::ApprovalStoreError::PolicyRevisionConflict
            | forge_persistence::ApprovalStoreError::RevisionConflict
            | forge_persistence::ApprovalStoreError::InvalidTransition
            | forge_persistence::ApprovalStoreError::GrantMismatch
            | forge_persistence::ApprovalStoreError::GrantReplay
            | forge_persistence::ApprovalStoreError::CleanupPlanMismatch,
        ) => ControlErrorCode::ApprovalConflict,
        WorkspaceStoreError::Approval(
            forge_persistence::ApprovalStoreError::CleanupLimitExceeded,
        ) => ControlErrorCode::InvalidInput,
        WorkspaceStoreError::Approval(
            forge_persistence::ApprovalStoreError::AdmissionEnvelope(source),
        ) => match source {
            forge_persistence::AdmissionEnvelopeError::Invalid(
                forge_domain::ExecutionAdmissionError::Expired,
            ) => ControlErrorCode::ApprovalExpired,
            forge_persistence::AdmissionEnvelopeError::Sqlite(_)
            | forge_persistence::AdmissionEnvelopeError::DamagedSchema(_)
            | forge_persistence::AdmissionEnvelopeError::CorruptRecord => {
                ControlErrorCode::PersistenceFailure
            }
            forge_persistence::AdmissionEnvelopeError::Invalid(_)
            | forge_persistence::AdmissionEnvelopeError::IdentityConflict
            | forge_persistence::AdmissionEnvelopeError::ReplayedForDifferentExecution => {
                ControlErrorCode::ExecutionConflict
            }
        },
        WorkspaceStoreError::Approval(
            forge_persistence::ApprovalStoreError::AdmissionEnvelopeMismatch,
        )
        | WorkspaceStoreError::Execution(
            forge_persistence::ExecutionStoreError::IdentityConflict
            | forge_persistence::ExecutionStoreError::AgentAuthorityConflict
            | forge_persistence::ExecutionStoreError::GeneratedArtifactConflict
            | forge_persistence::ExecutionStoreError::NativeClosureAlreadyExists
            | forge_persistence::ExecutionStoreError::NativeClosureConflict
            | forge_persistence::ExecutionStoreError::NativeClosureOutputConflict
            | forge_persistence::ExecutionStoreError::NativeClosureArtifactConflict
            | forge_persistence::ExecutionStoreError::Terminal
            | forge_persistence::ExecutionStoreError::InvalidTransition
            | forge_persistence::ExecutionStoreError::RevisionConflict,
        ) => ControlErrorCode::ExecutionConflict,
        WorkspaceStoreError::ActivityNotFound(_) => ControlErrorCode::ActivityNotFound,
        WorkspaceStoreError::ActivityTerminal(_)
        | WorkspaceStoreError::ActivityLeaseUnavailable(_)
        | WorkspaceStoreError::ActivityLeaseRequired(_)
        | WorkspaceStoreError::LeaseOwnerMismatch { .. }
        | WorkspaceStoreError::LeaseExpired { .. }
        | WorkspaceStoreError::InvalidLeaseWindow { .. }
        | WorkspaceStoreError::LeaseRevisionConflict { .. }
        | WorkspaceStoreError::ActivityLeaseRevisionOverflow { .. }
        | WorkspaceStoreError::ActivityLeaseBatchOwnerMismatch { .. }
        | WorkspaceStoreError::ActivityLeaseBatchDuplicate(_)
        | WorkspaceStoreError::AlreadyLive { .. }
        | WorkspaceStoreError::ExpiredRecoveryRequired { .. } => {
            ControlErrorCode::ActivityLeaseConflict
        }
        WorkspaceStoreError::ActivityWorkspaceMismatch { .. }
        | WorkspaceStoreError::ActivityRevisionConflict { .. }
        | WorkspaceStoreError::ActivityIdConflict(_) => ControlErrorCode::ActivityConflict,
        WorkspaceStoreError::ActivitySuccessorPredecessorNotTerminal { .. }
        | WorkspaceStoreError::ActivitySuccessorConflict { .. }
        | WorkspaceStoreError::ActivitySuccessorTargetAlreadyExists(_)
        | WorkspaceStoreError::ActivitySuccessorTimestampOrder { .. } => {
            ControlErrorCode::ActivityConflict
        }
        WorkspaceStoreError::WorkspaceRevisionConflict { .. } => {
            ControlErrorCode::WorkspaceRevisionConflict
        }
        WorkspaceStoreError::WorkspaceRootBindingConflict { .. }
        | WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. }
        | WorkspaceStoreError::WorkspaceRootFingerprintChanged { .. }
        | WorkspaceStoreError::WorkspaceRootCanonicalPathChanged { .. } => {
            ControlErrorCode::WorkspaceRootConflict
        }
        _ => ControlErrorCode::PersistenceFailure,
    };
    ControlError::with_source(code, error)
}

fn map_bootstrap_store_error(error: WorkspaceStoreError) -> ControlError {
    let code = match &error {
        WorkspaceStoreError::ActivityIdConflict(_) => ControlErrorCode::ActivityConflict,
        WorkspaceStoreError::ActivityNotFound(_) => ControlErrorCode::ActivityNotFound,
        WorkspaceStoreError::ActivityWorkspaceMismatch { .. }
        | WorkspaceStoreError::ActivityRevisionConflict { .. }
        | WorkspaceStoreError::ActivityLeaseUnavailable(_)
        | WorkspaceStoreError::ActivityLeaseRequired(_)
        | WorkspaceStoreError::LeaseOwnerMismatch { .. }
        | WorkspaceStoreError::LeaseExpired { .. }
        | WorkspaceStoreError::InvalidLeaseWindow { .. }
        | WorkspaceStoreError::LeaseRevisionConflict { .. }
        | WorkspaceStoreError::ActivityLeaseRevisionOverflow { .. }
        | WorkspaceStoreError::AlreadyLive { .. }
        | WorkspaceStoreError::ExpiredRecoveryRequired { .. } => {
            ControlErrorCode::ActivityLeaseConflict
        }
        WorkspaceStoreError::WorkspaceRevisionConflict { .. } => {
            ControlErrorCode::WorkspaceRevisionConflict
        }
        WorkspaceStoreError::WorkspaceRootBindingConflict { .. }
        | WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. }
        | WorkspaceStoreError::WorkspaceRootFingerprintChanged { .. }
        | WorkspaceStoreError::WorkspaceRootCanonicalPathChanged { .. } => {
            ControlErrorCode::WorkspaceRootConflict
        }
        _ => ControlErrorCode::PersistenceFailure,
    };
    ControlError::with_source(code, error)
}

fn is_post_commit_store_error(error: &WorkspaceStoreError) -> bool {
    // Keep this helper centralized so a future persistence error variant can
    // be recognized without changing the public/redacted control contract.
    matches!(
        error,
        WorkspaceStoreError::WorkspaceRootFingerprintChanged { .. }
            | WorkspaceStoreError::DatabasePathChanged(_)
            | WorkspaceStoreError::WorkspaceRootCanonicalPathChanged { .. }
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod integration_tests;
