//! Leased recovery maintenance run at startup.
//!
//! Every run re-resolves the exact Workspace scope and revalidates the
//! committed binding after the mutation before reporting success.

use forge_domain::{
    ActivityListLimit, ExecutionListLimit, RecoveryLeaseDurationMillis,
    RecoveryLeaseTransitionError, RecoveryMaintenanceLease, RegisteredActivity,
    RegisteredExecution, RuntimeInstanceId, TimestampMillis,
};
use forge_persistence::{RecoveryStoreError, WorkspaceStoreError};

use crate::error::{ControlError, ControlErrorCode};
use crate::service::{ForgeControl, ResolvedWorkspaceScope};

/// Request for one explicit leased recovery-maintenance run.
///
/// All observations (owner identity, timestamps, bounds) are supplied by the
/// caller; the service never reads a clock or invents identity.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryMaintenanceRequest {
    pub request_id: uuid::Uuid,
    pub request_digest: [u8; 32],
    pub scope: ResolvedWorkspaceScope,
    pub owner_id: RuntimeInstanceId,
    pub duration: RecoveryLeaseDurationMillis,
    pub claimed_at: TimestampMillis,
    pub classify_at: TimestampMillis,
    pub activity_limit: ActivityListLimit,
    pub execution_limit: ExecutionListLimit,
}

impl RecoveryMaintenanceRequest {
    /// Canonical native business intent; refreshed observations never change
    /// the identity of a previously admitted request.
    pub fn native(
        scope: ResolvedWorkspaceScope,
        request_id: uuid::Uuid,
        owner_id: RuntimeInstanceId,
        duration: RecoveryLeaseDurationMillis,
        observed_at: TimestampMillis,
        limits: (ActivityListLimit, ExecutionListLimit),
    ) -> Result<Self, ControlError> {
        use sha2::{Digest, Sha256};
        if request_id.is_nil() || owner_id.into_uuid().is_nil() {
            return Err(ControlError::new(ControlErrorCode::InvalidInput));
        }
        let mut hash = Sha256::new();
        hash.update(b"forge.recovery.maintenance.native.v1\0");
        hash.update(request_id.as_bytes());
        hash.update(scope.workspace_id().into_uuid().as_bytes());
        hash.update(scope.workspace_revision().get().to_le_bytes());
        hash.update(scope.locator().location_id().into_uuid().as_bytes());
        hash.update(scope.locator().expected_revision().get().to_le_bytes());
        let root = scope.locator().relative_root_bytes();
        hash.update(
            u64::try_from(root.len())
                .map_err(|_| ControlError::new(ControlErrorCode::InvalidInput))?
                .to_le_bytes(),
        );
        hash.update(root);
        hash.update(owner_id.into_uuid().as_bytes());
        hash.update(duration.get().to_le_bytes());
        hash.update(limits.0.get().to_le_bytes());
        hash.update(limits.1.get().to_le_bytes());
        Ok(Self {
            request_id,
            request_digest: hash.finalize().into(),
            scope,
            owner_id,
            duration,
            claimed_at: observed_at,
            classify_at: observed_at,
            activity_limit: limits.0,
            execution_limit: limits.1,
        })
    }
}

/// Outcome classification of one recovery-maintenance run.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoveryMaintenanceOutcome {
    /// The lease was acquired (or already owned) and classification ran.
    Completed,
    /// A different live owner holds the lease; nothing was classified.
    Busy,
    /// The same owner requested a conflicting live claim; nothing was
    /// classified and the existing lease is unchanged.
    ClaimConflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecoveryMaintenanceEvidence {
    Recorded {
        receipt: forge_persistence::RecoveryRunReceipt,
        reconciled_activities: Vec<RegisteredActivity>,
        reconciled_executions: Vec<RegisteredExecution>,
    },
    Replayed {
        receipt: forge_persistence::RecoveryRunReceipt,
    },
    Busy,
    ClaimConflict,
}

/// Report of one explicit leased recovery-maintenance run.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryMaintenanceReport {
    scope: ResolvedWorkspaceScope,
    lease: RecoveryMaintenanceLease,
    evidence: RecoveryMaintenanceEvidence,
}

impl RecoveryMaintenanceReport {
    pub const fn receipt(&self) -> Option<&forge_persistence::RecoveryRunReceipt> {
        match &self.evidence {
            RecoveryMaintenanceEvidence::Recorded { receipt, .. }
            | RecoveryMaintenanceEvidence::Replayed { receipt } => Some(receipt),
            RecoveryMaintenanceEvidence::Busy | RecoveryMaintenanceEvidence::ClaimConflict => None,
        }
    }

    pub const fn replayed(&self) -> bool {
        matches!(self.evidence, RecoveryMaintenanceEvidence::Replayed { .. })
    }

    pub fn activity_count(&self) -> usize {
        self.receipt()
            .map_or(0, |receipt| receipt.activities().len())
    }

    pub fn execution_count(&self) -> usize {
        self.receipt()
            .map_or(0, |receipt| receipt.executions().len())
    }

    pub const fn outcome(&self) -> RecoveryMaintenanceOutcome {
        match self.evidence {
            RecoveryMaintenanceEvidence::Recorded { .. }
            | RecoveryMaintenanceEvidence::Replayed { .. } => RecoveryMaintenanceOutcome::Completed,
            RecoveryMaintenanceEvidence::Busy => RecoveryMaintenanceOutcome::Busy,
            RecoveryMaintenanceEvidence::ClaimConflict => RecoveryMaintenanceOutcome::ClaimConflict,
        }
    }

    /// Lease snapshot observed at claim time, or after release when the run
    /// completed cleanly.
    pub const fn lease(&self) -> &RecoveryMaintenanceLease {
        &self.lease
    }

    pub fn reconciled_activities(&self) -> Option<&[RegisteredActivity]> {
        match &self.evidence {
            RecoveryMaintenanceEvidence::Recorded {
                reconciled_activities,
                ..
            } => Some(reconciled_activities.as_slice()),
            RecoveryMaintenanceEvidence::Replayed { .. } => None,
            RecoveryMaintenanceEvidence::Busy | RecoveryMaintenanceEvidence::ClaimConflict => {
                Some(&[])
            }
        }
    }

    pub fn reconciled_executions(&self) -> Option<&[RegisteredExecution]> {
        match &self.evidence {
            RecoveryMaintenanceEvidence::Recorded {
                reconciled_executions,
                ..
            } => Some(reconciled_executions.as_slice()),
            RecoveryMaintenanceEvidence::Replayed { .. } => None,
            RecoveryMaintenanceEvidence::Busy | RecoveryMaintenanceEvidence::ClaimConflict => {
                Some(&[])
            }
        }
    }
}

impl ForgeControl {
    /// Run one explicit recovery-maintenance pass behind the Workspace
    /// recovery-maintenance lease.
    ///
    /// Ordering follows the accepted recovery-fence design: exact-scope
    /// preflight, one short IMMEDIATE lease claim, one deterministic bounded
    /// durable-only batch (expired-lease Activities, then Executions whose
    /// owning Activity lease expired), binding revalidation, and fenced
    /// release.  Live Activity ownership blocks Execution reconciliation, and
    /// unleased Activities remain untouched this slice.
    pub fn run_recovery_maintenance(
        &self,
        request: &RecoveryMaintenanceRequest,
    ) -> Result<RecoveryMaintenanceReport, ControlError> {
        if request.classify_at.get() < request.claimed_at.get() {
            return Err(ControlError::new(ControlErrorCode::InvalidInput));
        }
        let (_fresh_scope, mut store) = self.open_exact_workspace(&request.scope)?;
        let binding = store.journal_binding().map_err(map_recovery_store_error)?;
        if binding.workspace_id() != request.scope.workspace_id()
            || binding.workspace_revision() != request.scope.workspace_revision()
            || binding.location_id() != request.scope.locator().location_id()
        {
            return Err(ControlError::new(ControlErrorCode::WorkspaceRootConflict));
        }
        let native = forge_persistence::RecoveryRunRequest::new(
            (
                request.request_id,
                request.scope.workspace_id(),
                request.owner_id,
            ),
            request.request_digest,
            binding.recovery_history_digest(),
            request.duration,
            (request.claimed_at, request.classify_at),
            (request.activity_limit, request.execution_limit),
        )
        .map_err(|source| ControlError::with_source(ControlErrorCode::InvalidInput, source))?;
        let operation = store
            .run_recovery_request(&binding, &native)
            .map_err(map_recovery_store_error)?;
        self.confirm_recovery_write(&request.scope, &store)?;
        Ok(report_from_operation(request.scope.clone(), operation))
    }

    fn confirm_recovery_write(
        &self,
        scope: &ResolvedWorkspaceScope,
        store: &forge_persistence::WorkspaceStore,
    ) -> Result<(), ControlError> {
        if self.committed_scope_matches_with_store(scope, store) {
            Ok(())
        } else {
            Err(ControlError::committed())
        }
    }
}

fn report_from_operation(
    scope: ResolvedWorkspaceScope,
    operation: forge_persistence::RecoveryRunOperation,
) -> RecoveryMaintenanceReport {
    use forge_persistence::RecoveryRunOperation;
    match operation {
        RecoveryRunOperation::Recorded {
            receipt,
            activities,
            executions,
        } => RecoveryMaintenanceReport {
            scope,
            lease: receipt.released_lease().clone(),
            evidence: RecoveryMaintenanceEvidence::Recorded {
                receipt,
                reconciled_activities: activities,
                reconciled_executions: executions,
            },
        },
        RecoveryRunOperation::Replay(receipt) => RecoveryMaintenanceReport {
            scope,
            lease: receipt.released_lease().clone(),
            evidence: RecoveryMaintenanceEvidence::Replayed { receipt },
        },
        RecoveryRunOperation::Busy(lease) => RecoveryMaintenanceReport {
            scope,
            lease,
            evidence: RecoveryMaintenanceEvidence::Busy,
        },
        RecoveryRunOperation::ClaimConflict(lease) => RecoveryMaintenanceReport {
            scope,
            lease,
            evidence: RecoveryMaintenanceEvidence::ClaimConflict,
        },
    }
}

pub(crate) fn map_recovery_store_error(error: WorkspaceStoreError) -> ControlError {
    if matches!(
        &error,
        WorkspaceStoreError::RecoveryClassificationCommittedUnconfirmed { .. }
            | WorkspaceStoreError::RecoveryClassificationRollbackUnconfirmed { .. }
    ) {
        return ControlError::committed();
    }
    let code = match &error {
        WorkspaceStoreError::RecoveryRun(forge_persistence::RecoveryRunStoreError::Conflict) => {
            ControlErrorCode::RecoveryLeaseConflict
        }
        WorkspaceStoreError::RecoveryRun(forge_persistence::RecoveryRunStoreError::Invalid(_)) => {
            ControlErrorCode::InvalidInput
        }
        WorkspaceStoreError::Recovery(
            RecoveryStoreError::Transition(
                RecoveryLeaseTransitionError::Busy
                | RecoveryLeaseTransitionError::ClaimConflict
                | RecoveryLeaseTransitionError::StaleOwner
                | RecoveryLeaseTransitionError::StaleEpoch
                | RecoveryLeaseTransitionError::StaleRevision
                | RecoveryLeaseTransitionError::Expired
                | RecoveryLeaseTransitionError::TimestampInversion
                | RecoveryLeaseTransitionError::EpochOverflow { .. }
                | RecoveryLeaseTransitionError::RevisionOverflow { .. },
            )
            | RecoveryStoreError::CompareAndSwapConflict,
        ) => ControlErrorCode::RecoveryLeaseConflict,
        WorkspaceStoreError::WorkspaceRevisionConflict { .. } => {
            ControlErrorCode::WorkspaceRevisionConflict
        }
        WorkspaceStoreError::WorkspaceRootBindingConflict { .. }
        | WorkspaceStoreError::RecoveryClassificationBindingConflict
        | WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. }
        | WorkspaceStoreError::WorkspaceRootFingerprintChanged { .. }
        | WorkspaceStoreError::WorkspaceRootCanonicalPathChanged { .. } => {
            ControlErrorCode::WorkspaceRootConflict
        }
        _ => ControlErrorCode::PersistenceFailure,
    };
    ControlError::with_source(code, error)
}

#[cfg(test)]
mod tests {
    mod atomic_classification;

    #[test]
    fn recovery_classification_unknown_commit_and_rollback_preserve_control_uncertainty() {
        for source in [
            forge_persistence::WorkspaceStoreError::RecoveryClassificationCommittedUnconfirmed {
                source: Box::new(forge_persistence::WorkspaceStoreError::WorkspaceIdentityMissing),
            },
            forge_persistence::WorkspaceStoreError::RecoveryClassificationRollbackUnconfirmed {
                source: Box::new(forge_persistence::WorkspaceStoreError::WorkspaceIdentityMissing),
                rollback: rusqlite::Error::InvalidQuery,
            },
        ] {
            let error = super::map_recovery_store_error(source);
            assert_eq!(
                error.code(),
                crate::ControlErrorCode::CommittedButUnconfirmed
            );
            assert!(error.is_committed());
        }
    }

    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use forge_domain::{
        ActivityId, ActivityListLimit, BeginExecution, ClaimRecoveryLease, CreateActivity,
        EstablishWorkspace, ExecutionAttribution, ExecutionId, ExecutionKind, ExecutionLimits,
        ExecutionListLimit, ExecutionOutputLimit, ExecutionPermissions, ExecutionProgram,
        ExecutionRequest, ExecutionRequestDigest, ExecutionState, ExecutionTimeoutMillis,
        LocationId, LocationRevision, ReleaseRecoveryLease, RuntimeInstanceId, TimestampMillis,
        WorkspaceId, WorkspaceRevision, WorkspaceRoot,
    };
    use forge_persistence::{GlobalRegistry, RecoveryLeaseClaimStatus, WorkspaceStore};
    use forge_workspace::{LocationService, WorkspaceStateLayout};
    use uuid::Uuid;

    use super::{
        ForgeControl, RecoveryMaintenanceOutcome, RecoveryMaintenanceRequest,
        ResolvedWorkspaceScope,
    };

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

    struct Fixture {
        control: ForgeControl,
        registry_path: PathBuf,
        root: PathBuf,
        location_id: LocationId,
        workspace_id: WorkspaceId,
    }

    fn timestamp(value: i64) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
        Ok(TimestampMillis::new(value)?)
    }

    fn runtime_id(value: u128) -> RuntimeInstanceId {
        RuntimeInstanceId::from_uuid(Uuid::from_u128(value))
    }

    fn duration() -> Result<forge_domain::RecoveryLeaseDurationMillis, Box<dyn std::error::Error>> {
        Ok(forge_domain::RecoveryLeaseDurationMillis::new(1_000)?)
    }

    fn fixture(label: &str) -> Result<Fixture, Box<dyn std::error::Error>> {
        let serial = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "heterarchy-forge-control-recovery-{label}-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir_all(&root)?;
        let location_root = root.join("location");
        let workspace_root = location_root.join("workspace-0");
        fs::create_dir_all(&workspace_root)?;
        let registry_path = root.join("registry.sqlite3");
        let location_id = LocationId::from_uuid(Uuid::from_u128(0x1000 + u128::from(serial)));
        let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(0x2000 + u128::from(serial)));
        let mut locations = LocationService::new(GlobalRegistry::open(&registry_path)?);
        locations.register_selected_path(
            location_id,
            "Recovery Fixture",
            &location_root,
            timestamp(1)?,
        )?;
        drop(locations);

        let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
        let durable_root = WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?;
        let command = EstablishWorkspace::new(
            workspace_id,
            location_id,
            durable_root,
            layout.root_fingerprint()?,
            timestamp(2)?,
        );
        drop(WorkspaceStore::open(&layout, &command)?);

        Ok(Fixture {
            control: ForgeControl::for_test(GlobalRegistry::open(&registry_path)?),
            registry_path,
            root,
            location_id,
            workspace_id,
        })
    }

    /// Resolve the fixture child Workspace through the read-only discovery projection.
    fn resolved_scope(
        control: &ForgeControl,
        location_id: LocationId,
    ) -> Result<ResolvedWorkspaceScope, Box<dyn std::error::Error>> {
        let entries = control.workspace_discover(location_id, LocationRevision::INITIAL)?;
        let entry = entries
            .iter()
            .find(|entry| entry.display_name() == "workspace-0")
            .ok_or("workspace discovery entry missing")?;
        Ok(control.resolve_workspace(location_id, LocationRevision::INITIAL, entry.locator())?)
    }

    fn seed_store(root: &std::path::Path) -> Result<WorkspaceStore, Box<dyn std::error::Error>> {
        let workspace_root = root.join("location").join("workspace-0");
        let layout = WorkspaceStateLayout::inspect_existing(&workspace_root)?
            .ok_or("workspace layout missing")?;
        Ok(WorkspaceStore::open_existing(&layout)?)
    }

    fn insert_running_execution(
        store: &mut WorkspaceStore,
        raw_id: u128,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
    ) -> Result<ExecutionId, Box<dyn std::error::Error>> {
        let request = ExecutionRequest::new(
            ExecutionAttribution::new(
                ExecutionId::from_uuid(Uuid::from_u128(raw_id)),
                workspace_id,
                activity_id,
            ),
            ExecutionKind::Structured {
                program: ExecutionProgram::new(PathBuf::from("/usr/bin/true"))?,
                arguments: Vec::new(),
            },
            None,
            ExecutionLimits::new(
                ExecutionTimeoutMillis::new(1_000)?,
                ExecutionOutputLimit::new(16)?,
            ),
            ExecutionPermissions::new(true, false, false),
        )?;
        let record = store.begin_execution(&BeginExecution::from_request(
            &request,
            ExecutionRequestDigest::from_bytes([u8::try_from(raw_id).unwrap_or(u8::MAX); 32]),
            timestamp(10)?,
        ))?;
        Ok(record.record().id())
    }

    fn maintenance_request(
        scope: &ResolvedWorkspaceScope,
        owner_value: u128,
        claimed_at: i64,
    ) -> Result<RecoveryMaintenanceRequest, Box<dyn std::error::Error>> {
        Ok(RecoveryMaintenanceRequest::native(
            scope.clone(),
            Uuid::now_v7(),
            runtime_id(owner_value),
            duration()?,
            timestamp(claimed_at)?,
            (ActivityListLimit::DEFAULT, ExecutionListLimit::DEFAULT),
        )?)
    }

    #[test]
    fn leased_maintenance_classifies_only_expired_authority_and_releases()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = fixture("maint")?;
        let scope = resolved_scope(&fixture.control, fixture.location_id)?;
        let expired_activity = ActivityId::from_uuid(Uuid::from_u128(0xA11));
        let live_activity = ActivityId::from_uuid(Uuid::from_u128(0xB22));
        let _bootstrapped = fixture.control.bootstrap_activity(
            &scope,
            expired_activity,
            runtime_id(0x771),
            timestamp(1)?,
            timestamp(5)?,
        )?;
        let _bootstrapped = fixture.control.bootstrap_activity(
            &scope,
            live_activity,
            runtime_id(0x772),
            timestamp(1)?,
            timestamp(5_000)?,
        )?;
        let unleased_activity = ActivityId::from_uuid(Uuid::from_u128(0xC33));
        {
            let mut store = seed_store(&fixture.root)?;
            store.create_activity(&CreateActivity::new(
                unleased_activity,
                fixture.workspace_id,
                WorkspaceRevision::INITIAL,
                timestamp(2)?,
            ))?;
            insert_running_execution(&mut store, 0x51, fixture.workspace_id, expired_activity)?;
            insert_running_execution(&mut store, 0x52, fixture.workspace_id, live_activity)?;
            insert_running_execution(&mut store, 0x53, fixture.workspace_id, unleased_activity)?;
        }

        let (client, mut worker) = fixture.control.start_worker()?;
        let request = maintenance_request(&scope, 0x999, 100)?;
        let report = client.run_recovery_maintenance(request.clone())?;

        assert_eq!(report.outcome(), RecoveryMaintenanceOutcome::Completed);
        assert_eq!(report.activity_count(), 1);
        assert_eq!(
            report
                .reconciled_activities()
                .ok_or("first-run activity projection missing")?[0]
                .id(),
            expired_activity
        );
        assert_eq!(report.execution_count(), 1);
        assert_eq!(
            report
                .reconciled_executions()
                .ok_or("first-run execution projection missing")?[0]
                .id(),
            ExecutionId::from_uuid(Uuid::from_u128(0x51))
        );
        assert!(report.lease().is_released());
        assert_eq!(report.lease().epoch().get(), 1);

        // Live-lease and unleased executions stay Starting.
        let store = seed_store(&fixture.root)?;
        for untouched in [0x52_u128, 0x53] {
            let record = store
                .get_execution(ExecutionId::from_uuid(Uuid::from_u128(untouched)))?
                .ok_or("untouched execution missing")?;
            assert_eq!(record.state(), ExecutionState::Starting, "{untouched}");
        }
        drop(store);

        // Exact replay preserves the original historical result and epoch.
        let second = client.run_recovery_maintenance(request.clone())?;
        assert_eq!(second.outcome(), RecoveryMaintenanceOutcome::Completed);
        assert!(second.replayed());
        assert_eq!(second.receipt(), report.receipt());
        assert_eq!(second.activity_count(), 1);
        assert_eq!(second.execution_count(), 1);
        assert!(second.reconciled_activities().is_none());
        assert!(second.reconciled_executions().is_none());
        assert_eq!(second.lease().epoch().get(), 1);
        let new_request = maintenance_request(&scope, 0x999, 100)?;
        let next = client.run_recovery_maintenance(new_request)?;
        assert!(!next.replayed());
        assert_eq!(next.activity_count(), 0);
        assert_eq!(next.execution_count(), 0);
        assert_eq!(next.lease().epoch().get(), 2);

        worker.shutdown()?;
        fs::remove_dir_all(fixture.root)?;
        Ok(())
    }

    #[test]
    fn foreign_live_owner_blocks_all_classification() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = fixture("maint-busy")?;
        let scope = resolved_scope(&fixture.control, fixture.location_id)?;
        let expired_activity = ActivityId::from_uuid(Uuid::from_u128(0xA44));
        let _bootstrapped = fixture.control.bootstrap_activity(
            &scope,
            expired_activity,
            runtime_id(0x773),
            timestamp(1)?,
            timestamp(5)?,
        )?;
        {
            let mut store = seed_store(&fixture.root)?;
            insert_running_execution(&mut store, 0x54, fixture.workspace_id, expired_activity)?;
        }

        let (client, mut worker) = fixture.control.start_worker()?;
        // A different live owner claims the fence first.
        let foreign_claim = ClaimRecoveryLease::new(
            fixture.workspace_id,
            runtime_id(0xF01),
            forge_domain::RecoveryLeaseDurationMillis::new(60_000)?,
            timestamp(50)?,
        )?;
        let claimed = seed_store(&fixture.root)?.claim_recovery_maintenance_lease(foreign_claim)?;
        assert_eq!(claimed.status(), RecoveryLeaseClaimStatus::Acquired);

        let report = client.run_recovery_maintenance(maintenance_request(
            &scope,
            0x999,
            claimed.lease().updated_at().get(),
        )?)?;
        assert_eq!(report.outcome(), RecoveryMaintenanceOutcome::Busy);
        assert!(report.receipt().is_none());
        assert_eq!(report.lease().owner_id(), Some(runtime_id(0xF01)));
        assert_eq!(report.activity_count(), 0);
        assert_eq!(report.execution_count(), 0);

        // Durable rows were not touched while the fence was held.
        let store = seed_store(&fixture.root)?;
        let record = store
            .get_execution(ExecutionId::from_uuid(Uuid::from_u128(0x54)))?
            .ok_or("seeded execution missing")?;
        assert_eq!(record.state(), ExecutionState::Starting);
        drop(store);

        // After the foreign owner releases, the same run classifies.
        let foreign_release = ReleaseRecoveryLease::new(
            fixture.workspace_id,
            runtime_id(0xF01),
            claimed.lease().epoch(),
            claimed.lease().revision(),
            timestamp(70)?,
        );
        let released =
            seed_store(&fixture.root)?.release_recovery_maintenance_lease(foreign_release)?;
        let report = client.run_recovery_maintenance(maintenance_request(
            &scope,
            0x999,
            released.updated_at().get(),
        )?)?;
        assert_eq!(report.outcome(), RecoveryMaintenanceOutcome::Completed);
        assert_eq!(report.execution_count(), 1);
        assert!(report.lease().is_released());

        worker.shutdown()?;
        fs::remove_dir_all(fixture.root)?;
        Ok(())
    }

    #[test]
    fn held_fence_blocks_concurrent_maintenance_workers() -> Result<(), Box<dyn std::error::Error>>
    {
        let fixture = fixture("maint-race")?;
        let scope = resolved_scope(&fixture.control, fixture.location_id)?;
        let expired_activity = ActivityId::from_uuid(Uuid::from_u128(0xA55));
        let _bootstrapped = fixture.control.bootstrap_activity(
            &scope,
            expired_activity,
            runtime_id(0x774),
            timestamp(1)?,
            timestamp(5)?,
        )?;
        let seeded = {
            let mut store = seed_store(&fixture.root)?;
            let first =
                insert_running_execution(&mut store, 0x61, fixture.workspace_id, expired_activity)?;
            let second =
                insert_running_execution(&mut store, 0x62, fixture.workspace_id, expired_activity)?;
            [first, second]
        };

        let (client_a, mut worker_a) =
            ForgeControl::for_test(GlobalRegistry::open(&fixture.registry_path)?).start_worker()?;
        let (client_b, mut worker_b) =
            ForgeControl::for_test(GlobalRegistry::open(&fixture.registry_path)?).start_worker()?;

        // A third live owner holds the fence for the whole contention window.
        let holder_claim = ClaimRecoveryLease::new(
            fixture.workspace_id,
            runtime_id(0xF10),
            forge_domain::RecoveryLeaseDurationMillis::new(60_000)?,
            timestamp(90)?,
        )?;
        let (client_holder, mut worker_holder) =
            ForgeControl::for_test(GlobalRegistry::open(&fixture.registry_path)?).start_worker()?;
        let held = seed_store(&fixture.root)?.claim_recovery_maintenance_lease(holder_claim)?;
        assert_eq!(held.status(), RecoveryLeaseClaimStatus::Acquired);

        // Two independent maintenance workers race while the fence is held.
        let request_a = maintenance_request(&scope, 0xE01, held.lease().updated_at().get())?;
        let request_b = maintenance_request(&scope, 0xE02, held.lease().updated_at().get())?;
        let (first_joined, second_joined) = std::thread::scope(|threads| {
            let first = threads.spawn(move || client_a.run_recovery_maintenance(request_a));
            let second = threads.spawn(move || client_b.run_recovery_maintenance(request_b));
            (first.join(), second.join())
        });
        let first = first_joined
            .map_err(|_| std::io::Error::other("first maintenance thread must not panic"))??;
        let second = second_joined
            .map_err(|_| std::io::Error::other("second maintenance thread must not panic"))??;

        // Neither worker may classify under someone else's fence.
        assert!(first.receipt().is_none());
        assert!(second.receipt().is_none());
        assert_eq!(first.execution_count() + second.execution_count(), 0);

        // Durable rows are untouched and the holder's lease is unchanged.
        let store = seed_store(&fixture.root)?;
        for raw_id in [0x61_u128, 0x62] {
            let record = store
                .get_execution(ExecutionId::from_uuid(Uuid::from_u128(raw_id)))?
                .ok_or("seeded execution missing")?;
            assert_eq!(record.state(), ExecutionState::Starting, "{raw_id}");
        }
        drop(store);
        let observed = seed_store(&fixture.root)?.get_recovery_maintenance_lease()?;
        assert_eq!(observed.owner_id(), Some(runtime_id(0xF10)));
        assert_eq!(observed.epoch().get(), 1);

        // Once the holder releases, one worker classifies the full batch.
        let holder_release = ReleaseRecoveryLease::new(
            fixture.workspace_id,
            runtime_id(0xF10),
            held.lease().epoch(),
            held.lease().revision(),
            timestamp(120)?,
        );
        let released =
            seed_store(&fixture.root)?.release_recovery_maintenance_lease(holder_release)?;
        let report = client_holder.run_recovery_maintenance(maintenance_request(
            &scope,
            0xE03,
            released.updated_at().get(),
        )?)?;
        assert_eq!(report.outcome(), RecoveryMaintenanceOutcome::Completed);
        assert_eq!(report.execution_count(), seeded.len());
        assert!(report.lease().is_released());

        worker_a.shutdown()?;
        worker_b.shutdown()?;
        worker_holder.shutdown()?;
        fs::remove_dir_all(fixture.root)?;
        Ok(())
    }
}
