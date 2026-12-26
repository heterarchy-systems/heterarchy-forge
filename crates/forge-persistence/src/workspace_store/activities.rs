#[cfg(any(test, feature = "test-support"))]
use super::SetActivityState;
use super::{
    ACTIVITY_BY_ID_QUERY, ACTIVITY_LIST_QUERY, ACTIVITY_SELECT_COLUMNS, ActivityCoordinatorActor,
    ActivityId, ActivityLeaseBatchLimit, ActivityLeaseProjection, ActivityLeaseRevision,
    ActivityListLimit, ActivityProjection, ActivityRevision, ActivityState, ActivitySuccessor,
    BootstrapActivity, BootstrapActivityDecision, CloseActivity, Connection, ExecutionStoreError,
    FINGERPRINT_BYTES, FINGERPRINT_BYTES_I64, GoalEvidenceRef, GoalStoreError, GoalWorkAttribution,
    HashMap, HashSet, ID_BYTES, ID_BYTES_I64, LocationId, MAX_WORKSPACE_ROOT_BYTES, OsStrExt,
    OsStringExt, Path, PathBuf, ReconcileExpiredActivities, RegisteredActivity, RegisteredGoal,
    RegisteredWorkspace, ReleaseActivityLease, RenewActivityLease, Row, RuntimeInstanceId,
    TimestampMillis, Transaction, TransactionBehavior, Uuid, Value, WORKSPACE_BY_SINGLETON_QUERY,
    WorkspaceId, WorkspaceLiveBinding, WorkspaceRevision, WorkspaceRoot,
    WorkspaceRootDecisionError, WorkspaceRootFingerprint, WorkspaceStore, WorkspaceStoreError,
    create_activity_successor_in_transaction, decide_bootstrap_activity, ensure_live_paths,
    insert_bootstrapped_activity, params, params_from_iter, replay_activity_successor,
    resume_released_activity, validate_activity_successor_predecessor,
    workspace_activity_successors, workspace_dags, workspace_goals,
};
use super::{CreateActivity, insert_open_activity};

impl WorkspaceStore {
    /// Create one Open Activity in this Workspace.
    pub fn create_activity(
        &mut self,
        command: &CreateActivity,
    ) -> Result<RegisteredActivity, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)?;
        let workspace = decode_workspace(workspace)?;
        if workspace.id() != command.workspace_id() {
            return Err(WorkspaceStoreError::ActivityWorkspaceMismatch {
                expected: workspace.id(),
                actual: command.workspace_id(),
            });
        }
        if workspace.revision() != command.expected_workspace_revision() {
            return Err(WorkspaceStoreError::WorkspaceRevisionConflict {
                expected: command.expected_workspace_revision(),
                actual: workspace.revision(),
            });
        }

        let activity_id = command.id().into_uuid().into_bytes();
        let id_exists: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM activities WHERE activity_id = ?1)",
            params![activity_id.as_slice()],
            |row| row.get(0),
        )?;
        if id_exists {
            return Err(WorkspaceStoreError::ActivityIdConflict(command.id()));
        }

        insert_open_activity(
            &transaction,
            &workspace,
            command.id(),
            command.observed_at(),
        )?;
        let raw = query_activity_row(&transaction, command.id())?
            .ok_or(WorkspaceStoreError::ActivityNotFound(command.id()))?;
        let activity = decode_activity(&raw)?;
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(activity)
    }

    /// Atomically create one fresh successor Activity and its immutable
    /// predecessor relation. Retries with the same predecessor and successor
    /// replay the durable relation and current successor projection.
    pub fn create_activity_successor(
        &mut self,
        command: &forge_domain::CreateActivitySuccessor,
    ) -> Result<forge_domain::ActivitySuccessorResult, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        if workspace.id() != command.workspace_id() {
            return Err(WorkspaceStoreError::ActivityWorkspaceMismatch {
                expected: workspace.id(),
                actual: command.workspace_id(),
            });
        }
        if workspace.revision() != command.expected_workspace_revision() {
            return Err(WorkspaceStoreError::WorkspaceRevisionConflict {
                expected: command.expected_workspace_revision(),
                actual: workspace.revision(),
            });
        }
        let predecessor =
            validate_activity_successor_predecessor(&transaction, &workspace, command)?;
        if let Some((relation, successor)) =
            replay_activity_successor(&transaction, &workspace, &predecessor, command)?
        {
            transaction.commit()?;
            self.ensure_live_binding()?;
            self.capture_sidecar_identities()?;
            self.ensure_live_binding()?;
            return Ok(forge_domain::ActivitySuccessorResult::new(
                relation, successor, false,
            ));
        }
        let (persisted, successor) = create_activity_successor_in_transaction(
            &transaction,
            &workspace,
            &predecessor,
            command,
        )?;
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(forge_domain::ActivitySuccessorResult::new(
            persisted, successor, true,
        ))
    }

    /// Read one immutable Activity successor relation and its current successor
    /// projection from one `SQLite` snapshot. This is the durable readback path
    /// for unknown admission outcomes.
    pub fn get_activity_successor(
        &self,
        predecessor_activity_id: ActivityId,
    ) -> Result<Option<(ActivitySuccessor, RegisteredActivity)>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self.connection.unchecked_transaction()?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        let predecessor_raw = query_activity_row(&transaction, predecessor_activity_id)?.ok_or(
            WorkspaceStoreError::ActivityNotFound(predecessor_activity_id),
        )?;
        let predecessor = decode_activity(&predecessor_raw)?;
        validate_activity_workspace(&predecessor, workspace.id())?;
        let Some(relation) = workspace_activity_successors::get_by_predecessor(
            &transaction,
            predecessor_activity_id,
        )?
        else {
            transaction.commit()?;
            return Ok(None);
        };
        if relation.workspace_id() != workspace.id()
            || relation.predecessor_activity_id() != predecessor.id()
            || relation.predecessor_activity_revision() != predecessor.revision()
            || relation.created_at().get() < predecessor.updated_at().get()
        {
            return Err(WorkspaceStoreError::ActivitySuccessorCorrupt(
                predecessor_activity_id,
            ));
        }
        let successor_raw = query_activity_row(&transaction, relation.successor_activity_id())?
            .ok_or(WorkspaceStoreError::ActivityNotFound(
                relation.successor_activity_id(),
            ))?;
        let successor = decode_activity(&successor_raw)?;
        validate_activity_workspace(&successor, workspace.id())?;
        if successor.id() != relation.successor_activity_id()
            || successor.created_at() != relation.created_at()
        {
            return Err(WorkspaceStoreError::ActivitySuccessorCorrupt(
                predecessor_activity_id,
            ));
        }
        transaction.commit()?;
        self.ensure_live_binding()?;
        Ok(Some((relation, successor)))
    }

    /// Read one Activity by identity.
    pub fn get_activity(
        &self,
        id: ActivityId,
    ) -> Result<Option<RegisteredActivity>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let Some(raw) = query_activity_row(&self.connection, id)? else {
            return Ok(None);
        };
        let activity = decode_activity(&raw)?;
        validate_activity_workspace(&activity, workspace.id())?;
        self.ensure_live_binding()?;
        Ok(Some(activity))
    }

    /// Read a batch of Activities by identity in caller-supplied order.
    pub fn get_activities_by_ids(
        &self,
        ids: &[ActivityId],
    ) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let mut seen = HashSet::with_capacity(ids.len());
        let unique_ids: Vec<ActivityId> =
            ids.iter().copied().filter(|id| seen.insert(*id)).collect();
        let mut by_id = HashMap::with_capacity(unique_ids.len());
        for chunk in unique_ids.chunks(crate::SQLITE_IN_CLAUSE_CHUNK) {
            let sql = format!(
                "SELECT {ACTIVITY_SELECT_COLUMNS} FROM activities WHERE activity_id IN ({})",
                crate::sql_placeholders(chunk.len())
            );
            let values: Vec<Value> = chunk
                .iter()
                .map(|id| Value::Blob(id.into_uuid().as_bytes().to_vec()))
                .collect();
            let mut statement = self.connection.prepare(&sql)?;
            let mut rows = statement.query(params_from_iter(values))?;
            while let Some(row) = rows.next()? {
                let raw = decode_raw_activity(row)?;
                let activity = decode_activity(&raw)?;
                validate_activity_workspace(&activity, workspace.id())?;
                by_id.insert(activity.id(), activity);
            }
        }
        let activities = ids.iter().filter_map(|id| by_id.get(id).cloned()).collect();
        self.ensure_live_binding()?;
        Ok(activities)
    }

    /// Read at most the bounded number of Activities requested by the caller.
    pub fn list_activities(
        &self,
        limit: ActivityListLimit,
    ) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let mut statement = self.connection.prepare(ACTIVITY_LIST_QUERY)?;
        let mut rows = statement.query(params![i64::from(limit.get())])?;
        let mut activities = Vec::new();
        while let Some(row) = rows.next()? {
            let raw = decode_raw_activity(row)?;
            let activity = decode_activity(&raw)?;
            validate_activity_workspace(&activity, workspace.id())?;
            activities.push(activity);
        }
        self.ensure_live_binding()?;
        Ok(activities)
    }

    /// Compare-and-set an Activity lifecycle state.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_activity_state(
        &mut self,
        command: &SetActivityState,
    ) -> Result<RegisteredActivity, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let raw = query_activity_row(&transaction, command.id())?
            .ok_or(WorkspaceStoreError::ActivityNotFound(command.id()))?;
        let current = decode_activity(&raw)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)?;
        let workspace = decode_workspace(workspace)?;
        validate_activity_workspace(&current, workspace.id())?;
        if current.revision() != command.expected_revision() {
            return Err(WorkspaceStoreError::ActivityRevisionConflict {
                id: command.id(),
                expected: command.expected_revision(),
                actual: current.revision(),
            });
        }
        if matches!(
            current.state(),
            ActivityState::Closed | ActivityState::Interrupted
        ) && command.state() == ActivityState::Open
        {
            return Err(WorkspaceStoreError::ActivityTerminal(command.id()));
        }
        if command.state() == ActivityState::Interrupted {
            return Err(WorkspaceStoreError::InvalidActivityTransition {
                id: command.id(),
                from: current.state(),
                to: command.state(),
            });
        }
        if command.state() == ActivityState::Closed && !current.lease().is_unleased() {
            return Err(WorkspaceStoreError::ActivityLeaseRequired(command.id()));
        }
        let next_revision = current.revision().checked_next().map_err(|_| {
            WorkspaceStoreError::ActivityRevisionOverflow {
                id: command.id(),
                current: current.revision(),
            }
        })?;
        let id_bytes = command.id().into_uuid().into_bytes();
        let changed = transaction.execute(
            "UPDATE activities
             SET state = ?1, updated_at_ms = ?2, revision = ?3
             WHERE activity_id = ?4 AND revision = ?5",
            params![
                encode_activity_state(command.state()),
                command.observed_at().get(),
                next_revision.get(),
                id_bytes.as_slice(),
                command.expected_revision().get(),
            ],
        )?;
        if changed == 0 {
            return Err(WorkspaceStoreError::ActivityRevisionConflict {
                id: command.id(),
                expected: command.expected_revision(),
                actual: current.revision(),
            });
        }
        let updated = query_activity_row(&transaction, command.id())?
            .ok_or(WorkspaceStoreError::ActivityNotFound(command.id()))?;
        let activity = decode_activity(&updated)?;
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(activity)
    }

    /// Bootstrap one new Activity, idempotently confirm a still-live lease,
    /// or resume one explicitly released Open Activity for a new runtime.
    ///
    /// The entire decision and write are performed in one IMMEDIATE
    /// transaction. A same-owner live bootstrap is intentionally idempotent;
    /// a different live owner receives `AlreadyLive`; expired Open rows and
    /// initial unleased rows require explicit recovery; released Open rows are
    /// re-leased with an exact lease-revision CAS; terminal rows are returned
    /// without revival.
    pub fn bootstrap_activity(
        &mut self,
        command: &BootstrapActivity,
    ) -> Result<RegisteredActivity, WorkspaceStoreError> {
        validate_lease_window(command.lease_until(), command.observed_at())?;
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        validate_bootstrap_workspace(&workspace, command)?;

        let activity = match query_activity_row(&transaction, command.id())? {
            None => insert_bootstrapped_activity(&transaction, &workspace, command)?,
            Some(existing_raw) => {
                let existing = decode_activity(&existing_raw)?;
                let decision =
                    decide_bootstrap_activity(Some(&existing), command, command.observed_at());
                match decision {
                    BootstrapActivityDecision::ResumeReleased => {
                        resume_released_activity(&transaction, &existing, command)?
                    }
                    BootstrapActivityDecision::AlreadyOwned
                    | BootstrapActivityDecision::Terminal => {
                        transaction.commit()?;
                        self.ensure_live_binding()?;
                        return Ok(existing);
                    }
                    BootstrapActivityDecision::AlreadyLive => {
                        return Err(already_live_error(&existing));
                    }
                    BootstrapActivityDecision::Create => {
                        return Err(WorkspaceStoreError::ActivityIdConflict(command.id()));
                    }
                    BootstrapActivityDecision::ExpiredRecoveryRequired => {
                        return Err(expired_recovery_error(&existing, command.observed_at()));
                    }
                    BootstrapActivityDecision::UnleasedRecoveryRequired => {
                        return Err(WorkspaceStoreError::ActivityLeaseUnavailable(command.id()));
                    }
                }
            }
        };
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(activity)
    }

    /// Renew one or more live leases in one serialized transaction.
    pub fn renew_activity_leases(
        &mut self,
        commands: &[RenewActivityLease],
    ) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
        if commands.is_empty() {
            return Ok(Vec::new());
        }
        validate_activity_lease_batch_size(commands.len())?;
        validate_same_owner_for_renewals(commands)?;
        validate_unique_activity_ids(commands.iter().map(RenewActivityLease::id))?;
        for command in commands {
            validate_lease_window(command.lease_until(), command.observed_at())?;
        }
        self.ensure_live_binding()?;
        #[cfg(test)]
        {
            self.batch_transaction_count = self.batch_transaction_count.saturating_add(1);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        let preflight = prepare_renew_preflight(&transaction, workspace.id(), commands)?;

        let mut updated_activities = Vec::with_capacity(preflight.len());
        for item in &preflight {
            let owner = item.command.owner_id().into_uuid().into_bytes();
            let id = item.command.id().into_uuid().into_bytes();
            let changed = transaction.execute(
                "UPDATE activities
                 SET lease_until_ms = ?1, lease_revision = ?2
                 WHERE activity_id = ?3 AND state = ?4 AND lease_owner_id = ?5
                   AND lease_revision = ?6 AND lease_until_ms > ?7",
                params![
                    item.command.lease_until().get(),
                    item.next_lease_revision.get(),
                    id.as_slice(),
                    encode_activity_state(ActivityState::Open),
                    owner.as_slice(),
                    item.command.expected_lease_revision().get(),
                    item.command.observed_at().get(),
                ],
            )?;
            if changed == 0 {
                return Err(WorkspaceStoreError::LeaseRevisionConflict {
                    id: item.command.id(),
                    expected: item.command.expected_lease_revision(),
                    actual: item.current.lease_revision(),
                });
            }
            let updated = query_activity_row(&transaction, item.command.id())?
                .ok_or(WorkspaceStoreError::ActivityNotFound(item.command.id()))?;
            updated_activities.push(decode_activity(&updated)?);
        }
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(updated_activities)
    }

    /// Renew one live lease through the batch path.
    #[cfg(any(test, feature = "test-support"))]
    pub fn renew_activity_lease(
        &mut self,
        command: &RenewActivityLease,
    ) -> Result<RegisteredActivity, WorkspaceStoreError> {
        let mut activities = self.renew_activity_leases(std::slice::from_ref(command))?;
        activities
            .pop()
            .ok_or(WorkspaceStoreError::ActivityBatchInvariant)
    }

    /// Close one or more owned Activities and atomically release their leases.
    pub fn close_owned_activities(
        &mut self,
        commands: &[CloseActivity],
    ) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
        if commands.is_empty() {
            return Ok(Vec::new());
        }
        validate_activity_lease_batch_size(commands.len())?;
        validate_same_owner_for_closes(commands)?;
        validate_unique_activity_ids(commands.iter().map(CloseActivity::id))?;
        self.ensure_live_binding()?;
        #[cfg(test)]
        {
            self.batch_transaction_count = self.batch_transaction_count.saturating_add(1);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        let mut preflight = Vec::with_capacity(commands.len());
        for command in commands {
            let raw = query_activity_row(&transaction, command.id())?
                .ok_or(WorkspaceStoreError::ActivityNotFound(command.id()))?;
            let current = decode_activity(&raw)?;
            validate_activity_workspace(&current, workspace.id())?;
            if matches!(
                current.state(),
                ActivityState::Closed | ActivityState::Interrupted
            ) {
                preflight.push(ClosePreflight {
                    command,
                    current,
                    next_activity_revision: None,
                    next_lease_revision: None,
                });
                continue;
            }
            validate_owned_live_lease(&current, command.owner_id(), command.observed_at())?;
            if current.lease_revision() != command.expected_lease_revision() {
                return Err(WorkspaceStoreError::LeaseRevisionConflict {
                    id: command.id(),
                    expected: command.expected_lease_revision(),
                    actual: current.lease_revision(),
                });
            }
            let next_activity_revision = current.revision().checked_next().map_err(|_| {
                WorkspaceStoreError::ActivityRevisionOverflow {
                    id: command.id(),
                    current: current.revision(),
                }
            })?;
            let next_lease_revision = current.lease_revision().checked_next().map_err(|_| {
                WorkspaceStoreError::ActivityLeaseRevisionOverflow {
                    id: command.id(),
                    current: current.lease_revision(),
                }
            })?;
            preflight.push(ClosePreflight {
                command,
                current,
                next_activity_revision: Some(next_activity_revision),
                next_lease_revision: Some(next_lease_revision),
            });
        }

        let closed_activities = apply_close_preflight(&transaction, &preflight)?;
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(closed_activities)
    }

    /// Close one owned Activity through the batch path.
    #[cfg(any(test, feature = "test-support"))]
    pub fn close_activity(
        &mut self,
        command: &CloseActivity,
    ) -> Result<RegisteredActivity, WorkspaceStoreError> {
        let mut activities = self.close_owned_activities(std::slice::from_ref(command))?;
        activities
            .pop()
            .ok_or(WorkspaceStoreError::ActivityBatchInvariant)
    }

    /// Release one or more owned leases while keeping Open Activities available.
    pub fn release_activity_leases(
        &mut self,
        commands: &[ReleaseActivityLease],
    ) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
        if commands.is_empty() {
            return Ok(Vec::new());
        }
        validate_activity_lease_batch_size(commands.len())?;
        validate_same_owner_for_releases(commands)?;
        validate_unique_activity_ids(commands.iter().map(ReleaseActivityLease::id))?;
        self.ensure_live_binding()?;
        #[cfg(test)]
        {
            self.batch_transaction_count = self.batch_transaction_count.saturating_add(1);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        let mut preflight = Vec::with_capacity(commands.len());
        for command in commands {
            let raw = query_activity_row(&transaction, command.id())?
                .ok_or(WorkspaceStoreError::ActivityNotFound(command.id()))?;
            let current = decode_activity(&raw)?;
            validate_activity_workspace(&current, workspace.id())?;
            if matches!(
                current.state(),
                ActivityState::Closed | ActivityState::Interrupted
            ) {
                preflight.push(ReleasePreflight {
                    command,
                    current,
                    next_lease_revision: None,
                });
                continue;
            }
            validate_owned_live_lease(&current, command.owner_id(), command.observed_at())?;
            if current.lease_revision() != command.expected_lease_revision() {
                return Err(WorkspaceStoreError::LeaseRevisionConflict {
                    id: command.id(),
                    expected: command.expected_lease_revision(),
                    actual: current.lease_revision(),
                });
            }
            let next_lease_revision = current.lease_revision().checked_next().map_err(|_| {
                WorkspaceStoreError::ActivityLeaseRevisionOverflow {
                    id: command.id(),
                    current: current.lease_revision(),
                }
            })?;
            preflight.push(ReleasePreflight {
                command,
                current,
                next_lease_revision: Some(next_lease_revision),
            });
        }

        let released_activities = apply_release_preflight(&transaction, &preflight)?;
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(released_activities)
    }

    /// Release one owned lease through the batch path.
    #[cfg(any(test, feature = "test-support"))]
    pub fn release_activity_lease(
        &mut self,
        command: &ReleaseActivityLease,
    ) -> Result<RegisteredActivity, WorkspaceStoreError> {
        let mut activities = self.release_activity_leases(std::slice::from_ref(command))?;
        activities
            .pop()
            .ok_or(WorkspaceStoreError::ActivityBatchInvariant)
    }

    /// Reconcile a bounded batch of expired Open rows to Interrupted. An Open
    /// Activity with any attached session-bound Agent is retained for that
    /// participant; Activities with no Agent rows keep the existing expiry path.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reconcile_expired_activities(
        &mut self,
        command: &ReconcileExpiredActivities,
    ) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
        self.reconcile_expired_activities_limited(command, ActivityListLimit::DEFAULT)
    }

    /// Reconcile expired Open rows with an explicit caller-provided bound.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reconcile_expired_activities_limited(
        &mut self,
        command: &ReconcileExpiredActivities,
        limit: ActivityListLimit,
    ) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let reconciled =
            Self::reconcile_expired_activities_in_transaction(&transaction, *command, limit)?;
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(reconciled)
    }

    pub(super) fn reconcile_expired_activities_in_transaction(
        transaction: &Transaction<'_>,
        command: ReconcileExpiredActivities,
        limit: ActivityListLimit,
    ) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
        let ids = Self::expired_activity_ids(transaction, command, limit)?;
        let mut reconciled = Vec::with_capacity(ids.len());
        for id_bytes in ids {
            let id = decode_activity_id(&id_bytes)?;
            let Some(raw) = query_activity_row(transaction, id)? else {
                continue;
            };
            let current = decode_activity(&raw)?;
            let Some(owner_id) = current.lease_owner_id() else {
                continue;
            };
            let Some(lease_until) = current.lease_until() else {
                continue;
            };
            if current.state() != ActivityState::Open || lease_until.get() > command.now().get() {
                continue;
            }
            let next_activity_revision = current.revision().checked_next().map_err(|_| {
                WorkspaceStoreError::ActivityRevisionOverflow {
                    id,
                    current: current.revision(),
                }
            })?;
            let next_lease_revision = current.lease_revision().checked_next().map_err(|_| {
                WorkspaceStoreError::ActivityLeaseRevisionOverflow {
                    id,
                    current: current.lease_revision(),
                }
            })?;
            let owner = owner_id.into_uuid().into_bytes();
            let changed = transaction.execute(
                "UPDATE activities
                 SET state = ?1, updated_at_ms = ?2, revision = ?3,
                     lease_owner_id = NULL, lease_until_ms = NULL, lease_revision = ?4
                 WHERE activity_id = ?5 AND state = ?6 AND lease_owner_id = ?7
                   AND lease_until_ms = ?8 AND lease_revision = ?9
                   AND NOT EXISTS (
                       SELECT 1 FROM agent_instances AS ai
                       WHERE ai.activity_id = activities.activity_id
                         AND ai.session_id IS NOT NULL
                         AND ai.attachment_state = 0
                   )",
                params![
                    encode_activity_state(ActivityState::Interrupted),
                    command.now().get(),
                    next_activity_revision.get(),
                    next_lease_revision.get(),
                    id_bytes.as_slice(),
                    encode_activity_state(ActivityState::Open),
                    owner.as_slice(),
                    lease_until.get(),
                    current.lease_revision().get(),
                ],
            )?;
            if changed == 0 {
                continue;
            }
            let updated = query_activity_row(transaction, id)?
                .ok_or(WorkspaceStoreError::ActivityNotFound(id))?;
            reconciled.push(decode_activity(&updated)?);
        }
        Ok(reconciled)
    }

    pub(super) fn expired_activity_ids(
        transaction: &Transaction<'_>,
        command: ReconcileExpiredActivities,
        limit: ActivityListLimit,
    ) -> Result<Vec<Vec<u8>>, WorkspaceStoreError> {
        let mut statement = transaction.prepare(
            "SELECT a.activity_id FROM activities AS a
             WHERE a.state = ?1 AND a.lease_owner_id IS NOT NULL
               AND a.lease_until_ms IS NOT NULL AND a.lease_until_ms <= ?2
               AND NOT EXISTS (
                   SELECT 1 FROM agent_instances AS ai
                   WHERE ai.activity_id = a.activity_id
                     AND ai.session_id IS NOT NULL
                     AND ai.attachment_state = 0
               )
             ORDER BY a.lease_until_ms ASC, a.activity_id ASC
             LIMIT ?3",
        )?;
        let mut rows = statement.query(params![
            encode_activity_state(ActivityState::Open),
            command.now().get(),
            i64::from(limit.get()),
        ])?;
        let mut ids = Vec::new();
        while let Some(row) = rows.next()? {
            ids.push(row.get::<_, Vec<u8>>(0)?);
        }
        Ok(ids)
    }

    /// Caller-time classified Activity projections.  Classification never
    /// mutates durable state and therefore cannot silently reconcile rows.
    pub fn list_activity_projections(
        &self,
        limit: ActivityListLimit,
        now: TimestampMillis,
    ) -> Result<Vec<ActivityProjection>, WorkspaceStoreError> {
        self.list_activities(limit).map(|activities| {
            activities
                .into_iter()
                .map(|activity| ActivityProjection::from_activity(activity, now))
                .collect()
        })
    }
}

pub(super) fn already_live_error(activity: &RegisteredActivity) -> WorkspaceStoreError {
    let Some(owner_id) = activity.lease_owner_id() else {
        return WorkspaceStoreError::CorruptRecord {
            field: "activity.lease_owner_id",
            detail: "live Activity has no lease owner".to_owned(),
        };
    };
    let Some(lease_until) = activity.lease_until() else {
        return WorkspaceStoreError::CorruptRecord {
            field: "activity.lease_until_ms",
            detail: "live Activity has no lease expiry".to_owned(),
        };
    };
    WorkspaceStoreError::AlreadyLive {
        id: activity.id(),
        owner_id,
        lease_until,
    }
}

pub(super) fn expired_recovery_error(
    activity: &RegisteredActivity,
    observed_at: TimestampMillis,
) -> WorkspaceStoreError {
    let Some(lease_until) = activity.lease_until() else {
        return WorkspaceStoreError::ActivityLeaseUnavailable(activity.id());
    };
    WorkspaceStoreError::ExpiredRecoveryRequired {
        id: activity.id(),
        lease_until,
        observed_at,
    }
}

pub(super) struct RenewPreflight<'a> {
    pub(super) command: &'a RenewActivityLease,
    pub(super) current: RegisteredActivity,
    pub(super) next_lease_revision: ActivityLeaseRevision,
}

pub(super) fn prepare_renew_preflight<'a>(
    transaction: &Transaction<'_>,
    workspace_id: WorkspaceId,
    commands: &'a [RenewActivityLease],
) -> Result<Vec<RenewPreflight<'a>>, WorkspaceStoreError> {
    let mut preflight = Vec::with_capacity(commands.len());
    for command in commands {
        let raw = query_activity_row(transaction, command.id())?
            .ok_or(WorkspaceStoreError::ActivityNotFound(command.id()))?;
        let current = decode_activity(&raw)?;
        validate_activity_workspace(&current, workspace_id)?;
        if current.state() != ActivityState::Open {
            return Err(WorkspaceStoreError::ActivityTerminal(command.id()));
        }
        validate_owned_live_lease(&current, command.owner_id(), command.observed_at())?;
        if current.lease_revision() != command.expected_lease_revision() {
            return Err(WorkspaceStoreError::LeaseRevisionConflict {
                id: command.id(),
                expected: command.expected_lease_revision(),
                actual: current.lease_revision(),
            });
        }
        let next_lease_revision = current.lease_revision().checked_next().map_err(|_| {
            WorkspaceStoreError::ActivityLeaseRevisionOverflow {
                id: command.id(),
                current: current.lease_revision(),
            }
        })?;
        preflight.push(RenewPreflight {
            command,
            current,
            next_lease_revision,
        });
    }
    Ok(preflight)
}

pub(super) struct ClosePreflight<'a> {
    pub(super) command: &'a CloseActivity,
    pub(super) current: RegisteredActivity,
    pub(super) next_activity_revision: Option<ActivityRevision>,
    pub(super) next_lease_revision: Option<ActivityLeaseRevision>,
}

pub(super) struct ReleasePreflight<'a> {
    pub(super) command: &'a ReleaseActivityLease,
    pub(super) current: RegisteredActivity,
    pub(super) next_lease_revision: Option<ActivityLeaseRevision>,
}

pub(super) fn apply_close_preflight(
    transaction: &Transaction<'_>,
    preflight: &[ClosePreflight<'_>],
) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
    let mut closed_activities = Vec::with_capacity(preflight.len());
    for item in preflight {
        let Some(next_activity_revision) = item.next_activity_revision else {
            closed_activities.push(item.current.clone());
            continue;
        };
        let Some(next_lease_revision) = item.next_lease_revision else {
            return Err(WorkspaceStoreError::ActivityBatchInvariant);
        };
        let owner = item.command.owner_id().into_uuid().into_bytes();
        let id = item.command.id().into_uuid().into_bytes();
        let changed = transaction.execute(
            "UPDATE activities
             SET state = ?1, updated_at_ms = ?2, revision = ?3,
                 lease_owner_id = NULL, lease_until_ms = NULL, lease_revision = ?4
             WHERE activity_id = ?5 AND state = ?6 AND lease_owner_id = ?7
               AND lease_revision = ?8 AND lease_until_ms > ?9",
            params![
                encode_activity_state(ActivityState::Closed),
                item.command.observed_at().get(),
                next_activity_revision.get(),
                next_lease_revision.get(),
                id.as_slice(),
                encode_activity_state(ActivityState::Open),
                owner.as_slice(),
                item.command.expected_lease_revision().get(),
                item.command.observed_at().get(),
            ],
        )?;
        if changed == 0 {
            return Err(WorkspaceStoreError::LeaseRevisionConflict {
                id: item.command.id(),
                expected: item.command.expected_lease_revision(),
                actual: item.current.lease_revision(),
            });
        }
        let updated = query_activity_row(transaction, item.command.id())?
            .ok_or(WorkspaceStoreError::ActivityNotFound(item.command.id()))?;
        closed_activities.push(decode_activity(&updated)?);
    }
    Ok(closed_activities)
}

pub(super) fn apply_release_preflight(
    transaction: &Transaction<'_>,
    preflight: &[ReleasePreflight<'_>],
) -> Result<Vec<RegisteredActivity>, WorkspaceStoreError> {
    let mut released_activities = Vec::with_capacity(preflight.len());
    for item in preflight {
        let Some(next_lease_revision) = item.next_lease_revision else {
            released_activities.push(item.current.clone());
            continue;
        };
        let owner = item.command.owner_id().into_uuid().into_bytes();
        let id = item.command.id().into_uuid().into_bytes();
        let changed = transaction.execute(
            "UPDATE activities
             SET lease_owner_id = NULL, lease_until_ms = NULL, lease_revision = ?1
             WHERE activity_id = ?2 AND state = ?3 AND lease_owner_id = ?4
               AND lease_revision = ?5 AND lease_until_ms > ?6",
            params![
                next_lease_revision.get(),
                id.as_slice(),
                encode_activity_state(ActivityState::Open),
                owner.as_slice(),
                item.command.expected_lease_revision().get(),
                item.command.observed_at().get(),
            ],
        )?;
        if changed == 0 {
            return Err(WorkspaceStoreError::LeaseRevisionConflict {
                id: item.command.id(),
                expected: item.command.expected_lease_revision(),
                actual: item.current.lease_revision(),
            });
        }
        let updated = query_activity_row(transaction, item.command.id())?
            .ok_or(WorkspaceStoreError::ActivityNotFound(item.command.id()))?;
        released_activities.push(decode_activity(&updated)?);
    }
    Ok(released_activities)
}

pub(super) fn validate_activity_lease_batch_size(actual: usize) -> Result<(), WorkspaceStoreError> {
    let actual = u32::try_from(actual).unwrap_or(u32::MAX);
    ActivityLeaseBatchLimit::new(actual)
        .map(|_| ())
        .map_err(WorkspaceStoreError::ActivityLeaseBatchLimit)
}

pub(super) fn validate_same_owner_for_renewals(
    commands: &[RenewActivityLease],
) -> Result<(), WorkspaceStoreError> {
    let expected = commands[0].owner_id();
    for command in &commands[1..] {
        if command.owner_id() != expected {
            return Err(WorkspaceStoreError::ActivityLeaseBatchOwnerMismatch {
                expected,
                actual: command.owner_id(),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_same_owner_for_closes(
    commands: &[CloseActivity],
) -> Result<(), WorkspaceStoreError> {
    let expected = commands[0].owner_id();
    for command in &commands[1..] {
        if command.owner_id() != expected {
            return Err(WorkspaceStoreError::ActivityLeaseBatchOwnerMismatch {
                expected,
                actual: command.owner_id(),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_same_owner_for_releases(
    commands: &[ReleaseActivityLease],
) -> Result<(), WorkspaceStoreError> {
    let expected = commands[0].owner_id();
    for command in &commands[1..] {
        if command.owner_id() != expected {
            return Err(WorkspaceStoreError::ActivityLeaseBatchOwnerMismatch {
                expected,
                actual: command.owner_id(),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_unique_activity_ids<I>(ids: I) -> Result<(), WorkspaceStoreError>
where
    I: IntoIterator<Item = ActivityId>,
{
    let mut seen = HashSet::new();
    for id in ids {
        if !seen.insert(id) {
            return Err(WorkspaceStoreError::ActivityLeaseBatchDuplicate(id));
        }
    }
    Ok(())
}

pub(super) fn validate_lease_window(
    lease_until: TimestampMillis,
    observed_at: TimestampMillis,
) -> Result<(), WorkspaceStoreError> {
    if lease_until.get() <= observed_at.get() {
        return Err(WorkspaceStoreError::InvalidLeaseWindow {
            observed_at,
            lease_until,
        });
    }
    Ok(())
}

pub(super) fn validate_bootstrap_workspace(
    workspace: &RegisteredWorkspace,
    command: &BootstrapActivity,
) -> Result<(), WorkspaceStoreError> {
    if workspace.id() != command.workspace_id() {
        return Err(WorkspaceStoreError::ActivityWorkspaceMismatch {
            expected: workspace.id(),
            actual: command.workspace_id(),
        });
    }
    if workspace.revision() != command.expected_workspace_revision() {
        return Err(WorkspaceStoreError::WorkspaceRevisionConflict {
            expected: command.expected_workspace_revision(),
            actual: workspace.revision(),
        });
    }
    Ok(())
}

pub(super) fn validate_owned_live_lease(
    activity: &RegisteredActivity,
    owner_id: RuntimeInstanceId,
    now: TimestampMillis,
) -> Result<(), WorkspaceStoreError> {
    if activity.lease_owner_id() != Some(owner_id) {
        return Err(WorkspaceStoreError::LeaseOwnerMismatch {
            id: activity.id(),
            expected: owner_id,
            actual: activity.lease_owner_id(),
        });
    }
    let Some(until) = activity.lease_until() else {
        return Err(WorkspaceStoreError::CorruptRecord {
            field: "activity.lease_until_ms",
            detail: "owned Activity has no lease expiry".to_owned(),
        });
    };
    if until.get() <= now.get() {
        return Err(WorkspaceStoreError::LeaseExpired {
            id: activity.id(),
            lease_until: until,
            observed_at: now,
        });
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct RawWorkspaceRow {
    pub(super) id: Vec<u8>,
    pub(super) location_id: Vec<u8>,
    pub(super) root: Vec<u8>,
    pub(super) fingerprint: Vec<u8>,
    pub(super) created_at: i64,
    pub(super) updated_at: i64,
    pub(super) revision: i64,
}

pub(super) fn query_workspace_row(
    connection: &Connection,
) -> Result<Option<RawWorkspaceRow>, WorkspaceStoreError> {
    let mut statement = connection.prepare(WORKSPACE_BY_SINGLETON_QUERY)?;
    let mut rows = statement.query([])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let raw = decode_raw_workspace(row)?;
    drop(rows);
    drop(statement);
    Ok(Some(raw))
}

pub(super) fn decode_raw_workspace(row: &Row<'_>) -> Result<RawWorkspaceRow, WorkspaceStoreError> {
    validate_exact_length("workspace_id", row.get(0)?, ID_BYTES_I64, ID_BYTES)?;
    validate_exact_length("location_id", row.get(1)?, ID_BYTES_I64, ID_BYTES)?;
    validate_persisted_length("root_path", row.get(2)?, MAX_WORKSPACE_ROOT_BYTES)?;
    validate_exact_length(
        "root_fingerprint",
        row.get(3)?,
        FINGERPRINT_BYTES_I64,
        FINGERPRINT_BYTES,
    )?;
    Ok(RawWorkspaceRow {
        id: row.get(4)?,
        location_id: row.get(5)?,
        root: row.get(6)?,
        fingerprint: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        revision: row.get(10)?,
    })
}

pub(super) fn decode_workspace(
    raw: RawWorkspaceRow,
) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
    let id = decode_workspace_id(&raw.id)?;
    let location_id = decode_location_id(&raw.location_id)?;
    let root = WorkspaceRoot::from_canonical(path_from_bytes(raw.root)).map_err(|source| {
        WorkspaceStoreError::CorruptRecord {
            field: "root_path",
            detail: source.to_string(),
        }
    })?;
    let fingerprint = decode_fingerprint(&raw.fingerprint)?;
    let created_at = TimestampMillis::new(raw.created_at).map_err(|source| {
        WorkspaceStoreError::CorruptRecord {
            field: "created_at_ms",
            detail: source.to_string(),
        }
    })?;
    let updated_at = TimestampMillis::new(raw.updated_at).map_err(|source| {
        WorkspaceStoreError::CorruptRecord {
            field: "updated_at_ms",
            detail: source.to_string(),
        }
    })?;
    let revision = WorkspaceRevision::new(raw.revision).map_err(|source| {
        WorkspaceStoreError::CorruptRecord {
            field: "revision",
            detail: source.to_string(),
        }
    })?;
    Ok(RegisteredWorkspace::from_parts_with_revision(
        id,
        location_id,
        root,
        fingerprint,
        created_at,
        updated_at,
        revision,
    ))
}

#[derive(Debug)]
pub(super) struct RawActivityRow {
    pub(super) id: Vec<u8>,
    pub(super) workspace_id: Vec<u8>,
    pub(super) state: i64,
    pub(super) created_at: i64,
    pub(super) updated_at: i64,
    pub(super) revision: i64,
    pub(super) lease_owner_id: Option<Vec<u8>>,
    pub(super) lease_until: Option<i64>,
    pub(super) lease_revision: i64,
}

pub(super) fn query_activity_row(
    connection: &Connection,
    id: ActivityId,
) -> Result<Option<RawActivityRow>, WorkspaceStoreError> {
    let id_bytes = id.into_uuid().into_bytes();
    let mut statement = connection.prepare(ACTIVITY_BY_ID_QUERY)?;
    let mut rows = statement.query(params![id_bytes.as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let raw = decode_raw_activity(row)?;
    drop(rows);
    drop(statement);
    Ok(Some(raw))
}

pub(super) fn decode_raw_activity(row: &Row<'_>) -> Result<RawActivityRow, WorkspaceStoreError> {
    validate_exact_length("activity_id", row.get(0)?, ID_BYTES_I64, ID_BYTES)?;
    validate_exact_length("activity.workspace_id", row.get(1)?, ID_BYTES_I64, ID_BYTES)?;
    let owner_length: Option<i64> = row.get(2)?;
    if let Some(length) = owner_length {
        validate_exact_length("activity.lease_owner_id", length, ID_BYTES_I64, ID_BYTES)?;
    }
    Ok(RawActivityRow {
        id: row.get(3)?,
        workspace_id: row.get(4)?,
        state: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
        revision: row.get(8)?,
        lease_owner_id: row.get(9)?,
        lease_until: row.get(10)?,
        lease_revision: row.get(11)?,
    })
}

pub(super) fn decode_activity(
    raw: &RawActivityRow,
) -> Result<RegisteredActivity, WorkspaceStoreError> {
    let id = decode_activity_id(&raw.id)?;
    let workspace_id = decode_workspace_id(&raw.workspace_id)?;
    let state = decode_activity_state(raw.state)?;
    let created_at = TimestampMillis::new(raw.created_at).map_err(|source| {
        WorkspaceStoreError::CorruptRecord {
            field: "activity.created_at_ms",
            detail: source.to_string(),
        }
    })?;
    let updated_at = TimestampMillis::new(raw.updated_at).map_err(|source| {
        WorkspaceStoreError::CorruptRecord {
            field: "activity.updated_at_ms",
            detail: source.to_string(),
        }
    })?;
    let revision = ActivityRevision::new(raw.revision).map_err(|source| {
        WorkspaceStoreError::CorruptRecord {
            field: "activity.revision",
            detail: source.to_string(),
        }
    })?;
    let lease_owner_id = raw
        .lease_owner_id
        .as_deref()
        .map(decode_runtime_instance_id)
        .transpose()?;
    let lease_until = raw
        .lease_until
        .map(TimestampMillis::new)
        .transpose()
        .map_err(|source| WorkspaceStoreError::CorruptRecord {
            field: "activity.lease_until_ms",
            detail: source.to_string(),
        })?;
    let lease_revision = ActivityLeaseRevision::new(raw.lease_revision).map_err(|source| {
        WorkspaceStoreError::CorruptRecord {
            field: "activity.lease_revision",
            detail: source.to_string(),
        }
    })?;
    let lease = ActivityLeaseProjection::from_parts(lease_owner_id, lease_until, lease_revision)
        .map_err(|source| WorkspaceStoreError::CorruptRecord {
            field: "activity.lease",
            detail: source.to_string(),
        })?;
    if matches!(state, ActivityState::Closed | ActivityState::Interrupted) && !lease.is_unleased() {
        return Err(WorkspaceStoreError::CorruptRecord {
            field: "activity.lease",
            detail: "terminal Activity must not retain a live lease".to_owned(),
        });
    }
    Ok(RegisteredActivity::from_parts_with_lease(
        id,
        workspace_id,
        state,
        created_at,
        updated_at,
        revision,
        lease,
    ))
}

pub(super) fn validate_activity_workspace(
    activity: &RegisteredActivity,
    expected: WorkspaceId,
) -> Result<(), WorkspaceStoreError> {
    if activity.workspace_id() == expected {
        Ok(())
    } else {
        Err(WorkspaceStoreError::ActivityWorkspaceMismatch {
            expected,
            actual: activity.workspace_id(),
        })
    }
}

pub(super) fn decode_workspace_id(bytes: &[u8]) -> Result<WorkspaceId, WorkspaceStoreError> {
    Uuid::from_slice(bytes)
        .map(WorkspaceId::from_uuid)
        .map_err(|source| WorkspaceStoreError::CorruptRecord {
            field: "workspace_id",
            detail: source.to_string(),
        })
}

pub(super) fn decode_activity_id(bytes: &[u8]) -> Result<ActivityId, WorkspaceStoreError> {
    Uuid::from_slice(bytes)
        .map(ActivityId::from_uuid)
        .map_err(|source| WorkspaceStoreError::CorruptRecord {
            field: "activity_id",
            detail: source.to_string(),
        })
}

pub(super) fn decode_runtime_instance_id(
    bytes: &[u8],
) -> Result<RuntimeInstanceId, WorkspaceStoreError> {
    Uuid::from_slice(bytes)
        .map(RuntimeInstanceId::from_uuid)
        .map_err(|source| WorkspaceStoreError::CorruptRecord {
            field: "activity.lease_owner_id",
            detail: source.to_string(),
        })
}

pub(super) fn decode_location_id(bytes: &[u8]) -> Result<LocationId, WorkspaceStoreError> {
    Uuid::from_slice(bytes)
        .map(LocationId::from_uuid)
        .map_err(|source| WorkspaceStoreError::CorruptRecord {
            field: "location_id",
            detail: source.to_string(),
        })
}

pub(super) fn decode_fingerprint(
    bytes: &[u8],
) -> Result<WorkspaceRootFingerprint, WorkspaceStoreError> {
    let value: [u8; FINGERPRINT_BYTES] =
        bytes
            .try_into()
            .map_err(|_| WorkspaceStoreError::PersistedFieldLengthInvalid {
                field: "root_fingerprint",
                actual: bytes.len(),
                expected: FINGERPRINT_BYTES,
            })?;
    Ok(WorkspaceRootFingerprint::from_bytes(value))
}

pub(crate) const fn encode_activity_state(state: ActivityState) -> i64 {
    match state {
        ActivityState::Open => 1,
        ActivityState::Closed => 0,
        ActivityState::Interrupted => 2,
    }
}

pub(super) fn decode_activity_state(value: i64) -> Result<ActivityState, WorkspaceStoreError> {
    match value {
        1 => Ok(ActivityState::Open),
        0 => Ok(ActivityState::Closed),
        2 => Ok(ActivityState::Interrupted),
        other => Err(WorkspaceStoreError::CorruptRecord {
            field: "activity.state",
            detail: format!("unknown state code {other}"),
        }),
    }
}

pub(super) fn path_to_bytes_bounded(path: &Path) -> Result<Vec<u8>, WorkspaceStoreError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > MAX_WORKSPACE_ROOT_BYTES {
        return Err(WorkspaceStoreError::InputRootTooLarge {
            actual: bytes.len(),
            maximum: MAX_WORKSPACE_ROOT_BYTES,
        });
    }
    Ok(bytes.to_vec())
}

pub(super) fn path_from_bytes(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(std::ffi::OsString::from_vec(bytes))
}

pub(super) fn validate_exact_length(
    field: &'static str,
    length: i64,
    expected_i64: i64,
    expected: usize,
) -> Result<(), WorkspaceStoreError> {
    if length == expected_i64 {
        Ok(())
    } else {
        let actual = usize::try_from(length).unwrap_or(usize::MAX);
        Err(WorkspaceStoreError::PersistedFieldLengthInvalid {
            field,
            actual,
            expected,
        })
    }
}

pub(super) fn validate_persisted_length(
    field: &'static str,
    length: i64,
    maximum: usize,
) -> Result<(), WorkspaceStoreError> {
    if length < 0 {
        return Err(WorkspaceStoreError::CorruptRecord {
            field,
            detail: "persisted length is negative".to_owned(),
        });
    }
    let actual = usize::try_from(length).unwrap_or(usize::MAX);
    if actual > maximum {
        Err(WorkspaceStoreError::PersistedFieldTooLarge {
            field,
            actual,
            maximum,
        })
    } else {
        Ok(())
    }
}

pub(super) fn map_root_decision_error(error: WorkspaceRootDecisionError) -> WorkspaceStoreError {
    match error {
        WorkspaceRootDecisionError::FingerprintMismatch { expected, observed } => {
            WorkspaceStoreError::WorkspaceRootBindingConflict { expected, observed }
        }
        WorkspaceRootDecisionError::RevisionOverflow { current } => {
            WorkspaceStoreError::WorkspaceRevisionOverflow { current }
        }
    }
}

pub(super) fn map_execution_journal_error(error: ExecutionStoreError) -> WorkspaceStoreError {
    match error {
        ExecutionStoreError::CommittedUnconfirmed { .. } => {
            WorkspaceStoreError::ExecutionJournalCommittedUnconfirmed {
                source: Box::new(WorkspaceStoreError::Execution(error)),
            }
        }
        other => WorkspaceStoreError::Execution(other),
    }
}

pub(super) fn associate_work_evidence(
    transaction: &Transaction<'_>,
    attribution: Option<GoalWorkAttribution>,
    evidence: GoalEvidenceRef,
    associated_at: TimestampMillis,
) -> Result<(), WorkspaceStoreError> {
    workspace_goals::associate_optional_evidence_in_transaction(
        transaction,
        attribution,
        evidence,
        associated_at,
    )?;
    workspace_dags::associate_node_evidence_in_transaction(
        transaction,
        attribution.and_then(GoalWorkAttribution::node),
        evidence,
        associated_at,
    )?;
    Ok(())
}

/// Errors raised by the Workspace-local semantic authority.
pub(super) fn validate_goal_actor(
    actor: ActivityCoordinatorActor,
    goal: &RegisteredGoal,
) -> Result<(), WorkspaceStoreError> {
    if actor.workspace_id() != goal.workspace_id() {
        return Err(GoalStoreError::WorkspaceMismatch.into());
    }
    if actor.activity_id() != goal.activity_id() {
        return Err(GoalStoreError::ActivityMismatch.into());
    }
    Ok(())
}
