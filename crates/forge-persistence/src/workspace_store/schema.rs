use super::{
    CURRENT_SCHEMA_VERSION, Connection, DirectoryIdentity, Duration, EXPECTED_ACTIVITIES_INDEX_SQL,
    EXPECTED_ACTIVITIES_LEASE_INDEX_SQL, EXPECTED_ACTIVITIES_TABLE_SQL, EXPECTED_ACTIVITY_COLUMNS,
    EXPECTED_WORKSPACE_COLUMNS, EXPECTED_WORKSPACE_TABLE_SQL, ExistingWorkspaceStateLayout,
    FileIdentity, MAX_SCHEMA_METADATA_ROWS, MAX_SCHEMA_NAME_BYTES, MAX_SCHEMA_SQL_BYTES,
    MIN_SUPPORTED_LEGACY_SCHEMA_VERSION, ObservedRootBinding, OptionalExtension, Path, PathBuf,
    ReadOnlyDoctorDatabase, ReadOnlyWorkspaceIdentitySnapshot, RegisteredWorkspace, Row, Rows,
    StateLayoutError, TransactionBehavior, WORKSPACE_APPLICATION_ID, WorkspaceRootFingerprint,
    WorkspaceStateLayout, WorkspaceStoreError, decode_workspace, fs, io, params,
    query_workspace_row, validate_existing_workspace_binding_for_shape,
    workspace_activity_successors, workspace_admission_envelopes, workspace_agent_assignments,
    workspace_agent_binding_activation, workspace_agent_binding_rejections,
    workspace_agent_binding_reservations, workspace_agent_dag, workspace_agent_delegation,
    workspace_agent_departure_reconciliation, workspace_agent_events, workspace_agent_migration,
    workspace_agents, workspace_approvals, workspace_coordinators, workspace_dags, workspace_diffs,
    workspace_effect_fact_outbox, workspace_executions, workspace_goal_creation_watermarks,
    workspace_goal_deletion, workspace_goal_mutations, workspace_goals, workspace_queue_settings,
    workspace_recovery, workspace_root_binding, workspace_semantic_events, workspace_verification,
    workspace_writer_leases,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DatabaseOwnership {
    Fresh,
    Outdated { version: i64 },
    Current,
}

pub(super) const DROPPED_V78_LEGACY_TRIGGERS: &[&str] = &[
    "agent_binding_activations_block_home_reservation_retirement",
    "agent_binding_rejections_block_home_reservation_retirement",
    "agent_instances_block_home_reservation_retirement",
    "agent_instances_update_block_home_reservation_retirement",
    "agent_assignments_origin_immutable",
];

/// Dead, unexposed, write-only, or consolidated tables removed in schema v78.
/// Ordered child-before-parent for clarity even though `foreign_keys=OFF` during DDL.
pub(super) const DROPPED_V78_TABLES: &[&str] = &[
    "agent_effect_outbox_recipients",
    "agent_effect_outbox_transitions",
    "agent_effect_outbox_focus",
    "agent_effect_outbox_entries",
    "home_handoff_acceptance_outcomes",
    "home_handoff_proposal_heads",
    "home_handoff_proposals",
    "home_handoff_cases",
    "home_transfer_artifact_seals",
    "home_transfer_artifact_stages",
    "assignment_continuation_acknowledgments",
    "assignment_continuation_proposals",
    "assignment_continuation_batches",
    "checkpoint_restores",
    "checkpoints",
    "effect_fact_outbox_change_set",
    "source_tree_requests",
    "tree_mutations",
    "file_mutations",
    "change_sets",
    "activity_coordinator_recoveries",
    "leadership_work_cut_team_nodes",
    "leadership_work_cut_effects",
    "leadership_work_cut_nodes",
    "leadership_work_cut_agents",
    "leadership_work_cut_sessions",
    "leadership_work_cuts",
    "workspace_execution_stop_settlement_targets",
    "workspace_execution_stop_settlements",
    "workspace_execution_stop_fences",
    "workspace_execution_stop_targets",
    "workspace_execution_stops",
    "authority_stop_targets",
    "authority_stop_batches",
    "expired_activity_recovery_agents",
    "expired_activity_recovery_receipts",
    "unstarted_activity_continuation_receipts",
    "started_activity_lease_resume_receipts",
    "quiescent_activity_lease_resume_receipts",
    "root_recovery_delegation_receipts",
    "workspace_root_recovery_receipts",
    "home_transfer_reservation_retirements",
    "agent_session_reconciliations",
    "effect_fact_outbox_assignment_submitted_source_ref",
    "effect_fact_outbox_assignment_submitted",
    "effect_fact_outbox_assignment_offered",
    "effect_fact_outbox_assignment_review",
    "effect_fact_outbox_execution_terminal",
];

pub(super) fn configure_connection(
    connection: &Connection,
    busy_timeout: Duration,
) -> Result<(), WorkspaceStoreError> {
    connection.busy_timeout(busy_timeout)?;
    connection.pragma_update(None, "foreign_keys", true)?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    Ok(())
}

pub(super) fn map_agent_operations_migration_error(
    error: crate::AgentOperationsMigrationError,
) -> WorkspaceStoreError {
    let uncertain = matches!(
        &error,
        crate::AgentOperationsMigrationError::CommitUnconfirmed { .. }
    );
    let source = WorkspaceStoreError::AgentOperationsMigration(error);
    if uncertain {
        WorkspaceStoreError::AgentOperationsMigrationCommittedUnconfirmed {
            source: Box::new(source),
        }
    } else {
        source
    }
}

pub(super) fn prepare_database(
    connection: &mut Connection,
    busy_timeout: Duration,
    allow_fresh: bool,
    workspace_root: &Path,
    root_binding: &ObservedRootBinding,
) -> Result<(), WorkspaceStoreError> {
    match inspect_database(connection)? {
        DatabaseOwnership::Fresh if allow_fresh => {
            configure_connection(connection, busy_timeout)?;
            initialize_fresh_schema(connection)?;
        }
        DatabaseOwnership::Fresh => return Err(WorkspaceStoreError::FreshDatabase),
        DatabaseOwnership::Outdated { version } => {
            migrate_legacy_to_v79(
                connection,
                busy_timeout,
                version,
                workspace_root,
                root_binding,
            )?;
        }
        DatabaseOwnership::Current => configure_connection(connection, busy_timeout)?,
    }
    validate_schema_shape(connection)
}

pub(super) fn prepare_database_current_only(
    connection: &mut Connection,
    busy_timeout: Duration,
) -> Result<(), WorkspaceStoreError> {
    match inspect_database(connection)? {
        DatabaseOwnership::Fresh => Err(WorkspaceStoreError::FreshDatabase),
        DatabaseOwnership::Outdated { version } => Err(WorkspaceStoreError::OutdatedSchema {
            actual: version,
            current: CURRENT_SCHEMA_VERSION,
        }),
        DatabaseOwnership::Current => {
            configure_connection(connection, busy_timeout)?;
            validate_schema_shape(connection)
        }
    }
}

pub(super) fn table_exists(
    connection: &Connection,
    name: &str,
) -> Result<bool, WorkspaceStoreError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
            params![name],
            |row| row.get(0),
        )
        .map_err(WorkspaceStoreError::from)
}

pub(super) fn validate_legacy_root_binding_before_v79_migration(
    connection: &Connection,
    legacy_version: i64,
    workspace_root: &Path,
    root_binding: &ObservedRootBinding,
) -> Result<Option<RegisteredWorkspace>, WorkspaceStoreError> {
    if table_exists(connection, "workspace_root_binding")? {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: format!(
                "legacy schema v{legacy_version} unexpectedly contains v79 table workspace_root_binding"
            ),
        });
    }
    let Some(raw_workspace) = query_workspace_row(connection)? else {
        return Ok(None);
    };
    let legacy_workspace = decode_workspace(raw_workspace)?;
    if legacy_workspace.root().as_path() != workspace_root
        || legacy_workspace.root_fingerprint() != root_binding.legacy_fingerprint()
    {
        return Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch {
            stored_root: legacy_workspace.root().as_path().to_path_buf(),
            observed_root: workspace_root.to_path_buf(),
            stored_fingerprint: legacy_workspace.root_fingerprint(),
            observed_fingerprint: root_binding.legacy_fingerprint(),
        });
    }
    Ok(Some(legacy_workspace))
}

/// Roll-forward migration from any supported legacy schema (`v30..=v78`) directly
/// to the v79 schema with persistent-volume root binding.
pub(super) fn migrate_legacy_to_v79(
    connection: &mut Connection,
    busy_timeout: Duration,
    version: i64,
    workspace_root: &Path,
    root_binding: &ObservedRootBinding,
) -> Result<(), WorkspaceStoreError> {
    if !(MIN_SUPPORTED_LEGACY_SCHEMA_VERSION..CURRENT_SCHEMA_VERSION).contains(&version) {
        return Err(WorkspaceStoreError::OutdatedSchema {
            actual: version,
            current: CURRENT_SCHEMA_VERSION,
        });
    }
    connection.busy_timeout(busy_timeout)?;
    let preflight = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let preflight_version = schema_version(&preflight)?;
    if preflight_version == CURRENT_SCHEMA_VERSION {
        preflight.commit()?;
        configure_connection(connection, busy_timeout)?;
        return Ok(());
    }
    if preflight_version > CURRENT_SCHEMA_VERSION {
        return Err(WorkspaceStoreError::UnsupportedSchemaVersion {
            actual: preflight_version,
            maximum_supported: CURRENT_SCHEMA_VERSION,
        });
    }
    if !(MIN_SUPPORTED_LEGACY_SCHEMA_VERSION..CURRENT_SCHEMA_VERSION).contains(&preflight_version) {
        return Err(WorkspaceStoreError::OutdatedSchema {
            actual: preflight_version,
            current: CURRENT_SCHEMA_VERSION,
        });
    }
    let _ = validate_legacy_root_binding_before_v79_migration(
        &preflight,
        preflight_version,
        workspace_root,
        root_binding,
    )?;
    preflight.commit()?;

    configure_connection(connection, busy_timeout)?;
    // Preload any legacy `.fact` settled outbox sidecars BEFORE starting the
    // SQLite write transaction so no filesystem I/O occurs inside the transaction.
    let preloaded_sidecars =
        workspace_effect_fact_outbox::preload_legacy_settled_sidecars(connection)?;

    connection.pragma_update(None, "foreign_keys", false)?;
    connection.pragma_update(None, "legacy_alter_table", true)?;
    let migration = migrate_legacy_to_v79_transaction(
        connection,
        &preloaded_sidecars,
        workspace_root,
        root_binding,
    );
    let restore_legacy = connection.pragma_update(None, "legacy_alter_table", false);
    let restore_fk = connection.pragma_update(None, "foreign_keys", true);
    match (migration, restore_legacy, restore_fk) {
        (Ok(did_migrate), Ok(()), Ok(())) => {
            if did_migrate {
                preloaded_sidecars.cleanup_after_commit();
            }
            Ok(())
        }
        (Err(error), _, _) => Err(error),
        (Ok(_), Err(error), _) | (Ok(_), Ok(()), Err(error)) => {
            Err(WorkspaceStoreError::from(error))
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Single atomic v30..=v78 -> v79 roll-forward migration keeps DDL ordering explicit."
)]
pub(super) fn migrate_legacy_to_v79_transaction(
    connection: &mut Connection,
    preloaded_sidecars: &workspace_effect_fact_outbox::PreloadedLegacySidecars,
    workspace_root: &Path,
    root_binding: &ObservedRootBinding,
) -> Result<bool, WorkspaceStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current_version = schema_version(&transaction)?;
    if current_version == CURRENT_SCHEMA_VERSION {
        validate_schema_shape(&transaction)?;
        return Ok(false);
    }
    if current_version > CURRENT_SCHEMA_VERSION {
        return Err(WorkspaceStoreError::UnsupportedSchemaVersion {
            actual: current_version,
            maximum_supported: CURRENT_SCHEMA_VERSION,
        });
    }
    if !(MIN_SUPPORTED_LEGACY_SCHEMA_VERSION..CURRENT_SCHEMA_VERSION).contains(&current_version) {
        return Err(WorkspaceStoreError::OutdatedSchema {
            actual: current_version,
            current: CURRENT_SCHEMA_VERSION,
        });
    }
    let legacy_workspace = validate_legacy_root_binding_before_v79_migration(
        &transaction,
        current_version,
        workspace_root,
        root_binding,
    )?;
    for trigger in DROPPED_V78_LEGACY_TRIGGERS {
        transaction.execute_batch(&format!("DROP TRIGGER IF EXISTS {trigger}"))?;
    }

    if !table_exists(&transaction, "verification_inputs")? {
        workspace_executions::migrate_output_events_to_v31(&transaction)?;
        workspace_verification::migrate_to_v31(&transaction)?;
    }
    if !table_exists(&transaction, "execution_native_closures")? {
        workspace_executions::native_closure::create_schema(&transaction)?;
    }
    if workspace_approvals::validate_schema(&transaction).is_err() {
        workspace_approvals::migrate_unlimited_scope_schema(&transaction)?;
    }
    if !table_exists(&transaction, "approval_agent_provenance")? {
        workspace_approvals::agent_provenance::schema::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "recovery_runs")? {
        crate::workspace_recovery_runs::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "activity_successors")? {
        workspace_activity_successors::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "workspace_queue_settings")? {
        workspace_queue_settings::create_schema(&transaction)?;
    }
    workspace_agent_assignments::migrate_v78_schema(&transaction).map_err(|error| match error {
        crate::AgentAssignmentStoreError::DamagedSchema(object) => {
            WorkspaceStoreError::DamagedSchema {
                detail: format!("legacy {object} schema or unretired rows prevent v78 migration"),
            }
        }
        other => WorkspaceStoreError::from(other),
    })?;
    if !table_exists(&transaction, "goal_deletion_cleanup_journal")? {
        workspace_goal_deletion::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "agent_operations_migrations")? {
        workspace_agent_migration::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "agent_binding_reservations")? {
        workspace_agent_binding_reservations::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "agent_operations_delegations")? {
        workspace_agent_delegation::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "agent_binding_activations")? {
        workspace_agent_binding_activation::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "agent_binding_rejections")? {
        workspace_agent_binding_rejections::create_schema(&transaction).map_err(|error| {
            WorkspaceStoreError::DamagedSchema {
                detail: error.to_string(),
            }
        })?;
    }
    if !table_exists(&transaction, "agent_departure_reconciliations")? {
        workspace_agent_departure_reconciliation::create_schema(&transaction)?;
    }
    // Always refresh migration fences so legacy triggers referencing removed tables
    // (such as agent_session_reconciliations) or rebuilt tables match exact v78 DDL.
    workspace_agent_migration::install_delegated_fences(&transaction)?;
    workspace_agent_migration::install_approval_authority_fences(&transaction)?;

    if !table_exists(&transaction, "semantic_events")? {
        workspace_semantic_events::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "execution_admission_consumptions")? {
        workspace_admission_envelopes::create_schema(&transaction)?;
    } else if workspace_admission_envelopes::validate_schema(&transaction).is_err() {
        workspace_admission_envelopes::migrate_identity_schema(&transaction)?;
    }
    if !table_exists(&transaction, "goal_mutation_receipts")? {
        workspace_goal_mutations::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "goal_creation_watermarks")? {
        workspace_goal_creation_watermarks::create_schema(&transaction)?;
        workspace_goal_creation_watermarks::backfill(&transaction)?;
    }
    if !table_exists(&transaction, "workspace_evaluation_source_state")? {
        crate::workspace_evaluation_evidence::create_schema(&transaction)
            .map_err(|error| WorkspaceStoreError::EvaluationEvidence(Box::new(error)))?;
    }
    if !table_exists(&transaction, "home_transfer_source_operations")? {
        crate::workspace_home_transfers::schema::create_schema(&transaction)?;
    }
    if !table_exists(&transaction, "dag_node_completion_receipts")? {
        crate::workspace_dag_node_receipts::create_schema(&transaction).map_err(|error| {
            WorkspaceStoreError::DamagedSchema {
                detail: error.to_string(),
            }
        })?;
    }
    if !table_exists(&transaction, "goal_dag_node_verification_declarations")? {
        workspace_dags::create_node_verification_schema(&transaction)?;
    }
    if !table_exists(&transaction, "dag_node_candidates")? {
        crate::workspace_dag_node_candidates::create_schema(&transaction).map_err(|error| {
            WorkspaceStoreError::DamagedSchema {
                detail: error.to_string(),
            }
        })?;
    }

    workspace_diffs::migrate_v78_drop_changeset_fks(&transaction)?;
    workspace_effect_fact_outbox::migrate_to_v78(&transaction, preloaded_sidecars)?;

    for table in DROPPED_V78_TABLES {
        transaction.execute_batch(&format!("DROP TABLE IF EXISTS {table}"))?;
    }

    workspace_root_binding::create_schema(&transaction)?;
    if let Some(legacy_workspace) = legacy_workspace {
        let stable_bytes = root_binding.stable_fingerprint().into_bytes();
        let changed = transaction.execute(
            "UPDATE workspace SET root_fingerprint = ?1 WHERE singleton = 1",
            params![stable_bytes.as_slice()],
        )?;
        if changed != 1 {
            return Err(WorkspaceStoreError::WorkspaceIdentityMissing);
        }
        workspace_root_binding::insert_binding(&transaction, legacy_workspace.id(), root_binding)?;
    }

    transaction.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
    let mut fk_check = transaction.prepare("PRAGMA foreign_key_check")?;
    if fk_check.query([])?.next()?.is_some() {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "foreign-key check failed after v79 schema migration".to_owned(),
        });
    }
    drop(fk_check);
    validate_schema_shape(&transaction)?;
    transaction.commit()?;
    Ok(true)
}

pub(super) fn inspect_database(
    connection: &Connection,
) -> Result<DatabaseOwnership, WorkspaceStoreError> {
    let app_id = application_id(connection)?;
    let version = schema_version(connection)?;
    let empty = database_is_empty(connection)?;
    if app_id != 0 && app_id != WORKSPACE_APPLICATION_ID {
        return Err(WorkspaceStoreError::DatabaseOwnershipMismatch {
            actual: app_id,
            expected: WORKSPACE_APPLICATION_ID,
        });
    }
    if app_id == WORKSPACE_APPLICATION_ID && version > CURRENT_SCHEMA_VERSION {
        return Err(WorkspaceStoreError::UnsupportedSchemaVersion {
            actual: version,
            maximum_supported: CURRENT_SCHEMA_VERSION,
        });
    }
    if app_id == 0 {
        if version == 0 && empty {
            return Ok(DatabaseOwnership::Fresh);
        }
        return Err(WorkspaceStoreError::UnownedDatabase);
    }
    if empty {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "owned database has an empty schema".to_owned(),
        });
    }
    if version == CURRENT_SCHEMA_VERSION {
        return Ok(DatabaseOwnership::Current);
    }
    if (1..CURRENT_SCHEMA_VERSION).contains(&version) {
        return Ok(DatabaseOwnership::Outdated { version });
    }
    Err(WorkspaceStoreError::DamagedSchema {
        detail: format!("owned database has unsupported schema version {version}"),
    })
}

pub(super) fn validate_owned_database(connection: &Connection) -> Result<(), WorkspaceStoreError> {
    match inspect_database(connection)? {
        DatabaseOwnership::Current => validate_schema_shape(connection),
        DatabaseOwnership::Outdated { version } => Err(WorkspaceStoreError::OutdatedSchema {
            actual: version,
            current: CURRENT_SCHEMA_VERSION,
        }),
        DatabaseOwnership::Fresh => Err(WorkspaceStoreError::DamagedSchema {
            detail: "Workspace schema is not initialized".to_owned(),
        }),
    }
}

pub(super) fn database_is_empty(connection: &Connection) -> Result<bool, WorkspaceStoreError> {
    let has_user_objects: i64 = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'
        )",
        [],
        |row| row.get(0),
    )?;
    Ok(has_user_objects == 0)
}

pub(super) fn sidecar_path(database: &Path, suffix: &str) -> PathBuf {
    let mut file_name = database
        .file_name()
        .map_or_else(std::ffi::OsString::new, std::ffi::OsStr::to_os_string);
    file_name.push(suffix);
    database.with_file_name(file_name)
}

pub(super) fn inspect_regular_file(
    path: &Path,
    allow_missing: bool,
) -> Result<Option<FileIdentity>, WorkspaceStoreError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(source) if allow_missing && source.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(source) => {
            return Err(WorkspaceStoreError::DatabasePathMetadata {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(WorkspaceStoreError::DatabasePathSymlink(path.to_path_buf()));
    }
    if !metadata.is_file() {
        return Err(WorkspaceStoreError::DatabasePathNotRegular(
            path.to_path_buf(),
        ));
    }
    let identity = FileIdentity::from_metadata(&metadata);
    if identity.links != 1 {
        return Err(WorkspaceStoreError::DatabasePathHardlink {
            path: path.to_path_buf(),
            links: identity.links,
        });
    }
    Ok(Some(identity))
}

pub(super) fn inspect_directory(path: &Path) -> Result<DirectoryIdentity, WorkspaceStoreError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|source| WorkspaceStoreError::StateRootMetadata {
            path: path.to_path_buf(),
            source,
        })?;
    if metadata.file_type().is_symlink() {
        return Err(WorkspaceStoreError::StateRootSymlink(path.to_path_buf()));
    }
    if !metadata.is_dir() {
        return Err(WorkspaceStoreError::StateRootNotDirectory(
            path.to_path_buf(),
        ));
    }
    Ok(DirectoryIdentity::from_metadata(&metadata))
}

pub(super) fn ensure_directory_identity(
    path: &Path,
    expected: DirectoryIdentity,
) -> Result<(), WorkspaceStoreError> {
    let observed = inspect_directory(path)?;
    if observed != expected {
        return Err(WorkspaceStoreError::StateRootChanged(path.to_path_buf()));
    }
    Ok(())
}

pub(super) fn observe_root_fingerprint(
    path: &Path,
) -> Result<WorkspaceRootFingerprint, WorkspaceStoreError> {
    WorkspaceStateLayout::observe_root_fingerprint(path).map_err(|source| match source {
        StateLayoutError::WorkspaceFingerprintRootIsSymlink(path) => {
            WorkspaceStoreError::WorkspaceRootSymlink(path)
        }
        StateLayoutError::WorkspaceFingerprintRootNotDirectory(path) => {
            WorkspaceStoreError::WorkspaceRootNotDirectory(path)
        }
        StateLayoutError::WorkspaceFingerprintRootMoved { stored, observed } => {
            WorkspaceStoreError::WorkspaceRootCanonicalPathChanged {
                expected: stored,
                observed,
            }
        }
        StateLayoutError::ReadWorkspaceFingerprint { path, source } => {
            WorkspaceStoreError::WorkspaceRootMetadata { path, source }
        }
        other => WorkspaceStoreError::LayoutFingerprintObservation { source: other },
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkspaceSchemaShape {
    Legacy { version: i64 },
    Current,
}

impl WorkspaceSchemaShape {
    pub(super) const fn version(self) -> i64 {
        match self {
            Self::Legacy { version } => version,
            Self::Current => CURRENT_SCHEMA_VERSION,
        }
    }

    pub(super) const fn includes_queue_settings(self) -> bool {
        self.version() >= 33
    }

    pub(super) const fn includes_assignments_and_deletion(self) -> bool {
        self.version() >= 34
    }
}

pub(super) fn read_only_schema_shape(
    ownership: DatabaseOwnership,
) -> Result<WorkspaceSchemaShape, WorkspaceStoreError> {
    match ownership {
        DatabaseOwnership::Current => Ok(WorkspaceSchemaShape::Current),
        DatabaseOwnership::Outdated { version }
            if (MIN_SUPPORTED_LEGACY_SCHEMA_VERSION..CURRENT_SCHEMA_VERSION).contains(&version) =>
        {
            Ok(WorkspaceSchemaShape::Legacy { version })
        }
        DatabaseOwnership::Outdated { version } => Err(WorkspaceStoreError::OutdatedSchema {
            actual: version,
            current: CURRENT_SCHEMA_VERSION,
        }),
        DatabaseOwnership::Fresh => Err(WorkspaceStoreError::FreshDatabase),
    }
}

pub(super) fn validate_schema_shape(connection: &Connection) -> Result<(), WorkspaceStoreError> {
    validate_schema_shape_for_version(connection, WorkspaceSchemaShape::Current)
}

#[allow(
    clippy::too_many_lines,
    reason = "Validating every owned v79 table/index/trigger keeps schema integrity explicit."
)]
pub(super) fn validate_schema_shape_for_version(
    connection: &Connection,
    shape: WorkspaceSchemaShape,
) -> Result<(), WorkspaceStoreError> {
    match shape {
        WorkspaceSchemaShape::Legacy { version } => {
            validate_legacy_schema_shape(connection, version)
        }
        WorkspaceSchemaShape::Current => {
            validate_schema_objects(connection)?;
            validate_workspace_table_shape(connection)?;
            validate_activity_table_shape(connection)?;
            validate_activity_index_shape(connection)?;
            validate_activity_lease_index_shape(connection)?;
            validate_activity_foreign_key_shape(connection)?;
            workspace_diffs::validate_schema(connection)?;
            workspace_executions::validate_schema(connection)?;
            workspace_executions::native_closure::validate_schema(connection)?;
            workspace_verification::validate_schema(connection)?;
            workspace_approvals::validate_schema(connection)?;
            workspace_approvals::agent_provenance::schema::validate_schema(connection)?;
            workspace_goals::validate_schema(connection)?;
            workspace_dags::validate_schema(connection)?;
            workspace_dags::validate_node_verification_schema(connection)?;
            crate::workspace_dag_node_receipts::validate_schema(connection).map_err(|error| {
                WorkspaceStoreError::DamagedSchema {
                    detail: error.to_string(),
                }
            })?;
            crate::workspace_dag_node_candidates::validate_schema(connection).map_err(|error| {
                WorkspaceStoreError::DamagedSchema {
                    detail: error.to_string(),
                }
            })?;
            workspace_recovery::validate_schema(connection)?;
            crate::workspace_recovery_runs::validate_schema(connection)?;
            workspace_agents::validate_schema(connection)?;
            workspace_agent_events::validate_schema(connection)?;
            workspace_writer_leases::validate_schema(connection)?;
            workspace_coordinators::validate_schema(connection)?;
            workspace_agent_dag::validate_schema(connection)?;
            workspace_activity_successors::validate_schema(connection)?;
            workspace_queue_settings::validate_schema(connection)?;
            workspace_agent_assignments::validate_schema(connection)?;
            workspace_goal_deletion::validate_schema(connection)?;
            workspace_agent_migration::validate_schema(connection)?;
            workspace_agent_binding_reservations::validate_schema(connection)?;
            workspace_agent_delegation::validate_schema(connection)?;
            workspace_agent_binding_activation::validate_schema(connection)?;
            crate::workspace_agent_binding_rejections::validate_schema(connection).map_err(
                |error| WorkspaceStoreError::DamagedSchema {
                    detail: error.to_string(),
                },
            )?;
            workspace_agent_departure_reconciliation::validate_schema(connection)?;
            workspace_effect_fact_outbox::validate_schema(connection)?;
            workspace_semantic_events::validate_schema(connection)?;
            workspace_admission_envelopes::validate_schema(connection)?;
            workspace_goal_mutations::validate_schema(connection)?;
            workspace_goal_creation_watermarks::validate_schema(connection)?;
            crate::workspace_evaluation_evidence::validate_schema(connection)
                .map_err(|error| WorkspaceStoreError::EvaluationEvidence(Box::new(error)))?;
            crate::workspace_home_transfers::schema::validate_schema(connection)?;
            workspace_root_binding::validate_schema(connection)?;
            Ok(())
        }
    }
}

pub(super) fn validate_legacy_schema_shape(
    connection: &Connection,
    version: i64,
) -> Result<(), WorkspaceStoreError> {
    const FORWARD_VERSION_GATES: &[(i64, &str)] = &[
        (33, "workspace_queue_settings"),
        (34, "agent_assignments"),
        (59, "execution_native_closures"),
        (61, "recovery_runs"),
        (65, "agent_binding_rejections"),
        (70, "workspace_evaluation_source_state"),
        (71, "home_transfer_source_operations"),
        (75, "dag_node_completion_receipts"),
        (76, "goal_dag_node_verification_declarations"),
        (77, "dag_node_candidates"),
        (79, "workspace_root_binding"),
    ];
    validate_schema_metadata_bounds(connection)?;
    validate_workspace_table_shape(connection)?;
    validate_activity_table_shape(connection)?;
    validate_activity_index_shape(connection)?;
    validate_activity_lease_index_shape(connection)?;
    validate_activity_foreign_key_shape(connection)?;
    workspace_recovery::validate_schema(connection)?;
    if version >= 33 {
        workspace_queue_settings::validate_schema(connection)?;
    }
    if version >= 34 {
        workspace_goal_deletion::validate_schema(connection)?;
    }
    for &(introduced_version, table) in FORWARD_VERSION_GATES {
        if version < introduced_version && table_exists(connection, table)? {
            return Err(WorkspaceStoreError::DamagedSchema {
                detail: format!(
                    "legacy schema v{version} unexpectedly contains v{introduced_version} table {table}"
                ),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_schema_metadata_bounds(
    connection: &Connection,
) -> Result<(), WorkspaceStoreError> {
    let mut statement = connection.prepare(
        "SELECT length(CAST(name AS BLOB)), length(CAST(sql AS BLOB))
         FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%'",
    )?;
    let mut rows = statement.query([])?;
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        if count >= MAX_SCHEMA_METADATA_ROWS {
            return Err(WorkspaceStoreError::SchemaMetadataTooLarge {
                object: "schema objects",
                actual: count + 1,
                maximum: MAX_SCHEMA_METADATA_ROWS,
            });
        }
        validate_schema_name_length(row.get::<_, i64>(0)?)?;
        if let Some(sql_length) = row.get::<_, Option<i64>>(1)? {
            validate_schema_sql_length("Workspace schema object", sql_length)?;
        }
        count += 1;
    }
    Ok(())
}

pub(super) fn validate_workspace_table_shape(
    connection: &Connection,
) -> Result<(), WorkspaceStoreError> {
    let workspace_sql = bounded_schema_sql(connection, "table", "workspace", "workspace table")?
        .ok_or_else(|| WorkspaceStoreError::DamagedSchema {
            detail: "required workspace table is missing".to_owned(),
        })?;
    if !schema_sql_matches(&workspace_sql, EXPECTED_WORKSPACE_TABLE_SQL) {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "workspace table SQL definition does not match the expected policy".to_owned(),
        });
    }
    let workspace_columns = table_columns(connection, "workspace")?;
    let columns_match = workspace_columns.len() == EXPECTED_WORKSPACE_COLUMNS.len()
        && workspace_columns
            .iter()
            .zip(EXPECTED_WORKSPACE_COLUMNS)
            .all(|((name, data_type, not_null, primary_key), expected)| {
                name == expected.0
                    && data_type == expected.1
                    && *not_null == expected.2
                    && *primary_key == expected.3
            });
    if !columns_match {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "workspace table columns do not match the expected shape".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_activity_table_shape(
    connection: &Connection,
) -> Result<(), WorkspaceStoreError> {
    let activity_sql = bounded_schema_sql(connection, "table", "activities", "activities table")?
        .ok_or_else(|| WorkspaceStoreError::DamagedSchema {
        detail: "required activities table is missing".to_owned(),
    })?;
    if !schema_sql_matches(&activity_sql, EXPECTED_ACTIVITIES_TABLE_SQL) {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "activities table SQL definition does not match the expected policy".to_owned(),
        });
    }
    let activity_columns = table_columns(connection, "activities")?;
    let columns_match = activity_columns.len() == EXPECTED_ACTIVITY_COLUMNS.len()
        && activity_columns.iter().zip(EXPECTED_ACTIVITY_COLUMNS).all(
            |((name, data_type, not_null, primary_key), expected)| {
                name == expected.0
                    && data_type == expected.1
                    && *not_null == expected.2
                    && *primary_key == expected.3
            },
        );
    if !columns_match {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "activities table columns do not match the expected shape".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_activity_index_shape(
    connection: &Connection,
) -> Result<(), WorkspaceStoreError> {
    let mut index_list = connection.prepare("PRAGMA index_list(activities)")?;
    let mut index_rows = index_list.query([])?;
    let indexes = collect_bounded_metadata(&mut index_rows, "activities indexes", |row| {
        Ok((row.get::<_, String>(1)?, row.get::<_, i64>(2)?))
    })?;
    let Some((_, unique)) = indexes
        .iter()
        .find(|(name, _)| name == "activities_workspace_updated_idx")
    else {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "required Activity ordering index is missing".to_owned(),
        });
    };
    if *unique != 0 {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "required Activity ordering index has unexpected uniqueness".to_owned(),
        });
    }
    let index_sql = bounded_schema_sql(
        connection,
        "index",
        "activities_workspace_updated_idx",
        "Activity ordering index",
    )?
    .ok_or_else(|| WorkspaceStoreError::DamagedSchema {
        detail: "required Activity ordering index SQL is missing".to_owned(),
    })?;
    if !schema_sql_matches(&index_sql, EXPECTED_ACTIVITIES_INDEX_SQL) {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail:
                "required Activity ordering index SQL definition does not match the expected policy"
                    .to_owned(),
        });
    }
    let mut index_info =
        connection.prepare("PRAGMA index_info(activities_workspace_updated_idx)")?;
    let mut index_rows = index_info.query([])?;
    let index_columns =
        collect_bounded_metadata(&mut index_rows, "Activity ordering index columns", |row| {
            row.get::<_, String>(2)
        })?;
    if index_columns != ["workspace_id", "updated_at_ms", "activity_id"] {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "required Activity ordering index columns are invalid".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_activity_lease_index_shape(
    connection: &Connection,
) -> Result<(), WorkspaceStoreError> {
    let mut index_list = connection.prepare("PRAGMA index_list(activities)")?;
    let mut index_rows = index_list.query([])?;
    let indexes = collect_bounded_metadata(&mut index_rows, "activities indexes", |row| {
        Ok((row.get::<_, String>(1)?, row.get::<_, i64>(2)?))
    })?;
    let Some((_, unique)) = indexes
        .iter()
        .find(|(name, _)| name == "activities_workspace_lease_idx")
    else {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "required Activity lease index is missing".to_owned(),
        });
    };
    if *unique != 0 {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "required Activity lease index has unexpected uniqueness".to_owned(),
        });
    }
    let index_sql = bounded_schema_sql(
        connection,
        "index",
        "activities_workspace_lease_idx",
        "Activity lease index",
    )?
    .ok_or_else(|| WorkspaceStoreError::DamagedSchema {
        detail: "required Activity lease index SQL is missing".to_owned(),
    })?;
    if !schema_sql_matches(&index_sql, EXPECTED_ACTIVITIES_LEASE_INDEX_SQL) {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail:
                "required Activity lease index SQL definition does not match the expected policy"
                    .to_owned(),
        });
    }
    let mut index_info = connection.prepare("PRAGMA index_info(activities_workspace_lease_idx)")?;
    let mut index_rows = index_info.query([])?;
    let index_columns =
        collect_bounded_metadata(&mut index_rows, "Activity lease index columns", |row| {
            row.get::<_, String>(2)
        })?;
    if index_columns != ["workspace_id", "state", "lease_until_ms", "activity_id"] {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "required Activity lease index columns are invalid".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_activity_foreign_key_shape(
    connection: &Connection,
) -> Result<(), WorkspaceStoreError> {
    let mut foreign_keys = connection.prepare("PRAGMA foreign_key_list(activities)")?;
    let mut foreign_key_rows = foreign_keys.query([])?;
    let foreign_key_columns =
        collect_bounded_metadata(&mut foreign_key_rows, "activities foreign keys", |row| {
            Ok((
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;
    let valid_foreign_key = foreign_key_columns.len() == 1
        && foreign_key_columns[0].0 == "workspace"
        && foreign_key_columns[0].1 == "workspace_id"
        && foreign_key_columns[0].2 == "workspace_id"
        && foreign_key_columns[0].3 == "NO ACTION"
        && foreign_key_columns[0].4 == "NO ACTION"
        && foreign_key_columns[0].5 == "NONE";
    if !valid_foreign_key {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "activities foreign-key shape is invalid".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_schema_objects(connection: &Connection) -> Result<(), WorkspaceStoreError> {
    let migration_objects = workspace_agent_migration::schema_objects();
    let mut expected = Vec::from([
        ("table", "workspace"),
        ("table", "activities"),
        ("index", "activities_workspace_updated_idx"),
        ("index", "activities_workspace_lease_idx"),
    ]);
    expected.extend(workspace_agent_assignments::schema_objects());
    expected.extend(workspace_goal_deletion::schema_objects());
    expected.extend(workspace_diffs::schema_objects());
    expected.extend(workspace_executions::schema_objects());
    expected.extend(workspace_executions::native_closure::schema_objects());
    expected.extend(workspace_verification::schema_objects());
    expected.extend(workspace_activity_successors::schema_objects());
    expected.extend(workspace_queue_settings::schema_objects());
    expected.extend(workspace_approvals::schema_objects());
    expected.extend(
        workspace_approvals::agent_provenance::schema::schema_objects()
            .into_iter()
            .map(|(kind, name, _)| (kind, name)),
    );
    expected.extend(workspace_goals::schema_objects());
    expected.extend(workspace_dags::schema_objects());
    expected.extend(workspace_dags::node_verification_schema_objects());
    expected.extend(crate::workspace_dag_node_receipts::schema_objects());
    expected.extend(crate::workspace_dag_node_candidates::schema_objects());
    expected.extend(workspace_recovery::schema_objects());
    expected.extend(crate::workspace_recovery_runs::schema_objects());
    expected.extend(workspace_agents::schema_objects());
    expected.extend(workspace_agent_events::schema_objects());
    expected.extend(workspace_writer_leases::schema_objects());
    expected.extend(workspace_coordinators::schema_objects());
    expected.extend(workspace_goal_creation_watermarks::schema_objects());
    expected.extend(workspace_agent_dag::schema_objects());
    expected.extend(
        migration_objects
            .iter()
            .map(|(kind, name)| (*kind, name.as_str())),
    );
    expected.extend(workspace_agent_binding_reservations::schema_objects());
    expected.extend(workspace_agent_delegation::schema_objects());
    expected.extend(workspace_agent_binding_activation::schema_objects());
    expected.extend(crate::workspace_agent_binding_rejections::schema_objects());
    expected.extend(workspace_agent_departure_reconciliation::schema_objects());
    expected.extend(workspace_effect_fact_outbox::schema_objects());
    expected.extend(workspace_semantic_events::schema_objects());
    expected.extend(workspace_admission_envelopes::schema_objects());
    expected.extend(workspace_goal_mutations::schema_objects());
    expected.extend(crate::workspace_evaluation_evidence::schema_objects());
    expected.extend(crate::workspace_home_transfers::schema::schema_objects());
    expected.extend(workspace_root_binding::schema_objects());
    validate_schema_objects_for(connection, &expected)
}

pub(super) fn validate_schema_objects_for(
    connection: &Connection,
    expected: &[(&str, &str)],
) -> Result<(), WorkspaceStoreError> {
    let mut statement = connection.prepare(
        "SELECT type, name,
                length(CAST(name AS BLOB)),
                length(CAST(sql AS BLOB))
         FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%'
         ORDER BY type, name",
    )?;
    let mut rows = statement.query([])?;
    let mut objects = Vec::new();
    while let Some(row) = rows.next()? {
        if objects.len() >= MAX_SCHEMA_METADATA_ROWS {
            return Err(WorkspaceStoreError::SchemaMetadataTooLarge {
                object: "schema objects",
                actual: objects.len() + 1,
                maximum: MAX_SCHEMA_METADATA_ROWS,
            });
        }
        let name_length = row.get::<_, i64>(2)?;
        validate_schema_name_length(name_length)?;
        let sql_length = row.get::<_, Option<i64>>(3)?;
        if let Some(sql_length) = sql_length {
            validate_schema_sql_length("Workspace schema object", sql_length)?;
        }
        objects.push((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            name_length,
            sql_length,
        ));
    }
    if objects.len() != expected.len() {
        let unexpected = objects
            .iter()
            .find(|(object_type, name, _, _)| {
                !expected.iter().any(|(expected_type, expected_name)| {
                    expected_type == object_type && expected_name == name
                })
            })
            .map(|(kind, name, _, _)| format!("; first unexpected {kind} {name}"))
            .unwrap_or_default();
        let missing = expected
            .iter()
            .find(|(expected_type, expected_name)| {
                !objects.iter().any(|(object_type, name, _, _)| {
                    expected_type == object_type && expected_name == name
                })
            })
            .map(|(kind, name)| format!("; first missing {kind} {name}"))
            .unwrap_or_default();
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: format!(
                "Workspace schema object mismatch (actual {}, expected {}){}{}",
                objects.len(),
                expected.len(),
                unexpected,
                missing,
            ),
        });
    }
    for (object_type, name, name_length, sql_length) in objects {
        let _ = (name_length, sql_length);
        if !expected.iter().any(|(expected_type, expected_name)| {
            *expected_type == object_type && *expected_name == name
        }) {
            return Err(WorkspaceStoreError::DamagedSchema {
                detail: format!("unexpected schema object {object_type} {name}"),
            });
        }
    }
    Ok(())
}

pub(crate) fn table_columns(
    connection: &Connection,
    table: &'static str,
) -> Result<Vec<(String, String, i64, i64)>, WorkspaceStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = statement.query([])?;
    collect_bounded_metadata(&mut rows, "table columns", |row| {
        Ok((
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(5)?,
        ))
    })
}

pub(crate) fn bounded_schema_sql(
    connection: &Connection,
    object_type: &str,
    object_name: &str,
    object: &'static str,
) -> Result<Option<String>, WorkspaceStoreError> {
    let length: Option<i64> = connection.query_row(
        "SELECT length(CAST(sql AS BLOB))
         FROM sqlite_schema WHERE type = ?1 AND name = ?2",
        params![object_type, object_name],
        |row| row.get(0),
    )?;
    let Some(length) = length else {
        return Ok(None);
    };
    validate_schema_sql_length(object, length)?;
    connection
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
            params![object_type, object_name],
            |row| row.get(0),
        )
        .optional()
        .map_err(WorkspaceStoreError::from)
}

pub(super) fn validate_schema_name_length(length: i64) -> Result<(), WorkspaceStoreError> {
    if length < 0 {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "schema object name length is negative".to_owned(),
        });
    }
    let actual = usize::try_from(length).unwrap_or(usize::MAX);
    if actual > MAX_SCHEMA_NAME_BYTES {
        return Err(WorkspaceStoreError::SchemaMetadataTooLarge {
            object: "schema object name",
            actual,
            maximum: MAX_SCHEMA_NAME_BYTES,
        });
    }
    Ok(())
}

pub(super) fn validate_schema_sql_length(
    object: &'static str,
    length: i64,
) -> Result<(), WorkspaceStoreError> {
    if length < 0 {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "schema SQL length is negative".to_owned(),
        });
    }
    let actual = usize::try_from(length).unwrap_or(usize::MAX);
    if actual > MAX_SCHEMA_SQL_BYTES {
        return Err(WorkspaceStoreError::SchemaSqlTooLarge {
            object,
            actual,
            maximum: MAX_SCHEMA_SQL_BYTES,
        });
    }
    Ok(())
}

pub(crate) fn collect_bounded_metadata<T, F>(
    rows: &mut Rows<'_>,
    object: &'static str,
    mut decode: F,
) -> Result<Vec<T>, WorkspaceStoreError>
where
    F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
{
    let mut values = Vec::new();
    while let Some(row) = rows.next()? {
        if values.len() >= MAX_SCHEMA_METADATA_ROWS {
            return Err(WorkspaceStoreError::SchemaMetadataTooLarge {
                object,
                actual: values.len() + 1,
                maximum: MAX_SCHEMA_METADATA_ROWS,
            });
        }
        values.push(decode(row)?);
    }
    Ok(values)
}

pub(crate) fn schema_sql_matches(actual: &str, expected: &str) -> bool {
    let actual_bytes = actual
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| byte.to_ascii_lowercase());
    let expected_bytes = expected
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| byte.to_ascii_lowercase());
    actual_bytes.eq(expected_bytes)
}

#[derive(Debug)]
pub(super) struct RuntimePolicy {
    pub(super) journal_mode: String,
    pub(super) foreign_keys_enabled: bool,
    pub(super) synchronous: i64,
}

pub(super) fn runtime_policy(
    connection: &Connection,
) -> Result<RuntimePolicy, WorkspaceStoreError> {
    let journal_mode = connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    let foreign_keys: i64 =
        connection.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
    let synchronous: i64 = connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
    Ok(RuntimePolicy {
        journal_mode,
        foreign_keys_enabled: foreign_keys == 1,
        synchronous,
    })
}

pub(super) fn validate_runtime_policy(policy: &RuntimePolicy) -> Result<(), WorkspaceStoreError> {
    if !policy.journal_mode.eq_ignore_ascii_case("wal") {
        return Err(WorkspaceStoreError::UnhealthyConfiguration {
            setting: "journal_mode",
            actual: policy.journal_mode.clone(),
            expected: "WAL",
        });
    }
    if !policy.foreign_keys_enabled {
        return Err(WorkspaceStoreError::UnhealthyConfiguration {
            setting: "foreign_keys",
            actual: "OFF".to_owned(),
            expected: "ON",
        });
    }
    if policy.synchronous != 2 {
        return Err(WorkspaceStoreError::UnhealthyConfiguration {
            setting: "synchronous",
            actual: synchronous_label(policy.synchronous).to_owned(),
            expected: "FULL",
        });
    }
    Ok(())
}

pub(super) const fn synchronous_label(value: i64) -> &'static str {
    match value {
        0 => "OFF",
        1 => "NORMAL",
        2 => "FULL",
        3 => "EXTRA",
        _ => "UNKNOWN",
    }
}

pub(super) fn initialize_fresh_schema(
    connection: &mut Connection,
) -> Result<(), WorkspaceStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.pragma_update(None, "application_id", WORKSPACE_APPLICATION_ID)?;
    for ddl in [
        EXPECTED_WORKSPACE_TABLE_SQL,
        EXPECTED_ACTIVITIES_TABLE_SQL,
        EXPECTED_ACTIVITIES_INDEX_SQL,
        EXPECTED_ACTIVITIES_LEASE_INDEX_SQL,
    ] {
        transaction.execute_batch(ddl)?;
    }
    workspace_diffs::create_schema(&transaction)?;
    workspace_executions::create_schema(&transaction)?;
    workspace_executions::native_closure::create_schema(&transaction)?;
    workspace_verification::create_schema(&transaction)?;
    workspace_approvals::create_schema(&transaction)?;
    workspace_goals::create_schema(&transaction)?;
    workspace_dags::create_schema(&transaction)?;
    workspace_recovery::create_schema(&transaction)?;
    workspace_agents::create_schema(&transaction)?;
    workspace_agent_events::create_schema(&transaction)?;
    workspace_writer_leases::create_schema(&transaction)?;
    workspace_coordinators::create_schema(&transaction)?;
    workspace_agent_dag::create_schema(&transaction)?;
    workspace_activity_successors::create_schema(&transaction)?;
    workspace_queue_settings::create_schema(&transaction)?;
    workspace_agent_assignments::create_schema(&transaction)?;
    workspace_goal_deletion::create_schema(&transaction)?;
    workspace_agent_migration::create_schema(&transaction)?;
    workspace_agent_binding_reservations::create_schema(&transaction)?;
    workspace_agent_delegation::create_schema(&transaction)?;
    workspace_agent_binding_activation::create_schema(&transaction)?;
    crate::workspace_agent_binding_rejections::create_schema(&transaction).map_err(|error| {
        WorkspaceStoreError::DamagedSchema {
            detail: error.to_string(),
        }
    })?;
    workspace_agent_departure_reconciliation::create_schema(&transaction)?;
    workspace_effect_fact_outbox::create_schema(&transaction)?;
    workspace_semantic_events::create_schema(&transaction)?;
    workspace_admission_envelopes::create_schema(&transaction)?;
    workspace_agent_migration::install_delegated_fences(&transaction)?;
    workspace_goal_mutations::create_schema(&transaction)?;
    workspace_goal_creation_watermarks::create_schema(&transaction)?;
    workspace_goal_creation_watermarks::backfill(&transaction)?;
    crate::workspace_recovery_runs::create_schema(&transaction)?;
    crate::workspace_evaluation_evidence::create_schema(&transaction)
        .map_err(|error| WorkspaceStoreError::EvaluationEvidence(Box::new(error)))?;
    crate::workspace_home_transfers::schema::create_schema(&transaction)?;
    workspace_approvals::agent_provenance::schema::create_schema(&transaction)?;
    crate::workspace_dag_node_receipts::create_schema(&transaction).map_err(|error| {
        WorkspaceStoreError::DamagedSchema {
            detail: error.to_string(),
        }
    })?;
    workspace_dags::create_node_verification_schema(&transaction)?;
    crate::workspace_dag_node_candidates::create_schema(&transaction).map_err(|error| {
        WorkspaceStoreError::DamagedSchema {
            detail: error.to_string(),
        }
    })?;
    workspace_root_binding::create_schema(&transaction)?;
    transaction.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
    validate_schema_shape(&transaction)?;
    transaction.commit()?;
    Ok(())
}

pub(super) fn inspect_read_only_workspace_identity(
    database: &ReadOnlyDoctorDatabase,
    layout: &ExistingWorkspaceStateLayout,
) -> Result<ReadOnlyWorkspaceIdentitySnapshot, WorkspaceStoreError> {
    database.ensure_unchanged()?;
    let ownership = match inspect_database(&database.connection) {
        Ok(ownership) => ownership,
        Err(WorkspaceStoreError::UnsupportedSchemaVersion {
            actual,
            maximum_supported,
        }) => {
            return Err(WorkspaceStoreError::UnsupportedForReadOnly {
                actual,
                maximum_supported,
            });
        }
        Err(error) => return Err(error),
    };
    if ownership == DatabaseOwnership::Fresh {
        return Err(WorkspaceStoreError::FreshDatabase);
    }
    let read_shape = read_only_schema_shape(ownership)?;
    let schema_version = schema_version(&database.connection)?;
    let application_id = application_id(&database.connection)?;
    validate_schema_shape_for_version(&database.connection, read_shape)?;
    let workspace = query_workspace_row(&database.connection)?
        .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
        .and_then(decode_workspace)?;
    validate_existing_workspace_binding_for_shape(
        &database.connection,
        &workspace,
        layout,
        &database.root_binding,
        read_shape,
    )?;
    let _recovery_lease = workspace_recovery::get(&database.connection, workspace.id())?;
    database.ensure_unchanged()?;
    Ok(ReadOnlyWorkspaceIdentitySnapshot {
        schema_version,
        application_id,
        workspace,
    })
}

pub(super) fn application_id(connection: &Connection) -> Result<i64, WorkspaceStoreError> {
    connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(WorkspaceStoreError::from)
}

pub(super) fn schema_version(connection: &Connection) -> Result<i64, WorkspaceStoreError> {
    connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(WorkspaceStoreError::from)
}
