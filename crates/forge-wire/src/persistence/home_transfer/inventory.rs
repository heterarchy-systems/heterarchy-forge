//! Pure typed snapshot model and validation for Home-transfer source inventories.

use std::collections::{BTreeMap, BTreeSet};
use std::{os::unix::ffi::OsStringExt, path::PathBuf};

use forge_domain::{
    AgentInstanceId, AgentSessionId, AuthenticatedPrincipal, HomeTransferSourceRequest,
};
use thiserror::Error;
use uuid::Uuid;

pub const INVENTORY_VERSION: u8 = 3;
pub const CURRENT_NON_HOME_INVENTORY_VERSION: u8 = 2;
pub const MAX_HOME_SOURCE_AGENTS: usize = 256;
pub const MAX_HOME_SOURCE_ENTRIES: usize = 1024;
pub const MAX_HOME_SOURCE_INVENTORY_BYTES: usize = 512 * 1024;
pub const MAX_HOME_SOURCE_SESSIONS: usize = 128;

/// Pure codec/validation failure for a Home-transfer source inventory capsule.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HomeTransferSourceInventoryCodecError {
    #[error("Home-transfer source inventory has too many {0}")]
    Bounds(&'static str),
    #[error("a known Operations binding is missing or differs from the captured Source Agent")]
    BindingConflict,
    #[error("Home-transfer source inventory is corrupt: {0}")]
    Corrupt(&'static str),
    #[error("Home-transfer source inventory payload is {actual} bytes; maximum is {maximum}")]
    PayloadTooLarge { actual: usize, maximum: usize },
    #[error("Home-transfer source inventory does not match the supplied request")]
    RequestMismatch,
}

/// A complete immutable Source snapshot captured in the caller's IMMEDIATE
/// transaction. Vectors are sorted by their canonical Source IDs.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeTransferSourceInventory {
    pub version: u8,
    pub request_digest: [u8; 32],
    pub workspace_id: Uuid,
    pub workspace_revision: i64,
    pub session_ids: Vec<Uuid>,
    pub agents: Vec<SourceAgent>,
    pub reservations: Vec<SourceBindingReservation>,
    pub assignments: Vec<SourceAssignment>,
    pub writer_leases: Vec<SourceWriterLease>,
    pub executions: Vec<SourceExecution>,
    pub closed_execution_count: u64,
    pub closed_execution_digest: [u8; 32],
    pub closed_execution_high_water_ms: i64,
    pub approvals: Vec<SourceApproval>,
    pub change_sets: Vec<SourceChangeSet>,
    pub affected_activity_ids: Vec<Uuid>,
    pub affected_agent_ids: Vec<Uuid>,
    pub source_high_water_ms: i64,
}

impl HomeTransferSourceInventory {
    /// Validate a typed inventory decoded by the `HomeJournal`'s bounded binary
    /// codec against the exact immutable Operations request.
    pub fn validate_for_request(
        &self,
        request: &HomeTransferSourceRequest,
    ) -> Result<(), HomeTransferSourceInventoryCodecError> {
        self.validate_shape()?;
        if !supported_inventory_version(self.version)
            || self.request_digest != *request.request_digest().as_bytes()
            || self.workspace_id != request.scope().workspace_id().into_uuid()
            || self.workspace_revision != request.scope().workspace_revision().get()
            || self.session_ids
                != request
                    .sessions()
                    .iter()
                    .map(|session| session.into_uuid())
                    .collect::<Vec<_>>()
        {
            return Err(HomeTransferSourceInventoryCodecError::RequestMismatch);
        }
        validate_known_bindings(request, &self.agents)?;
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the closed typed snapshot is validated as one canonical storage contract"
    )]
    pub fn validate_shape(&self) -> Result<(), HomeTransferSourceInventoryCodecError> {
        if !supported_inventory_version(self.version)
            || self.workspace_revision < 1
            || self.source_high_water_ms < 0
        {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt("header"));
        }
        if self.version < 2
            && self.reservations.iter().any(|reservation| {
                matches!(
                    &reservation.outcome,
                    SourceReservationOutcome::Retired { .. }
                )
            })
        {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "retirement requires inventory version 2",
            ));
        }
        if self.version < INVENTORY_VERSION
            && self.assignments.iter().any(|assignment| {
                matches!(
                    assignment.origin,
                    SourceAssignmentOrigin::HomeHandoff { .. }
                )
            })
        {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "Home handoff origin requires inventory version 3",
            ));
        }
        if self.session_ids.is_empty()
            || self.session_ids.len() > MAX_HOME_SOURCE_SESSIONS
            || self.agents.len() > MAX_HOME_SOURCE_AGENTS
        {
            return Err(HomeTransferSourceInventoryCodecError::Bounds(
                "identity census",
            ));
        }
        if !strictly_sorted(&self.session_ids)
            || !strictly_sorted(&self.affected_activity_ids)
            || !strictly_sorted(&self.affected_agent_ids)
            || !strictly_sorted_by(&self.agents, |entry| entry.agent_id)
            || !strictly_sorted_by(&self.reservations, |entry| entry.request_id)
            || !strictly_sorted_by(&self.assignments, |entry| entry.assignment_id)
            || !strictly_sorted_by(&self.writer_leases, |entry| entry.lease_id)
            || !strictly_sorted_by(&self.executions, |entry| entry.execution_id)
            || !strictly_sorted_by(&self.approvals, |entry| entry.approval_id)
            || !strictly_sorted_by(&self.change_sets, |entry| entry.change_set_id)
        {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "noncanonical order",
            ));
        }
        let count = source_entry_count(
            self.agents.len(),
            self.reservations.len(),
            self.assignments.len(),
            self.writer_leases.len(),
            self.executions.len(),
            &self.approvals,
            &self.change_sets,
        )?;
        enforce_entry_bound(count)?;
        if self.closed_execution_high_water_ms < 0
            || self.closed_execution_high_water_ms > self.source_high_water_ms
            || (self.closed_execution_count == 0 && self.closed_execution_high_water_ms != 0)
        {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "closed execution witness",
            ));
        }
        let expected_agents = self
            .agents
            .iter()
            .map(|agent| agent.agent_id)
            .collect::<Vec<_>>();
        let expected_activities = self
            .agents
            .iter()
            .map(|agent| agent.activity_id)
            .chain(self.reservations.iter().filter_map(|record| {
                matches!(&record.outcome, SourceReservationOutcome::Pending)
                    .then_some(record.activity_id)
            }))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if self.affected_agent_ids != expected_agents
            || self.affected_activity_ids != expected_activities
        {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "affected identity sets",
            ));
        }
        let agent_by_id = self
            .agents
            .iter()
            .map(|agent| (agent.agent_id, agent))
            .collect::<BTreeMap<_, _>>();
        let mut observed_high_water_ms = self.closed_execution_high_water_ms;
        for agent in &self.agents {
            validate_agent(agent, self.workspace_id, &self.session_ids)?;
            observed_high_water_ms = observed_high_water_ms.max(agent.updated_at_ms);
        }
        for reservation in &self.reservations {
            validate_reservation(reservation, self.workspace_id, &self.session_ids)?;
            observed_high_water_ms = observed_high_water_ms
                .max(reservation.requested_at_ms)
                .max(reservation.reserved_at_ms)
                .max(reservation.outcome.observed_at_ms());
        }
        for assignment in &self.assignments {
            validate_assignment(assignment, self.workspace_id, &agent_by_id)?;
            observed_high_water_ms = observed_high_water_ms.max(assignment.updated_at_ms);
        }
        for lease in &self.writer_leases {
            validate_writer_lease(lease, self.workspace_id, &agent_by_id)?;
            observed_high_water_ms = observed_high_water_ms.max(lease.updated_at_ms);
        }
        for execution in &self.executions {
            validate_execution(
                execution,
                self.workspace_id,
                &self.session_ids,
                &agent_by_id,
            )?;
            observed_high_water_ms = observed_high_water_ms.max(execution.updated_at_ms);
            if let SourceNativeClosure::Present { observed_at_ms, .. } = &execution.closure {
                observed_high_water_ms = observed_high_water_ms.max(*observed_at_ms);
            }
        }
        for approval in &self.approvals {
            validate_approval(
                approval,
                self.workspace_id,
                &self.session_ids,
                &self.affected_activity_ids,
                &agent_by_id,
            )?;
            observed_high_water_ms = observed_high_water_ms.max(approval.updated_at_ms);
            if let SourceApprovalGrant::Present {
                consumed_at_ms: Some(consumed_at_ms),
                ..
            } = &approval.grant
            {
                observed_high_water_ms = observed_high_water_ms.max(*consumed_at_ms);
            }
        }
        for change_set in &self.change_sets {
            validate_change_set(change_set, self.workspace_id, &self.affected_activity_ids)?;
            observed_high_water_ms = observed_high_water_ms.max(change_set.updated_at_ms);
        }
        if observed_high_water_ms != self.source_high_water_ms {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "source high-water does not equal captured source facts",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceAgent {
    pub agent_id: Uuid,
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub session_id: Option<Uuid>,
    pub principal: SourcePrincipal,
    pub display_name: String,
    pub declared_role: String,
    pub transport: SourceTransport,
    pub attachment: SourceAttachment,
    pub revision: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub focus: SourceFocus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourcePrincipal {
    TrustedStdio,
    DirectToken(Uuid),
    OAuthGrant(Uuid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTransport {
    Retired,
    Stdio,
    StreamableHttp,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceAttachment {
    Attached,
    Detached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceFocus {
    pub goal_id: Option<Uuid>,
    pub goal_revision: Option<i64>,
    pub dag_revision: Option<i64>,
    pub node_id: Option<Uuid>,
    pub node_revision: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceBindingReservation {
    pub request_id: Uuid,
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
    pub freeze_revision: i64,
    pub agent_id: Uuid,
    pub session_id: Uuid,
    pub principal: SourcePrincipal,
    pub requested_at_ms: i64,
    pub reserved_at_ms: i64,
    pub outcome: SourceReservationOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceReservationOutcome {
    Pending,
    Activated {
        membership_digest: [u8; 32],
        display_name: String,
        declared_role: String,
        transport: SourceTransport,
        activated_at_ms: i64,
    },
    Rejected {
        request_digest: [u8; 32],
        receipt_digest: [u8; 32],
        rejected_at_ms: i64,
        reason: SourceRejectionReason,
    },
    Retired {
        preparation_id: Uuid,
        request_digest: [u8; 32],
        receipt_digest: [u8; 32],
        observed_at_ms: i64,
    },
}

impl SourceReservationOutcome {
    pub const fn observed_at_ms(&self) -> i64 {
        match self {
            Self::Pending => 0,
            Self::Activated {
                activated_at_ms, ..
            } => *activated_at_ms,
            Self::Rejected { rejected_at_ms, .. } => *rejected_at_ms,
            Self::Retired { observed_at_ms, .. } => *observed_at_ms,
        }
    }
}

pub const fn supported_inventory_version(version: u8) -> bool {
    version >= 1 && version <= INVENTORY_VERSION
}

/// Preserve the schema-v72 v2 writer format unless Home-origin data requires v3.
pub fn current_inventory_version(assignments: &[SourceAssignment]) -> u8 {
    if assignments.iter().any(|assignment| {
        matches!(
            assignment.origin,
            SourceAssignmentOrigin::HomeHandoff { .. }
        )
    }) {
        INVENTORY_VERSION
    } else {
        CURRENT_NON_HOME_INVENTORY_VERSION
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceRejectionReason {
    PrincipalTransportMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceAssignment {
    pub assignment_id: Uuid,
    pub origin: SourceAssignmentOrigin,
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub target_agent_id: Uuid,
    pub target_session_id: Uuid,
    pub target_principal: SourcePrincipal,
    pub target_agent_revision: i64,
    pub coordinator_agent_id: Uuid,
    pub coordinator_session_id: Uuid,
    pub coordinator_principal: SourcePrincipal,
    pub coordinator_revision: i64,
    pub state: SourceAssignmentState,
    pub cancellation_requested: bool,
    pub revision: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub credit_budget: Option<SourceWorkCreditBudget>,
    pub result_digest: Option<[u8; 32]>,
    pub goal_id: Uuid,
    pub goal_created_at_ms: i64,
    pub goal_revision: i64,
    pub dag_revision: i64,
    pub dag_head_revision: i64,
    pub node_id: Uuid,
    pub node_revision: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceWorkCreditBudget {
    One,
    Three,
    Five,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceAssignmentOrigin {
    CoordinatorOffer,
    CutContinuation {
        cut_id: Uuid,
        transfer_id: Uuid,
        predecessor_id: Uuid,
    },
    HomeHandoff {
        preparation_id: Uuid,
        handoff_id: Uuid,
        predecessor_id: Uuid,
        root_assignment_id: Uuid,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceAssignmentState {
    Offered,
    Running,
    Submitted,
    Accepted,
    Rejected,
    Cancelled,
    Interrupted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceWriterLease {
    pub lease_id: Uuid,
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub agent_id: Uuid,
    pub state: SourceWriterLeaseState,
    pub revision: i64,
    pub acquired_at_ms: i64,
    pub updated_at_ms: i64,
    pub lease_until_ms: i64,
    pub entries: Vec<SourceWriterLeaseEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceWriterLeaseState {
    Active,
    Released,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceWriterLeaseEntry {
    pub kind: SourceWriterLeaseScopeKind,
    pub path: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceWriterLeaseScopeKind {
    ExactPath,
    DirectorySubtree,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceExecution {
    pub execution_id: Uuid,
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub state: SourceExecutionState,
    pub revision: i64,
    pub request_digest: [u8; 32],
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub agent_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub agent_revision: Option<i64>,
    pub principal: Option<SourcePrincipal>,
    pub goal_id: Option<Uuid>,
    pub goal_revision: Option<i64>,
    pub dag_revision: Option<i64>,
    pub node_id: Option<Uuid>,
    pub node_revision: Option<i64>,
    pub command_id: Option<String>,
    pub project_command: Option<SourceProjectCommand>,
    pub closure: SourceNativeClosure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceProjectCommandClass {
    Verify,
    GeneratedPackage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceProjectCommand {
    pub class: SourceProjectCommandClass,
    pub catalog_fingerprint: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceExecutionState {
    Starting,
    Running,
    Completed,
    Failed,
    TimedOut,
    Cancelled,
    Interrupted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceNativeClosure {
    Unknown,
    Present {
        before_revision: i64,
        after_revision: i64,
        observed_at_ms: i64,
        final_output_sequence: u64,
        launch: SourceClosureLaunch,
        runtime: SourceClosureRuntime,
        process: SourceClosureProcess,
    },
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceClosureLaunch {
    Baseline,
    RustCi,
    GeneratedPackage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceClosureRuntime {
    NotApplicable,
    Cleaned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceClosureProcess {
    NoChildSpawned,
    ProcessGroupReaped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceApproval {
    pub approval_id: Uuid,
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub execution_id: Uuid,
    pub request_digest: [u8; 32],
    pub action: SourceExecutionActionClass,
    pub requested_permissions: SourceExecutionPermissions,
    pub policy_revision: i64,
    pub state: SourceApprovalState,
    pub revision: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub expires_at_ms: i64,
    pub agent_binding_digest: Option<Vec<u8>>,
    pub attribution: SourceApprovalAttribution,
    pub grant: SourceApprovalGrant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceExecutionActionClass {
    DirectStructured,
    DiscoveredProjectCommand,
    ShellEscape,
    AnalyzedShell,
    GeneratedProjectCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceExecutionPermissions {
    pub workspace_read: bool,
    pub workspace_write: bool,
    pub network: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceApprovalState {
    Pending,
    Approved,
    AutoApproved,
    Rejected,
    Denied,
    Cancelled,
    Expired,
    Superseded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceApprovalAttribution {
    Known {
        agent_id: Uuid,
        session_id: Option<Uuid>,
        agent_revision: i64,
        principal: SourcePrincipal,
        goal_id: Uuid,
        goal_revision: i64,
        dag_revision: i64,
        node_id: Uuid,
        node_revision: i64,
        command_id: String,
        project_command: Option<SourceProjectCommand>,
    },
    LegacyUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceApprovalGrant {
    Unknown,
    Absent,
    Present {
        grant_id: Uuid,
        state: SourceExecutionGrantState,
        revision: i64,
        expires_at_ms: i64,
        consumed_at_ms: Option<i64>,
        request_digest: [u8; 32],
        action: SourceExecutionActionClass,
        effective_permissions: SourceExecutionPermissions,
        policy_revision: i64,
        source: SourceAuthorizationSource,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceExecutionGrantState {
    Active,
    Consumed,
    Expired,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceAuthorizationSource {
    ExplicitGrant,
    AutoApprovalScope,
    LegacyPlan06,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceChangeSet {
    pub change_set_id: Uuid,
    pub workspace_id: Uuid,
    pub activity_id: Uuid,
    pub runtime_instance_id: Uuid,
    pub workspace_revision: i64,
    pub activity_lease_revision: i64,
    pub state: SourceChangeSetState,
    pub source_tree_request_digest: Option<[u8; 32]>,
    pub revision: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub file_mutation: Option<SourceFileMutation>,
    pub tree_mutations: Vec<SourceTreeMutation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceChangeSetState {
    Starting,
    Applied,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFileMutation {
    pub mutation_id: Uuid,
    pub path: Vec<u8>,
    pub kind: SourceFileMutationKind,
    pub precondition: SourceFilePrecondition,
    pub intended_hash: Option<[u8; 32]>,
    pub pre_state: SourceFilePathState,
    pub post_state: Option<SourceFilePathState>,
    pub revision: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFileMutationKind {
    Create,
    Replace,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFilePrecondition {
    Absent,
    Matches { expected_hash: [u8; 32] },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFilePathState {
    Absent,
    Regular { hash: [u8; 32], size: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTreeMutationKind {
    CreateDirectory,
    CreateFile,
    UpdateFile,
    DeleteFile,
    MoveFile,
    MoveDirectory,
    DeleteDirectory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceTreeMutation {
    pub mutation_id: Uuid,
    pub ordinal: i64,
    pub kind: SourceTreeMutationKind,
    pub primary_path: Vec<u8>,
    pub secondary_path: Option<Vec<u8>>,
    pub expected_hash: Option<[u8; 32]>,
    pub intended_hash: Option<[u8; 32]>,
    pub applied: bool,
    pub revision: i64,
}

pub fn validate_known_bindings(
    request: &HomeTransferSourceRequest,
    agents: &[SourceAgent],
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    let by_id = agents
        .iter()
        .map(|agent| (AgentInstanceId::from_uuid(agent.agent_id), agent))
        .collect::<BTreeMap<_, _>>();
    for binding in request.bindings() {
        let Some(agent) = by_id.get(&binding.agent_id()) else {
            return Err(HomeTransferSourceInventoryCodecError::BindingConflict);
        };
        if agent.workspace_id != request.scope().workspace_id().into_uuid()
            || agent.activity_id != binding.activity_id().into_uuid()
            || agent.session_id != Some(binding.session_id().into_uuid())
            || source_principal(binding.principal()) != agent.principal
        {
            return Err(HomeTransferSourceInventoryCodecError::BindingConflict);
        }
    }
    Ok(())
}

pub fn source_principal(value: AuthenticatedPrincipal) -> SourcePrincipal {
    match value {
        AuthenticatedPrincipal::TrustedStdio => SourcePrincipal::TrustedStdio,
        AuthenticatedPrincipal::DirectToken(token) => {
            SourcePrincipal::DirectToken(token.into_uuid())
        }
        AuthenticatedPrincipal::OAuthGrant(grant) => SourcePrincipal::OAuthGrant(grant.into_uuid()),
    }
}

fn strictly_sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|window| window[0] < window[1])
}

pub fn strictly_sorted_by<T, K: Ord>(values: &[T], key: impl Fn(&T) -> K) -> bool {
    values
        .windows(2)
        .all(|window| key(&window[0]) < key(&window[1]))
}

pub fn enforce_entry_bound(actual: usize) -> Result<(), HomeTransferSourceInventoryCodecError> {
    if actual > MAX_HOME_SOURCE_ENTRIES {
        Err(HomeTransferSourceInventoryCodecError::Bounds(
            "source entries",
        ))
    } else {
        Ok(())
    }
}

pub fn source_entry_count(
    agents: usize,
    reservations: usize,
    assignments: usize,
    leases: usize,
    executions: usize,
    approvals: &[SourceApproval],
    change_sets: &[SourceChangeSet],
) -> Result<usize, HomeTransferSourceInventoryCodecError> {
    let mut count = agents
        .checked_add(reservations)
        .and_then(|value| value.checked_add(assignments))
        .and_then(|value| value.checked_add(leases))
        .and_then(|value| value.checked_add(executions))
        .and_then(|value| value.checked_add(approvals.len()))
        .and_then(|value| value.checked_add(change_sets.len()))
        .ok_or(HomeTransferSourceInventoryCodecError::Bounds(
            "source entries",
        ))?;
    for approval in approvals {
        if matches!(&approval.grant, SourceApprovalGrant::Present { .. }) {
            count = count
                .checked_add(1)
                .ok_or(HomeTransferSourceInventoryCodecError::Bounds(
                    "source entries",
                ))?;
        }
    }
    for change_set in change_sets {
        let file_entry: usize = usize::from(change_set.file_mutation.is_some());
        let mutation_count = file_entry
            .checked_add(change_set.tree_mutations.len())
            .ok_or(HomeTransferSourceInventoryCodecError::Bounds(
                "source entries",
            ))?;
        count = count.checked_add(mutation_count).ok_or(
            HomeTransferSourceInventoryCodecError::Bounds("source entries"),
        )?;
    }
    Ok(count)
}

fn validate_agent(
    agent: &SourceAgent,
    workspace_id: Uuid,
    sessions: &[Uuid],
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    let Some(session_id) = agent.session_id else {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "Agent Session",
        ));
    };
    if agent.workspace_id != workspace_id
        || agent.agent_id.is_nil()
        || agent.activity_id.is_nil()
        || session_id.is_nil()
        || !sessions.contains(&session_id)
        || agent.revision < 1
        || agent.created_at_ms < 0
        || agent.updated_at_ms < agent.created_at_ms
        || agent.display_name.is_empty()
        || agent.declared_role.is_empty()
        || forge_domain::AgentDisplayName::new(agent.display_name.clone()).is_err()
        || forge_domain::AgentDeclaredRole::new(agent.declared_role.clone()).is_err()
        || !valid_principal(agent.principal)
        || !principal_transport_matches(agent.principal, agent.transport)
        || !valid_focus(agent.focus)
        || (agent.attachment == SourceAttachment::Detached && !focus_is_empty(agent.focus))
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "Agent identity or state",
        ));
    }
    Ok(())
}

fn validate_reservation(
    reservation: &SourceBindingReservation,
    workspace_id: Uuid,
    sessions: &[Uuid],
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    if reservation.request_id.is_nil()
        || reservation.workspace_id != workspace_id
        || reservation.activity_id.is_nil()
        || reservation.migration_id.is_nil()
        || reservation.destination_id.is_nil()
        || reservation.freeze_revision < 1
        || reservation.agent_id.is_nil()
        || reservation.session_id.is_nil()
        || !sessions.contains(&reservation.session_id)
        || !valid_principal(reservation.principal)
        || reservation.requested_at_ms < 0
        || reservation.reserved_at_ms < reservation.requested_at_ms
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "binding reservation",
        ));
    }
    match &reservation.outcome {
        SourceReservationOutcome::Pending => {}
        SourceReservationOutcome::Activated {
            membership_digest,
            display_name,
            declared_role,
            activated_at_ms,
            ..
        } => {
            if digest_is_zero(membership_digest)
                || *activated_at_ms < reservation.reserved_at_ms
                || display_name.is_empty()
                || declared_role.is_empty()
                || forge_domain::AgentDisplayName::new(display_name.clone()).is_err()
                || forge_domain::AgentDeclaredRole::new(declared_role.clone()).is_err()
            {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "activation receipt",
                ));
            }
        }
        SourceReservationOutcome::Rejected {
            request_digest,
            receipt_digest,
            rejected_at_ms,
            ..
        } => {
            if digest_is_zero(request_digest)
                || digest_is_zero(receipt_digest)
                || *rejected_at_ms < reservation.reserved_at_ms
            {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "rejection receipt",
                ));
            }
        }
        SourceReservationOutcome::Retired {
            preparation_id,
            request_digest,
            receipt_digest,
            observed_at_ms,
        } => {
            if *preparation_id == Uuid::nil()
                || digest_is_zero(request_digest)
                || digest_is_zero(receipt_digest)
                || *observed_at_ms < reservation.reserved_at_ms
            {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "reservation retirement receipt",
                ));
            }
        }
    }
    Ok(())
}

fn validate_assignment(
    assignment: &SourceAssignment,
    workspace_id: Uuid,
    agents: &BTreeMap<Uuid, &SourceAgent>,
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    let Some(agent) = agents.get(&assignment.target_agent_id) else {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "assignment target is outside captured Agents",
        ));
    };
    if assignment.assignment_id.is_nil()
        || assignment.workspace_id != workspace_id
        || assignment.activity_id != agent.activity_id
        || assignment.target_session_id.is_nil()
        || Some(assignment.target_session_id) != agent.session_id
        || assignment.target_principal != agent.principal
        || assignment.target_agent_id == assignment.coordinator_agent_id
        || assignment.target_agent_revision < 1
        || assignment.coordinator_agent_id.is_nil()
        || assignment.coordinator_session_id.is_nil()
        || !valid_principal(assignment.coordinator_principal)
        || assignment.coordinator_revision < 1
        || assignment.revision < 1
        || assignment.created_at_ms < 0
        || assignment.updated_at_ms < assignment.created_at_ms
        || assignment.goal_id.is_nil()
        || assignment.goal_created_at_ms < 0
        || assignment.goal_created_at_ms > assignment.created_at_ms
        || assignment.goal_revision < 1
        || assignment.dag_revision < 1
        || assignment.dag_head_revision < 1
        || assignment.node_id.is_nil()
        || assignment.node_revision < 1
        || !matches!(
            assignment.state,
            SourceAssignmentState::Offered
                | SourceAssignmentState::Running
                | SourceAssignmentState::Submitted
        )
        || (assignment.state == SourceAssignmentState::Submitted)
            != assignment.result_digest.is_some()
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "assignment identity or state",
        ));
    }
    if let SourceAssignmentOrigin::CutContinuation {
        cut_id,
        transfer_id,
        predecessor_id,
    } = assignment.origin
        && (cut_id.is_nil() || transfer_id.is_nil() || predecessor_id.is_nil())
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "assignment continuation origin",
        ));
    }
    if let SourceAssignmentOrigin::HomeHandoff {
        preparation_id,
        handoff_id,
        predecessor_id,
        root_assignment_id,
    } = assignment.origin
        && (preparation_id.is_nil()
            || handoff_id.is_nil()
            || predecessor_id.is_nil()
            || root_assignment_id.is_nil()
            || predecessor_id == assignment.assignment_id
            || root_assignment_id == assignment.assignment_id)
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "assignment Home handoff origin",
        ));
    }
    Ok(())
}

fn validate_writer_lease(
    lease: &SourceWriterLease,
    workspace_id: Uuid,
    agents: &BTreeMap<Uuid, &SourceAgent>,
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    let Some(agent) = agents.get(&lease.agent_id) else {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "Writer Lease actor is outside captured Agents",
        ));
    };
    if lease.lease_id.is_nil()
        || lease.workspace_id != workspace_id
        || lease.activity_id != agent.activity_id
        || lease.revision < 1
        || lease.acquired_at_ms < 0
        || lease.updated_at_ms < lease.acquired_at_ms
        || lease.lease_until_ms <= lease.acquired_at_ms
        || lease.state != SourceWriterLeaseState::Active
        || lease.entries.is_empty()
        || lease.entries.len() > forge_domain::MAX_WRITER_LEASE_SCOPE_ENTRIES
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "Writer Lease",
        ));
    }
    let mut domain_entries = Vec::with_capacity(lease.entries.len());
    for entry in &lease.entries {
        validate_relative_path(&entry.path, "Writer Lease path")?;
        let path = forge_domain::WorkspaceRelativePath::new(PathBuf::from(
            std::ffi::OsString::from_vec(entry.path.clone()),
        ))
        .map_err(|_| HomeTransferSourceInventoryCodecError::Corrupt("Writer Lease path"))?;
        let kind = match entry.kind {
            SourceWriterLeaseScopeKind::ExactPath => forge_domain::WriterLeaseScopeKind::ExactPath,
            SourceWriterLeaseScopeKind::DirectorySubtree => {
                forge_domain::WriterLeaseScopeKind::DirectorySubtree
            }
        };
        domain_entries.push(forge_domain::WriterLeaseScopeEntry::new(kind, path));
    }
    let checked_scope = forge_domain::WriterLeaseScope::new(domain_entries.clone())
        .map_err(|_| HomeTransferSourceInventoryCodecError::Corrupt("Writer Lease scope"))?;
    if checked_scope.entries() != domain_entries.as_slice() {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "Writer Lease scope order",
        ));
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "execution state, actor preimage, and native closure form one bounded source record"
)]
fn validate_execution(
    execution: &SourceExecution,
    workspace_id: Uuid,
    sessions: &[Uuid],
    agents: &BTreeMap<Uuid, &SourceAgent>,
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    if execution.execution_id.is_nil()
        || execution.workspace_id != workspace_id
        || execution.activity_id.is_nil()
        || execution.revision < 1
        || execution.created_at_ms < 0
        || execution.updated_at_ms < execution.created_at_ms
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "execution identity",
        ));
    }
    match (
        execution.agent_id,
        execution.agent_revision,
        execution.principal,
        execution.goal_id,
        execution.goal_revision,
        execution.dag_revision,
        execution.node_id,
        execution.node_revision,
        execution.command_id.as_deref(),
    ) {
        (None, None, None, None, None, None, None, None, None) => {
            if execution.session_id.is_some() || execution.project_command.is_some() {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "execution session without Agent provenance",
                ));
            }
        }
        (
            Some(agent_id),
            Some(agent_revision),
            Some(principal),
            Some(goal_id),
            Some(goal_revision),
            Some(dag_revision),
            Some(node_id),
            Some(node_revision),
            Some(command_id),
        ) => {
            if agent_id.is_nil()
                || agent_revision < 1
                || !valid_principal(principal)
                || goal_id.is_nil()
                || goal_revision < 1
                || dag_revision < 1
                || node_id.is_nil()
                || node_revision < 1
                || forge_domain::ExecutionCommandId::new(command_id.to_owned()).is_err()
            {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "execution provenance",
                ));
            }
            if let Some(agent) = agents.get(&agent_id) {
                if agent.activity_id != execution.activity_id
                    || execution
                        .session_id
                        .is_some_and(|session| agent.session_id != Some(session))
                    || agent.principal != principal
                {
                    return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                        "execution provenance Agent binding",
                    ));
                }
            } else if execution
                .session_id
                .is_none_or(|session_id| !sessions.contains(&session_id))
            {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "execution provenance actor attribution",
                ));
            }
        }
        _ => {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "partial execution provenance",
            ));
        }
    }
    if execution
        .project_command
        .is_some_and(|command| digest_is_zero(&command.catalog_fingerprint))
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "execution project command fingerprint",
        ));
    }
    if let Some(session_id) = execution.session_id
        && (session_id.is_nil() || !sessions.contains(&session_id))
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "execution Session",
        ));
    }
    match (&execution.state, &execution.closure) {
        (_, SourceNativeClosure::Absent) => {}
        (
            SourceExecutionState::Starting
            | SourceExecutionState::Running
            | SourceExecutionState::Interrupted,
            SourceNativeClosure::Present { .. },
        ) => {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "active execution closure",
            ));
        }
        (
            SourceExecutionState::Completed
            | SourceExecutionState::Failed
            | SourceExecutionState::TimedOut
            | SourceExecutionState::Cancelled,
            SourceNativeClosure::Present { .. },
        ) => {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "closed execution omitted from positive-closure witness",
            ));
        }
        (_, SourceNativeClosure::Unknown) => {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "native closure snapshot is unknown",
            ));
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "approval attribution and unconsumed grant state are validated together"
)]
fn validate_approval(
    approval: &SourceApproval,
    workspace_id: Uuid,
    sessions: &[Uuid],
    activities: &[Uuid],
    agents: &BTreeMap<Uuid, &SourceAgent>,
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    if approval.approval_id.is_nil()
        || approval.workspace_id != workspace_id
        || approval.activity_id.is_nil()
        || approval.execution_id.is_nil()
        || approval.policy_revision < 1
        || approval.revision < 1
        || approval.created_at_ms < 0
        || approval.updated_at_ms < approval.created_at_ms
        || approval.expires_at_ms < approval.created_at_ms
        || approval
            .agent_binding_digest
            .as_ref()
            .is_some_and(|value| value.len() != 32)
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "approval identity or state",
        ));
    }
    validate_approval_binding_digest(approval)?;
    match &approval.attribution {
        SourceApprovalAttribution::LegacyUnknown => {
            if !activities.contains(&approval.activity_id) {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "unattributed approval outside affected Activity",
                ));
            }
        }
        SourceApprovalAttribution::Known {
            agent_id,
            session_id,
            agent_revision,
            principal,
            goal_id,
            goal_revision,
            dag_revision,
            node_id,
            node_revision,
            command_id,
            project_command,
        } => {
            let related = agents.contains_key(agent_id)
                || session_id.is_some_and(|id| sessions.contains(&id));
            if !related
                || agent_id.is_nil()
                || *agent_revision < 1
                || !valid_principal(*principal)
                || goal_id.is_nil()
                || *goal_revision < 1
                || *dag_revision < 1
                || node_id.is_nil()
                || *node_revision < 1
                || forge_domain::ExecutionCommandId::new(command_id.clone()).is_err()
                || session_id.is_some_and(|id| id.is_nil())
            {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "approval provenance",
                ));
            }
            if let Some(agent) = agents.get(agent_id)
                && (agent.activity_id != approval.activity_id
                    || agent.principal != *principal
                    || session_id.is_some_and(|session| agent.session_id != Some(session)))
            {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "approval Agent binding",
                ));
            }
            if project_command.is_some_and(|command| digest_is_zero(&command.catalog_fingerprint)) {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "approval project command fingerprint",
                ));
            }
        }
    }
    match &approval.grant {
        SourceApprovalGrant::Unknown | SourceApprovalGrant::Absent => {}
        SourceApprovalGrant::Present {
            grant_id,
            state,
            revision,
            expires_at_ms,
            consumed_at_ms,
            request_digest,
            action,
            effective_permissions,
            policy_revision,
            source: _,
        } => {
            if grant_id.is_nil()
                || *revision < 1
                || *expires_at_ms < 0
                || consumed_at_ms.is_some_and(|value| value < 0)
                || (*state == SourceExecutionGrantState::Consumed) != consumed_at_ms.is_some()
                || request_digest != &approval.request_digest
                || action != &approval.action
                || effective_permissions != &approval.requested_permissions
                || *policy_revision != approval.policy_revision
            {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "approval grant",
                ));
            }
            if approval.state == SourceApprovalState::Pending {
                return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                    "pending approval has an execution grant",
                ));
            }
        }
    }
    Ok(())
}

pub fn validate_approval_binding_digest(
    approval: &SourceApproval,
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    let binding_required = matches!(
        approval.action,
        SourceExecutionActionClass::DiscoveredProjectCommand
            | SourceExecutionActionClass::AnalyzedShell
            | SourceExecutionActionClass::GeneratedProjectCommand
    );
    if binding_required != approval.agent_binding_digest.is_some() {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "approval action binding shape",
        ));
    }
    let SourceApprovalAttribution::Known {
        agent_id,
        session_id,
        agent_revision,
        principal,
        goal_id,
        goal_revision,
        dag_revision,
        node_id,
        node_revision,
        command_id,
        project_command,
    } = &approval.attribution
    else {
        return Ok(());
    };
    if !binding_required {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "known approval provenance without a binding action",
        ));
    }

    let agent_revision = forge_domain::AgentInstanceRevision::new(*agent_revision)
        .map_err(|_| HomeTransferSourceInventoryCodecError::Corrupt("approval Agent revision"))?;
    let goal_revision = forge_domain::GoalRevision::new(*goal_revision)
        .map_err(|_| HomeTransferSourceInventoryCodecError::Corrupt("approval Goal revision"))?;
    let dag_revision = forge_domain::DagRevisionNumber::new(*dag_revision)
        .map_err(|_| HomeTransferSourceInventoryCodecError::Corrupt("approval DAG revision"))?;
    let node_revision = forge_domain::DagNodeRevision::new(*node_revision)
        .map_err(|_| HomeTransferSourceInventoryCodecError::Corrupt("approval node revision"))?;
    let command_id = forge_domain::ExecutionCommandId::new(command_id.clone())
        .map_err(|_| HomeTransferSourceInventoryCodecError::Corrupt("approval command ID"))?;
    let attribution = forge_domain::GoalNodeAttribution::new(
        forge_domain::GoalId::from_uuid(*goal_id),
        goal_revision,
        dag_revision,
        forge_domain::DagNodeId::from_uuid(*node_id),
        node_revision,
    );
    let provenance = forge_domain::ExecutionAgentProvenance::from_parts(
        forge_domain::ExecutionId::from_uuid(approval.execution_id),
        AgentInstanceId::from_uuid(*agent_id),
        agent_revision,
        authenticated_principal(*principal),
        attribution,
        command_id,
        (*session_id).map(AgentSessionId::from_uuid),
    );
    let provenance = match project_command {
        Some(command) => {
            provenance.with_project_command(forge_domain::ProjectCommandEvidence::new(
                match command.class {
                    SourceProjectCommandClass::Verify => forge_domain::ProjectCommandClass::Verify,
                    SourceProjectCommandClass::GeneratedPackage => {
                        forge_domain::ProjectCommandClass::GeneratedPackage
                    }
                },
                forge_domain::ProjectCommandCatalogFingerprint::from_hash(
                    forge_domain::FileContentHash::from_bytes(command.catalog_fingerprint),
                ),
            ))
        }
        None => provenance,
    };
    let expected =
        forge_domain::ApprovalAgentBindingDigest::from_provenance(&provenance).as_bytes();
    if approval
        .agent_binding_digest
        .as_deref()
        .is_none_or(|actual| actual != expected.as_slice())
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "approval provenance preimage does not match parent binding digest",
        ));
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "file/tree intent identity and state are validated as one captured source record"
)]
fn validate_change_set(
    change_set: &SourceChangeSet,
    workspace_id: Uuid,
    activities: &[Uuid],
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    if change_set.change_set_id.is_nil()
        || change_set.workspace_id != workspace_id
        || !activities.contains(&change_set.activity_id)
        || change_set.runtime_instance_id.is_nil()
        || change_set.workspace_revision < 1
        || change_set.activity_lease_revision < 1
        || change_set.revision < 1
        || change_set.created_at_ms < 0
        || change_set.updated_at_ms < change_set.created_at_ms
        || !matches!(
            change_set.state,
            SourceChangeSetState::Starting | SourceChangeSetState::Failed
        )
        || (change_set.source_tree_request_digest.is_some() && change_set.tree_mutations.is_empty())
        || (change_set.file_mutation.is_some() != change_set.tree_mutations.is_empty())
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "ChangeSet identity or shape",
        ));
    }
    if let Some(digest) = change_set.source_tree_request_digest
        && digest_is_zero(&digest)
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "tree request digest",
        ));
    }
    if let Some(mutation) = &change_set.file_mutation {
        if mutation.mutation_id.is_nil() || mutation.revision < 1 {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "file mutation identity",
            ));
        }
        validate_relative_path(&mutation.path, "file mutation path")?;
        let valid_file_shape = match (mutation.kind, mutation.precondition, mutation.pre_state) {
            (
                SourceFileMutationKind::Create,
                SourceFilePrecondition::Absent,
                SourceFilePathState::Absent,
            ) => mutation.intended_hash.is_some(),
            (
                SourceFileMutationKind::Replace,
                SourceFilePrecondition::Matches { expected_hash },
                SourceFilePathState::Regular { hash, .. },
            ) => mutation.intended_hash.is_some() && expected_hash == hash,
            (
                SourceFileMutationKind::Delete,
                SourceFilePrecondition::Matches { expected_hash },
                SourceFilePathState::Regular { hash, .. },
            ) => mutation.intended_hash.is_none() && expected_hash == hash,
            _ => false,
        };
        if !valid_file_shape {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "file mutation precondition",
            ));
        }
    }
    if change_set.tree_mutations.len() > forge_domain::MAX_TREE_CHANGESET_MUTATIONS
        || !strictly_sorted_by(&change_set.tree_mutations, |mutation| mutation.ordinal)
    {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(
            "tree mutation order",
        ));
    }
    let mut tree_mutation_ids = BTreeSet::new();
    for mutation in &change_set.tree_mutations {
        if mutation.mutation_id.is_nil()
            || !tree_mutation_ids.insert(mutation.mutation_id)
            || mutation.ordinal < 0
            || usize::try_from(mutation.ordinal)
                .ok()
                .is_none_or(|value| value >= forge_domain::MAX_TREE_CHANGESET_MUTATIONS)
            || mutation.revision < 1
            || (mutation.applied && mutation.revision != 2)
            || (!mutation.applied && mutation.revision != 1)
        {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "tree mutation identity",
            ));
        }
        validate_relative_path(&mutation.primary_path, "tree mutation path")?;
        if let Some(secondary_path) = &mutation.secondary_path {
            validate_relative_path(secondary_path, "tree mutation secondary path")?;
        }
        let valid_shape = match mutation.kind {
            SourceTreeMutationKind::CreateDirectory | SourceTreeMutationKind::DeleteDirectory => {
                mutation.secondary_path.is_none()
                    && mutation.expected_hash.is_none()
                    && mutation.intended_hash.is_none()
            }
            SourceTreeMutationKind::CreateFile => {
                mutation.secondary_path.is_none()
                    && mutation.expected_hash.is_none()
                    && mutation.intended_hash.is_some()
            }
            SourceTreeMutationKind::UpdateFile => {
                mutation.secondary_path.is_none()
                    && mutation.expected_hash.is_some()
                    && mutation.intended_hash.is_some()
            }
            SourceTreeMutationKind::DeleteFile => {
                mutation.secondary_path.is_none()
                    && mutation.expected_hash.is_some()
                    && mutation.intended_hash.is_none()
            }
            SourceTreeMutationKind::MoveFile => {
                mutation.secondary_path.is_some()
                    && mutation.expected_hash.is_some()
                    && mutation.intended_hash.is_none()
            }
            SourceTreeMutationKind::MoveDirectory => {
                mutation.secondary_path.is_some()
                    && mutation.expected_hash.is_none()
                    && mutation.intended_hash.is_none()
            }
        };
        if !valid_shape {
            return Err(HomeTransferSourceInventoryCodecError::Corrupt(
                "tree mutation operation shape",
            ));
        }
    }
    Ok(())
}

fn valid_principal(principal: SourcePrincipal) -> bool {
    match principal {
        SourcePrincipal::TrustedStdio => true,
        SourcePrincipal::DirectToken(id) | SourcePrincipal::OAuthGrant(id) => !id.is_nil(),
    }
}

fn authenticated_principal(principal: SourcePrincipal) -> AuthenticatedPrincipal {
    match principal {
        SourcePrincipal::TrustedStdio => AuthenticatedPrincipal::TrustedStdio,
        SourcePrincipal::DirectToken(id) => {
            AuthenticatedPrincipal::DirectToken(forge_domain::DirectTokenId::from_uuid(id))
        }
        SourcePrincipal::OAuthGrant(id) => {
            AuthenticatedPrincipal::OAuthGrant(forge_domain::OAuthGrantId::from_uuid(id))
        }
    }
}

fn principal_transport_matches(principal: SourcePrincipal, transport: SourceTransport) -> bool {
    match principal {
        SourcePrincipal::TrustedStdio => true,
        SourcePrincipal::DirectToken(_) | SourcePrincipal::OAuthGrant(_) => matches!(
            transport,
            SourceTransport::Retired | SourceTransport::StreamableHttp
        ),
    }
}

fn valid_focus(focus: SourceFocus) -> bool {
    let goal_present = focus.goal_id.is_some();
    let goal_revision_present = focus.goal_revision.is_some();
    let node_present = focus.node_id.is_some();
    let node_revision_present = focus.node_revision.is_some();
    goal_present == goal_revision_present
        && node_present == node_revision_present
        && (goal_present || (focus.dag_revision.is_none() && !node_present))
        && (!node_present || focus.dag_revision.is_some())
        && focus.goal_id.is_none_or(|id| !id.is_nil())
        && focus.goal_revision.is_none_or(|revision| revision >= 1)
        && focus.dag_revision.is_none_or(|revision| revision >= 1)
        && focus.node_id.is_none_or(|id| !id.is_nil())
        && focus.node_revision.is_none_or(|revision| revision >= 1)
}

fn focus_is_empty(focus: SourceFocus) -> bool {
    focus.goal_id.is_none()
        && focus.goal_revision.is_none()
        && focus.dag_revision.is_none()
        && focus.node_id.is_none()
        && focus.node_revision.is_none()
}

fn validate_relative_path(
    bytes: &[u8],
    field: &'static str,
) -> Result<(), HomeTransferSourceInventoryCodecError> {
    if bytes.is_empty() || bytes.len() > forge_domain::MAX_WORKSPACE_RELATIVE_PATH_BYTES {
        return Err(HomeTransferSourceInventoryCodecError::Corrupt(field));
    }
    forge_domain::WorkspaceRelativePath::new(PathBuf::from(std::ffi::OsString::from_vec(
        bytes.to_vec(),
    )))
    .map_err(|_| HomeTransferSourceInventoryCodecError::Corrupt(field))?;
    Ok(())
}

fn digest_is_zero(digest: &[u8; 32]) -> bool {
    digest.iter().all(|byte| *byte == 0)
}
