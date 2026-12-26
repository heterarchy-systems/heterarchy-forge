use super::{
    ActivityId, AgentExecutionAuthorityRequest, ApprovalActivityScope, ApprovalRequestId,
    AutoApprovalScopeId, AutoApprovalScopeRevision, BeginExecution, ExecutionActionClass,
    ExecutionAuthorizationRequest, ExecutionGrantId, ExecutionGrantRevision, ExecutionId,
    ExecutionKind, ExecutionLaunchKind, ExecutionRequest, ForgeExecutionCoordinatorError,
    GoalWorkAttribution, PackageVExecutableCapability, ProjectCommandClass, ProjectCommandEvidence,
    PublishedVerificationInput, RequestedExecutionPermissions, ResolvedWorkspaceScope,
    RuntimeInstanceId, RustCiToolchainCapability, TimestampMillis, execution_request_digest,
    is_exact_project_verify_request, is_exact_research_package_request,
    is_exact_rust_generated_package_request,
};

/// Discriminated origin shared across approval submission, pending payloads,
/// and execution admission so direct and Agent-authorized project-command
/// executions cannot mix authority or command evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExecutionOrigin {
    Direct {
        goal: Option<GoalWorkAttribution>,
    },
    AgentProjectCommand {
        goal: Option<GoalWorkAttribution>,
        authority: Box<AgentExecutionAuthorityRequest>,
        project_command: ProjectCommandEvidence,
    },
}

impl ExecutionOrigin {
    pub(crate) const fn goal(&self) -> Option<GoalWorkAttribution> {
        match self {
            Self::Direct { goal } | Self::AgentProjectCommand { goal, .. } => *goal,
        }
    }

    pub(crate) fn set_goal(&mut self, attribution: GoalWorkAttribution) {
        match self {
            Self::Direct { goal } | Self::AgentProjectCommand { goal, .. } => {
                *goal = Some(attribution);
            }
        }
    }

    pub(crate) fn action_for(&self, request: &ExecutionRequest) -> ExecutionActionClass {
        match self {
            Self::Direct { .. } => match request.kind() {
                ExecutionKind::Structured { .. } => ExecutionActionClass::DirectStructured,
                ExecutionKind::Shell { .. } => ExecutionActionClass::ShellEscape,
            },
            Self::AgentProjectCommand {
                project_command, ..
            } => match project_command.class() {
                ProjectCommandClass::Verify => ExecutionActionClass::DiscoveredProjectCommand,
                ProjectCommandClass::GeneratedPackage => {
                    ExecutionActionClass::GeneratedProjectCommand
                }
            },
        }
    }

    pub(crate) fn provenance(
        &self,
        execution_id: ExecutionId,
    ) -> Option<forge_domain::ExecutionAgentProvenance> {
        match self {
            Self::Direct { .. } => None,
            Self::AgentProjectCommand {
                authority,
                project_command,
                ..
            } => Some(
                authority
                    .provenance(execution_id)
                    .with_project_command(*project_command),
            ),
        }
    }

    pub(crate) fn into_start_origin(self) -> ExecutionStartOrigin {
        match self {
            Self::Direct { goal } => ExecutionStartOrigin::Direct { goal },
            Self::AgentProjectCommand {
                goal,
                authority,
                project_command,
            } => ExecutionStartOrigin::AgentProjectCommand {
                goal,
                authority,
                project_command,
                verification_input: None,
                admission_envelope: None,
            },
        }
    }
}

/// Discriminated origin for execution admission inside the execution
/// coordinator, keeping verification inputs and admission envelopes strictly
/// inside the Agent project-command variant.
#[derive(Debug)]
pub(crate) enum ExecutionStartOrigin {
    Direct {
        goal: Option<GoalWorkAttribution>,
    },
    AgentProjectCommand {
        goal: Option<GoalWorkAttribution>,
        authority: Box<AgentExecutionAuthorityRequest>,
        project_command: ProjectCommandEvidence,
        verification_input: Option<Box<PublishedVerificationInput>>,
        admission_envelope: Option<Box<crate::ExecutionAdmissionEnvelope>>,
    },
}

impl ExecutionStartOrigin {
    pub(super) const fn goal(&self) -> Option<GoalWorkAttribution> {
        match self {
            Self::Direct { goal } | Self::AgentProjectCommand { goal, .. } => *goal,
        }
    }

    pub(super) fn agent_authority(&self) -> Option<&AgentExecutionAuthorityRequest> {
        match self {
            Self::Direct { .. } => None,
            Self::AgentProjectCommand { authority, .. } => Some(authority),
        }
    }

    pub(super) fn verification_input(&self) -> Option<&PublishedVerificationInput> {
        match self {
            Self::Direct { .. } => None,
            Self::AgentProjectCommand {
                verification_input, ..
            } => verification_input.as_deref(),
        }
    }

    pub(super) fn take_verification_input(&mut self) -> Option<PublishedVerificationInput> {
        match self {
            Self::Direct { .. } => None,
            Self::AgentProjectCommand {
                verification_input, ..
            } => verification_input.take().map(|input| *input),
        }
    }
}

#[derive(Debug)]
pub(crate) struct ExecutionCoordinatorStartRequest {
    pub(super) scope: ResolvedWorkspaceScope,
    pub(super) activity_id: ActivityId,
    pub(super) runtime_instance_id: RuntimeInstanceId,
    pub(super) authorization: CoordinatorAuthorization,
    pub(super) authorization_request: ExecutionAuthorizationRequest,
    pub(super) request: ExecutionRequest,
    pub(super) origin: ExecutionStartOrigin,
}

/// Complete Forge-side input for one Orchestration-approved Agent execution.
///
/// The coordinator derives the authorization action, request digest, and
/// requested permissions from `request`. The durable grant and admission
/// envelope are consumed only after the current Agent authority is rechecked
/// and the execution owner has prepared the exact launch.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedAgentExecutionRequest {
    pub scope: ResolvedWorkspaceScope,
    pub activity: ApprovalActivityScope,
    pub grant_id: ExecutionGrantId,
    pub expected_grant_revision: ExecutionGrantRevision,
    pub request: ExecutionRequest,
    pub agent_authority: AgentExecutionAuthorityRequest,
    pub project_command: ProjectCommandEvidence,
    pub admission_envelope: crate::ExecutionAdmissionEnvelope,
}

impl ApprovedAgentExecutionRequest {
    /// Convert one fully checked approval payload into the coordinator's
    /// crate-private start request without performing I/O or minting any new
    /// authority. The coordinator remains the sole owner of submission.
    pub(crate) fn into_start_request(
        self,
    ) -> Result<ExecutionCoordinatorStartRequest, ForgeExecutionCoordinatorError> {
        let Self {
            scope,
            activity,
            grant_id,
            expected_grant_revision,
            request,
            agent_authority,
            project_command,
            admission_envelope,
        } = self;
        if agent_authority.scope != scope
            || agent_authority.activity_id != activity.activity_id
            || request.workspace_id() != scope.workspace_id()
            || request.activity_id() != activity.activity_id
        {
            return Err(ForgeExecutionCoordinatorError::AttributionMismatch);
        }
        let action = derive_approved_agent_action(&request, project_command)?;
        let authorization = ExecutionAuthorizationRequest::new(
            request.id(),
            scope.workspace_id(),
            activity.activity_id,
            execution_request_digest(&request),
            action,
            RequestedExecutionPermissions::new(request.permissions()),
        );
        let origin = ExecutionStartOrigin::AgentProjectCommand {
            goal: Some(agent_authority.attribution.into()),
            authority: Box::new(agent_authority),
            project_command,
            verification_input: None,
            admission_envelope: Some(Box::new(admission_envelope)),
        };
        Ok(ExecutionCoordinatorStartRequest::new_explicit(
            scope,
            activity.activity_id,
            activity.runtime_instance_id,
            grant_id,
            expected_grant_revision,
            authorization,
            request,
            origin,
        ))
    }
}

/// Whether a start request created a new durable execution or converged on an
/// exact existing execution identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionStartDisposition {
    Created,
    Existing,
}

/// Result of the durable execution admission boundary.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionStartResult {
    pub(super) id: ExecutionId,
    pub(super) disposition: ExecutionStartDisposition,
}

impl ExecutionStartResult {
    pub const fn new(id: ExecutionId, disposition: ExecutionStartDisposition) -> Self {
        Self { id, disposition }
    }

    pub const fn id(self) -> ExecutionId {
        self.id
    }

    pub const fn execution_id(self) -> ExecutionId {
        self.id()
    }

    pub const fn disposition(self) -> ExecutionStartDisposition {
        self.disposition
    }
}

impl ExecutionCoordinatorStartRequest {
    // Plan 07's grant-consumption service is the intended production caller;
    // the constructor stays crate-private so adapters cannot bypass approval.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_explicit(
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        grant_id: ExecutionGrantId,
        grant_revision: ExecutionGrantRevision,
        authorization_request: ExecutionAuthorizationRequest,
        request: ExecutionRequest,
        origin: ExecutionStartOrigin,
    ) -> Self {
        Self {
            scope,
            activity_id,
            runtime_instance_id,
            authorization: CoordinatorAuthorization::Explicit {
                grant_id,
                grant_revision,
            },
            authorization_request,
            request,
            origin,
        }
    }

    pub(crate) fn new_auto(
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        authorization: AutoCoordinatorAuthorization,
        authorization_request: ExecutionAuthorizationRequest,
        request: ExecutionRequest,
        origin: ExecutionStartOrigin,
    ) -> Self {
        Self {
            scope,
            activity_id,
            runtime_instance_id,
            authorization: CoordinatorAuthorization::Auto(authorization),
            authorization_request,
            request,
            origin,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AutoCoordinatorAuthorization {
    pub(super) auto_scope_id: AutoApprovalScopeId,
    pub(super) auto_scope_revision: AutoApprovalScopeRevision,
    pub(super) approval_id: ApprovalRequestId,
    pub(super) grant_id: ExecutionGrantId,
}

impl AutoCoordinatorAuthorization {
    pub(crate) const fn new(
        auto_scope_id: AutoApprovalScopeId,
        auto_scope_revision: AutoApprovalScopeRevision,
        approval_id: ApprovalRequestId,
        grant_id: ExecutionGrantId,
    ) -> Self {
        Self {
            auto_scope_id,
            auto_scope_revision,
            approval_id,
            grant_id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CoordinatorAuthorization {
    Explicit {
        grant_id: ExecutionGrantId,
        grant_revision: ExecutionGrantRevision,
    },
    Auto(AutoCoordinatorAuthorization),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ExecutionStartOriginIdentity {
    Direct {
        goal: Option<GoalWorkAttribution>,
    },
    AgentProjectCommand {
        goal: Option<GoalWorkAttribution>,
        authority: Box<AgentExecutionAuthorityRequest>,
        project_command: ProjectCommandEvidence,
        admission_envelope: Option<Box<crate::ExecutionAdmissionEnvelope>>,
    },
}

impl ExecutionStartOriginIdentity {
    pub(super) fn from_origin(origin: &ExecutionStartOrigin) -> Self {
        match origin {
            ExecutionStartOrigin::Direct { goal } => Self::Direct { goal: *goal },
            ExecutionStartOrigin::AgentProjectCommand {
                goal,
                authority,
                project_command,
                admission_envelope,
                ..
            } => Self::AgentProjectCommand {
                goal: *goal,
                authority: authority.clone(),
                project_command: *project_command,
                admission_envelope: admission_envelope.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExecutionStartIdentity {
    pub(super) scope: ResolvedWorkspaceScope,
    pub(super) activity_id: ActivityId,
    pub(super) runtime_instance_id: RuntimeInstanceId,
    pub(super) authorization_replay: StartAuthorizationReplayIdentity,
    pub(super) authorization_request: ExecutionAuthorizationRequest,
    pub(super) request: ExecutionRequest,
    pub(super) origin: ExecutionStartOriginIdentity,
}

impl ExecutionStartIdentity {
    pub(super) fn from_request(request: &ExecutionCoordinatorStartRequest) -> Self {
        Self {
            scope: request.scope.clone(),
            activity_id: request.activity_id,
            runtime_instance_id: request.runtime_instance_id,
            authorization_replay: match request.authorization {
                CoordinatorAuthorization::Explicit {
                    grant_id,
                    grant_revision,
                } => StartAuthorizationReplayIdentity::Explicit {
                    grant_id,
                    grant_revision,
                },
                CoordinatorAuthorization::Auto(_) => StartAuthorizationReplayIdentity::Auto,
            },
            authorization_request: request.authorization_request,
            request: request.request.clone(),
            origin: ExecutionStartOriginIdentity::from_origin(&request.origin),
        }
    }
}

/// The authorization portion of an active Start replay identity.
///
/// Explicit grants are stable across retries and must retain their exact
/// pre-consumption identity. Auto-approval selectors are freshly issued for
/// retries, so only their authorization mode participates in active replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartAuthorizationReplayIdentity {
    Explicit {
        grant_id: ExecutionGrantId,
        grant_revision: ExecutionGrantRevision,
    },
    Auto,
}

pub(super) fn begin_execution_for_start(
    start: &ExecutionCoordinatorStartRequest,
    execution_id: ExecutionId,
    observed_at: TimestampMillis,
) -> Result<BeginExecution, ForgeExecutionCoordinatorError> {
    let begin = BeginExecution::from_request(
        &start.request,
        start.authorization_request.request_digest(),
        observed_at,
    );
    let begin = match &start.origin {
        ExecutionStartOrigin::AgentProjectCommand {
            authority,
            project_command,
            ..
        } => {
            let provenance = authority
                .provenance(execution_id)
                .with_project_command(*project_command);
            begin
                .with_provenance(provenance)
                .map_err(|_| ForgeExecutionCoordinatorError::AttributionMismatch)?
        }
        ExecutionStartOrigin::Direct { .. } => begin,
    };
    Ok(begin.with_runtime_owner(start.runtime_instance_id))
}

pub(super) fn derive_approved_agent_action(
    request: &ExecutionRequest,
    project_command: ProjectCommandEvidence,
) -> Result<ExecutionActionClass, ForgeExecutionCoordinatorError> {
    match (request.kind(), project_command.class()) {
        (ExecutionKind::Structured { .. }, ProjectCommandClass::Verify) => {
            Ok(ExecutionActionClass::DiscoveredProjectCommand)
        }
        (ExecutionKind::Structured { .. }, ProjectCommandClass::GeneratedPackage) => {
            Ok(ExecutionActionClass::GeneratedProjectCommand)
        }
        _ => Err(ForgeExecutionCoordinatorError::AttributionMismatch),
    }
}

pub(super) fn validate_start_request(
    start: &ExecutionCoordinatorStartRequest,
) -> Result<(), ForgeExecutionCoordinatorError> {
    let origin_matches_action = match (&start.origin, start.authorization_request.action()) {
        (
            ExecutionStartOrigin::AgentProjectCommand {
                project_command,
                verification_input,
                ..
            },
            ExecutionActionClass::DiscoveredProjectCommand,
        ) => project_command.class() == ProjectCommandClass::Verify && verification_input.is_some(),
        (
            ExecutionStartOrigin::AgentProjectCommand {
                project_command,
                verification_input,
                ..
            },
            ExecutionActionClass::GeneratedProjectCommand,
        ) => {
            project_command.class() == ProjectCommandClass::GeneratedPackage
                && verification_input.is_some()
        }
        (
            ExecutionStartOrigin::Direct { .. },
            ExecutionActionClass::DirectStructured | ExecutionActionClass::ShellEscape,
        ) => true,
        _ => false,
    };
    if start.request.workspace_id() != start.scope.workspace_id()
        || start.request.activity_id() != start.activity_id
        || start.authorization_request.execution_id() != start.request.id()
        || start.authorization_request.workspace_id() != start.scope.workspace_id()
        || start.authorization_request.activity_id() != start.activity_id
        || start.authorization_request.request_digest() != execution_request_digest(&start.request)
        || start.authorization_request.requested().get() != start.request.permissions()
        || !origin_matches_action
    {
        Err(ForgeExecutionCoordinatorError::AttributionMismatch)
    } else {
        Ok(())
    }
}

pub(super) fn derive_launch_kind_parts(
    action: ExecutionActionClass,
    request: &ExecutionRequest,
    origin: &ExecutionStartOrigin,
    capability: Option<&RustCiToolchainCapability>,
) -> Result<ExecutionLaunchKind, ForgeExecutionCoordinatorError> {
    match (action, origin) {
        (
            ExecutionActionClass::DiscoveredProjectCommand,
            ExecutionStartOrigin::AgentProjectCommand {
                authority,
                project_command,
                ..
            },
        ) => {
            if project_command.class() != ProjectCommandClass::Verify
                || !is_exact_project_verify_request(authority.command_id.as_str(), request)
            {
                return Err(ForgeExecutionCoordinatorError::RustCiCommandMismatch);
            }
            if is_exact_research_package_request(authority.command_id.as_str(), request) {
                let capability = PackageVExecutableCapability::prepare_current()
                    .map_err(ForgeExecutionCoordinatorError::PackageVExecutableUnavailable)?;
                capability
                    .revalidate()
                    .map_err(ForgeExecutionCoordinatorError::PackageVExecutableUnavailable)?;
                return Ok(ExecutionLaunchKind::Baseline);
            }
            revalidate_rust_tooling(capability)?;
            Ok(ExecutionLaunchKind::RustCi)
        }
        (
            ExecutionActionClass::GeneratedProjectCommand,
            ExecutionStartOrigin::AgentProjectCommand {
                authority,
                project_command,
                ..
            },
        ) => {
            if project_command.class() != ProjectCommandClass::GeneratedPackage
                || !is_exact_rust_generated_package_request(authority.command_id.as_str(), request)
            {
                return Err(ForgeExecutionCoordinatorError::RustCiCommandMismatch);
            }
            revalidate_rust_tooling(capability)?;
            Ok(ExecutionLaunchKind::RustCiGeneratedPackage)
        }
        (
            ExecutionActionClass::DirectStructured | ExecutionActionClass::ShellEscape,
            ExecutionStartOrigin::Direct { .. },
        ) => Ok(ExecutionLaunchKind::Baseline),
        _ => Err(ForgeExecutionCoordinatorError::AttributionMismatch),
    }
}

pub(super) fn revalidate_rust_tooling(
    capability: Option<&RustCiToolchainCapability>,
) -> Result<(), ForgeExecutionCoordinatorError> {
    let capability = capability.ok_or(ForgeExecutionCoordinatorError::RustCiCapabilityMissing)?;
    capability
        .revalidate_current()
        .map_err(ForgeExecutionCoordinatorError::RustCiToolchainUnavailable)
}
