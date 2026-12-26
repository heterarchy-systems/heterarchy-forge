use super::{
    ActivityId, AgentExecutionAuthorityRequest, ApprovalActivityScope, BeginExecution,
    ExecutionActionClass, ExecutionAuthorizationRequest, ExecutionGrantId, ExecutionGrantRevision,
    ExecutionId, ExecutionKind, ExecutionLaunchKind, ExecutionRequest,
    ForgeExecutionCoordinatorError, GoalWorkAttribution, PackageVExecutableCapability,
    ProjectCommandClass, ProjectCommandEvidence, PublishedVerificationInput,
    RequestedExecutionPermissions, ResolvedWorkspaceScope, RuntimeInstanceId,
    RustCiToolchainCapability, TimestampMillis, execution_request_digest,
    is_exact_project_verify_request, is_exact_research_package_request,
    is_exact_rust_generated_package_request,
};

/// Agent project-command authority behind one approval submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExecutionOrigin {
    pub(crate) goal: Option<GoalWorkAttribution>,
    pub(crate) authority: Box<AgentExecutionAuthorityRequest>,
    pub(crate) project_command: ProjectCommandEvidence,
}

impl ExecutionOrigin {
    pub(crate) const fn action(&self) -> ExecutionActionClass {
        match self.project_command.class() {
            ProjectCommandClass::Verify => ExecutionActionClass::DiscoveredProjectCommand,
            ProjectCommandClass::GeneratedPackage => ExecutionActionClass::GeneratedProjectCommand,
        }
    }

    pub(crate) fn provenance(
        &self,
        execution_id: ExecutionId,
    ) -> forge_domain::ExecutionAgentProvenance {
        self.authority
            .provenance(execution_id)
            .with_project_command(self.project_command)
    }
}

/// Agent project-command authority for one execution start, with the
/// verification input and admission envelope that belong to it.
#[derive(Debug)]
pub(crate) struct ExecutionStartOrigin {
    pub(super) goal: Option<GoalWorkAttribution>,
    pub(super) authority: Box<AgentExecutionAuthorityRequest>,
    pub(super) project_command: ProjectCommandEvidence,
    pub(super) verification_input: Option<Box<PublishedVerificationInput>>,
    pub(super) admission_envelope: Option<Box<crate::ExecutionAdmissionEnvelope>>,
}

#[derive(Debug)]
pub(crate) struct ExecutionCoordinatorStartRequest {
    pub(super) scope: ResolvedWorkspaceScope,
    pub(super) activity_id: ActivityId,
    pub(super) runtime_instance_id: RuntimeInstanceId,
    pub(super) grant_id: ExecutionGrantId,
    pub(super) grant_revision: ExecutionGrantRevision,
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
        let origin = ExecutionStartOrigin {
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
            grant_id,
            grant_revision,
            authorization_request,
            request,
            origin,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExecutionStartOriginIdentity {
    pub(super) goal: Option<GoalWorkAttribution>,
    pub(super) authority: Box<AgentExecutionAuthorityRequest>,
    pub(super) project_command: ProjectCommandEvidence,
    pub(super) admission_envelope: Option<Box<crate::ExecutionAdmissionEnvelope>>,
}

impl ExecutionStartOriginIdentity {
    pub(super) fn from_origin(origin: &ExecutionStartOrigin) -> Self {
        Self {
            goal: origin.goal,
            authority: origin.authority.clone(),
            project_command: origin.project_command,
            admission_envelope: origin.admission_envelope.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExecutionStartIdentity {
    pub(super) scope: ResolvedWorkspaceScope,
    pub(super) activity_id: ActivityId,
    pub(super) runtime_instance_id: RuntimeInstanceId,
    /// Pre-consumption grant identity: a retry under another grant is not a replay.
    pub(super) grant_id: ExecutionGrantId,
    pub(super) grant_revision: ExecutionGrantRevision,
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
            grant_id: request.grant_id,
            grant_revision: request.grant_revision,
            authorization_request: request.authorization_request,
            request: request.request.clone(),
            origin: ExecutionStartOriginIdentity::from_origin(&request.origin),
        }
    }
}

pub(super) fn begin_execution_for_start(
    start: &ExecutionCoordinatorStartRequest,
    execution_id: ExecutionId,
    observed_at: TimestampMillis,
) -> Result<BeginExecution, ForgeExecutionCoordinatorError> {
    let provenance = start
        .origin
        .authority
        .provenance(execution_id)
        .with_project_command(start.origin.project_command);
    BeginExecution::from_request(
        &start.request,
        start.authorization_request.request_digest(),
        observed_at,
    )
    .with_provenance(provenance)
    .map(|begin| begin.with_runtime_owner(start.runtime_instance_id))
    .map_err(|_| ForgeExecutionCoordinatorError::AttributionMismatch)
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
    let origin_matches_action = matches!(
        (
            start.origin.project_command.class(),
            start.authorization_request.action(),
        ),
        (
            ProjectCommandClass::Verify,
            ExecutionActionClass::DiscoveredProjectCommand
        ) | (
            ProjectCommandClass::GeneratedPackage,
            ExecutionActionClass::GeneratedProjectCommand
        )
    ) && start.origin.verification_input.is_some();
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
    let command_id = origin.authority.command_id.as_str();
    match action {
        ExecutionActionClass::DiscoveredProjectCommand => {
            if origin.project_command.class() != ProjectCommandClass::Verify
                || !is_exact_project_verify_request(command_id, request)
            {
                return Err(ForgeExecutionCoordinatorError::RustCiCommandMismatch);
            }
            if is_exact_research_package_request(command_id, request) {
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
        ExecutionActionClass::GeneratedProjectCommand => {
            if origin.project_command.class() != ProjectCommandClass::GeneratedPackage
                || !is_exact_rust_generated_package_request(command_id, request)
            {
                return Err(ForgeExecutionCoordinatorError::RustCiCommandMismatch);
            }
            revalidate_rust_tooling(capability)?;
            Ok(ExecutionLaunchKind::RustCiGeneratedPackage)
        }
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
