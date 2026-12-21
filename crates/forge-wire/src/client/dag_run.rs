//! Checked client-side HTTP projections for Forge DAG run workspace isolation,
//! capture, convergence, settlement, and purge operations.

use crate::control::{
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest, DagRunConvergeRequest,
    DagRunMemberCaptureRequest, DagRunPurgeRequest, DagRunSettleRequest,
    DagRunSettlementGetRequest, DagRunWorkspaceGetRequest, DagRunWorkspaceProvisionRequest,
    MAX_DAG_RUN_CONVERGENCE_CANDIDATES, ResolvedWorkspaceScope,
};
use forge_domain::{AgentSessionId, AuthenticatedPrincipal};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    ForgeHttpClient, ForgeHttpClientError, decode_command_response, migration_request_body,
    migration_scope_payload,
};
use crate::ops::dag_run::{
    DagRunCandidateAdmissionGetWire, DagRunCandidateAdmissionReceiptWire,
    DagRunCandidateSettlementGetWire, DagRunCandidateSettlementPathStateWire,
    DagRunCandidateSettlementReceiptWire, DagRunConvergenceCandidateDto,
    DagRunConvergenceOutcomeWire, DagRunMemberOutputWire, DagRunPurgeWire, DagRunScopedSourceWire,
    DagRunSettleWire, DagRunSettlementGetWire, DagRunSettlementReceiptWire, DagRunWorkspaceGetWire,
    DagRunWorkspaceModeWire, DagRunWorkspaceReceiptWire,
};
use crate::ops::{CommandOp, PrincipalDto, SessionActorDto, encode_hex};

impl ForgeHttpClient {
    /// Provision an isolated DAG run member workspace (`Inherit`, `Share`, or `Branch`) over HTTP.
    pub async fn dag_run_workspace_provision(
        &self,
        request: &DagRunWorkspaceProvisionRequest,
    ) -> Result<DagRunWorkspaceReceiptWire, ForgeHttpClientError> {
        validate_non_nil(request.dag_run_id.into_uuid())?;
        validate_non_nil(request.member_id.into_uuid())?;
        validate_non_nil(request.session_id.into_uuid())?;
        if let Some(ref oid) = request.candidate_commit_oid {
            validate_commit_oid(oid)?;
        }
        if request.scoped_source.is_some()
            && request.mode != forge_domain::DagRunWorkspaceMode::Inherit
        {
            return Err(ForgeHttpClientError::InvalidRequest);
        }
        let mode_wire = DagRunWorkspaceModeWire::from_domain(request.mode);
        let mut fields = json!({
            "actor": actor_dto(&request.scope, request.session_id, request.principal),
            "dag_run_id": request.dag_run_id.into_uuid(),
            "member_id": request.member_id.into_uuid(),
            "mode": mode_wire,
            "candidate_commit_oid": request.candidate_commit_oid,
            "observed_at_ms": request.observed_at.get(),
        });
        if let Some(scoped_source) = &request.scoped_source {
            fields
                .as_object_mut()
                .ok_or(ForgeHttpClientError::Protocol)?
                .insert(
                    "scoped_source".to_owned(),
                    scoped_source_json(scoped_source)?,
                );
        }
        let receipt: DagRunWorkspaceReceiptWire = self
            .execute_dag_run_command(CommandOp::DagRunWorkspaceProvision, &request.scope, fields)
            .await?;
        if receipt.dag_run_id != request.dag_run_id.into_uuid()
            || receipt.member_id != request.member_id.into_uuid()
            || receipt.mode != mode_wire
            || receipt.worktree_path.is_empty()
            || request.scoped_source.as_ref().is_some_and(|source| {
                receipt.source_scope_digest.as_deref()
                    != Some(hex_string(&source.digest()).as_str())
            })
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        Ok(receipt)
    }

    /// Admit an exact, bounded scoped proposal into a read-only Branch candidate slot.
    pub async fn dag_run_candidate_admit(
        &self,
        request: &DagRunCandidateAdmissionRequest,
    ) -> Result<DagRunCandidateAdmissionReceiptWire, ForgeHttpClientError> {
        let expected_paths = candidate_admission_request_paths(request)?;
        let fields = candidate_admission_request_fields(request)?;
        let receipt: DagRunCandidateAdmissionReceiptWire = self
            .execute_dag_run_command(CommandOp::DagRunCandidateAdmit, &request.scope, fields)
            .await?;
        validate_candidate_admission_response(&receipt, request, &expected_paths)?;
        Ok(receipt)
    }

    pub async fn dag_run_candidate_admission_get(
        &self,
        request: &DagRunCandidateAdmissionGetRequest,
    ) -> Result<DagRunCandidateAdmissionGetWire, ForgeHttpClientError> {
        for id in [
            request.activity_id.into_uuid(),
            request.session_id.into_uuid(),
            request.coordinator_agent_id.into_uuid(),
            request.dag_run_id.into_uuid(),
            request.member_id.into_uuid(),
            request.admission_id.into_uuid(),
        ] {
            validate_non_nil(id)?;
        }
        let fields = json!({
            "actor": actor_dto(&request.scope, request.session_id, request.principal),
            "activity_id": request.activity_id.into_uuid(),
            "coordinator_agent_id": request.coordinator_agent_id.into_uuid(),
            "dag_run_id": request.dag_run_id.into_uuid(),
            "member_id": request.member_id.into_uuid(),
            "admission_id": request.admission_id.into_uuid(),
        });
        let view: DagRunCandidateAdmissionGetWire = self
            .execute_dag_run_command(
                CommandOp::DagRunCandidateAdmissionGet,
                &request.scope,
                fields,
            )
            .await?;
        if view.workspace_id != request.scope.workspace_id().into_uuid()
            || view.activity_id != request.activity_id.into_uuid()
            || view.dag_run_id != request.dag_run_id.into_uuid()
            || view.member_id != request.member_id.into_uuid()
            || view.admission_id != request.admission_id.into_uuid()
            || view.found != view.receipt.is_some()
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        if let Some(receipt) = view.receipt.as_ref() {
            validate_candidate_admission_receipt_wire(
                receipt,
                view.workspace_id,
                request.activity_id.into_uuid(),
                view.dag_run_id,
                view.member_id,
                view.admission_id,
            )?;
        }
        Ok(view)
    }

    /// Explicitly settle the approved changed paths for one scoped candidate.
    pub async fn dag_run_candidate_settle(
        &self,
        request: &DagRunCandidateSettleRequest,
    ) -> Result<DagRunCandidateSettlementReceiptWire, ForgeHttpClientError> {
        let authority = request.member_authority;
        for id in [
            request.activity_id.into_uuid(),
            request.session_id.into_uuid(),
            request.coordinator_agent_id.into_uuid(),
            request.dag_run_id.into_uuid(),
            request.member_id.into_uuid(),
            request.admission_id.into_uuid(),
            request.settlement_id.into_uuid(),
            authority.agent_id().into_uuid(),
            authority.writer_lease_id().into_uuid(),
            authority.session_id().into_uuid(),
        ] {
            validate_non_nil(id)?;
        }
        if !is_canonical_blake3(&request.expected_baseline_tree_blake3)
            || !is_canonical_blake3(&request.expected_candidate_tree_blake3)
            || request.approved_paths.is_empty()
            || request
                .approved_paths
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(ForgeHttpClientError::InvalidRequest);
        }
        validate_commit_oid(&request.expected_candidate_commit_oid)?;
        let attribution = authority.attribution();
        let approved_paths = request
            .approved_paths
            .iter()
            .map(|path| {
                path.as_path()
                    .to_str()
                    .map(str::to_owned)
                    .ok_or(ForgeHttpClientError::InvalidRequest)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let fields = json!({
            "actor": actor_dto(&request.scope, request.session_id, request.principal),
            "activity_id": request.activity_id.into_uuid(),
            "coordinator_agent_id": request.coordinator_agent_id.into_uuid(),
            "member_authority": {
                "actor": actor_dto(&request.scope, authority.session_id(), authority.principal()),
                "authority": {
                    "agent_id": authority.agent_id().into_uuid(),
                    "expected_agent_revision": authority.expected_agent_revision().get(),
                    "goal_id": attribution.goal_id().into_uuid(),
                    "expected_goal_revision": attribution.expected_goal_revision().get(),
                    "dag_revision": attribution.dag_revision().get(),
                    "node_id": attribution.node_id().into_uuid(),
                    "expected_node_revision": attribution.expected_node_revision().get(),
                    "writer_lease_id": authority.writer_lease_id().into_uuid(),
                    "expected_writer_lease_revision": authority.expected_writer_lease_revision().get(),
                },
            },
            "dag_run_id": request.dag_run_id.into_uuid(),
            "member_id": request.member_id.into_uuid(),
            "admission_id": request.admission_id.into_uuid(),
            "settlement_id": request.settlement_id.into_uuid(),
            "expected_admission_request_digest": encode_hex(&request.expected_admission_request_digest),
            "expected_admission_agent_revision": request.expected_admission_agent_revision.get(),
            "expected_admission_writer_lease_revision": request.expected_admission_writer_lease_revision.get(),
            "expected_source_scope_digest": encode_hex(&request.expected_source_scope_digest),
            "expected_baseline_tree_blake3": request.expected_baseline_tree_blake3,
            "expected_proposal_digest": encode_hex(&request.expected_proposal_digest),
            "expected_candidate_commit_oid": request.expected_candidate_commit_oid,
            "expected_candidate_tree_blake3": request.expected_candidate_tree_blake3,
            "expected_candidate_diff_digest": encode_hex(&request.expected_candidate_diff_digest),
            "approved_paths": approved_paths.clone(),
        });
        let receipt: DagRunCandidateSettlementReceiptWire = self
            .execute_dag_run_command(CommandOp::DagRunCandidateSettle, &request.scope, fields)
            .await?;
        validate_candidate_settlement_receipt_wire(
            &receipt,
            request.scope.workspace_id().into_uuid(),
            request.dag_run_id.into_uuid(),
            request.member_id.into_uuid(),
            request.settlement_id.into_uuid(),
        )?;
        if receipt.state != crate::ops::dag_run::SettlementJournalStateWire::Applied
            || receipt.request_digest.is_empty()
            || receipt.admission_request_digest
                != encode_hex(&request.expected_admission_request_digest)
            || receipt.source_scope_digest != encode_hex(&request.expected_source_scope_digest)
            || receipt.baseline_tree_blake3 != request.expected_baseline_tree_blake3
            || receipt.proposal_digest != encode_hex(&request.expected_proposal_digest)
            || receipt.candidate_commit_oid != request.expected_candidate_commit_oid
            || receipt.candidate_tree_blake3 != request.expected_candidate_tree_blake3
            || receipt.candidate_diff_digest != encode_hex(&request.expected_candidate_diff_digest)
            || receipt.approved_paths != approved_paths
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        Ok(receipt)
    }

    /// Read one candidate settlement journal without issuing a write command.
    pub async fn dag_run_candidate_settlement_get(
        &self,
        request: &DagRunCandidateSettlementGetRequest,
    ) -> Result<DagRunCandidateSettlementGetWire, ForgeHttpClientError> {
        for id in [
            request.dag_run_id.into_uuid(),
            request.member_id.into_uuid(),
            request.settlement_id.into_uuid(),
        ] {
            validate_non_nil(id)?;
        }
        let fields = json!({
            "dag_run_id": request.dag_run_id.into_uuid(),
            "member_id": request.member_id.into_uuid(),
            "settlement_id": request.settlement_id.into_uuid(),
        });
        let view: DagRunCandidateSettlementGetWire = self
            .execute_dag_run_command(
                CommandOp::DagRunCandidateSettlementGet,
                &request.scope,
                fields,
            )
            .await?;
        if view.workspace_id != request.scope.workspace_id().into_uuid()
            || view.dag_run_id != request.dag_run_id.into_uuid()
            || view.member_id != request.member_id.into_uuid()
            || view.settlement_id != request.settlement_id.into_uuid()
            || view.found != view.receipt.is_some()
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        if let Some(receipt) = view.receipt.as_ref() {
            validate_candidate_settlement_receipt_wire(
                receipt,
                view.workspace_id,
                view.dag_run_id,
                view.member_id,
                view.settlement_id,
            )?;
        }
        Ok(view)
    }

    /// Inspect one provisioned DAG run member workspace over HTTP.
    pub async fn dag_run_workspace_get(
        &self,
        request: &DagRunWorkspaceGetRequest,
    ) -> Result<DagRunWorkspaceGetWire, ForgeHttpClientError> {
        validate_non_nil(request.dag_run_id.into_uuid())?;
        validate_non_nil(request.member_id.into_uuid())?;
        let fields = json!({
            "dag_run_id": request.dag_run_id.into_uuid(),
            "member_id": request.member_id.into_uuid(),
        });
        let view: DagRunWorkspaceGetWire = self
            .execute_dag_run_command(CommandOp::DagRunWorkspaceGet, &request.scope, fields)
            .await?;
        if view.workspace_id != request.scope.workspace_id().into_uuid()
            || view.dag_run_id != request.dag_run_id.into_uuid()
            || view.member_id != request.member_id.into_uuid()
            || view.found != view.receipt.is_some()
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        if let Some(ref receipt) = view.receipt
            && (receipt.dag_run_id != view.dag_run_id || receipt.member_id != view.member_id)
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        Ok(view)
    }

    /// Capture one completed DAG run member workspace snapshot over HTTP.
    pub async fn dag_run_member_capture(
        &self,
        request: &DagRunMemberCaptureRequest,
    ) -> Result<DagRunMemberOutputWire, ForgeHttpClientError> {
        validate_non_nil(request.dag_run_id.into_uuid())?;
        validate_non_nil(request.member_id.into_uuid())?;
        validate_non_nil(request.session_id.into_uuid())?;
        let fields = json!({
            "actor": actor_dto(&request.scope, request.session_id, request.principal),
            "dag_run_id": request.dag_run_id.into_uuid(),
            "member_id": request.member_id.into_uuid(),
            "captured_at_ms": request.captured_at.get(),
        });
        let output: DagRunMemberOutputWire = self
            .execute_dag_run_command(CommandOp::DagRunMemberCapture, &request.scope, fields)
            .await?;
        if output.dag_run_id != request.dag_run_id.into_uuid()
            || output.member_id != request.member_id.into_uuid()
            || validate_commit_oid(&output.output_commit_oid).is_err()
            || !is_hex_64(&output.final_tree_blake3)
            || !is_hex_64(&output.diff_digest)
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        Ok(output)
    }

    /// Converge ordered captured DAG run candidates via deterministic 3-way merge over HTTP.
    pub async fn dag_run_converge(
        &self,
        request: &DagRunConvergeRequest,
    ) -> Result<DagRunConvergenceOutcomeWire, ForgeHttpClientError> {
        validate_non_nil(request.dag_run_id.into_uuid())?;
        validate_non_nil(request.session_id.into_uuid())?;
        if request.candidates.is_empty()
            || request.candidates.len() > MAX_DAG_RUN_CONVERGENCE_CANDIDATES
        {
            return Err(ForgeHttpClientError::InvalidRequest);
        }
        let mut candidates = Vec::with_capacity(request.candidates.len());
        for candidate in &request.candidates {
            validate_non_nil(candidate.member_id.into_uuid())?;
            if let Some(ref oid) = candidate.expected_output_commit_oid {
                validate_commit_oid(oid)?;
            }
            candidates.push(DagRunConvergenceCandidateDto {
                member_id: candidate.member_id.into_uuid(),
                expected_output_commit_oid: candidate.expected_output_commit_oid.clone(),
                expected_diff_digest: candidate
                    .expected_diff_digest
                    .as_ref()
                    .map(|bytes| encode_hex(bytes)),
            });
        }
        let fields = json!({
            "actor": actor_dto(&request.scope, request.session_id, request.principal),
            "dag_run_id": request.dag_run_id.into_uuid(),
            "candidates": candidates,
            "observed_at_ms": request.observed_at.get(),
        });
        let outcome: DagRunConvergenceOutcomeWire = self
            .execute_dag_run_command(CommandOp::DagRunConverge, &request.scope, fields)
            .await?;
        let expected_run = request.dag_run_id.into_uuid();
        match &outcome {
            DagRunConvergenceOutcomeWire::Converged {
                dag_run_id,
                converged_commit_oid,
                converged_tree_blake3,
                converged_diff_digest,
                ..
            } if *dag_run_id != expected_run
                || validate_commit_oid(converged_commit_oid).is_err()
                || !is_hex_64(converged_tree_blake3)
                || !is_hex_64(converged_diff_digest) =>
            {
                return Err(ForgeHttpClientError::Protocol);
            }
            DagRunConvergenceOutcomeWire::Conflict { dag_run_id, .. }
                if *dag_run_id != expected_run =>
            {
                return Err(ForgeHttpClientError::Protocol);
            }
            _ => {}
        }
        Ok(outcome)
    }

    /// Atomically settle a converged DAG run candidate into `<workspace_root>`
    /// and enqueue `DAG_RUN_SETTLED_KIND = 6` when delegated.
    pub async fn dag_run_settle(
        &self,
        request: &DagRunSettleRequest,
    ) -> Result<DagRunSettleWire, ForgeHttpClientError> {
        validate_non_nil(request.dag_run_id.into_uuid())?;
        validate_non_nil(request.settlement_id)?;
        validate_non_nil(request.coordinator_agent_id.into_uuid())?;
        validate_non_nil(request.session_id.into_uuid())?;
        if let Some(activity_id) = request.activity_id {
            validate_non_nil(activity_id.into_uuid())?;
        }
        validate_commit_oid(&request.converged_commit_oid)?;
        let fields = json!({
            "activity_id": request.activity_id.map(forge_domain::ActivityId::into_uuid),
            "actor": actor_dto(&request.scope, request.session_id, request.principal),
            "coordinator_agent_id": request.coordinator_agent_id.into_uuid(),
            "dag_run_id": request.dag_run_id.into_uuid(),
            "settlement_id": request.settlement_id,
            "converged_commit_oid": request.converged_commit_oid,
            "expected_diff_digest": request.expected_diff_digest.as_ref().map(|bytes| encode_hex(bytes)),
            "settled_at_ms": request.settled_at.get(),
        });
        let wire: DagRunSettleWire = self
            .execute_dag_run_command(CommandOp::DagRunSettle, &request.scope, fields)
            .await?;
        validate_settlement_receipt_wire(
            &wire.receipt,
            request.settlement_id,
            request.dag_run_id.into_uuid(),
            &request.converged_commit_oid,
        )?;
        Ok(wire)
    }

    /// Read one DAG run settlement journal and matching durable `DagRunSettled` outbox record.
    pub async fn dag_run_settlement_get(
        &self,
        request: &DagRunSettlementGetRequest,
    ) -> Result<DagRunSettlementGetWire, ForgeHttpClientError> {
        validate_non_nil(request.dag_run_id.into_uuid())?;
        let fields = json!({
            "dag_run_id": request.dag_run_id.into_uuid(),
        });
        let view: DagRunSettlementGetWire = self
            .execute_dag_run_command(CommandOp::DagRunSettlementGet, &request.scope, fields)
            .await?;
        let expected_workspace = request.scope.workspace_id().into_uuid();
        let expected_run = request.dag_run_id.into_uuid();
        if view.workspace_id != expected_workspace || view.dag_run_id != expected_run {
            return Err(ForgeHttpClientError::Protocol);
        }
        if let Some(ref receipt) = view.receipt
            && (receipt.dag_run_id != expected_run || !is_hex_64(&receipt.converged_diff_digest))
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        if let Some(ref entry) = view.outbox_entry {
            let crate::ops::effect_facts::wire::EffectFactWire::DagRunSettled {
                settlement_id,
                workspace_id,
                dag_run_id,
                settled_tree_digest,
                converged_diff_digest,
                coordinator_agent_id,
                settled_at_ms,
                ..
            } = &entry.fact
            else {
                return Err(ForgeHttpClientError::Protocol);
            };
            if entry.sequence == 0
                || entry.workspace_id != expected_workspace
                || *workspace_id != expected_workspace
                || *dag_run_id != expected_run
                || settlement_id.is_nil()
                || coordinator_agent_id.is_nil()
                || !is_hex_64(settled_tree_digest)
                || !is_hex_64(converged_diff_digest)
                || *settled_at_ms < 0
                || view
                    .receipt
                    .as_ref()
                    .is_some_and(|receipt| receipt.settlement_id != settlement_id.to_string())
            {
                return Err(ForgeHttpClientError::Protocol);
            }
        }
        Ok(view)
    }

    /// Purge ephemeral DAG run member worktrees, baseline/member manifests, and settlement journals.
    pub async fn dag_run_purge(
        &self,
        request: &DagRunPurgeRequest,
    ) -> Result<DagRunPurgeWire, ForgeHttpClientError> {
        validate_non_nil(request.dag_run_id.into_uuid())?;
        validate_non_nil(request.session_id.into_uuid())?;
        let fields = json!({
            "actor": actor_dto(&request.scope, request.session_id, request.principal),
            "dag_run_id": request.dag_run_id.into_uuid(),
        });
        let purged: DagRunPurgeWire = self
            .execute_dag_run_command(CommandOp::DagRunPurge, &request.scope, fields)
            .await?;
        if purged.workspace_id != request.scope.workspace_id().into_uuid()
            || purged.dag_run_id != request.dag_run_id.into_uuid()
            || !purged.purged
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        Ok(purged)
    }

    async fn execute_dag_run_command<R: DeserializeOwned>(
        &self,
        op: CommandOp,
        scope: &ResolvedWorkspaceScope,
        fields: Value,
    ) -> Result<R, ForgeHttpClientError> {
        let _permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ForgeHttpClientError::Capacity)?;
        let request_id = Uuid::now_v7();
        let body = migration_request_body(op, migration_scope_payload(scope)?, fields, request_id)?;
        let result = tokio::time::timeout(self.timeout, self.exchange_command(op, body))
            .await
            .map_err(|_| ForgeHttpClientError::Timeout)??;
        let value = decode_command_response(result, request_id)?;
        serde_json::from_value(value).map_err(|_| ForgeHttpClientError::Protocol)
    }
}

fn actor_dto(
    scope: &ResolvedWorkspaceScope,
    session_id: AgentSessionId,
    principal: AuthenticatedPrincipal,
) -> SessionActorDto {
    SessionActorDto {
        session_id: session_id.into_uuid(),
        principal: PrincipalDto::from_domain(principal),
        workspace_id: scope.workspace_id().into_uuid(),
    }
}

fn candidate_admission_request_paths(
    request: &DagRunCandidateAdmissionRequest,
) -> Result<Vec<String>, ForgeHttpClientError> {
    let authority = request.authority;
    for id in [
        request.activity_id.into_uuid(),
        request.dag_run_id.into_uuid(),
        request.member_id.into_uuid(),
        request.admission_id.into_uuid(),
        authority.agent_id().into_uuid(),
        authority.writer_lease_id().into_uuid(),
        authority.session_id().into_uuid(),
    ] {
        validate_non_nil(id)?;
    }
    if !is_canonical_blake3(&request.expected_baseline_tree_blake3) {
        return Err(ForgeHttpClientError::InvalidRequest);
    }
    request
        .proposal
        .changes()
        .iter()
        .map(|change| {
            change
                .path()
                .as_path()
                .to_str()
                .map(str::to_owned)
                .ok_or(ForgeHttpClientError::InvalidRequest)
        })
        .collect()
}

fn candidate_admission_request_fields(
    request: &DagRunCandidateAdmissionRequest,
) -> Result<Value, ForgeHttpClientError> {
    let authority = request.authority;
    let attribution = authority.attribution();
    let changes = request
        .proposal
        .changes()
        .iter()
        .map(|change| match change {
            forge_domain::DagRunCandidateFileChange::Write {
                path,
                bytes,
                executable,
            } => {
                let path = path
                    .as_path()
                    .to_str()
                    .ok_or(ForgeHttpClientError::InvalidRequest)?;
                Ok(json!({
                    "kind": "write",
                    "path": path,
                    "bytes": bytes,
                    "executable": executable,
                }))
            }
            forge_domain::DagRunCandidateFileChange::Delete { path } => {
                let path = path
                    .as_path()
                    .to_str()
                    .ok_or(ForgeHttpClientError::InvalidRequest)?;
                Ok(json!({ "kind": "delete", "path": path }))
            }
        })
        .collect::<Result<Vec<_>, ForgeHttpClientError>>()?;
    Ok(json!({
        "actor": actor_dto(&request.scope, authority.session_id(), authority.principal()),
        "activity_id": request.activity_id.into_uuid(),
        "authority": {
            "agent_id": authority.agent_id().into_uuid(),
            "expected_agent_revision": authority.expected_agent_revision().get(),
            "goal_id": attribution.goal_id().into_uuid(),
            "expected_goal_revision": attribution.expected_goal_revision().get(),
            "dag_revision": attribution.dag_revision().get(),
            "node_id": attribution.node_id().into_uuid(),
            "expected_node_revision": attribution.expected_node_revision().get(),
            "writer_lease_id": authority.writer_lease_id().into_uuid(),
            "expected_writer_lease_revision": authority.expected_writer_lease_revision().get(),
        },
        "dag_run_id": request.dag_run_id.into_uuid(),
        "member_id": request.member_id.into_uuid(),
        "admission_id": request.admission_id.into_uuid(),
        "expected_source_scope_digest": encode_hex(&request.expected_source_scope_digest),
        "expected_baseline_tree_blake3": request.expected_baseline_tree_blake3,
        "changes": changes,
    }))
}

fn validate_candidate_admission_response(
    receipt: &DagRunCandidateAdmissionReceiptWire,
    request: &DagRunCandidateAdmissionRequest,
    expected_paths: &[String],
) -> Result<(), ForgeHttpClientError> {
    let authorized = receipt
        .authorized_paths
        .iter()
        .collect::<std::collections::BTreeSet<_>>();
    if receipt.workspace_id != request.scope.workspace_id().into_uuid()
        || receipt.activity_id != request.activity_id.into_uuid()
        || receipt.dag_run_id != request.dag_run_id.into_uuid()
        || receipt.member_id != request.member_id.into_uuid()
        || receipt.admission_id != request.admission_id.into_uuid()
        || receipt.source_scope_digest != encode_hex(&request.expected_source_scope_digest)
        || receipt.baseline_tree_blake3 != request.expected_baseline_tree_blake3
        || receipt.proposal_digest != encode_hex(&request.proposal.digest())
        || receipt.authorized_paths != expected_paths
        || receipt.candidate_worktree_path.is_empty()
        || receipt.output.dag_run_id != request.dag_run_id.into_uuid()
        || receipt.output.member_id != request.member_id.into_uuid()
        || receipt.output.mode != DagRunWorkspaceModeWire::Branch
        || receipt.output.initial_tree_blake3 != request.expected_baseline_tree_blake3
        || !is_canonical_blake3(&receipt.source_scope_digest)
        || !is_canonical_blake3(&receipt.proposal_digest)
        || !is_canonical_blake3(&receipt.output.initial_tree_blake3)
        || !is_canonical_blake3(&receipt.output.final_tree_blake3)
        || receipt
            .output
            .changed_paths
            .iter()
            .any(|path| !authorized.contains(path))
    {
        return Err(ForgeHttpClientError::Protocol);
    }
    validate_commit_oid(&receipt.output.output_commit_oid)?;
    if !is_canonical_blake3(&receipt.request_digest) {
        return Err(ForgeHttpClientError::Protocol);
    }
    Ok(())
}

fn validate_candidate_settlement_receipt_wire(
    receipt: &DagRunCandidateSettlementReceiptWire,
    workspace_id: Uuid,
    dag_run_id: Uuid,
    member_id: Uuid,
    settlement_id: Uuid,
) -> Result<(), ForgeHttpClientError> {
    if receipt.workspace_id != workspace_id
        || receipt.dag_run_id != dag_run_id
        || receipt.member_id != member_id
        || receipt.settlement_id != settlement_id
        || !is_canonical_blake3(&receipt.request_digest)
        || !is_canonical_blake3(&receipt.admission_request_digest)
        || !is_canonical_blake3(&receipt.source_scope_digest)
        || !is_canonical_blake3(&receipt.baseline_tree_blake3)
        || !is_canonical_blake3(&receipt.candidate_tree_blake3)
        || !is_canonical_blake3(&receipt.proposal_digest)
        || !is_canonical_blake3(&receipt.candidate_diff_digest)
        || receipt.settled_at_ms < 0
        || receipt.approved_paths.is_empty()
        || receipt
            .approved_paths
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || receipt
            .path_states
            .iter()
            .map(|path| path.path.as_str())
            .ne(receipt.approved_paths.iter().map(String::as_str))
        || receipt
            .upserted_paths
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || receipt
            .deleted_paths
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || receipt
            .recovery_paths
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(ForgeHttpClientError::Protocol);
    }
    validate_commit_oid(&receipt.baseline_commit_oid)
        .map_err(|_| ForgeHttpClientError::Protocol)?;
    validate_commit_oid(&receipt.candidate_commit_oid)
        .map_err(|_| ForgeHttpClientError::Protocol)?;

    let mut delta_paths = std::collections::BTreeSet::new();
    for path in receipt
        .upserted_paths
        .iter()
        .chain(receipt.deleted_paths.iter())
    {
        if !delta_paths.insert(path) {
            return Err(ForgeHttpClientError::Protocol);
        }
    }
    if delta_paths.len() != receipt.approved_paths.len()
        || !delta_paths
            .iter()
            .copied()
            .eq(receipt.approved_paths.iter())
    {
        return Err(ForgeHttpClientError::Protocol);
    }
    for path in &receipt.path_states {
        for state in [&path.preimage, &path.postimage] {
            if let DagRunCandidateSettlementPathStateWire::Present {
                content_digest,
                mode,
            } = state
                && (!is_canonical_blake3(content_digest) || !matches!(*mode, 0o644 | 0o755))
            {
                return Err(ForgeHttpClientError::Protocol);
            }
        }
    }
    Ok(())
}

fn validate_candidate_admission_receipt_wire(
    receipt: &DagRunCandidateAdmissionReceiptWire,
    workspace_id: Uuid,
    activity_id: Uuid,
    dag_run_id: Uuid,
    member_id: Uuid,
    admission_id: Uuid,
) -> Result<(), ForgeHttpClientError> {
    let authorized = receipt
        .authorized_paths
        .iter()
        .collect::<std::collections::BTreeSet<_>>();
    if receipt.workspace_id != workspace_id
        || receipt.activity_id != activity_id
        || receipt.dag_run_id != dag_run_id
        || receipt.member_id != member_id
        || receipt.admission_id != admission_id
        || !is_canonical_blake3(&receipt.request_digest)
        || !is_canonical_blake3(&receipt.source_scope_digest)
        || !is_canonical_blake3(&receipt.baseline_tree_blake3)
        || !is_canonical_blake3(&receipt.proposal_digest)
        || receipt.candidate_worktree_path.is_empty()
        || !std::path::Path::new(&receipt.candidate_worktree_path).is_absolute()
        || receipt.output.dag_run_id != dag_run_id
        || receipt.output.member_id != member_id
        || receipt.output.mode != DagRunWorkspaceModeWire::Branch
        || receipt.output.initial_tree_blake3 != receipt.baseline_tree_blake3
        || !is_canonical_blake3(&receipt.output.final_tree_blake3)
        || !is_canonical_blake3(&receipt.output.diff_digest)
        || receipt.authorized_paths.is_empty()
        || authorized.len() != receipt.authorized_paths.len()
        || receipt.output.changed_paths.is_empty()
        || receipt
            .output
            .changed_paths
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || receipt
            .output
            .changed_paths
            .iter()
            .any(|path| !authorized.contains(path))
        || receipt.admitted_at_ms < 0
    {
        return Err(ForgeHttpClientError::Protocol);
    }
    validate_commit_oid(&receipt.output.input_commit_oid)
        .map_err(|_| ForgeHttpClientError::Protocol)?;
    validate_commit_oid(&receipt.output.output_commit_oid)
        .map_err(|_| ForgeHttpClientError::Protocol)
}

fn scoped_source_json(
    scoped_source: &forge_domain::DagRunScopedSource,
) -> Result<Value, ForgeHttpClientError> {
    let source = DagRunScopedSourceWire::from_domain(scoped_source)
        .ok_or(ForgeHttpClientError::InvalidRequest)?;
    serde_json::to_value(source).map_err(|_| ForgeHttpClientError::Protocol)
}

fn hex_string(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn validate_non_nil(id: Uuid) -> Result<(), ForgeHttpClientError> {
    if id.is_nil() {
        return Err(ForgeHttpClientError::InvalidRequest);
    }
    Ok(())
}

fn validate_commit_oid(oid: &str) -> Result<(), ForgeHttpClientError> {
    if !(40..=64).contains(&oid.len()) || !oid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ForgeHttpClientError::InvalidRequest);
    }
    Ok(())
}

fn is_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_canonical_blake3(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_settlement_receipt_wire(
    receipt: &DagRunSettlementReceiptWire,
    expected_settlement_id: Uuid,
    expected_dag_run_id: Uuid,
    expected_converged_commit_oid: &str,
) -> Result<(), ForgeHttpClientError> {
    if receipt.settlement_id != expected_settlement_id.to_string()
        || receipt.dag_run_id != expected_dag_run_id
        || receipt.converged_commit_oid != expected_converged_commit_oid
        || !is_hex_64(&receipt.converged_diff_digest)
    {
        return Err(ForgeHttpClientError::Protocol);
    }
    Ok(())
}
