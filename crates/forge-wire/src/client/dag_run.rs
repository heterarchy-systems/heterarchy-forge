//! Checked client-side HTTP projections for Forge DAG run workspace isolation,
//! capture, convergence, settlement, and purge operations.

use crate::control::{
    DagRunConvergeRequest, DagRunMemberCaptureRequest, DagRunPurgeRequest, DagRunSettleRequest,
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
    DagRunConvergenceCandidateDto, DagRunConvergenceOutcomeWire, DagRunMemberOutputWire,
    DagRunPurgeWire, DagRunSettleWire, DagRunSettlementGetWire, DagRunSettlementReceiptWire,
    DagRunWorkspaceGetWire, DagRunWorkspaceModeWire, DagRunWorkspaceReceiptWire,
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
        let mode_wire = DagRunWorkspaceModeWire::from_domain(request.mode);
        let fields = json!({
            "actor": actor_dto(&request.scope, request.session_id, request.principal),
            "dag_run_id": request.dag_run_id.into_uuid(),
            "member_id": request.member_id.into_uuid(),
            "mode": mode_wire,
            "candidate_commit_oid": request.candidate_commit_oid,
            "observed_at_ms": request.observed_at.get(),
        });
        let receipt: DagRunWorkspaceReceiptWire = self
            .execute_dag_run_command(CommandOp::DagRunWorkspaceProvision, &request.scope, fields)
            .await?;
        if receipt.dag_run_id != request.dag_run_id.into_uuid()
            || receipt.member_id != request.member_id.into_uuid()
            || receipt.mode != mode_wire
            || receipt.worktree_path.is_empty()
        {
            return Err(ForgeHttpClientError::Protocol);
        }
        Ok(receipt)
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
