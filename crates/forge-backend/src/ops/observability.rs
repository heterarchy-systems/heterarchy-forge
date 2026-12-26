//! Activity bootstrap and read-only observability ops: approval evidence and
//! the Diff doctor/retention family. Each op forwards one parsed DTO to
//! exactly one forge-control capability and projects the typed result into a
//! bounded JSON readback. All are issuer-only in this slice; where the control
//! capability consults durable session provenance (approval evidence), it
//! does so fail-closed internally.

use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use forge_control::{ForgeControlClient, ResolvedWorkspaceScope};
use forge_domain::{ActivityId, DiffId, DiffListLimit, RuntimeInstanceId, TimestampMillis};

use crate::error::ForgeError;

use super::{Command, ParseResult, ScopeDto, decode_scope, decode_timestamp};

pub(super) fn bootstrap_readback_hint(
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    runtime_instance_id: RuntimeInstanceId,
) -> crate::error::ReadbackHint {
    crate::error::ReadbackHint::ActivityBootstrap {
        workspace_id: scope.workspace_id().into_uuid(),
        activity_id: activity_id.into_uuid(),
        runtime_instance_id: runtime_instance_id.into_uuid(),
    }
}

pub(super) fn parse_activity_bootstrap(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
        runtime_instance_id: Uuid,
        observed_at_ms: i64,
        lease_until_ms: i64,
    }
    let body: Body = super::parse_body(payload, "activity.bootstrap payload is invalid")?;
    if body.activity_id.is_nil()
        || body.runtime_instance_id.is_nil()
        || body.scope.workspace_id.is_nil()
        || body.scope.locator.location_id.is_nil()
    {
        return Err(ForgeError::invalid_input(
            "activity.bootstrap identities must not be nil",
        ));
    }
    let observed_at = decode_timestamp(body.observed_at_ms)?;
    let lease_until = decode_timestamp(body.lease_until_ms)?;
    if lease_until.get() <= observed_at.get() {
        return Err(ForgeError::invalid_input(
            "the activity lease must outlive its observation",
        ));
    }
    Ok(Command::ActivityBootstrap {
        request_id,
        scope: decode_scope(&body.scope)?,
        activity_id: ActivityId::from_uuid(body.activity_id),
        runtime_instance_id: RuntimeInstanceId::from_uuid(body.runtime_instance_id),
        observed_at,
        lease_until,
    })
}

pub(super) fn execute_activity_bootstrap(
    client: &forge_control::ActivityLeaseClient,
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    runtime_instance_id: RuntimeInstanceId,
    observed_at: TimestampMillis,
    lease_until: TimestampMillis,
) -> Result<Value, ForgeError> {
    let bootstrap = client
        .bootstrap_activity(
            scope.clone(),
            activity_id,
            runtime_instance_id,
            observed_at,
            lease_until,
        )
        .map_err(|error| super::forge_error_of_client(&error))?;
    if bootstrap.status() == forge_control::ActivityBootstrapStatus::CommittedButUnconfirmed
        || bootstrap.status().is_committed()
            && bootstrap.activity().is_none_or(|activity| {
                activity.id() != activity_id
                    || activity.workspace_id() != scope.workspace_id()
                    || activity.lease_owner_id() != Some(runtime_instance_id)
                    || activity.lease_until().is_none()
            })
    {
        return Err(ForgeError::unknown_outcome(Some(
            crate::error::ReadbackHint::ActivityBootstrap {
                workspace_id: scope.workspace_id().into_uuid(),
                activity_id: activity_id.into_uuid(),
                runtime_instance_id: runtime_instance_id.into_uuid(),
            },
        )));
    }
    let activity = bootstrap
        .activity()
        .map(super::activity_lifecycle::registered_activity_json);
    Ok(json!({
        "status": bootstrap_status_name(bootstrap.status()),
        "committed": bootstrap.status().is_committed(),
        "activity": activity,
    }))
}

const fn bootstrap_status_name(status: forge_control::ActivityBootstrapStatus) -> &'static str {
    match status {
        forge_control::ActivityBootstrapStatus::Created => "created",
        forge_control::ActivityBootstrapStatus::Resumed => "resumed",
        forge_control::ActivityBootstrapStatus::ExpiredRecoveryRequired => {
            "expired_recovery_required"
        }
        forge_control::ActivityBootstrapStatus::UnleasedRecoveryRequired => {
            "unleased_recovery_required"
        }
        forge_control::ActivityBootstrapStatus::AlreadyOwned => "already_owned",
        forge_control::ActivityBootstrapStatus::AlreadyLive => "already_live",
        forge_control::ActivityBootstrapStatus::Terminal => "terminal",
        forge_control::ActivityBootstrapStatus::CommittedButUnconfirmed => {
            "committed_but_unconfirmed"
        }
    }
}

pub(super) fn parse_diff_list(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        activity_id: Uuid,
    }
    let body: Body = super::parse_body(payload, "diff.list payload is invalid")?;
    Ok(Command::DiffList {
        request_id,
        scope: decode_scope(&body.scope)?,
        activity_id: ActivityId::from_uuid(body.activity_id),
    })
}

pub(super) fn execute_diff_list(
    client: &ForgeControlClient,
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
) -> Result<Value, ForgeError> {
    let result = client
        .diff_list(forge_control::DiffListRequest {
            scope,
            activity_id,
            limit: DiffListLimit::DEFAULT,
        })
        .map_err(|error| super::forge_error_of_client(&error))?;
    let diffs = result
        .diffs()
        .iter()
        .map(super::diff_read::diff_evidence_json)
        .collect::<Vec<_>>();
    Ok(json!({
        "diffs": diffs,
        "diff_count": diffs.len(),
        "scope": super::scope_json(result.scope())?,
        "activity_id":activity_id.into_uuid(),
    }))
}

pub(super) fn parse_diff_doctor(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        scope: ScopeDto,
        diff_id: Uuid,
    }
    let body: Body = super::parse_body(payload, "diff.doctor payload is invalid")?;
    Ok(Command::DiffDoctor {
        request_id,
        scope: decode_scope(&body.scope)?,
        diff_id: DiffId::from_uuid(body.diff_id),
    })
}

pub(super) fn execute_diff_doctor(
    client: &ForgeControlClient,
    scope: ResolvedWorkspaceScope,
    diff_id: DiffId,
) -> Result<Value, ForgeError> {
    let result = client
        .diff_doctor(forge_control::DiffDoctorRequest { scope, diff_id })
        .map_err(|error| super::forge_error_of_client(&error))?;
    Ok(json!({
        "diff_id": result.evidence().id().into_uuid(),
        "health": super::diff_read::diff_health_json(result.health()),
        "evidence": super::diff_read::diff_evidence_json(result.evidence()),
    }))
}
