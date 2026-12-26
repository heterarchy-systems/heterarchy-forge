//! Bounded Goal inventory adapter over the Forge control boundary.

use forge_control::{ForgeControlClient, ResolvedWorkspaceScope};
use forge_domain::{ActivityId, GoalListLimit};

use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{ScopeDto, decode_scope, parse_body};
use crate::error::ForgeError;

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalListCommand {
    pub(super) scope: ResolvedWorkspaceScope,
    pub(super) activity_id: ActivityId,
    pub(super) limit: GoalListLimit,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListBody {
    scope: ScopeDto,
    activity_id: Uuid,
    limit: u32,
}

/// Parse a bounded read-only Goal inventory request.
pub(super) fn parse_list(value: &Value) -> Result<GoalListCommand, ForgeError> {
    let body: ListBody = parse_body(value, "goal.list payload is invalid")?;
    super::require_id(body.scope.workspace_id, "scope workspace id")?;
    super::require_id(body.scope.locator.location_id, "scope location id")?;
    let scope = decode_scope(&body.scope)?;
    let activity_id = ActivityId::from_uuid(super::require_id(body.activity_id, "activity id")?);
    let limit = GoalListLimit::new(body.limit)
        .map_err(|_| ForgeError::invalid_input("Goal list limit is invalid"))?;
    Ok(GoalListCommand {
        scope,
        activity_id,
        limit,
    })
}

/// Execute a bounded Goal inventory read and reuse the canonical Goal
/// projection shared with `goal.read`.
pub(super) fn execute_list(
    client: &ForgeControlClient,
    command: GoalListCommand,
) -> Result<Value, ForgeError> {
    let scope = super::scope_json(&command.scope)?;
    let goals = client
        .goal_list(command.scope, command.activity_id, command.limit)
        .map_err(|error| super::forge_error_of_client(&error))?;
    Ok(json!({
        "scope": scope,
        "activity_id": command.activity_id.into_uuid(),
        "goals": goals.iter().map(super::plan::goal_json).collect::<Vec<_>>(),
    }))
}
