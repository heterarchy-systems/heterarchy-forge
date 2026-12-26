//! Checked wire records for the Agent-operations migration freeze.

use crate::ops::ScopeDto;
use crate::persistence::{AgentOperationsFreeze, AgentOperationsFreezeState};
use forge_domain::WorkspaceId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::client::ForgeHttpClientError;

fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum AgentOperationsResultWire {
    Freeze(AgentOperationsFreezeWire),
    FreezeGet(AgentOperationsFreezeGetResponseWire),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentOperationsFreezeWire {
    pub scope: ScopeDto,
    pub backend_id: Uuid,
    pub workspace_id: Uuid,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
    pub revision: u64,
    pub state: FreezeStateWire,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FreezeStateWire {
    Frozen,
    Released,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentOperationsFreezeGetResponseWire {
    pub scope: ScopeDto,
    pub backend_id: Uuid,
    pub workspace_id: Uuid,
    pub migration_id: Uuid,
    pub destination_id: Uuid,
    #[serde(deserialize_with = "required_option")]
    pub freeze: Option<AgentOperationsFreezeWire>,
}

impl AgentOperationsFreezeWire {
    /// Convert a checked transport observation into the canonical Forge
    /// persistence value consumed by the Orchestration importer.
    pub fn into_native(self) -> Result<AgentOperationsFreeze, ForgeHttpClientError> {
        let state = match self.state {
            FreezeStateWire::Frozen => AgentOperationsFreezeState::Frozen,
            FreezeStateWire::Released => AgentOperationsFreezeState::Released,
        };
        AgentOperationsFreeze::from_parts(
            self.migration_id,
            self.destination_id,
            WorkspaceId::from_uuid(self.workspace_id),
            i64::try_from(self.revision).map_err(|_| ForgeHttpClientError::Protocol)?,
            state,
            self.created_at_ms,
            self.updated_at_ms,
        )
        .map_err(|_| ForgeHttpClientError::Protocol)
    }
}

pub fn freeze_wire(
    scope: ScopeDto,
    backend_id: forge_domain::ForgeBackendId,
    freeze: &AgentOperationsFreeze,
) -> AgentOperationsFreezeWire {
    AgentOperationsFreezeWire {
        scope,
        backend_id: backend_id.into_uuid(),
        workspace_id: freeze.workspace_id().into_uuid(),
        migration_id: freeze.migration_id(),
        destination_id: freeze.destination_id(),
        revision: freeze.revision(),
        state: match freeze.state() {
            AgentOperationsFreezeState::Frozen => FreezeStateWire::Frozen,
            AgentOperationsFreezeState::Released => FreezeStateWire::Released,
        },
        created_at_ms: freeze.created_at().get(),
        updated_at_ms: freeze.updated_at().get(),
    }
}
