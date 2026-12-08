//! Pure Home-transfer source service boundary DTOs.

use forge_domain::{
    ForgeBackendId, HomeTransferSourceGrant, HomeTransferSourceRequest,
    HomeTransferSourceRequestDigest, OrchestrationIssuerId,
};
use uuid::Uuid;

use crate::persistence::HomeTransferSourceRecord;

use super::scope::ResolvedWorkspaceScope;

/// Configured caller identity for the source-only Home-transfer service.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HomeTransferSourceService {
    pub issuer: OrchestrationIssuerId,
    pub backend_id: ForgeBackendId,
    pub destination_id: Uuid,
}

/// One exact source operation submitted through the bounded control worker or HTTP client.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeTransferSourceCommand {
    pub scope: ResolvedWorkspaceScope,
    pub service: HomeTransferSourceService,
    pub operation: HomeTransferSourceOperation,
}

/// The only source-custody verbs exposed by this service boundary.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeTransferSourceOperation {
    Prepare {
        request: HomeTransferSourceRequest,
        grant: HomeTransferSourceGrant,
    },
    AbortUnstarted {
        request: HomeTransferSourceRequest,
        grant: HomeTransferSourceGrant,
    },
    Get {
        preparation_id: Uuid,
        request_digest: HomeTransferSourceRequestDigest,
    },
}

/// Exact historical source outcome or a possibly absent exact readback.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeTransferSourceResponse {
    Outcome(HomeTransferSourceRecord),
    Record(Option<HomeTransferSourceRecord>),
}
