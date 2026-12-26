//! Versioned wire envelope for requests and replies.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::config::FORGE_API_VERSION;
use crate::error::ForgeError;

/// Inbound request envelope. The URL `{op}` segment must equal the body `op`;
/// mismatches are rejected as `InvalidInput` before admission.
#[derive(Debug, Deserialize)]
pub(crate) struct RequestEnvelope {
    pub(crate) forge_api: u32,
    pub(crate) request_id: Uuid,
    pub(crate) op: String,
    #[serde(default)]
    pub(crate) payload: Value,
}

/// Reply envelope. Version and request identity are always echoed; exactly one
/// of `result` and `error` is present.
#[derive(Debug, Serialize)]
pub(crate) struct Reply<'a> {
    forge_api: u32,
    request_id: Uuid,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a ForgeError>,
}

impl<'a> Reply<'a> {
    pub(crate) const fn success(request_id: Uuid, result: Value) -> Self {
        Self {
            forge_api: FORGE_API_VERSION,
            request_id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub(crate) const fn failure(request_id: Uuid, error: &'a ForgeError) -> Self {
        Self {
            forge_api: FORGE_API_VERSION,
            request_id,
            ok: false,
            result: None,
            error: Some(error),
        }
    }
}
