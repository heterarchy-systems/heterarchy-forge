//! Shared wire protocol version and body-size constants.

/// Wire protocol version advertised by the envelope and capability document.
pub const FORGE_API_VERSION: u32 = 1;

/// Maximum request/response body size accepted on the Forge command path.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
