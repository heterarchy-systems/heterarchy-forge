//! Heterarchy Forge HTTP JSON transport adapter.
//!
//! This crate owns HTTP mechanics only. It never opens a database, never
//! interprets domain policy, and never substitutes an admission envelope for
//! bearer authentication; durable authority stays in forge-control and
//! forge-persistence.

#![deny(unsafe_code)]

pub mod auth;
pub mod bridge;
pub mod config;
pub mod envelope;
pub mod error;
pub mod http;
pub mod ops;
pub mod serve_fence;

pub use auth::IssuerAuth;
pub use bridge::{BridgeDrainReport, BridgeOutcome, CommandExecutor, ControlBridge};
pub use config::{
    BackendConfig, ConfigError, DEFAULT_COMMAND_DEADLINE, FORGE_API_VERSION, MAX_BODY_BYTES,
};
pub use envelope::{FailureEnvelope, Reply, RequestEnvelope, SuccessEnvelope};
pub use error::{ErrorCode, ForgeError, ReadbackHint};
pub use http::{AppState, ServerJoinState, ShutdownPhase, ShutdownReport, router, serve};
pub use ops::{Command, CommandOp, parse_command};
pub use serve_fence::{ServeFence, ServeFenceError};
