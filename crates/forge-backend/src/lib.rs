//! Heterarchy Forge HTTP JSON transport adapter.
//!
//! This crate owns HTTP mechanics only. It never opens a database, never
//! interprets domain policy, and never substitutes an admission envelope for
//! bearer authentication; durable authority stays in forge-control and
//! forge-persistence.

#![deny(unsafe_code)]

pub mod auth;
pub mod bridge;
pub mod client;
pub mod config;
pub mod envelope;
pub mod error;
pub mod http;
pub mod lease_bridge;
pub mod ops;
pub mod recovery;
pub mod remote_authority;
pub mod serve_fence;
pub mod session_protocol;

pub use auth::IssuerAuth;
pub use bridge::{BridgeDrainReport, BridgeOutcome, CommandExecutor, ControlBridge};
pub use client::{
    ForgeHttpClient, ForgeHttpClientConfigError, ForgeHttpClientError, ForgeHttpMutationError,
    ForgeHttpMutationRequest, ForgeHttpServiceCode,
};
pub use config::{
    BackendConfig, ConfigError, DEFAULT_COMMAND_DEADLINE, FORGE_API_VERSION, MAX_BODY_BYTES,
};
pub use envelope::{FailureEnvelope, Reply, RequestEnvelope, SuccessEnvelope};
pub use error::{ErrorCode, ForgeError, ReadbackHint};
pub use http::{AppState, ServerJoinState, ShutdownPhase, ShutdownReport, router, serve};
pub use ops::dag_run::{
    DagRunConvergenceCandidateDto, DagRunConvergenceOutcomeWire, DagRunMemberOutputWire,
    DagRunPurgeWire, DagRunSettleWire, DagRunSettledOutboxEntryWire, DagRunSettlementGetWire,
    DagRunSettlementReceiptWire, DagRunWorkspaceGetWire, DagRunWorkspaceModeWire,
    DagRunWorkspaceReceiptWire, SettlementJournalStateWire,
};
pub use ops::{Command, CommandOp, parse_command};
pub use recovery::{StartupRecoveryReport, run_startup_recovery};
pub use serve_fence::{ServeFence, ServeFenceError};
