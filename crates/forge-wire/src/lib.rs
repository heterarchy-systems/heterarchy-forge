//! Request, error and configuration types shared between Forge and
//! Orchestration.
//!
//! This crate must stay free of `rusqlite`, `axum` and the local filesystem
//! crates: Orchestration builds against it by path.

#![forbid(unsafe_code)]

pub mod auth;
pub mod client;
pub mod config;
pub mod control;
pub mod locator;
pub mod ops;

pub use auth::IssuerAuth;
pub use client::{ForgeHttpClientConfigError, ForgeHttpClientError, ForgeHttpServiceCode};
pub use config::{FORGE_API_VERSION, MAX_BODY_BYTES};
pub use control::{
    ControlError, ControlErrorCategory, ControlErrorCode, ControlErrorDetails, ControlErrorView,
    ControlOperationOutcome, ControlRecoveryAction, MAX_WORKSPACE_CATALOG_ENTRIES,
    ResolvedWorkspaceScope,
};
pub use locator::{WorkspaceCandidateKey, WorkspaceLocator, WorkspaceLocatorError};
pub use ops::{CommandOp, LocatorDto, ScopeDto, WireDecodeError};
