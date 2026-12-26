//! Workspace scope and control error types.

pub mod error;
pub mod scope;

pub use error::{
    ControlError, ControlErrorCategory, ControlErrorCode, ControlErrorDetails, ControlErrorView,
    ControlOperationOutcome, ControlRecoveryAction,
};
pub use scope::{MAX_WORKSPACE_CATALOG_ENTRIES, ResolvedWorkspaceScope};
