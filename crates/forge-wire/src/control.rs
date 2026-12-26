//! Workspace scope and control error types.

pub mod error;
pub mod scope;

pub use error::{
    ControlError, ControlErrorCategory, ControlErrorCode, ControlErrorDetails,
    ControlRecoveryAction,
};
pub use scope::ResolvedWorkspaceScope;
