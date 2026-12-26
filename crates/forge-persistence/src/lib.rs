//! Durable persistence adapters for Heterarchy Forge: the Global Registry and
//! one Workspace database per registered project.

mod global_registry;
mod schema_sql;
mod workspace_root_binding;
mod workspace_store;

pub use global_registry::{GlobalRegistry, RegistryError};
pub use workspace_store::{WorkspaceStore, WorkspaceStoreError};
