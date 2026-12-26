//! Pure wire projections for pre-delegation Agent-operations migration.

pub mod wire;

pub use wire::{
    AgentOperationsFreezeGetResponseWire, AgentOperationsFreezeWire, FreezeStateWire, freeze_wire,
};
