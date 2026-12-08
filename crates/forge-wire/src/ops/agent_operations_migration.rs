//! Pure wire projections for pre-delegation Agent-operations migration.

pub mod wire;

pub use wire::{
    AgentOperationsExportPageWire, AgentOperationsExportRecordWire,
    AgentOperationsFreezeGetResponseWire, AgentOperationsFreezeWire, AttachmentStateWire,
    CoordinationWire, CoordinatorSnapshotWire, EventKindWire, ExportCursorWire,
    ExportPageWireError, FocusWire, FreezeStateWire, ParticipantRefWire, PrincipalKindWire,
    PrincipalWire, TransportWire, export_page_wire, freeze_wire,
};
