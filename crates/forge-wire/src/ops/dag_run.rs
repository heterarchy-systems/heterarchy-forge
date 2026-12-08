//! Pure wire projections for DAG run workspace isolation, convergence, settlement, and purge.

pub mod wire;

pub use wire::{
    DagRunConvergenceCandidateDto, DagRunConvergenceOutcomeWire, DagRunMemberOutputWire,
    DagRunPurgeWire, DagRunSettleWire, DagRunSettledOutboxEntryWire, DagRunSettlementGetWire,
    DagRunSettlementReceiptWire, DagRunWorkspaceGetWire, DagRunWorkspaceModeWire,
    DagRunWorkspaceReceiptWire, SettlementJournalStateWire,
};
