//! Pure wire projections for DAG run workspace isolation, convergence, settlement, and purge.

pub mod wire;

pub use wire::{
    DagRunCandidateAdmissionGetWire, DagRunCandidateAdmissionReceiptWire,
    DagRunCandidateSettlementGetWire, DagRunCandidateSettlementPathReceiptWire,
    DagRunCandidateSettlementPathStateWire, DagRunCandidateSettlementReceiptWire,
    DagRunConvergenceCandidateDto, DagRunConvergenceOutcomeWire, DagRunMemberOutputWire,
    DagRunPurgeWire, DagRunScopedRepositoryWire, DagRunScopedSourceWire, DagRunSettleWire,
    DagRunSettledOutboxEntryWire, DagRunSettlementGetWire, DagRunSettlementReceiptWire,
    DagRunWorkspaceGetWire, DagRunWorkspaceModeWire, DagRunWorkspaceReceiptWire,
    SettlementJournalStateWire,
};
