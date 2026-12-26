//! Deterministic Rust policy for Heterarchy Orchestration.
//!
//! Orchestration decides when and where runnable work may execute, how much
//! capacity it may consume, and which runtime slot may satisfy the request.
//! Orchestration owns operational Agent/session/team coordination.
//! Forge remains authoritative for Workspace, Goal/DAG, source mutation,
//! execution evidence, verification, and integration state.

pub mod organization_governance;
pub mod performance;
pub mod queue;
mod types;

pub use queue::{
    AGING_THRESHOLD_MICROS, AUTHORITY_CONTROL_RESERVED_SLOTS, DEFAULT_QUEUE_CAPACITY,
    LIVENESS_RESERVED_SLOTS, MAX_PHYSICAL_QUEUE_DEPTH, NONCRITICAL_RESERVED_SLOTS,
    QueueAdmissionDecision, QueueAdmissionInput, QueueAdmissionOutcome, QueueAdmissionRejection,
    QueueCapacity, QueueDepths, QueueDispatchDecision, QueueDispatchInput, QueueDispatchOutcome,
    QueueHeads, ServiceClass, WEIGHTED_ROUND_ROBIN_SCHEDULE, capture_draining_ceiling,
    evaluate_queue_admission, evaluate_queue_dispatch,
};
pub use types::{DomainError, ErrorCode, Revision, TimestampMicros};
