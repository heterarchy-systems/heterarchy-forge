//! Pure Agent assignment mutation command enum.

use forge_domain::{
    AcknowledgeAgentAssignmentCancellation, ActivityCoordinatorActor, CancelAgentAssignment,
    ClaimAgentAssignment, InterruptAgentAssignment, OfferAgentAssignment, ReviewAgentAssignment,
    SubmitAgentAssignment,
};

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentAssignmentMutation {
    Offer(OfferAgentAssignment),
    Claim(ClaimAgentAssignment),
    Submit(SubmitAgentAssignment),
    Accept(ReviewAgentAssignment),
    Reject(ReviewAgentAssignment),
    Cancel(CancelAgentAssignment),
    AcknowledgeCancellation(AcknowledgeAgentAssignmentCancellation),
    Interrupt {
        coordinator: ActivityCoordinatorActor,
        command: InterruptAgentAssignment,
    },
}
