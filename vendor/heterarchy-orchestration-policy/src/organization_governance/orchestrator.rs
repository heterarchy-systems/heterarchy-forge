//! Replacement of an Organization's Orchestrator by a vote of the team
//! leaders: the thresholds frozen with the electorate and what a ground
//! (a signal or the owner's request) opens. The vote's close is the team
//! recall's (`recall::tally_recall`); the selection of the next
//! Orchestrator reuses the successor qualification, ranking and verifier
//! ordering (`succession`).

use super::recall::RecallThresholds;
use super::{ElectionScope, OrganizationGovernanceError, minimum_yes_votes, required_quorum};

/// Fewest COUNTED leaders a vote needs.
pub const MIN_ELECTORS: usize = 2;

/// The thresholds of a vote of `counted` leaders: quorum `ceil(3E/4)`,
/// minimum yes `max(floor(E/2)+1, 2)`; `None` when no vote is possible.
///
/// # Errors
/// Arithmetic overflow.
pub fn orchestrator_thresholds(
    counted: usize,
) -> Result<Option<RecallThresholds>, OrganizationGovernanceError> {
    if counted < MIN_ELECTORS {
        return Ok(None);
    }
    Ok(Some(RecallThresholds {
        electorate_count: counted,
        required_quorum: required_quorum(counted, ElectionScope::Workspace)?,
        minimum_yes_votes: minimum_yes_votes(counted),
    }))
}

/// What asks for a decision on the Orchestrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestratorGround {
    /// A signal; `retained`: the seat was already retained by a counting
    /// retention (a SIGNAL vote closed RETAINED, or an owner KEEP that
    /// counts).
    Signal { retained: bool },
    /// The owner's request, which never looks at retention.
    OwnerRequest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestratorReviewCause {
    RetainedBefore,
    TooFewLeaders,
}

/// What a ground opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestratorOpening {
    Vote(RecallThresholds),
    Review(OrchestratorReviewCause),
    /// A signal with no ACTIVE leader: nothing opens, the signal waits.
    Nothing,
    /// An owner request with no ACTIVE leader is refused.
    NoTeamLeader,
}

/// The order of the checks: a signal on a retained seat goes to the owner
/// whatever the number of leaders; otherwise two COUNTED leaders vote,
/// fewer but at least one ACTIVE leader send it to the owner, and with no
/// ACTIVE leader nothing opens.
///
/// # Errors
/// More counted than active leaders, or arithmetic overflow.
pub fn orchestrator_opening(
    ground: OrchestratorGround,
    active_leaders: usize,
    counted_leaders: usize,
) -> Result<OrchestratorOpening, OrganizationGovernanceError> {
    if counted_leaders > active_leaders {
        return Err(OrganizationGovernanceError::BallotCountExceedsElectorate);
    }
    if ground == (OrchestratorGround::Signal { retained: true }) {
        return Ok(OrchestratorOpening::Review(
            OrchestratorReviewCause::RetainedBefore,
        ));
    }
    if let Some(thresholds) = orchestrator_thresholds(counted_leaders)? {
        return Ok(OrchestratorOpening::Vote(thresholds));
    }
    Ok(match (active_leaders, ground) {
        (0, OrchestratorGround::OwnerRequest) => OrchestratorOpening::NoTeamLeader,
        (0, OrchestratorGround::Signal { .. }) => OrchestratorOpening::Nothing,
        _ => OrchestratorOpening::Review(OrchestratorReviewCause::TooFewLeaders),
    })
}

#[cfg(test)]
mod tests;
