use super::*;
use crate::organization_governance::recall::{RecallActCounts, RecallTally, tally_recall};

#[test]
fn thresholds_follow_the_workspace_quorum_and_the_minimum_yes() {
    assert_eq!(orchestrator_thresholds(1), Ok(None));
    let expected = [(2, 2, 2), (3, 3, 2), (4, 3, 3), (5, 4, 3)];
    for (electors, quorum, minimum_yes) in expected {
        assert_eq!(
            orchestrator_thresholds(electors),
            Ok(Some(RecallThresholds {
                electorate_count: electors,
                required_quorum: quorum,
                minimum_yes_votes: minimum_yes,
            })),
            "E = {electors}"
        );
    }
}

#[test]
fn invalid_ballots_count_as_participation() -> Result<(), &'static str> {
    let Ok(Some(thresholds)) = orchestrator_thresholds(4) else {
        return Err("four leaders can vote");
    };
    let acts = |yes, invalid| RecallActCounts {
        yes,
        no: 0,
        abstain: 0,
        invalid,
    };
    // Two yes and one INVALID reach the quorum of three: retained.
    assert_eq!(
        tally_recall(thresholds, acts(2, 1)),
        Ok(RecallTally::Retained)
    );
    // Without the INVALID act the vote did not run.
    assert_eq!(
        tally_recall(thresholds, acts(2, 0)),
        Ok(RecallTally::NotRun)
    );
    assert_eq!(
        tally_recall(thresholds, acts(3, 1)),
        Ok(RecallTally::Recalled)
    );
    Ok(())
}

#[test]
fn opening_checks_retention_first_and_counted_leaders_second() {
    let signal = OrchestratorGround::Signal { retained: false };
    let retained = OrchestratorGround::Signal { retained: true };
    let owner = OrchestratorGround::OwnerRequest;
    let review = |cause| Ok(OrchestratorOpening::Review(cause));
    assert_eq!(
        orchestrator_opening(retained, 4, 4),
        review(OrchestratorReviewCause::RetainedBefore)
    );
    assert_eq!(
        orchestrator_opening(retained, 0, 0),
        review(OrchestratorReviewCause::RetainedBefore)
    );
    assert!(matches!(
        orchestrator_opening(signal, 3, 2),
        Ok(OrchestratorOpening::Vote(_))
    ));
    // Unresponsive leaders never leave a signal waiting with nobody told.
    assert_eq!(
        orchestrator_opening(signal, 3, 1),
        review(OrchestratorReviewCause::TooFewLeaders)
    );
    assert_eq!(
        orchestrator_opening(signal, 0, 0),
        Ok(OrchestratorOpening::Nothing)
    );
    assert_eq!(
        orchestrator_opening(owner, 1, 1),
        review(OrchestratorReviewCause::TooFewLeaders)
    );
    assert_eq!(
        orchestrator_opening(owner, 0, 0),
        Ok(OrchestratorOpening::NoTeamLeader)
    );
}
