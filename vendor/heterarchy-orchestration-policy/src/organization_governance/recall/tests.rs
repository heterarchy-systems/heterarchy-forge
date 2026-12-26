use super::*;
use crate::organization_governance::succession::ReplyDefect;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "fedcba9876543210fedcba9876543210";

fn poor(obligations: &[(u64, bool)]) -> MissionResultFacts<'_> {
    MissionResultFacts {
        seated_a_leader: false,
        led_at_disposition_revision: true,
        leader_since_ms: 1_000,
        plan_started_at_ms: 1_000,
        obligations,
    }
}

#[test]
fn poor_mission_result_needs_every_condition() {
    // 2 of 5 stars accepted: strictly below half.
    let below = [(2, true), (3, false)];
    assert!(poor_mission_result(&poor(&below)));
    // Exactly half is not poor; difficulty weight, not count, decides.
    assert!(!poor_mission_result(&poor(&[(2, true), (2, false)])));
    assert!(!poor_mission_result(&poor(&[
        (4, true),
        (1, false),
        (1, false)
    ])));
    assert!(!poor_mission_result(&MissionResultFacts {
        seated_a_leader: true,
        ..poor(&below)
    }));
    assert!(!poor_mission_result(&MissionResultFacts {
        led_at_disposition_revision: false,
        ..poor(&below)
    }));
    // The leader must already have led when the plan started.
    assert!(!poor_mission_result(&MissionResultFacts {
        leader_since_ms: 1_001,
        ..poor(&below)
    }));
    assert!(!poor_mission_result(&poor(&[])));
}

#[test]
fn opinion_reply_is_one_token_bound_json_block() {
    let reply =
        format!("```json\n{{\"token\":\"{TOKEN}\",\"opinion\":\"  Kept every promise.  \"}}\n```");
    assert_eq!(
        parse_opinion_reply(&reply, TOKEN),
        Ok("Kept every promise.".to_owned())
    );
    assert_eq!(
        parse_opinion_reply(&reply, OTHER),
        Err(ReplyDefect::TokenMismatch)
    );
    let two = format!("{reply}\n{reply}");
    assert_eq!(
        parse_opinion_reply(&two, TOKEN),
        Err(ReplyDefect::NotOneJsonBlock)
    );
    let long = format!(
        "```json\n{{\"token\":\"{TOKEN}\",\"opinion\":\"{}\"}}\n```",
        "x".repeat(MAX_OPINION_CHARS + 1)
    );
    assert_eq!(
        parse_opinion_reply(&long, TOKEN),
        Err(ReplyDefect::OpinionOutOfBounds)
    );
}

#[test]
fn ballot_reply_needs_exactly_one_line_of_the_token_and_a_reason_to_oppose() {
    let line = |token: &str, rest: &str| format!("BALLOT #{token}: {rest}");
    assert_eq!(
        parse_ballot_reply(&line(TOKEN, "yes"), TOKEN),
        Ok(BallotReply {
            choice: RecallBallotChoice::Yes,
            reason: None
        })
    );
    // A line carrying another token is inert, not a second ballot.
    let with_foreign = format!(
        "Thinking.\n{}\n{}",
        line(OTHER, "yes"),
        line(TOKEN, "No - the plan slipped twice")
    );
    assert_eq!(
        parse_ballot_reply(&with_foreign, TOKEN),
        Ok(BallotReply {
            choice: RecallBallotChoice::No,
            reason: Some("the plan slipped twice".to_owned())
        })
    );
    assert_eq!(
        parse_ballot_reply(&line(OTHER, "yes"), TOKEN),
        Err(ReplyDefect::NoBallotLine)
    );
    let twice = format!("{}\n{}", line(TOKEN, "yes"), line(TOKEN, "yes"));
    assert_eq!(
        parse_ballot_reply(&twice, TOKEN),
        Err(ReplyDefect::SeveralBallotLines)
    );
    for bare in ["no", "abstain -", "abstain -   "] {
        assert_eq!(
            parse_ballot_reply(&line(TOKEN, bare), TOKEN),
            Err(ReplyDefect::ReasonMissing),
            "{bare}"
        );
    }
    assert_eq!(
        parse_ballot_reply(&line(TOKEN, "maybe - unsure"), TOKEN),
        Err(ReplyDefect::UnreadableBallot)
    );
}

#[test]
fn recall_tally_counts_invalid_as_participation_and_only_yes_decides()
-> Result<(), OrganizationGovernanceError> {
    let thresholds = RecallThresholds {
        electorate_count: 4,
        required_quorum: 3,
        minimum_yes_votes: 3,
    };
    let acts = |yes, no, abstain, invalid| RecallActCounts {
        yes,
        no,
        abstain,
        invalid,
    };
    // Two INVALID acts reach the quorum with one vote: retained, not void.
    assert_eq!(
        tally_recall(thresholds, acts(1, 0, 0, 2))?,
        RecallTally::Retained
    );
    assert_eq!(
        tally_recall(thresholds, acts(0, 1, 0, 1))?,
        RecallTally::NotRun
    );
    assert_eq!(
        tally_recall(thresholds, acts(3, 0, 0, 0))?,
        RecallTally::Recalled
    );
    assert_eq!(
        tally_recall(thresholds, acts(2, 0, 1, 1))?,
        RecallTally::Retained
    );
    assert_eq!(
        tally_recall(thresholds, acts(3, 1, 0, 1)),
        Err(OrganizationGovernanceError::BallotCountExceedsElectorate)
    );
    Ok(())
}

#[test]
fn two_strike_invalid_ballots_make_a_member_unresponsive_until_any_valid_response() {
    use RecordedResponse::{Answered, InvalidBallot};
    let strike = InvalidBallot { strike: true };
    assert!(unresponsive([strike, strike, Answered]));
    assert!(!unresponsive([strike]));
    // A later valid opinion, statement or ballot restores the member.
    assert!(!unresponsive([Answered, strike, strike]));
    // A skipped actor's INVALID ballot is no strike and breaks the run.
    assert!(!unresponsive([
        strike,
        InvalidBallot { strike: false },
        strike
    ]));
}
