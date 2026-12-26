//! Recall of a Team Leader performed by the Team's own agents and opened by
//! system signals: the proceedings' windows and turn timeouts, the
//! poor-mission-result signal predicate, the recall tally, the unresponsive
//! rule and the two reply parsers. Pure functions; every input is gathered
//! and frozen by the caller.

use super::OrganizationGovernanceError;

mod reply;

pub use reply::{BallotReply, RecallBallotChoice, parse_ballot_reply, parse_opinion_reply};

/// The opinions phase ends this long after the recall opened.
pub const OPINIONS_WINDOW_MS: u64 = 8 * 60 * 1_000;
/// The ballots phase, and the recall, end this long after it opened.
pub const BALLOTS_WINDOW_MS: u64 = 15 * 60 * 1_000;
/// Runner timeout of one opinion turn.
pub const OPINION_TURN_TIMEOUT_MS: u64 = 240 * 1_000;
/// Runner timeout of one ballot turn.
pub const BALLOT_TURN_TIMEOUT_MS: u64 = 120 * 1_000;
/// Characters of one opinion after trimming.
pub const MAX_OPINION_CHARS: usize = 600;
/// Characters of one ballot reason after trimming.
pub const MAX_BALLOT_REASON_CHARS: usize = 300;
/// Characters of the grounds the owner may give when asking for a vote.
pub const MAX_OWNER_GROUNDS_CHARS: usize = 1_000;
/// Consecutive strike-counting INVALID ballots that make a member
/// unresponsive.
pub const UNRESPONSIVE_STRIKES: usize = 2;
/// A recall that no elector could run is retried this long after it was
/// voided, doubled for every earlier such void of the same signal.
pub const NOT_RUN_RETRY_BASE_MS: u64 = 5 * 60 * 1_000;
/// The longest wait before a recall that could not run is retried.
pub const NOT_RUN_RETRY_MAX_MS: u64 = 60 * 60 * 1_000;

/// The real deadlines of a recall opened at `opened_at_ms`: opinions, then
/// ballots.
///
/// # Errors
/// Overflow of the schedule.
pub const fn recall_deadlines(
    opened_at_ms: u64,
) -> Result<(u64, u64), OrganizationGovernanceError> {
    match (
        opened_at_ms.checked_add(OPINIONS_WINDOW_MS),
        opened_at_ms.checked_add(BALLOTS_WINDOW_MS),
    ) {
        (Some(opinions), Some(ballots)) => Ok((opinions, ballots)),
        _ => Err(OrganizationGovernanceError::ArithmeticOverflow),
    }
}

/// The facts of one DECIDED Mission disposition under a Team Leader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissionResultFacts<'a> {
    /// The disposition itself seated a leader.
    pub seated_a_leader: bool,
    /// The Team is led now, at exactly the leadership revision the
    /// disposition was decided under.
    pub led_at_disposition_revision: bool,
    /// When the current leadership revision was written.
    pub leader_since_ms: u64,
    /// When the decided plan started.
    pub plan_started_at_ms: u64,
    /// `(stars, accepted)` of every obligation of the decided plan revision.
    pub obligations: &'a [(u64, bool)],
}

/// Signal (a), a poor mission result: a disposition that did not seat a
/// leader, decided under the Team Leader who still leads and already led
/// when the plan started, of a plan with obligations whose accepted stars
/// are strictly below half of all its stars.
#[must_use]
pub fn poor_mission_result(facts: &MissionResultFacts<'_>) -> bool {
    if facts.seated_a_leader
        || !facts.led_at_disposition_revision
        || facts.leader_since_ms > facts.plan_started_at_ms
        || facts.obligations.is_empty()
    {
        return false;
    }
    let (accepted, total) =
        facts
            .obligations
            .iter()
            .fold((0_u128, 0_u128), |(accepted, total), (stars, ok)| {
                let stars = u128::from(*stars);
                (accepted + if *ok { stars } else { 0 }, total + stars)
            });
    accepted * 2 < total
}

/// The thresholds frozen with a recall's electorate at open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecallThresholds {
    pub electorate_count: usize,
    pub required_quorum: usize,
    pub minimum_yes_votes: usize,
}

/// The recorded ballot acts of the counted electors at close. An elector
/// with no act never started a ballot turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecallActCounts {
    pub yes: usize,
    pub no: usize,
    pub abstain: usize,
    pub invalid: usize,
}

/// How an agent-performed recall closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecallTally {
    /// Participation below the frozen quorum: only electors whose turns
    /// never started can cause it, and infrastructure never decides a
    /// recall.
    NotRun,
    Recalled,
    Retained,
}

/// Tally an agent-performed recall: participation counts every recorded
/// act, INVALID included; below the quorum the recall did not run;
/// otherwise the YES votes alone decide against the frozen minimum.
///
/// # Errors
/// More acts than electors, or thresholds outside the electorate.
pub fn tally_recall(
    thresholds: RecallThresholds,
    acts: RecallActCounts,
) -> Result<RecallTally, OrganizationGovernanceError> {
    let participation = acts
        .yes
        .checked_add(acts.no)
        .and_then(|count| count.checked_add(acts.abstain))
        .and_then(|count| count.checked_add(acts.invalid))
        .ok_or(OrganizationGovernanceError::ArithmeticOverflow)?;
    if participation > thresholds.electorate_count
        || thresholds.required_quorum > thresholds.electorate_count
        || thresholds.minimum_yes_votes > thresholds.electorate_count
    {
        return Err(OrganizationGovernanceError::BallotCountExceedsElectorate);
    }
    Ok(if participation < thresholds.required_quorum {
        RecallTally::NotRun
    } else if acts.yes >= thresholds.minimum_yes_votes {
        RecallTally::Recalled
    } else {
        RecallTally::Retained
    })
}

/// One recorded response of a member, newest first: a valid opinion,
/// statement or ballot, or an INVALID ballot (`strike`: its code counts
/// towards exclusion; a skipped actor does not).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordedResponse {
    Answered,
    InvalidBallot { strike: bool },
}

/// The unresponsive rule: the member's most recent recorded ballot acts
/// are `UNRESPONSIVE_STRIKES` strike-counting INVALID ballots with no
/// valid response since. Any later valid opinion, statement or ballot, or a
/// non-strike INVALID ballot between them, restores the member.
#[must_use]
pub fn unresponsive(newest_first: impl IntoIterator<Item = RecordedResponse>) -> bool {
    let mut strikes = 0_usize;
    for response in newest_first {
        match response {
            RecordedResponse::Answered | RecordedResponse::InvalidBallot { strike: false } => {
                return false;
            }
            RecordedResponse::InvalidBallot { strike: true } => {
                strikes += 1;
                if strikes == UNRESPONSIVE_STRIKES {
                    return true;
                }
            }
        }
    }
    false
}

/// When a signal whose recall could not run (`voided_before` such voids
/// before this one) may open a recall again: the base wait doubled per
/// earlier void, at most `NOT_RUN_RETRY_MAX_MS`.
#[must_use]
pub fn not_run_retry_after_ms(voided_before: u64, now_ms: u64) -> u64 {
    let factor = 1_u64
        .checked_shl(u32::try_from(voided_before).unwrap_or(u32::MAX))
        .unwrap_or(u64::MAX);
    let wait = NOT_RUN_RETRY_BASE_MS
        .saturating_mul(factor)
        .min(NOT_RUN_RETRY_MAX_MS);
    now_ms.saturating_add(wait)
}

#[cfg(test)]
mod tests;
