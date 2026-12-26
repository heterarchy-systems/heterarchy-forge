//! Merit-based successor selection of a recalled or vacated Team: the owner
//! numbers, member qualification, the difficulty-weighted ranking, the
//! selection phases, the mechanical statement check, the fixed verification
//! criteria, the derived verdict and the verifier choice. Pure functions;
//! every input is gathered and frozen by the caller.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use super::{
    MAX_GOVERNANCE_COHORT_ITEMS, MeritLeaderlessReason, OrganizationGovernanceError, compare_rates,
};

mod reply;

pub(in crate::organization_governance) use reply::single_json_block;
pub use reply::{
    CriterionReport, MAX_REPLY_BYTES, ReplyDefect, StatementReply, parse_statement_reply,
    parse_verdict_reply,
};

/// Owner: accepted obligations a leader must have.
pub const MIN_ACCEPTED_OBLIGATIONS: u64 = 5;
/// Owner: the difficulty, in stars, that counts as high.
pub const HIGH_DIFFICULTY_STARS: u64 = 4;
/// Owner: accepted high-difficulty obligations a leader must have.
pub const MIN_HIGH_DIFFICULTY_ACCEPTED: u64 = 2;
/// Owner: the floor of the difficulty-weighted rate, in percent.
pub const MIN_RATE_PERCENT: u64 = 30;
/// Owner: `NOT_SELECTED` rounds in which a governance turn ran before the
/// owner is asked.
pub const FAILED_ROUNDS_BEFORE_OWNER: u64 = 3;
/// Owner: verification mistakes after which a profile no longer verifies
/// in the Organization.
pub const VERIFIER_MISTAKES_BEFORE_REPLACEMENT: u64 = 2;

/// Obligation `weight` is the difficulty in stars, 1..=5.
pub const MAX_OBLIGATION_STARS: u64 = 5;
/// JOINED members, the leader included, a Team needs to have a leader at
/// all: the leader and two members who can vote on a recall. Below it the
/// Orchestrator manages the Team.
pub const MIN_MEMBERS_FOR_LEADER: u64 = 3;

/// Whether a Team of `joined_members` JOINED members may have a leader.
#[must_use]
pub const fn team_may_have_leader(joined_members: u64) -> bool {
    joined_members >= MIN_MEMBERS_FOR_LEADER
}

/// Length of every selection phase.
const PHASE_MS: u64 = 15 * 60 * 1_000;
/// A `NOT_SELECTED` round reopens at the latest this long after its close.
pub const REOPEN_AFTER_MS: u64 = 60 * 60 * 1_000;
/// Attempts per (subject, actor) governance turn.
pub const MAX_TURN_ATTEMPTS: u64 = 2;
/// Governance turns dispatched at once, system-wide.
pub const MAX_TURNS_IN_FLIGHT: u64 = 2;
/// One governance turn's runner timeout.
pub const TURN_TIMEOUT_MS: u64 = 600 * 1_000;
/// A DISPATCHED turn this long past its runner timeout is LOST.
pub const TURN_LOST_GRACE_MS: u64 = 60 * 1_000;
/// A turn released because its run never started is not claimed again
/// before this long (one driver tick) has passed.
pub const TURN_RELEASE_BACKOFF_MS: u64 = 5 * 1_000;
/// Characters of one statement section after trimming.
pub const MAX_STATEMENT_SECTION_CHARS: usize = 600;
/// Citations of one statement.
pub const MAX_STATEMENT_CITATIONS: usize = 16;
/// Characters of a decline reason after trimming.
pub const MAX_DECLINE_REASON_CHARS: usize = 600;
/// Characters of the evidence of one criterion judgment after trimming.
pub const MAX_CRITERION_EVIDENCE_CHARS: usize = 600;

/// The phases of a selection, in order. Each has a fixed length and a
/// deadline on the schedule set at open; a phase may start early once the
/// previous one has nothing left to wait for, but no deadline moves. The
/// last phase ends in the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SuccessorPhase {
    Statements,
    Verification,
}

impl SuccessorPhase {
    pub const ALL: [Self; 2] = [Self::Statements, Self::Verification];

    #[must_use]
    pub const fn duration_ms(self) -> u64 {
        match self {
            Self::Statements | Self::Verification => PHASE_MS,
        }
    }

    /// The deadline of this phase for a selection opened at `opened_at_ms`.
    ///
    /// # Errors
    /// Overflow of the schedule.
    pub fn deadline_ms(self, opened_at_ms: u64) -> Result<u64, OrganizationGovernanceError> {
        Self::ALL
            .iter()
            .take_while(|phase| **phase <= self)
            .try_fold(opened_at_ms, |deadline, phase| {
                deadline.checked_add(phase.duration_ms())
            })
            .ok_or(OrganizationGovernanceError::ArithmeticOverflow)
    }
}

/// One member's work in the counting DECIDED plans of a Team.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuccessorWork {
    accepted_count: u64,
    high_difficulty_accepted_count: u64,
    accepted_weight: u64,
    assigned_weight: u64,
}

impl SuccessorWork {
    /// Sum `(stars, accepted)` per assigned obligation.
    ///
    /// # Errors
    /// Rejects a difficulty outside 1..=5 stars and an overflowing sum.
    pub fn accumulate(
        obligations: impl IntoIterator<Item = (u64, bool)>,
    ) -> Result<Self, OrganizationGovernanceError> {
        let overflow = OrganizationGovernanceError::ArithmeticOverflow;
        let mut work = Self {
            accepted_count: 0,
            high_difficulty_accepted_count: 0,
            accepted_weight: 0,
            assigned_weight: 0,
        };
        for (stars, accepted) in obligations {
            if !(1..=MAX_OBLIGATION_STARS).contains(&stars) {
                return Err(OrganizationGovernanceError::InvalidDifficulty);
            }
            work.assigned_weight = work.assigned_weight.checked_add(stars).ok_or(overflow)?;
            if accepted {
                work.accepted_count = work.accepted_count.checked_add(1).ok_or(overflow)?;
                work.accepted_weight = work.accepted_weight.checked_add(stars).ok_or(overflow)?;
                if stars >= HIGH_DIFFICULTY_STARS {
                    work.high_difficulty_accepted_count = work
                        .high_difficulty_accepted_count
                        .checked_add(1)
                        .ok_or(overflow)?;
                }
            }
        }
        Ok(work)
    }

    /// Rebuild stored sums.
    ///
    /// # Errors
    /// Rejects sums no obligation set can produce.
    pub const fn from_sums(
        accepted_count: u64,
        high_difficulty_accepted_count: u64,
        accepted_weight: u64,
        assigned_weight: u64,
    ) -> Result<Self, OrganizationGovernanceError> {
        if high_difficulty_accepted_count > accepted_count
            || accepted_weight > assigned_weight
            || accepted_count > accepted_weight
        {
            return Err(OrganizationGovernanceError::InvalidFinalPerformance);
        }
        Ok(Self {
            accepted_count,
            high_difficulty_accepted_count,
            accepted_weight,
            assigned_weight,
        })
    }

    #[must_use]
    pub const fn accepted_count(self) -> u64 {
        self.accepted_count
    }

    #[must_use]
    pub const fn high_difficulty_accepted_count(self) -> u64 {
        self.high_difficulty_accepted_count
    }

    #[must_use]
    pub const fn accepted_weight(self) -> u64 {
        self.accepted_weight
    }

    #[must_use]
    pub const fn assigned_weight(self) -> u64 {
        self.assigned_weight
    }

    /// `Σ assigned weight > 0`.
    #[must_use]
    pub const fn evaluable(self) -> bool {
        self.assigned_weight > 0
    }

    const fn rate(self) -> (u64, u64) {
        (self.accepted_weight, self.assigned_weight)
    }
}

/// Why a JOINED member cannot stand, in check order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuccessorDisqualification {
    ExcludedIncumbent,
    NotEvaluable,
    BelowMinimumWork,
    NoHighDifficultyWork,
    BelowMinimumRate,
}

/// A member qualifies with enough accepted work, enough of it difficult,
/// and a difficulty-weighted rate of at least `MIN_RATE_PERCENT`; the
/// recalled incumbent never qualifies.
///
/// # Errors
/// The first unmet requirement.
pub fn qualify_successor(
    work: SuccessorWork,
    excluded_incumbent: bool,
) -> Result<(), SuccessorDisqualification> {
    if excluded_incumbent {
        return Err(SuccessorDisqualification::ExcludedIncumbent);
    }
    if !work.evaluable() {
        return Err(SuccessorDisqualification::NotEvaluable);
    }
    if work.accepted_count < MIN_ACCEPTED_OBLIGATIONS {
        return Err(SuccessorDisqualification::BelowMinimumWork);
    }
    if work.high_difficulty_accepted_count < MIN_HIGH_DIFFICULTY_ACCEPTED {
        return Err(SuccessorDisqualification::NoHighDifficultyWork);
    }
    if compare_rates(work.rate(), (MIN_RATE_PERCENT, 100)).is_lt() {
        return Err(SuccessorDisqualification::BelowMinimumRate);
    }
    Ok(())
}

/// One accepted candidate with its frozen work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuccessorCandidate {
    candidate_id: u128,
    work: SuccessorWork,
}

impl SuccessorCandidate {
    /// # Errors
    /// Rejects a nil identity and work without an accepted obligation.
    pub const fn new(
        candidate_id: u128,
        work: SuccessorWork,
    ) -> Result<Self, OrganizationGovernanceError> {
        if candidate_id == 0 {
            return Err(OrganizationGovernanceError::NilIdentity);
        }
        if work.accepted_count == 0 {
            return Err(OrganizationGovernanceError::InvalidFinalPerformance);
        }
        Ok(Self { candidate_id, work })
    }

    /// Rate first, then density (average stars of the accepted work), each
    /// compared exactly.
    fn merit_cmp(&self, other: &Self) -> Ordering {
        compare_rates(self.work.rate(), other.work.rate()).then_with(|| {
            compare_rates(
                (self.work.accepted_weight, self.work.accepted_count),
                (other.work.accepted_weight, other.work.accepted_count),
            )
        })
    }
}

/// Result of ranking the accepted candidates; it does not seat anyone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuccessorRanking {
    Selected { candidate_id: u128 },
    Leaderless(MeritLeaderlessReason),
}

/// The highest difficulty-weighted rate wins; an exactly equal rate is
/// decided by the higher density (Σ accepted weight / accepted count).
/// Candidates equal on both are tied and leave the Team leaderless, and so
/// does an empty set. No vote or fallback score. This is the first tier of
/// `successor_rank_tiers`.
///
/// # Errors
/// Rejects an oversized or duplicate candidate set.
pub fn rank_successor_candidates(
    candidates: &[SuccessorCandidate],
) -> Result<SuccessorRanking, OrganizationGovernanceError> {
    let Some(first) = successor_rank_tiers(candidates)?.into_iter().next() else {
        return Ok(SuccessorRanking::Leaderless(
            MeritLeaderlessReason::NoEligibleCandidate,
        ));
    };
    Ok(match first.as_slice() {
        [candidate_id] => SuccessorRanking::Selected {
            candidate_id: *candidate_id,
        },
        _ => SuccessorRanking::Leaderless(MeritLeaderlessReason::ExactTie {
            candidate_ids: first,
        }),
    })
}

/// The full merit order of a candidate set, best first: each tier holds
/// the candidates equal on rate and density, by identity. The first tier
/// is what `rank_successor_candidates` decides on; the later ones order
/// the rest for an owner appointment or a seating that drops a candidate.
///
/// # Errors
/// Rejects an oversized or duplicate candidate set.
pub fn successor_rank_tiers(
    candidates: &[SuccessorCandidate],
) -> Result<Vec<Vec<u128>>, OrganizationGovernanceError> {
    if candidates.len() > MAX_GOVERNANCE_COHORT_ITEMS {
        return Err(OrganizationGovernanceError::TooManyCandidates);
    }
    let unique: BTreeSet<u128> = candidates.iter().map(|one| one.candidate_id).collect();
    if unique.len() != candidates.len() {
        return Err(OrganizationGovernanceError::DuplicateCandidate);
    }
    let mut ordered: Vec<&SuccessorCandidate> = candidates.iter().collect();
    ordered.sort_by(|left, right| {
        right
            .merit_cmp(left)
            .then_with(|| left.candidate_id.cmp(&right.candidate_id))
    });
    let mut tiers: Vec<Vec<u128>> = Vec::new();
    let mut head: Option<&SuccessorCandidate> = None;
    for candidate in ordered {
        match (head, tiers.last_mut()) {
            (Some(first), Some(tier)) if candidate.merit_cmp(first).is_eq() => {
                tier.push(candidate.candidate_id);
            }
            _ => {
                tiers.push(vec![candidate.candidate_id]);
                head = Some(candidate);
            }
        }
    }
    Ok(tiers)
}

/// The four fixed sections of a standing candidate's statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuccessorStatementSections {
    pub goal: String,
    pub plan: String,
    pub risks: String,
    pub handover: String,
}

/// Why a parsed reply fails the mechanical check: the statement is
/// INVALID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementDefect {
    MissingSection,
    SectionOutOfBounds,
    BadCitation,
    DeclineReasonMissing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementCheck {
    Valid,
    Declined,
    Invalid(StatementDefect),
}

/// The Team's own missions and obligations a statement may cite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CitableRecords<'a> {
    pub missions: &'a [u128],
    pub obligations: &'a [u128],
}

/// Mission text rule: no control characters other than tab and newline.
fn text_characters_allowed(text: &str) -> bool {
    !text
        .chars()
        .any(|character| character.is_control() && !matches!(character, '\t' | '\n'))
}

/// Trimmed text of 1..=`max` characters under the mission text rule.
#[must_use]
pub fn bounded_text(text: &str, max: usize) -> bool {
    let trimmed = text.trim();
    (1..=max).contains(&trimmed.chars().count()) && text_characters_allowed(trimmed)
}

/// The mechanical check of a statement reply that carried its token: a
/// decline with a bounded reason; or four bounded sections and 1..=16
/// unique citations of this Team's records naming at least one mission and
/// one obligation.
#[must_use]
pub fn check_statement(reply: &StatementReply, citable: CitableRecords<'_>) -> StatementCheck {
    if !reply.stand {
        return match reply.decline_reason.as_deref() {
            Some(reason) if bounded_text(reason, MAX_DECLINE_REASON_CHARS) => {
                StatementCheck::Declined
            }
            _ => StatementCheck::Invalid(StatementDefect::DeclineReasonMissing),
        };
    }
    let Some(sections) = &reply.sections else {
        return StatementCheck::Invalid(StatementDefect::MissingSection);
    };
    let texts = [
        &sections.goal,
        &sections.plan,
        &sections.risks,
        &sections.handover,
    ];
    if texts.iter().any(|section| section.trim().is_empty()) {
        return StatementCheck::Invalid(StatementDefect::MissingSection);
    }
    if !texts
        .iter()
        .all(|section| bounded_text(section, MAX_STATEMENT_SECTION_CHARS))
    {
        return StatementCheck::Invalid(StatementDefect::SectionOutOfBounds);
    }
    let unique: BTreeSet<u128> = reply.citations.iter().copied().collect();
    let missions = unique
        .iter()
        .filter(|id| citable.missions.contains(id))
        .count();
    let obligations = unique
        .iter()
        .filter(|id| citable.obligations.contains(id))
        .count();
    if reply.citations.is_empty()
        || reply.citations.len() > MAX_STATEMENT_CITATIONS
        || unique.len() != reply.citations.len()
        || missions + obligations != unique.len()
        || missions == 0
        || obligations == 0
    {
        return StatementCheck::Invalid(StatementDefect::BadCitation);
    }
    StatementCheck::Valid
}

/// The fixed verification criteria, in reply order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SuccessorCriterion {
    Goal,
    Plan,
    Risks,
    Handover,
}

impl SuccessorCriterion {
    pub const ALL: [Self; 4] = [Self::Goal, Self::Plan, Self::Risks, Self::Handover];

    /// The reply keyword of the criterion.
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Goal => "goal",
            Self::Plan => "plan",
            Self::Risks => "risks",
            Self::Handover => "handover",
        }
    }

    /// The fixed text the verifier judges against.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Goal => "The goal section is consistent with the Team's missions on record.",
            Self::Plan => {
                "The plan section gives concrete next steps tied to the cited missions or obligations."
            }
            Self::Risks => "The risks section names at least one specific risk with a mitigation.",
            Self::Handover => {
                "The handover section states what the candidate needs from the previous leader or the records."
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriterionJudgment {
    Met,
    Unmet,
    Unobserved,
}

/// The judgment recorded for one criterion, with its trimmed evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CriterionObservation<'a> {
    pub criterion: SuccessorCriterion,
    pub judgment: CriterionJudgment,
    pub evidence: Option<&'a str>,
}

/// Normalize a verifier reply to exactly one judgment per criterion: a
/// missing, repeated or unreadable line, and `met` without evidence, are
/// UNOBSERVED.
#[must_use]
pub fn judge_criteria(reports: &[CriterionReport]) -> [CriterionObservation<'_>; 4] {
    SuccessorCriterion::ALL.map(|criterion| {
        let unobserved = CriterionObservation {
            criterion,
            judgment: CriterionJudgment::Unobserved,
            evidence: None,
        };
        let mut matching = reports
            .iter()
            .filter(|report| report.criterion == criterion);
        let (Some(report), None) = (matching.next(), matching.next()) else {
            return unobserved;
        };
        let evidence = report.evidence.trim();
        if evidence.chars().count() > MAX_CRITERION_EVIDENCE_CHARS
            || !text_characters_allowed(evidence)
        {
            return unobserved;
        }
        let evidence = (!evidence.is_empty()).then_some(evidence);
        match (report.judgment, evidence) {
            (CriterionJudgment::Met, Some(_)) | (CriterionJudgment::Unmet, _) => {
                CriterionObservation {
                    criterion,
                    judgment: report.judgment,
                    evidence,
                }
            }
            (CriterionJudgment::Met, None) | (CriterionJudgment::Unobserved, _) => unobserved,
        }
    })
}

/// ACCEPTED is derived: every criterion judged and MET.
#[must_use]
pub fn statement_accepted(
    judgments: impl IntoIterator<Item = (SuccessorCriterion, CriterionJudgment)>,
) -> bool {
    let met: BTreeSet<SuccessorCriterion> = judgments
        .into_iter()
        .filter(|(_, judgment)| *judgment == CriterionJudgment::Met)
        .map(|(criterion, _)| criterion)
        .collect();
    met.len() == SuccessorCriterion::ALL.len()
}

/// A possible verifier as the store knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifierStanding {
    pub participation_id: u128,
    /// Mistakes counted in the Organization.
    pub mistakes: u64,
    /// The verifier's profile is retired.
    pub retired: bool,
}

impl VerifierStanding {
    /// Not retired and fewer than `VERIFIER_MISTAKES_BEFORE_REPLACEMENT`
    /// mistakes.
    #[must_use]
    pub const fn may_verify(self) -> bool {
        !self.retired && self.mistakes < VERIFIER_MISTAKES_BEFORE_REPLACEMENT
    }
}

/// One possible replacement verifier: the ACTIVE leader of another Team.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifierCandidate {
    pub standing: VerifierStanding,
    /// The leader's cumulative work in the Team it leads.
    pub work: SuccessorWork,
}

impl VerifierCandidate {
    /// Whether the verifier ordering may choose it: standing and evaluable
    /// work.
    #[must_use]
    pub const fn may_verify(self) -> bool {
        self.standing.may_verify() && self.work.evaluable()
    }
}

/// The verifier of a selection: the Orchestrator unless its profile is
/// retired or it made `VERIFIER_MISTAKES_BEFORE_REPLACEMENT` mistakes in
/// the Organization; then the replacement leader, skipped on the same
/// terms, with the highest difficulty-weighted rate (evaluable work only;
/// an equal rate falls to the lowest participation id). `None`: no
/// verifier is available.
#[must_use]
pub fn choose_verifier(
    orchestrator: VerifierStanding,
    replacements: &[VerifierCandidate],
) -> Option<u128> {
    if orchestrator.may_verify() {
        return Some(orchestrator.participation_id);
    }
    choose_pool_verifier(replacements)
}

/// The leader of `pool` the verifier ordering chooses: among those that
/// may verify, the highest difficulty-weighted rate, an equal rate to the
/// lowest participation id.
#[must_use]
pub fn choose_pool_verifier(pool: &[VerifierCandidate]) -> Option<u128> {
    pool.iter()
        .filter(|candidate| candidate.may_verify())
        .min_by(|left, right| {
            compare_rates(right.work.rate(), left.work.rate()).then(
                left.standing
                    .participation_id
                    .cmp(&right.standing.participation_id),
            )
        })
        .map(|candidate| candidate.standing.participation_id)
}

#[cfg(test)]
mod tests;
