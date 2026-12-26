use std::collections::BTreeSet;

use super::*;
use crate::performance::{MilestoneEvidence, PerformanceMilestone, evaluate_performance};
use std::error::Error;

fn final_performance(
    accepted_weight: u64,
    obligation_weight: u64,
) -> Result<PerformanceEvaluation, Box<dyn Error>> {
    let mut milestones = Vec::new();
    if accepted_weight > 0 {
        milestones.push(PerformanceMilestone::new(
            1,
            accepted_weight,
            100,
            MilestoneEvidence::Accepted {
                submitted_at_ms: 50,
            },
        )?);
    }
    if obligation_weight > accepted_weight {
        milestones.push(PerformanceMilestone::new(
            2,
            obligation_weight - accepted_weight,
            100,
            MilestoneEvidence::ConfirmedUnfulfilled,
        )?);
    }
    Ok(evaluate_performance(100, &milestones)?)
}

fn context() -> Result<MeritComparisonContext, OrganizationGovernanceError> {
    MeritComparisonContext::new(1, 1, 2, 3, 4, 5, 6)
}

fn candidate(
    context: MeritComparisonContext,
    candidate_id: u128,
    response: MeritCandidateResponse,
    accepted_weight: u64,
    obligation_weight: u64,
) -> Result<MeritCandidate, Box<dyn Error>> {
    let work = MeritEvidenceReference::new(context, candidate_id, 100 + candidate_id)?;
    let qualification = MeritEvidenceReference::new(context, candidate_id, 200 + candidate_id)?;
    let evaluation = MeritPerformanceObservation::new(
        context,
        candidate_id,
        final_performance(accepted_weight, obligation_weight)?,
    )?;
    Ok(MeritCandidate::new(
        candidate_id,
        response,
        Some(work),
        Some(qualification),
        Some(evaluation),
    )?)
}

#[test]
fn team_voter_gate_observes_exact_tenure_and_performance_boundaries() -> Result<(), Box<dyn Error>>
{
    let no_score = PerformanceEvaluation::NotEvaluable;
    assert_eq!(
        team_voter_eligibility(0, TEAM_VOTER_TENURE_MS - 1, no_score)?,
        TeamVoterEligibility::Ineligible
    );
    assert_eq!(
        team_voter_eligibility(0, TEAM_VOTER_TENURE_MS, no_score)?,
        TeamVoterEligibility::Eligible(TeamVoterEligibilityBasis::Tenure)
    );

    let exactly_thirty = final_performance(30, 100)?;
    assert_eq!(
        team_voter_eligibility(1, 1, exactly_thirty)?,
        TeamVoterEligibility::Ineligible
    );
    let above_thirty = final_performance(31, 100)?;
    assert_eq!(
        team_voter_eligibility(1, 1, above_thirty)?,
        TeamVoterEligibility::Eligible(TeamVoterEligibilityBasis::FinalizedPerformance)
    );
    assert_eq!(
        team_voter_eligibility(1, 1, final_performance(u64::MAX, u64::MAX)?,)?,
        TeamVoterEligibility::Eligible(TeamVoterEligibilityBasis::FinalizedPerformance)
    );
    let pending = evaluate_performance(
        100,
        &[PerformanceMilestone::new(
            1,
            10,
            100,
            MilestoneEvidence::Pending,
        )?],
    )?;
    assert_eq!(
        team_voter_eligibility(1, 1, pending)?,
        TeamVoterEligibility::Ineligible
    );
    assert!(matches!(
        team_voter_eligibility(2, 1, no_score),
        Err(OrganizationGovernanceError::ElectionOpenedBeforeMembership)
    ));
    Ok(())
}

#[test]
fn quorum_arithmetic_handles_usize_max() -> Result<(), Box<dyn Error>> {
    let team_quorum = required_quorum(usize::MAX, ElectionScope::Team)?;
    let expected_team = (usize::MAX / 3) * 2 + ((usize::MAX % 3) * 2).div_ceil(3);
    assert_eq!(team_quorum, expected_team);
    let workspace_quorum = required_quorum(usize::MAX, ElectionScope::Workspace)?;
    let expected_workspace = (usize::MAX / 4) * 3 + ((usize::MAX % 4) * 3).div_ceil(4);
    assert_eq!(workspace_quorum, expected_workspace);
    Ok(())
}

#[test]
fn exact_merit_fractions_leave_a_tie_leaderless() -> Result<(), Box<dyn Error>> {
    let context = context()?;
    let input = MeritComparisonInput::new(
        context,
        vec![
            candidate(context, 1, MeritCandidateResponse::Accepted, 1, 2)?,
            candidate(context, 2, MeritCandidateResponse::Accepted, 2, 4)?,
        ],
        None,
    )?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Leaderless(MeritLeaderlessReason::ExactTie {
            candidate_ids: vec![1, 2],
        })
    );
    Ok(())
}

#[test]
fn pending_or_missing_merit_evidence_holds_before_ranking() -> Result<(), Box<dyn Error>> {
    let context = context()?;
    let pending = MeritPerformanceObservation::new(
        context,
        1,
        evaluate_performance(
            100,
            &[PerformanceMilestone::new(
                1,
                10,
                100,
                MilestoneEvidence::Pending,
            )?],
        )?,
    )?;
    let candidate = MeritCandidate::new(
        1,
        MeritCandidateResponse::Accepted,
        Some(MeritEvidenceReference::new(context, 1, 101)?),
        Some(MeritEvidenceReference::new(context, 1, 201)?),
        Some(pending),
    )?;
    let input = MeritComparisonInput::new(context, vec![candidate], None)?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Hold(MeritHoldReason::PerformanceNotFinal { candidate_id: 1 })
    );

    let missing = MeritCandidate::new(
        2,
        MeritCandidateResponse::Accepted,
        None,
        Some(MeritEvidenceReference::new(context, 2, 202)?),
        Some(MeritPerformanceObservation::new(
            context,
            2,
            final_performance(1, 1)?,
        )?),
    )?;
    let input = MeritComparisonInput::new(context, vec![missing], None)?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Hold(MeritHoldReason::MissingSubstantiveWorkEvidence {
            candidate_id: 2,
        })
    );

    let missing_qualification = MeritCandidate::new(
        3,
        MeritCandidateResponse::Accepted,
        Some(MeritEvidenceReference::new(context, 3, 103)?),
        None,
        Some(MeritPerformanceObservation::new(
            context,
            3,
            final_performance(1, 1)?,
        )?),
    )?;
    let input = MeritComparisonInput::new(context, vec![missing_qualification], None)?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Hold(MeritHoldReason::MissingQualificationEvidence {
            candidate_id: 3,
        })
    );

    let missing_performance = MeritCandidate::new(
        4,
        MeritCandidateResponse::Accepted,
        Some(MeritEvidenceReference::new(context, 4, 104)?),
        Some(MeritEvidenceReference::new(context, 4, 204)?),
        None,
    )?;
    let input = MeritComparisonInput::new(context, vec![missing_performance], None)?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Hold(MeritHoldReason::MissingPerformanceEvaluation {
            candidate_id: 4,
        })
    );
    Ok(())
}

#[test]
fn explicit_decline_requires_exact_revalidation_and_never_changes_its_score()
-> Result<(), Box<dyn Error>> {
    let context = context()?;
    let accepted = candidate(context, 1, MeritCandidateResponse::Accepted, 8, 10)?;
    let declined = MeritCandidate::new(2, MeritCandidateResponse::Declined, None, None, None)?;
    let without_revalidation =
        MeritComparisonInput::new(context, vec![accepted.clone(), declined.clone()], None)?;
    assert_eq!(
        evaluate_initial_merit(&without_revalidation).outcome(),
        &MeritComparisonOutcome::Hold(MeritHoldReason::RevalidationRequired)
    );

    assert!(matches!(
        MeritComparisonInput::new(
            context,
            vec![accepted.clone(), declined.clone()],
            Some(RevalidatedComparison::new(context, vec![2])?),
        ),
        Err(OrganizationGovernanceError::RevalidatedCandidateSetMismatch)
    ));

    let revalidated = RevalidatedComparison::new(context, vec![1])?;
    let input = MeritComparisonInput::new(context, vec![accepted, declined], Some(revalidated))?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Selected { candidate_id: 1 }
    );

    let all_declined = MeritComparisonInput::new(
        context,
        vec![MeritCandidate::new(
            3,
            MeritCandidateResponse::Declined,
            None,
            None,
            None,
        )?],
        Some(RevalidatedComparison::new(context, Vec::new())?),
    )?;
    assert_eq!(
        evaluate_initial_merit(&all_declined).outcome(),
        &MeritComparisonOutcome::Leaderless(MeritLeaderlessReason::NoEligibleCandidate)
    );
    Ok(())
}

#[test]
fn unavailable_or_unanswered_top_candidate_does_not_promote_lower_candidate()
-> Result<(), Box<dyn Error>> {
    let context = context()?;
    let unavailable = candidate(context, 1, MeritCandidateResponse::Unavailable, 9, 10)?;
    let lower = candidate(context, 2, MeritCandidateResponse::Accepted, 8, 10)?;
    let input = MeritComparisonInput::new(context, vec![unavailable, lower], None)?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Hold(MeritHoldReason::TopCandidateUnavailable { candidate_id: 1 })
    );

    let no_response = candidate(context, 3, MeritCandidateResponse::NoResponse, 9, 10)?;
    let lower = candidate(context, 4, MeritCandidateResponse::Accepted, 8, 10)?;
    let input = MeritComparisonInput::new(context, vec![no_response, lower], None)?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Hold(MeritHoldReason::TopCandidateNoResponse { candidate_id: 3 })
    );
    Ok(())
}

#[test]
fn tied_top_with_unresolved_response_holds_without_fallback() -> Result<(), Box<dyn Error>> {
    let context = context()?;
    let cases = [
        (
            MeritCandidateResponse::Unavailable,
            MeritHoldReason::TopCandidateUnavailable { candidate_id: 2 },
        ),
        (
            MeritCandidateResponse::NoResponse,
            MeritHoldReason::TopCandidateNoResponse { candidate_id: 2 },
        ),
    ];

    for (response, expected_reason) in cases {
        let input = MeritComparisonInput::new(
            context,
            vec![
                candidate(context, 1, MeritCandidateResponse::Accepted, 9, 10)?,
                candidate(context, 2, response, 9, 10)?,
                candidate(context, 3, MeritCandidateResponse::Accepted, 8, 10)?,
            ],
            None,
        )?;
        assert_eq!(
            evaluate_initial_merit(&input).outcome(),
            &MeritComparisonOutcome::Hold(expected_reason)
        );
    }
    Ok(())
}

#[test]
fn comparison_rejects_evidence_from_another_context() -> Result<(), Box<dyn Error>> {
    let context = context()?;
    let different_context = MeritComparisonContext::new(1, 1, 2, 3, 4, 5, 7)?;
    let candidate = MeritCandidate::new(
        1,
        MeritCandidateResponse::Accepted,
        Some(MeritEvidenceReference::new(different_context, 1, 101)?),
        None,
        None,
    )?;
    assert!(matches!(
        MeritComparisonInput::new(context, vec![candidate], None),
        Err(OrganizationGovernanceError::CandidateContextMismatch)
    ));
    Ok(())
}

#[test]
fn bounded_merit_comparison_does_not_apply_the_team_roster_cap() -> Result<(), Box<dyn Error>> {
    let context = context()?;
    let candidates: Result<Vec<_>, Box<dyn Error>> = (1_u128..=9)
        .map(|candidate_id| {
            candidate(
                context,
                candidate_id,
                MeritCandidateResponse::Accepted,
                u64::try_from(candidate_id)?,
                10,
            )
        })
        .collect();
    let input = MeritComparisonInput::new(context, candidates?, None)?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Selected { candidate_id: 9 }
    );
    Ok(())
}

#[test]
fn exact_merit_comparison_handles_maximum_u64_weights() -> Result<(), Box<dyn Error>> {
    let context = context()?;
    let input = MeritComparisonInput::new(
        context,
        vec![
            candidate(
                context,
                1,
                MeritCandidateResponse::Accepted,
                u64::MAX - 1,
                u64::MAX,
            )?,
            candidate(
                context,
                2,
                MeritCandidateResponse::Accepted,
                u64::MAX - 2,
                u64::MAX - 1,
            )?,
        ],
        None,
    )?;
    assert_eq!(
        evaluate_initial_merit(&input).outcome(),
        &MeritComparisonOutcome::Selected { candidate_id: 1 }
    );
    Ok(())
}

#[test]
fn hard_caps_enforce_four_teams_and_twenty_logical_agents() {
    assert_eq!(MAX_WORKSPACE_TEAMS, 4);
    assert_eq!(MAX_WORKSPACE_LOGICAL_AGENTS, 20);
    assert_eq!(MAX_TEAM_LOGICAL_AGENTS, 12);
    assert_eq!(MAX_DAG_RUN_MEMBERS, 20);

    assert_eq!(check_workspace_team_cap(3), CapacityCapDecision::Allowed);
    assert_eq!(
        check_workspace_team_cap(4),
        CapacityCapDecision::AtCapacity {
            current: 4,
            limit: 4
        }
    );

    assert_eq!(
        check_workspace_logical_agent_cap(14),
        CapacityCapDecision::Allowed
    );
    assert_eq!(
        check_workspace_logical_agent_cap(20),
        CapacityCapDecision::Allowed
    );
    assert_eq!(
        check_workspace_logical_agent_cap(21),
        CapacityCapDecision::AtCapacity {
            current: 21,
            limit: 20
        }
    );

    assert_eq!(check_team_member_cap(5, 5), CapacityCapDecision::Allowed);
    assert_eq!(
        check_team_member_cap(6, 5),
        CapacityCapDecision::AtCapacity {
            current: 6,
            limit: 5
        }
    );
    assert_eq!(check_team_member_cap(12, 12), CapacityCapDecision::Allowed);
    assert_eq!(
        check_team_member_cap(13, 16),
        CapacityCapDecision::AtCapacity {
            current: 13,
            limit: 12
        }
    );
}

#[test]
fn excluded_models_policy_blocks_exact_alias_and_family_prefix_variants() {
    let excluded = BTreeSet::from(["gemini-4-carbon".to_owned(), "claude-medium".to_owned()]);
    for (model, blocked) in [
        ("gemini-4-carbon", true),
        ("gemini-4-carbon-high", true),
        ("carbon", true),
        ("claude-medium", true),
        ("claude-sonnet-4-6", true),
        ("claude-sonnet-4-6-high", true),
        ("gemini-helium", false),
        ("gpt-6.1-sol", false),
        ("gpt-6-astra", false),
    ] {
        assert_eq!(
            is_model_excluded_in_set(model, &excluded),
            blocked,
            "{model}"
        );
    }
    let family = BTreeSet::from(["helium".to_owned()]);
    assert!(is_model_excluded_in_set("gemini-helium", &family));
    assert!(is_model_excluded_in_set("gemini-helium-xhigh", &family));
    assert_eq!(normalize_model_key("argon"), "gemini-4-argon");

    assert_eq!(required_dag_run_verifier_quorum(0), 1);
    assert_eq!(required_dag_run_verifier_quorum(1), 1);
    assert_eq!(required_dag_run_verifier_quorum(4), 1);
    assert_eq!(required_dag_run_verifier_quorum(5), 2);
    assert_eq!(required_dag_run_verifier_quorum(8), 2);
    assert_eq!(required_dag_run_verifier_quorum(9), 3);
    assert_eq!(required_dag_run_verifier_quorum(12), 3);
}

#[test]
fn quorum_and_minimum_yes_match_phase_one() -> Result<(), Box<dyn Error>> {
    let expected_team_quorums = [0, 1, 2, 2, 3, 4, 4, 5, 6];
    let expected_workspace_quorums = [0, 1, 2, 3, 3, 4, 5, 6, 6];
    let expected_min_yes = [2, 2, 2, 2, 3, 3, 4, 4, 5];
    for e in 0..=8 {
        assert_eq!(
            required_quorum(e, ElectionScope::Team)?,
            expected_team_quorums[e]
        );
        assert_eq!(
            required_quorum(e, ElectionScope::Workspace)?,
            expected_workspace_quorums[e]
        );
        assert_eq!(minimum_yes_votes(e), expected_min_yes[e]);
    }
    Ok(())
}
