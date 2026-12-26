use super::CommandOp;

#[test]
fn assignment_read_routes_advertise_current_session_authority() {
    assert!(CommandOp::AgentAssignmentGet.requires_session_authority());
    assert!(CommandOp::AgentAssignmentList.requires_session_authority());
    assert!(CommandOp::AgentAssignmentMutate.requires_session_authority());
    assert!(!CommandOp::ActivityGet.requires_session_authority());
    assert!(!CommandOp::QueueStatus.requires_session_authority());
}

#[test]
fn binding_lifecycle_receipts_require_current_session_authority() {
    for op in [
        CommandOp::AgentBindingReserve,
        CommandOp::AgentBindingReservationGet,
        CommandOp::AgentBindingActivate,
        CommandOp::AgentBindingActivationGet,
        CommandOp::AgentBindingReject,
        CommandOp::AgentBindingRejectionGet,
        CommandOp::AgentDepartureReconcile,
        CommandOp::AgentDepartureReconciliationGet,
    ] {
        assert!(op.requires_session_authority(), "{}", op.as_str());
    }
    assert!(!CommandOp::AgentOperationsDelegate.requires_session_authority());
    assert!(!CommandOp::AgentOperationsDelegationGet.requires_session_authority());
    for op in [
        CommandOp::AgentOperationsFreeze,
        CommandOp::AgentOperationsFreezeGet,
        CommandOp::AgentOperationsExport,
        CommandOp::AgentOperationsFreezeRelease,
    ] {
        assert!(!op.requires_session_authority(), "{}", op.as_str());
    }
}

#[test]
fn dag_settle_and_node_workspace_authority_and_parse_contract() -> Result<(), crate::ForgeError> {
    assert!(CommandOp::DagSettle.requires_session_authority());
    assert!(!CommandOp::NodeWorkspace.requires_session_authority());

    let request_id_1 = uuid::Uuid::from_u128(0x9001);
    let ws_payload = serde_json::json!({
        "scope": {
            "workspace_id": "00000000-0000-0000-0000-000000000020",
            "workspace_revision": 1,
            "locator": {
                "location_id": "00000000-0000-0000-0000-000000000010",
                "expected_revision": 1,
                "relative_root": "."
            }
        },
        "goal_id": "00000000-0000-0000-0000-000000000030",
        "dag_revision": 1,
        "node_id": "00000000-0000-0000-0000-000000000040"
    });
    let ws_cmd = super::parse_command(CommandOp::NodeWorkspace, request_id_1, &ws_payload)?;
    assert_eq!(ws_cmd.op(), CommandOp::NodeWorkspace);

    let request_id_2 = uuid::Uuid::from_u128(0x9002);
    let settle_payload = serde_json::json!({
        "scope": {
            "workspace_id": "00000000-0000-0000-0000-000000000020",
            "workspace_revision": 1,
            "locator": {
                "location_id": "00000000-0000-0000-0000-000000000010",
                "expected_revision": 1,
                "relative_root": "."
            }
        },
        "activity_id": "00000000-0000-0000-0000-000000000050",
        "actor": {
            "workspace_id": "00000000-0000-0000-0000-000000000020",
            "session_id": "00000000-0000-0000-0000-000000000060",
            "principal": { "kind": "trusted_stdio" }
        },
        "goal_id": "00000000-0000-0000-0000-000000000030",
        "expected_goal_revision": 1,
        "expected_dag_revision": 1,
        "settlement_id": "00000000-0000-0000-0000-000000000070",
        "observed_at_ms": 1234
    });
    let settle_cmd = super::parse_command(CommandOp::DagSettle, request_id_2, &settle_payload)?;
    assert_eq!(settle_cmd.op(), CommandOp::DagSettle);
    Ok(())
}

fn dag_run_test_payloads() -> Vec<(CommandOp, serde_json::Value)> {
    let scope = serde_json::json!({
        "workspace_id": "00000000-0000-0000-0000-000000000020",
        "workspace_revision": 1,
        "locator": {
            "location_id": "00000000-0000-0000-0000-000000000010",
            "expected_revision": 1,
            "relative_root": "."
        }
    });
    let actor = serde_json::json!({
        "workspace_id": "00000000-0000-0000-0000-000000000020",
        "session_id": "00000000-0000-0000-0000-000000000060",
        "principal": { "kind": "trusted_stdio" }
    });
    let run_id = "00000000-0000-0000-0000-000000000031";
    let member_id = "00000000-0000-0000-0000-000000000032";
    let settlement_id = "00000000-0000-0000-0000-000000000033";
    let admission_id = "00000000-0000-0000-0000-000000000034";
    let oid = "0123456789abcdef0123456789abcdef01234567";
    let digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut payloads = vec![
        (
            CommandOp::DagRunWorkspaceProvision,
            serde_json::json!({
                "scope": scope.clone(), "actor": actor.clone(), "dag_run_id": run_id,
                "member_id": member_id, "mode": "share",
                "candidate_commit_oid": oid, "observed_at_ms": 100
            }),
        ),
        (
            CommandOp::DagRunWorkspaceGet,
            serde_json::json!({ "scope": scope.clone(), "dag_run_id": run_id, "member_id": member_id }),
        ),
        (
            CommandOp::DagRunMemberCapture,
            serde_json::json!({
                "scope": scope.clone(), "actor": actor.clone(), "dag_run_id": run_id,
                "member_id": member_id, "captured_at_ms": 101
            }),
        ),
        (
            CommandOp::DagRunConverge,
            serde_json::json!({
                "scope": scope.clone(), "actor": actor.clone(), "dag_run_id": run_id,
                "candidates": [{
                    "member_id": member_id,
                    "expected_output_commit_oid": oid,
                    "expected_diff_digest": digest
                }],
                "observed_at_ms": 102
            }),
        ),
        (
            CommandOp::DagRunSettle,
            serde_json::json!({
                "scope": scope.clone(),
                "activity_id": "00000000-0000-0000-0000-000000000050",
                "actor": actor.clone(),
                "coordinator_agent_id": "00000000-0000-0000-0000-000000000051",
                "dag_run_id": run_id, "settlement_id": settlement_id,
                "converged_commit_oid": oid, "expected_diff_digest": digest,
                "settled_at_ms": 103
            }),
        ),
        (
            CommandOp::DagRunSettlementGet,
            serde_json::json!({ "scope": scope.clone(), "dag_run_id": run_id }),
        ),
        (
            CommandOp::DagRunPurge,
            serde_json::json!({ "scope": scope.clone(), "actor": actor.clone(), "dag_run_id": run_id }),
        ),
    ];
    payloads.extend(dag_run_candidate_test_payloads(
        &scope,
        &actor,
        DagRunTestIdentity {
            run: run_id,
            member: member_id,
            admission: admission_id,
            settlement: settlement_id,
        },
        oid,
        digest,
    ));
    payloads
}

#[derive(Clone, Copy)]
struct DagRunTestIdentity<'a> {
    run: &'a str,
    member: &'a str,
    admission: &'a str,
    settlement: &'a str,
}

fn dag_run_candidate_test_payloads(
    scope: &serde_json::Value,
    actor: &serde_json::Value,
    identity: DagRunTestIdentity<'_>,
    oid: &str,
    digest: &str,
) -> Vec<(CommandOp, serde_json::Value)> {
    let authority = serde_json::json!({
        "agent_id": "00000000-0000-0000-0000-000000000051",
        "expected_agent_revision": 1,
        "goal_id": "00000000-0000-0000-0000-000000000052",
        "expected_goal_revision": 1,
        "dag_revision": 1,
        "node_id": "00000000-0000-0000-0000-000000000053",
        "expected_node_revision": 1,
        "writer_lease_id": "00000000-0000-0000-0000-000000000054",
        "expected_writer_lease_revision": 1
    });
    let activity_id = "00000000-0000-0000-0000-000000000050";
    vec![
        (
            CommandOp::DagRunCandidateAdmit,
            serde_json::json!({
                "scope": scope.clone(),
                "actor": actor.clone(),
                "activity_id": activity_id,
                "authority": authority.clone(),
                "dag_run_id": identity.run,
                "member_id": identity.member,
                "admission_id": identity.admission,
                "expected_source_scope_digest": digest,
                "expected_baseline_tree_blake3": digest,
                "changes": [{
                    "kind": "write", "path": "repo/src/lib.rs", "bytes": [65], "executable": false
                }]
            }),
        ),
        (
            CommandOp::DagRunCandidateAdmissionGet,
            serde_json::json!({
                "scope": scope.clone(),
                "actor": actor.clone(),
                "activity_id": activity_id,
                "coordinator_agent_id": "00000000-0000-0000-0000-000000000051",
                "dag_run_id": identity.run,
                "member_id": identity.member,
                "admission_id": identity.admission
            }),
        ),
        (
            CommandOp::DagRunCandidateSettle,
            serde_json::json!({
                "scope": scope.clone(),
                "actor": actor.clone(),
                "activity_id": activity_id,
                "coordinator_agent_id": "00000000-0000-0000-0000-000000000051",
                "member_authority": { "actor": actor, "authority": authority },
                "dag_run_id": identity.run,
                "member_id": identity.member,
                "admission_id": identity.admission,
                "settlement_id": identity.settlement,
                "expected_admission_request_digest": digest,
                "expected_admission_agent_revision": 1,
                "expected_admission_writer_lease_revision": 1,
                "expected_source_scope_digest": digest,
                "expected_baseline_tree_blake3": digest,
                "expected_proposal_digest": digest,
                "expected_candidate_commit_oid": oid,
                "expected_candidate_tree_blake3": digest,
                "expected_candidate_diff_digest": digest,
                "approved_paths": ["repo/src/lib.rs"]
            }),
        ),
        (
            CommandOp::DagRunCandidateSettlementGet,
            serde_json::json!({
                "scope": scope,
                "dag_run_id": identity.run,
                "member_id": identity.member,
                "settlement_id": identity.settlement
            }),
        ),
    ]
}

fn assert_candidate_settle_revisions_required(
    op: CommandOp,
    payload: &serde_json::Value,
) -> Result<(), crate::ForgeError> {
    let super::dag_run::DagRunCommand::CandidateSettle(request) =
        super::dag_run::parse(op, payload)?
    else {
        return Err(crate::ForgeError::internal());
    };
    assert_eq!(request.expected_admission_agent_revision.get(), 1);
    assert_eq!(request.expected_admission_writer_lease_revision.get(), 1);
    for key in [
        "expected_admission_agent_revision",
        "expected_admission_writer_lease_revision",
    ] {
        let mut missing = payload.clone();
        if let Some(obj) = missing.as_object_mut() {
            obj.remove(key);
        }
        assert!(super::dag_run::parse(op, &missing).is_err());
    }
    Ok(())
}

#[test]
fn dag_run_routes_enforce_session_authority_and_strict_payloads() -> Result<(), crate::ForgeError> {
    for op in [
        CommandOp::DagRunWorkspaceProvision,
        CommandOp::DagRunCandidateAdmit,
        CommandOp::DagRunCandidateAdmissionGet,
        CommandOp::DagRunCandidateSettle,
        CommandOp::DagRunMemberCapture,
        CommandOp::DagRunConverge,
        CommandOp::DagRunSettle,
        CommandOp::DagRunPurge,
    ] {
        assert!(op.requires_session_authority(), "{}", op.as_str());
        assert!(CommandOp::ALL.contains(&op), "{}", op.as_str());
        assert_eq!(CommandOp::parse(op.as_str()), Some(op));
    }
    for op in [
        CommandOp::DagRunWorkspaceGet,
        CommandOp::DagRunCandidateSettlementGet,
        CommandOp::DagRunSettlementGet,
    ] {
        assert!(!op.requires_session_authority(), "{}", op.as_str());
        assert!(CommandOp::ALL.contains(&op), "{}", op.as_str());
        assert_eq!(CommandOp::parse(op.as_str()), Some(op));
    }
    for (idx, (op, payload)) in dag_run_test_payloads().into_iter().enumerate() {
        let req_id = uuid::Uuid::from_u128(0x9100 + idx as u128);
        if op == CommandOp::DagRunCandidateSettle {
            assert_candidate_settle_revisions_required(op, &payload)?;

            let mut renewed_payload = payload.clone();
            renewed_payload["member_authority"]["authority"]["expected_agent_revision"] =
                serde_json::json!(2);
            renewed_payload["member_authority"]["authority"]["expected_writer_lease_revision"] =
                serde_json::json!(2);
            renewed_payload["expected_admission_agent_revision"] = serde_json::json!(1);
            renewed_payload["expected_admission_writer_lease_revision"] = serde_json::json!(1);
            let super::dag_run::DagRunCommand::CandidateSettle(request) =
                super::dag_run::parse(op, &renewed_payload)?
            else {
                return Err(crate::ForgeError::internal());
            };
            assert_eq!(request.expected_admission_agent_revision.get(), 1);
            assert_eq!(request.expected_admission_writer_lease_revision.get(), 1);
            assert_eq!(request.member_authority.expected_agent_revision().get(), 2);
            assert_eq!(
                request
                    .member_authority
                    .expected_writer_lease_revision()
                    .get(),
                2
            );
        }
        let cmd = super::parse_command(op, req_id, &payload)?;
        assert_eq!(cmd.op(), op);
        assert_eq!(cmd.request_id(), req_id);
        let mut with_unknown = payload;
        if let Some(obj) = with_unknown.as_object_mut() {
            obj.insert("unexpected".to_owned(), serde_json::json!(true));
        }
        assert!(super::parse_command(op, req_id, &with_unknown).is_err());
    }
    let bad_settle = serde_json::json!({
        "scope": {
            "workspace_id": "00000000-0000-0000-0000-000000000020",
            "workspace_revision": 1,
            "locator": {
                "location_id": "00000000-0000-0000-0000-000000000010",
                "expected_revision": 1, "relative_root": "."
            }
        },
        "actor": {
            "workspace_id": "00000000-0000-0000-0000-000000000099",
            "session_id": "00000000-0000-0000-0000-000000000060",
            "principal": { "kind": "trusted_stdio" }
        },
        "coordinator_agent_id": "00000000-0000-0000-0000-000000000051",
        "dag_run_id": "00000000-0000-0000-0000-000000000031",
        "settlement_id": "00000000-0000-0000-0000-000000000033",
        "converged_commit_oid": "0123456789abcdef0123456789abcdef01234567",
        "settled_at_ms": 103
    });
    assert!(
        super::parse_command(
            CommandOp::DagRunSettle,
            uuid::Uuid::from_u128(0x9200),
            &bad_settle
        )
        .is_err()
    );
    Ok(())
}
