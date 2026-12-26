use std::fs;
use std::path::Path;

use forge_domain::{
    ActivityId, AgentInstanceId, AgentInstanceRevision, AgentSessionId, AuthenticatedPrincipal,
    DagNodeId, DagNodeRevision, DagRevisionNumber, ExecutionCommandId, ExecutionId,
    GoalNodeAttribution, GoalRevision, LocationId, LocationRevision, RecoveryLeaseDurationMillis,
    RecoveryLeaseEpoch, RecoveryLeaseRevision, TimestampMillis, WorkspaceId, WorkspaceRevision,
};
use forge_persistence::ApprovalCleanupAttemptId;
use forge_workspace::WorkspaceLocator;
use uuid::Uuid;

use super::dispatch::{
    rebase_release_recovery_lease, rebase_renew_recovery_lease, recovery_lease_duration,
};
use super::*;

#[test]
fn queued_expiry_apply_reply_loss_observes_same_plan_after_sqlite_release()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, control, scope) = crate::approval_expiry::tests::worker_fixture()?;
    let (client, mut worker) = ForgeControlWorker::start(control)?;
    let plan = client.prepare_approval_expiry_plan(
        scope,
        TimestampMillis::new(50)?,
        ExecutionListLimit::DEFAULT,
    )?;
    let database = root.join("location/workspace/.heterarchy-forge/state.sqlite3");
    let lock = rusqlite::Connection::open(database)?;
    lock.execute_batch("BEGIN IMMEDIATE")?;

    let attempt = ApprovalCleanupAttemptId::from_uuid(Uuid::now_v7());
    let pending = client.submit_pending(|response| ForgeControlRequest::ApprovalExpiryApply {
        plan: plan.clone(),
        attempt,
        response,
    })?;
    drop(pending);
    drop(lock);

    let mut settled = false;
    for _ in 0..8 {
        match client.observe_approval_expiry_plan(plan.clone())? {
            ApprovalCleanupReadback::SettledTargetState => {
                settled = true;
                break;
            }
            ApprovalCleanupReadback::Absent => {}
            ApprovalCleanupReadback::Mismatch => {
                return Err("expiry readback mismatched the original plan".into());
            }
        }
    }
    assert!(
        settled,
        "dropped Apply reply never reached settled readback"
    );
    worker.shutdown()?;
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn recovery_lease_worker_preserves_requested_windows_and_cas_fences()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(0x7101));
    let owner_id = RuntimeInstanceId::from_uuid(Uuid::from_u128(0x7102));
    let duration = RecoveryLeaseDurationMillis::new(1_000)?;
    let past = ClaimRecoveryLease::new(workspace_id, owner_id, duration, TimestampMillis::new(1)?)?;
    assert_eq!(
        recovery_lease_duration(past.observed_at(), past.lease_until())?,
        duration
    );

    let future_observed_at = TimestampMillis::new(4_000_000_000_000)?;

    let expected_epoch = RecoveryLeaseEpoch::new(7)?;
    let expected_revision = RecoveryLeaseRevision::new(19)?;
    let renewal = RenewRecoveryLease::new(
        workspace_id,
        owner_id,
        expected_epoch,
        expected_revision,
        duration,
        future_observed_at,
    )?;
    let rebased_renewal = rebase_renew_recovery_lease(renewal)?;
    assert_eq!(rebased_renewal.workspace_id(), workspace_id);
    assert_eq!(rebased_renewal.owner_id(), owner_id);
    assert_eq!(rebased_renewal.expected_epoch(), expected_epoch);
    assert_eq!(rebased_renewal.expected_revision(), expected_revision);
    assert_eq!(
        rebased_renewal.lease_until().get() - rebased_renewal.observed_at().get(),
        duration.get()
    );

    let release = ReleaseRecoveryLease::new(
        workspace_id,
        owner_id,
        expected_epoch,
        expected_revision,
        TimestampMillis::new(1)?,
    );
    let rebased_release = rebase_release_recovery_lease(release)?;
    assert_eq!(rebased_release.workspace_id(), workspace_id);
    assert_eq!(rebased_release.owner_id(), owner_id);
    assert_eq!(rebased_release.expected_epoch(), expected_epoch);
    assert_eq!(rebased_release.expected_revision(), expected_revision);
    assert_ne!(rebased_release.observed_at().get(), 1);
    Ok(())
}

#[test]
fn queued_goal_requests_are_rejected_during_shutdown_drain()
-> Result<(), Box<dyn std::error::Error>> {
    let scope = ResolvedWorkspaceScope::from_observation(
        WorkspaceId::from_uuid(Uuid::from_u128(0x1001)),
        WorkspaceRevision::INITIAL,
        WorkspaceLocator::new(
            LocationId::from_uuid(Uuid::from_u128(0x1002)),
            LocationRevision::INITIAL,
            Path::new("."),
        )?,
    );
    let (request_sender, request_receiver) = mpsc::sync_channel(1);
    let (response_sender, response_receiver) = mpsc::sync_channel(1);
    request_sender.send(ForgeControlRequest::GoalList {
        scope,
        activity_id: ActivityId::from_uuid(Uuid::from_u128(0x1003)),
        limit: GoalListLimit::DEFAULT,
        response: response_sender,
    })?;

    drain_queued_requests(&request_receiver);

    let result = response_receiver.recv()?;
    let Err(error) = result else {
        return Err("shutdown unexpectedly accepted queued Goal".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    Ok(())
}

#[test]
fn queued_dag_requests_are_rejected_during_shutdown_drain() -> Result<(), Box<dyn std::error::Error>>
{
    let scope = ResolvedWorkspaceScope::from_observation(
        WorkspaceId::from_uuid(Uuid::from_u128(0x2001)),
        WorkspaceRevision::INITIAL,
        WorkspaceLocator::new(
            LocationId::from_uuid(Uuid::from_u128(0x2002)),
            LocationRevision::INITIAL,
            Path::new("."),
        )?,
    );
    let (request_sender, request_receiver) = mpsc::sync_channel(1);
    let (response_sender, response_receiver) = mpsc::sync_channel(1);
    request_sender.send(ForgeControlRequest::DagGetCurrent {
        scope,
        goal_id: GoalId::from_uuid(Uuid::from_u128(0x2003)),
        response: response_sender,
    })?;
    drain_queued_requests(&request_receiver);
    let Err(error) = response_receiver.recv()? else {
        return Err("shutdown unexpectedly accepted queued DAG read".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    Ok(())
}

#[test]
fn queued_workspace_identity_doctor_is_rejected_during_shutdown_drain()
-> Result<(), Box<dyn std::error::Error>> {
    let (request_sender, request_receiver) = mpsc::sync_channel(1);
    let (response_sender, response_receiver) = mpsc::sync_channel(1);
    request_sender.send(ForgeControlRequest::WorkspaceIdentityDoctor {
        response: response_sender,
    })?;
    drain_queued_requests(&request_receiver);
    let Err(error) = response_receiver.recv()? else {
        return Err("queued Workspace identity Doctor was unexpectedly accepted".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    Ok(())
}

#[test]
fn queued_workspace_doctor_is_rejected_during_shutdown_drain()
-> Result<(), Box<dyn std::error::Error>> {
    let scope = ResolvedWorkspaceScope::from_observation(
        WorkspaceId::from_uuid(Uuid::from_u128(0x3001)),
        WorkspaceRevision::INITIAL,
        WorkspaceLocator::new(
            LocationId::from_uuid(Uuid::from_u128(0x3002)),
            LocationRevision::INITIAL,
            Path::new("."),
        )?,
    );
    let (request_sender, request_receiver) = mpsc::sync_channel(1);
    let (response_sender, response_receiver) = mpsc::sync_channel(1);
    request_sender.send(ForgeControlRequest::WorkspaceDoctor {
        request: WorkspaceDoctorRequest { scope },
        response: response_sender,
    })?;
    drain_queued_requests(&request_receiver);
    let Err(error) = response_receiver.recv()? else {
        return Err("shutdown unexpectedly accepted queued Workspace Doctor".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    Ok(())
}

#[test]
fn queued_agent_requests_are_rejected_during_shutdown_drain()
-> Result<(), Box<dyn std::error::Error>> {
    let scope = ResolvedWorkspaceScope::from_observation(
        WorkspaceId::from_uuid(Uuid::from_u128(0x4001)),
        WorkspaceRevision::INITIAL,
        WorkspaceLocator::new(
            LocationId::from_uuid(Uuid::from_u128(0x4002)),
            LocationRevision::INITIAL,
            Path::new("."),
        )?,
    );
    let (request_sender, request_receiver) = mpsc::sync_channel(1);
    let (response_sender, response_receiver) = mpsc::sync_channel(1);
    request_sender.send(ForgeControlRequest::AgentGetContext {
        request: AgentContextRequest {
            scope,
            activity_id: ActivityId::from_uuid(Uuid::from_u128(0x4004)),
            agent_id: AgentInstanceId::from_uuid(Uuid::from_u128(0x4003)),
            now: TimestampMillis::new(1)?,
            focus_event_limit: forge_domain::AgentListLimit::new(1)?,
            work_update_limit: forge_domain::AgentListLimit::new(1)?,
        },
        response: response_sender,
    })?;
    drain_queued_requests(&request_receiver);
    let Err(error) = response_receiver.recv()? else {
        return Err("queued Agent context read was unexpectedly accepted".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    Ok(())
}

#[test]
fn queued_authorized_execution_reads_are_rejected_during_shutdown_drain()
-> Result<(), Box<dyn std::error::Error>> {
    let scope = ResolvedWorkspaceScope::from_observation(
        WorkspaceId::from_uuid(Uuid::from_u128(0x5001)),
        WorkspaceRevision::INITIAL,
        WorkspaceLocator::new(
            LocationId::from_uuid(Uuid::from_u128(0x5002)),
            LocationRevision::INITIAL,
            Path::new("."),
        )?,
    );
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(0x5003));
    let request = AgentExecutionAuthorityRequest {
        session_id: AgentSessionId::from_uuid(Uuid::from_u128(0x5008)),
        scope,
        activity_id: ActivityId::from_uuid(Uuid::from_u128(0x5004)),
        agent_id: AgentInstanceId::from_uuid(Uuid::from_u128(0x5005)),
        expected_revision: AgentInstanceRevision::INITIAL,
        principal: AuthenticatedPrincipal::TrustedStdio,
        attribution: GoalNodeAttribution::new(
            GoalId::from_uuid(Uuid::from_u128(0x5006)),
            GoalRevision::INITIAL,
            DagRevisionNumber::INITIAL,
            DagNodeId::from_uuid(Uuid::from_u128(0x5007)),
            DagNodeRevision::INITIAL,
        ),
        command_id: ExecutionCommandId::new("make:ci".to_owned())?,
    };
    let (request_sender, request_receiver) = mpsc::sync_channel(1);
    let (response_sender, response_receiver) = mpsc::sync_channel(1);
    request_sender.send(ForgeControlRequest::ExecutionReadAuthorized {
        request,
        id: execution_id,
        cursor: ExecutionOutputCursor::initial(execution_id),
        max_bytes: forge_domain::MIN_EXECUTION_OUTPUT_READ_BYTES,
        max_events: 1,
        response: response_sender,
    })?;
    drain_queued_requests(&request_receiver);
    let Err(error) = response_receiver.recv()? else {
        return Err("queued authorized execution read was unexpectedly accepted".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    Ok(())
}

#[test]
fn queued_verification_projection_is_rejected_during_shutdown_drain()
-> Result<(), Box<dyn std::error::Error>> {
    let scope = ResolvedWorkspaceScope::from_observation(
        WorkspaceId::from_uuid(Uuid::from_u128(0x6001)),
        WorkspaceRevision::INITIAL,
        WorkspaceLocator::new(
            LocationId::from_uuid(Uuid::from_u128(0x6002)),
            LocationRevision::INITIAL,
            Path::new("."),
        )?,
    );
    let (request_sender, request_receiver) = mpsc::sync_channel(1);
    let (response_sender, response_receiver) = mpsc::sync_channel(1);
    request_sender.send(ForgeControlRequest::VerificationProjection {
        scope,
        response: response_sender,
    })?;

    drain_queued_requests(&request_receiver);

    let Err(error) = response_receiver.recv()? else {
        return Err("queued verification projection was unexpectedly accepted".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    Ok(())
}
