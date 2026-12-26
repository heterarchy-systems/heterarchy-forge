use std::path::Path;

use forge_domain::{
    ActivityId, AgentInstanceId, LocationId, LocationRevision, TimestampMillis, WorkspaceId,
    WorkspaceRevision,
};

use forge_workspace::WorkspaceLocator;
use uuid::Uuid;

use super::*;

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
fn a_poisoned_queue_rejects_queued_requests_when_the_worker_stops()
-> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!("forge-poisoned-queue-{}", Uuid::now_v7()));
    std::fs::create_dir(&root)?;
    let registry = forge_persistence::GlobalRegistry::open(root.join("registry.sqlite3"))?;
    let mut control = ForgeControl::for_test(registry);
    let queue = QueueMailbox::new();
    let accepting = Arc::new(AtomicBool::new(true));
    let client = ForgeControlClient::new(
        ControlSender::General(queue.clone()),
        Arc::clone(&accepting),
    );
    let queued =
        client.submit_pending(|response| ForgeControlRequest::LocationList { response })?;
    queue.poison();

    let (_shutdown_sender, shutdown_receiver) = mpsc::sync_channel(1);
    run_general_worker(&mut control, &queue, &shutdown_receiver, &accepting);

    let Some(Err(error)) = queued.try_recv()? else {
        return Err("queued request was left without an answer".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn a_panicking_general_worker_rejects_queued_and_later_requests()
-> Result<(), Box<dyn std::error::Error>> {
    let queue = QueueMailbox::new();
    let accepting = Arc::new(AtomicBool::new(true));
    let client = ForgeControlClient::new(
        ControlSender::General(queue.clone()),
        Arc::clone(&accepting),
    );
    let queued =
        client.submit_pending(|response| ForgeControlRequest::LocationList { response })?;

    let worker = thread::spawn(move || {
        let _exit = GeneralWorkerExit {
            queue: &queue,
            accepting: &accepting,
        };
        std::panic::resume_unwind(Box::new("worker panic"));
    });
    assert!(worker.join().is_err());

    let Some(Err(error)) = queued.try_recv()? else {
        return Err("queued request was left without an answer".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    assert!(matches!(
        client.location_list(),
        Err(ControlClientError::WorkerShuttingDown)
    ));
    Ok(())
}
