use std::sync::mpsc;

use heterarchy_orchestration_policy::ServiceClass;
use uuid::Uuid;

use super::*;
use crate::queue::QueueAttribution;

type Queued = mpsc::Receiver<Result<Vec<forge_domain::RegisteredLocation>, ControlError>>;

fn queue_with_one_request()
-> Result<(QueueMailbox<ForgeControlRequest>, Queued), Box<dyn std::error::Error>> {
    let queue = QueueMailbox::new();
    let (response, receiver) = mpsc::sync_channel(1);
    queue
        .try_enqueue(
            QueueAttribution::Global,
            ServiceClass::Interactive,
            ForgeControlRequest::LocationList { response },
            queue_timestamp_micros(),
        )
        .map_err(|error| format!("enqueue: {error:?}"))?;
    Ok((queue, receiver))
}

fn assert_rejected(queued: &Queued) -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = queued.try_recv()? else {
        return Err("queued request was accepted".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    Ok(())
}

#[test]
fn a_poisoned_queue_rejects_queued_requests_when_the_worker_stops()
-> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!("forge-poisoned-queue-{}", Uuid::now_v7()));
    std::fs::create_dir(&root)?;
    let mut control = ForgeControl::new(forge_persistence::GlobalRegistry::open(
        root.join("registry.sqlite3"),
    )?);
    let (queue, queued) = queue_with_one_request()?;
    queue.poison();

    assert_eq!(
        run_worker(&mut control, &queue, &AtomicBool::new(true)),
        Err(QueueRuntimeError::Poisoned)
    );

    assert_rejected(&queued)?;
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn a_panicking_worker_rejects_queued_and_later_requests() -> Result<(), Box<dyn std::error::Error>>
{
    let (queue, queued) = queue_with_one_request()?;
    let accepting = Arc::new(AtomicBool::new(true));
    let client = ForgeControlClient::new(queue.clone(), Arc::clone(&accepting));

    let worker = thread::spawn(move || {
        let _exit = WorkerExit {
            queue: &queue,
            accepting: &accepting,
        };
        std::panic::resume_unwind(Box::new("worker panic"));
    });
    assert!(worker.join().is_err());

    assert_rejected(&queued)?;
    assert!(matches!(
        client.location_list(),
        Err(ControlClientError::WorkerShuttingDown)
    ));
    Ok(())
}
