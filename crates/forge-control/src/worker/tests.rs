use std::sync::mpsc;

use super::*;

#[test]
fn a_panicking_worker_rejects_queued_and_later_requests() -> Result<(), Box<dyn std::error::Error>>
{
    let queue = Arc::new(QueueMailbox::new());
    let client = ForgeControlClient::new(Arc::clone(&queue));
    let (response, queued) = mpsc::sync_channel(1);

    let worker = thread::spawn(move || {
        let mut second = Some(ForgeControlRequest::LocationList { response });
        run_worker(&queue, |_running| {
            assert!(second.take().is_some_and(|request| queue.push(request)));
            std::panic::resume_unwind(Box::new("worker panic"));
        });
    });

    // The running command may have committed, so it is never "shutting down".
    assert!(matches!(
        client.location_list(),
        Err(ControlClientError::ResponseDropped)
    ));
    let Err(error) = queued.recv()? else {
        return Err("queued request was accepted".into());
    };
    assert_eq!(error.code(), ControlErrorCode::WorkerShuttingDown);
    assert!(matches!(
        client.location_list(),
        Err(ControlClientError::WorkerShuttingDown)
    ));
    assert!(worker.join().is_err());
    Ok(())
}
