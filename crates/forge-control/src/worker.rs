use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_domain::{
    ActivityCoordinatorActor, ActivityId, ActivityLeaseRevision, ActivityListLimit,
    ActivityProjection, ApprovalRequestId, AuthorizedExecutionRead, AutoApprovalScope,
    AutoApprovalScopeId, ClaimRecoveryLease, CloseActivity, CompleteExecution, DagNodeId,
    DagRevisionNumber, EvaluationClockReading, ExecutionGrant, ExecutionId, ExecutionListLimit,
    ExecutionOutputCursor, ExecutionOutputEvent, ExecutionOutputRead, FailExecution, GoalId,
    GoalListLimit, GoalReview, LocationId, LocationRevision, MarkExecutionRunning,
    RecoveryLeaseDurationMillis, RecoveryMaintenanceLease, RegisteredActivity,
    RegisteredApprovalRequest, RegisteredDagNode, RegisteredExecution, RegisteredGoal,
    RegisteredLocation, ReleaseActivityLease, ReleaseRecoveryLease, RenewActivityLease,
    RenewRecoveryLease, RuntimeInstanceId, SetLocationState, TimestampMillis,
    VerificationProjection, WorkspaceId, WorkspacePolicy,
};
use forge_persistence::{
    ApprovalCleanupApplyOutcome, ApprovalCleanupAttemptId, DagNodeAssignmentSnapshot,
    DagNodeEvidenceScope, StoredDagRevision, WorkspaceStoreError,
};
use forge_workspace::WorkspaceLocator;
use heterarchy_orchestration_policy::ServiceClass;

use crate::activity_observation::{ActivityReadRequest, ActivityReadSnapshot};
use crate::activity_successor::ActivitySuccessorCreateRequest;
use crate::agent::{
    AgentContextRequest, AgentExecutionAuthorityRequest, AgentFocusRequest, AgentListRequest,
    AgentWorkUpdateRequest,
};
use crate::agent_coordination::{
    AgentCoordinationQuery, AgentCoordinationView, AgentInboxListRequest,
};
use crate::agent_dag::AgentDagPlanCommitRequest;
use crate::agent_operations_migration::{
    AgentOperationsExportRequest, AgentOperationsFreezeReadRequest,
    AgentOperationsFreezeReleaseRequest, AgentOperationsFreezeRequest,
};
use crate::agent_session::{AgentSessionProofRequest, AgentSessionResolveRequest};
use crate::approval::{
    ApprovalCreateRequest, ApprovalDecisionRequest, ApprovalExecutionGrantReadback,
    ApprovalGrantConsumeRequest, ApprovalGrantConsumeResult, ApprovalOnceRequest,
    AutoApprovalConsumeRequest, AutoApprovalConsumeResult, AutoApprovalScopeCreateRequest,
    AutoApprovalScopeRevokeRequest, WorkspacePolicyReplaceRequest,
};
use crate::approval_cleanup::{
    ApprovalCleanupOwner, ApprovalCleanupPermit, ApprovalCleanupPlan, ApprovalCleanupReadback,
    ApprovalCleanupSelector,
};
use crate::approval_expiry::ApprovalExpiryPlan;
use crate::binding_reference::{
    AgentBindingActivateReferenceRequest, AgentBindingReserveReferenceRequest,
    AgentDepartureReconcileDestinationRequest, AgentOperationsDelegateReferenceRequest,
};
use crate::command::{
    PreparedProjectCommandVerification, ProjectCommandListRequest, ProjectCommandListResult,
};
use crate::coordinator::{
    CoordinatorClaimRequest, CoordinatorGetRequest, CoordinatorTransferRequest,
};
use crate::dag::{
    DagNodeCompleteRequest, DagNodeCompletionReceiptGetRequest, DagNodeCompletionReceiptSnapshot,
    DagNodeStartRequest, DagNodeUpdateRequest, DagSettleRequest,
};
use crate::dag_node_receipt_refs::{
    DagNodeCompletionReceiptRefsListCurrentRequest, DagNodeCompletionReceiptRefsListCurrentSnapshot,
};
use crate::dag_run::{
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest,
    DagRunCandidateSettlementView, DagRunConvergeRequest, DagRunMemberCaptureRequest,
    DagRunPurgeRequest, DagRunSettleOutcome, DagRunSettleRequest, DagRunSettlementGetRequest,
    DagRunSettlementView, DagRunWorkspaceGetRequest, DagRunWorkspaceProvisionRequest,
};
use crate::diff::{
    DiffDoctorRequest, DiffDoctorResult, DiffListRequest, DiffListResult, DiffReadRequest,
    DiffReadResult,
};
use crate::doctor::{WorkspaceDoctorRequest, WorkspaceDoctorResult, WorkspaceIdentityDoctorReport};
use crate::error::{ControlError, ControlErrorCode, ControlErrorView};
use crate::goal::{GoalCompletionRequest, GoalContractRevisionRequest, GoalLifecycleRequest};
use crate::queue::{
    QueueAttribution, QueueConfigError, QueueDequeue, QueueEnqueueError, QueueMailbox,
    QueueRuntimeError, QueueStatus,
};
use crate::recovery::{
    RecoveryLeaseClaimOperation, RecoveryMaintenanceReport, RecoveryMaintenanceRequest,
};
use crate::retention::{
    DeleteOrphanDiffArtifactRequest, DeleteOrphanDiffArtifactResult, DiffArtifactDoctorRequest,
    DiffArtifactDoctorResult, DiffPurgeRequest, DiffPurgeResult, DiffRetentionPlanRequest,
    DiffRetentionPlanResult,
};
use crate::service::{
    ActivityBootstrap, ActivityLeaseOperation, ForgeControl, MAX_ACTIVITY_LEASE_OBSERVATION_IDS,
    OwnedActivityLease, RegisterLocationRequest, ResolvedWorkspaceScope,
    WorkspaceActivityProjection, WorkspaceActivityProjectionRequest, WorkspaceCatalogEntry,
    WorkspaceDiscoveryEntry,
};
use crate::workspace_queue::WorkspaceQueueSettingsRequest;
use crate::writer_lease::{
    WriterLeaseAcquireRequest, WriterLeaseGetRequest, WriterLeaseListPage, WriterLeaseListRequest,
    WriterLeaseRecoveryReleaseRequest, WriterLeaseReleaseRequest, WriterLeaseRenewRequest,
};
use crate::{
    AgentBindingActivateRequest, AgentBindingActivationReadRequest, AgentBindingRejectRequest,
    AgentBindingRejectionReadRequest, AgentBindingReservationReadRequest,
    AgentBindingReserveRequest, AgentOperationsDelegationReadRequest,
    AgentOperationsDelegationRequest,
};

use crate::{AgentDepartureReconcileReadRequest, AgentDepartureReconcileRequest};

use crate::EffectFactOutboxReadRequest;

/// Bounded admission capacity for the single-owner control worker.
/// Temporary INC-001 mitigation; the root-cause isolation work remains required.
pub const CONTROL_QUEUE_CAPACITY: usize = 128;

/// Bounded admission capacity for the dedicated Activity lease worker.
///
/// Lease heartbeats and graceful close operations use a separate worker and
/// queue so a long-running general control request cannot starve liveness.
/// The queue remains deliberately small: callers must treat a full queue as a
/// bounded failure and enter the existing recovery path.
pub const ACTIVITY_LEASE_QUEUE_CAPACITY: usize = 4;

/// Maximum caller-owned Activities accepted by one graceful shutdown request.
pub const MAX_SHUTDOWN_ACTIVITIES: usize = 256;

const WORKER_THREAD_NAME: &str = "heterarchy-forge-control";
const ACTIVITY_LEASE_WORKER_THREAD_NAME: &str = "heterarchy-forge-activity-lease";
const MIN_APPROVAL_WINDOW_MILLIS: i64 = 1_000;
const MAX_APPROVAL_WINDOW_MILLIS: i64 = 60 * 60 * 1_000;

mod client;
mod dispatch;
mod drain;
mod requests;
mod routing;

use client::ControlSender;
pub use client::{ActivityLeaseClient, ForgeControlClient};
pub(crate) use dispatch::runtime_timestamp_millis;
use dispatch::{dispatch_general_request, handle_shutdown_request, run_activity_lease_worker};
use drain::{drain_queued_queue, drain_queued_requests, reject_queued_execution};
pub(crate) use requests::ForgeControlRequest;
pub use requests::{ControlClientError, ControlWorkerError, PendingControl, ShutdownReport};
use requests::{Response, send_response};
use routing::{
    map_queue_enqueue_error, queue_attribution_for_request, queue_timestamp_micros,
    service_class_for_request,
};

/// Owner of one control service thread and its bounded queue.
#[derive(Debug)]
pub struct ForgeControlWorker {
    queue: Option<QueueMailbox<ForgeControlRequest>>,
    shutdown_sender: SyncSender<ForgeControlRequest>,
    accepting: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ForgeControlWorker {
    /// Start a single-owner worker with a queue bounded to 128 requests.
    pub fn start(control: ForgeControl) -> Result<(ForgeControlClient, Self), ControlWorkerError> {
        let queue = QueueMailbox::new();
        let (shutdown_sender, shutdown_receiver) = mpsc::sync_channel(1);
        let accepting = Arc::new(AtomicBool::new(true));
        let worker_accepting = Arc::clone(&accepting);
        let worker_queue = queue.clone();
        let join = thread::Builder::new()
            .name(WORKER_THREAD_NAME.to_owned())
            .spawn(move || {
                WorkerRuntime {
                    control,
                    ingress: WorkerIngress::General {
                        queue: worker_queue,
                        shutdown_receiver,
                    },
                    accepting: worker_accepting,
                }
                .run();
            })
            .map_err(|_| ControlWorkerError::WorkerClosed)?;
        let sender = ControlSender::General(queue.clone());
        let client = ForgeControlClient::new(sender.clone(), Arc::clone(&accepting));
        Ok((
            client,
            Self {
                queue: Some(queue),
                shutdown_sender,
                accepting,
                join: Some(join),
            },
        ))
    }

    /// Start the dedicated bounded Activity lease worker.
    ///
    /// The returned [`ActivityLeaseClient`] is the only request handle exposed
    /// for this lane.  Callers must retain the returned worker for as long as
    /// the client is in use; dropping or shutting it down makes subsequent
    /// lease operations fail closed through [`ControlClientError`].
    pub fn start_activity_lease(
        control: ForgeControl,
    ) -> Result<(ActivityLeaseClient, Self), ControlWorkerError> {
        let (sender, receiver) = mpsc::sync_channel(ACTIVITY_LEASE_QUEUE_CAPACITY);
        let accepting = Arc::new(AtomicBool::new(true));
        let worker_accepting = Arc::clone(&accepting);
        let join = thread::Builder::new()
            .name(ACTIVITY_LEASE_WORKER_THREAD_NAME.to_owned())
            .spawn(move || {
                WorkerRuntime {
                    control,
                    ingress: WorkerIngress::ActivityLease(receiver),
                    accepting: worker_accepting,
                }
                .run();
            })
            .map_err(|_| ControlWorkerError::WorkerClosed)?;
        let control_sender = ControlSender::ActivityLease(sender.clone());
        let client = ForgeControlClient::new(control_sender.clone(), Arc::clone(&accepting));
        let client = ActivityLeaseClient::new(client);
        let worker = Self {
            queue: None,
            shutdown_sender: sender,
            accepting,
            join: Some(join),
        };
        Ok((client, worker))
    }

    /// Alias for callers that prefer constructor terminology.
    pub fn spawn(control: ForgeControl) -> Result<(ForgeControlClient, Self), ControlWorkerError> {
        Self::start(control)
    }

    /// Constructor alias preserving the explicit client/owner split.
    pub fn new(control: ForgeControl) -> Result<(ForgeControlClient, Self), ControlWorkerError> {
        Self::start(control)
    }

    pub const fn queue_capacity() -> usize {
        CONTROL_QUEUE_CAPACITY
    }

    pub fn is_accepting(&self) -> bool {
        self.accepting.load(Ordering::Acquire)
    }

    /// Stop admission, drain/reject queued work, and join the owned thread.
    pub fn shutdown(&mut self) -> Result<(), ControlWorkerError> {
        self.shutdown_owned(Vec::new()).map(|_| ())
    }

    /// Stop admission, close each caller-owned Activity through the same
    /// scope-validated service, drain queued requests, and join the worker.
    pub fn shutdown_owned(
        &mut self,
        owned_activities: Vec<OwnedActivityLease>,
    ) -> Result<ShutdownReport, ControlWorkerError> {
        if owned_activities.len() > MAX_SHUTDOWN_ACTIVITIES {
            return Err(ControlWorkerError::TooManyOwnedActivities);
        }
        self.accepting.store(false, Ordering::Release);
        let Some(join) = self.join.take() else {
            return Err(ControlWorkerError::AlreadyShutdown);
        };
        let (ack_sender, ack_receiver) = mpsc::sync_channel(0);
        if let Some(queue) = &self.queue
            && queue.close().is_err()
        {
            return match join.join() {
                Ok(()) => Err(ControlWorkerError::WorkerClosed),
                Err(_) => Err(ControlWorkerError::JoinFailed),
            };
        }
        if self
            .shutdown_sender
            .send(ForgeControlRequest::Shutdown {
                owned_activities,
                response: Some(ack_sender),
            })
            .is_err()
        {
            return match join.join() {
                Ok(()) => Err(ControlWorkerError::WorkerClosed),
                Err(_) => Err(ControlWorkerError::JoinFailed),
            };
        }
        let Ok(report) = ack_receiver.recv() else {
            return match join.join() {
                Ok(()) => Err(ControlWorkerError::WorkerClosed),
                Err(_) => Err(ControlWorkerError::JoinFailed),
            };
        };
        join.join().map_err(|_| ControlWorkerError::JoinFailed)?;
        Ok(report)
    }
}

impl Drop for ForgeControlWorker {
    fn drop(&mut self) {
        self.accepting.store(false, Ordering::Release);
        let Some(join) = self.join.take() else {
            return;
        };
        // Drop cannot report a lifecycle error, but it must not detach a
        // meaningful worker.  The bounded send and join provide best-effort
        // structured shutdown while preserving ordinary Drop semantics.
        if let Some(queue) = &self.queue {
            let _ = queue.close();
        }
        let _ = self.shutdown_sender.send(ForgeControlRequest::Shutdown {
            owned_activities: Vec::new(),
            response: None,
        });
        let _ = join.join();
    }
}

enum WorkerIngress {
    General {
        queue: QueueMailbox<ForgeControlRequest>,
        shutdown_receiver: Receiver<ForgeControlRequest>,
    },
    ActivityLease(Receiver<ForgeControlRequest>),
}

struct WorkerRuntime {
    control: ForgeControl,
    ingress: WorkerIngress,
    accepting: Arc<AtomicBool>,
}

impl WorkerRuntime {
    fn run(self) {
        let Self {
            mut control,
            ingress,
            accepting,
        } = self;
        match ingress {
            WorkerIngress::General {
                queue,
                shutdown_receiver,
            } => {
                run_general_worker(&mut control, &queue, &shutdown_receiver, &accepting);
            }
            WorkerIngress::ActivityLease(receiver) => {
                run_activity_lease_worker(&control, &receiver, &accepting);
            }
        }
        accepting.store(false, Ordering::Release);
    }
}

fn run_general_worker(
    control: &mut ForgeControl,
    queue: &QueueMailbox<ForgeControlRequest>,
    shutdown_receiver: &Receiver<ForgeControlRequest>,
    accepting: &Arc<AtomicBool>,
) {
    let _ = queue.set_active_worker(true);
    loop {
        if let Ok(request) = shutdown_receiver.try_recv() {
            handle_shutdown_request(control, queue, request, accepting);
            break;
        }
        match queue.wait_dequeue(queue_timestamp_micros()) {
            Ok(QueueDequeue::Item { item, .. }) => {
                dispatch_general_request(control, queue, item);
                let _ = queue.finish_dispatch();
            }
            Ok(QueueDequeue::Empty) => {}
            Ok(QueueDequeue::Closed) => {
                if let Ok(request) = shutdown_receiver.recv() {
                    handle_shutdown_request(control, queue, request, accepting);
                }
                break;
            }
            Err(_) => break,
        }
    }
    let _ = queue.set_active_worker(false);
}

#[cfg(test)]
mod tests;
