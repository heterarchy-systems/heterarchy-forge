use super::{
    ControlError, ControlErrorCode, ForgeControlRequest, QueueMailbox, Receiver, ShutdownReport,
    send_response,
};

pub(super) fn drain_queued_requests(receiver: &Receiver<ForgeControlRequest>) {
    drain_queued_requests_iter(std::iter::from_fn(|| receiver.try_recv().ok()));
}

pub(super) fn drain_queued_queue(queue: &QueueMailbox<ForgeControlRequest>) {
    drain_queued_requests_iter(queue.close_and_take().into_iter());
}

#[allow(clippy::too_many_lines)]
pub(super) fn drain_queued_requests_iter<I>(requests: I)
where
    I: Iterator<Item = ForgeControlRequest>,
{
    for request in requests {
        match request {
            request @ (ForgeControlRequest::LocationList { .. }
            | ForgeControlRequest::LocationRemovalProbe { .. }
            | ForgeControlRequest::LocationRemove { .. }
            | ForgeControlRequest::RegisterLocation { .. }
            | ForgeControlRequest::SetLocationState { .. }
            | ForgeControlRequest::RegisterWorkspace { .. }
            | ForgeControlRequest::ProbeWorkspaceRegistration { .. }
            | ForgeControlRequest::WorkspaceInventory { .. }
            | ForgeControlRequest::WorkspaceList { .. }
            | ForgeControlRequest::WorkspaceDiscover { .. }
            | ForgeControlRequest::ResolveWorkspace { .. }
            | ForgeControlRequest::WorkspaceDoctor { .. }
            | ForgeControlRequest::BootstrapActivity { .. }) => reject_queued_workspace(request),
            request @ (ForgeControlRequest::AgentSessionOpen { .. }
            | ForgeControlRequest::AgentCoordinationView { .. }
            | ForgeControlRequest::AgentInboxList { .. }
            | ForgeControlRequest::AgentSessionResolve { .. }
            | ForgeControlRequest::AgentBindingReserve { .. }
            | ForgeControlRequest::AgentBindingReserveReference { .. }
            | ForgeControlRequest::AgentBindingReservationRead { .. }
            | ForgeControlRequest::AgentOperationsDelegation { .. }
            | ForgeControlRequest::AgentOperationsDelegationReference { .. }
            | ForgeControlRequest::AgentOperationsDelegationRead { .. }
            | ForgeControlRequest::AgentOperationsFreeze { .. }
            | ForgeControlRequest::AgentOperationsFreezeRead { .. }
            | ForgeControlRequest::AgentOperationsFreezeRelease { .. }
            | ForgeControlRequest::AgentBindingActivate { .. }
            | ForgeControlRequest::AgentBindingActivateReference { .. }
            | ForgeControlRequest::AgentBindingActivationRead { .. }
            | ForgeControlRequest::AgentBindingReject { .. }
            | ForgeControlRequest::AgentBindingRejectionRead { .. }
            | ForgeControlRequest::AgentDepartureReconcile { .. }
            | ForgeControlRequest::AgentDepartureReconcileDestination { .. }
            | ForgeControlRequest::AgentDepartureReconciliationRead { .. }
            | ForgeControlRequest::EffectFactOutboxRead { .. }
            | ForgeControlRequest::AgentSetFocus { .. }
            | ForgeControlRequest::AgentAssignmentMutate { .. }
            | ForgeControlRequest::AgentAssignmentOfferSeal { .. }
            | ForgeControlRequest::AgentAssignmentOfferSealGet { .. }
            | ForgeControlRequest::AgentPublishWorkUpdate { .. }
            | ForgeControlRequest::AgentList { .. }
            | ForgeControlRequest::AgentAssignmentGet { .. }
            | ForgeControlRequest::AgentAssignmentList { .. }
            | ForgeControlRequest::AgentGetContext { .. }
            | ForgeControlRequest::WriterLeaseAcquire { .. }
            | ForgeControlRequest::WriterLeaseRenew { .. }
            | ForgeControlRequest::WriterLeaseRelease { .. }
            | ForgeControlRequest::WriterLeaseGet { .. }
            | ForgeControlRequest::WriterLeaseList { .. }
            | ForgeControlRequest::WriterLeaseRecoveryRelease { .. }
            | ForgeControlRequest::AgentDagPlanCommit { .. }
            | ForgeControlRequest::CoordinatorActor { .. }
            | ForgeControlRequest::CoordinatorGet { .. }
            | ForgeControlRequest::CoordinatorClaim { .. }
            | ForgeControlRequest::CoordinatorTransfer { .. }) => {
                reject_queued_agent(request);
            }
            ForgeControlRequest::RenewActivityLease { response, .. }
            | ForgeControlRequest::RenewActivityLeaseBatch { response, .. }
            | ForgeControlRequest::CloseActivity { response, .. }
            | ForgeControlRequest::CloseOwnedActivityBatch { response, .. }
            | ForgeControlRequest::ReleaseActivityLeaseBatch { response, .. } => {
                let _ignored =
                    response.send(Err(ControlError::new(ControlErrorCode::WorkerShuttingDown)));
            }
            ForgeControlRequest::ObserveActivityLeases { response, .. } => {
                let _ignored =
                    response.send(Err(ControlError::new(ControlErrorCode::WorkerShuttingDown)));
            }
            ForgeControlRequest::ListActivityProjections { response, .. } => {
                let _ignored =
                    response.send(Err(ControlError::new(ControlErrorCode::WorkerShuttingDown)));
            }
            ForgeControlRequest::ListWorkspaceActivityProjections { response, .. } => {
                let _ignored =
                    response.send(Err(ControlError::new(ControlErrorCode::WorkerShuttingDown)));
            }
            ForgeControlRequest::ActivityRead { response, .. } => {
                let _ignored =
                    response.send(Err(ControlError::new(ControlErrorCode::WorkerShuttingDown)));
            }
            ForgeControlRequest::GoalMutation { response, .. } => {
                send_response(
                    &response,
                    Err(ControlError::new(ControlErrorCode::WorkerShuttingDown)),
                );
            }
            ForgeControlRequest::GoalMutationReadback { response, .. } => {
                send_response(
                    &response,
                    Err(ControlError::new(ControlErrorCode::WorkerShuttingDown)),
                );
            }
            ForgeControlRequest::DagPlanReadback { response, .. } => {
                send_response(
                    &response,
                    Err(ControlError::new(ControlErrorCode::WorkerShuttingDown)),
                );
            }
            request @ (ForgeControlRequest::GoalCreate { .. }
            | ForgeControlRequest::GoalReviseContract { .. }
            | ForgeControlRequest::GoalGet { .. }
            | ForgeControlRequest::GoalList { .. }
            | ForgeControlRequest::GoalReview { .. }
            | ForgeControlRequest::GoalComplete { .. }) => reject_queued_goal(request),
            request @ (ForgeControlRequest::DagGetCurrent { .. }
            | ForgeControlRequest::DagGetRevision { .. }
            | ForgeControlRequest::DagNodeWorkspace { .. }
            | ForgeControlRequest::DagNodeCompletionReceiptGet { .. }
            | ForgeControlRequest::DagNodeCompletionReceiptRefsListCurrent { .. }
            | ForgeControlRequest::DagNodeAssignmentSnapshot { .. }
            | ForgeControlRequest::DagNodeStart { .. }
            | ForgeControlRequest::DagNodeSealCandidate { .. }
            | ForgeControlRequest::DagNodeComplete { .. }
            | ForgeControlRequest::DagNodeUpdate { .. }
            | ForgeControlRequest::DagSettle { .. }) => reject_queued_dag(request),
            request @ (ForgeControlRequest::DagRunWorkspaceProvision { .. }
            | ForgeControlRequest::DagRunCandidateAdmit { .. }
            | ForgeControlRequest::DagRunCandidateSettle { .. }
            | ForgeControlRequest::DagRunCandidateAdmissionGet { .. }
            | ForgeControlRequest::DagRunWorkspaceGet { .. }
            | ForgeControlRequest::DagRunCandidateSettlementGet { .. }
            | ForgeControlRequest::DagRunMemberCapture { .. }
            | ForgeControlRequest::DagRunConverge { .. }
            | ForgeControlRequest::DagRunSettle { .. }
            | ForgeControlRequest::DagRunSettlementGet { .. }
            | ForgeControlRequest::DagRunPurge { .. }) => reject_queued_dag_run(request),
            ForgeControlRequest::RecoveryMaintenanceRun { response, .. } => {
                let _ignored = response.send(worker_shutting_down());
            }
            request @ (ForgeControlRequest::DiffList { .. }
            | ForgeControlRequest::DiffRead { .. }
            | ForgeControlRequest::DiffDoctor { .. }) => reject_queued_diff(request),
            ForgeControlRequest::ActivitySuccessorCreate { response, .. } => {
                let _ignored = response.send(worker_shutting_down());
            }
            ForgeControlRequest::ActivitySuccessorGet { response, .. } => {
                let _ignored = response.send(worker_shutting_down());
            }
            ForgeControlRequest::Shutdown { response, .. } => {
                if let Some(response) = response {
                    let _ignored = response.send(ShutdownReport::empty());
                }
            }
        }
    }
}

pub(super) fn reject_queued_agent(request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::AgentCoordinationView { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentInboxList { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentSessionOpen { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentBindingReserve { response, .. }
        | ForgeControlRequest::AgentBindingReserveReference { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentBindingReservationRead { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentOperationsDelegation { response, .. }
        | ForgeControlRequest::AgentOperationsDelegationReference { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentOperationsDelegationRead { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentOperationsFreeze { response, .. }
        | ForgeControlRequest::AgentOperationsFreezeRelease { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentOperationsFreezeRead { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentBindingActivate { response, .. }
        | ForgeControlRequest::AgentBindingActivateReference { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentBindingActivationRead { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::EffectFactOutboxRead { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        other => reject_queued_agent_state(other),
    }
}

pub(super) fn reject_queued_agent_state(request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::AgentSessionResolve { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentSetFocus { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentDepartureReconcile { response, .. }
        | ForgeControlRequest::AgentDepartureReconcileDestination { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentDepartureReconciliationRead { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentPublishWorkUpdate { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentList { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentGetContext { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentAssignmentMutate { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentAssignmentOfferSeal { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentAssignmentOfferSealGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentAssignmentGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentAssignmentList { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::WriterLeaseAcquire { response, .. }
        | ForgeControlRequest::WriterLeaseRenew { response, .. }
        | ForgeControlRequest::WriterLeaseRelease { response, .. }
        | ForgeControlRequest::WriterLeaseRecoveryRelease { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::WriterLeaseGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::WriterLeaseList { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::AgentDagPlanCommit { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::CoordinatorActor { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::CoordinatorGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::CoordinatorClaim { response, .. }
        | ForgeControlRequest::CoordinatorTransfer { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        _ => {}
    }
}

pub(super) fn reject_queued_workspace(request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::LocationRemovalProbe { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::LocationRemove { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::WorkspaceInventory { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::RegisterWorkspace { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::ProbeWorkspaceRegistration { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::LocationList { response } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::RegisterLocation { response, .. }
        | ForgeControlRequest::SetLocationState { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::WorkspaceList { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::WorkspaceDiscover { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::ResolveWorkspace { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::WorkspaceDoctor { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::BootstrapActivity { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        _ => {}
    }
}

pub(super) fn reject_queued_goal(request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::GoalCreate { response, .. }
        | ForgeControlRequest::GoalReviseContract { response, .. }
        | ForgeControlRequest::GoalComplete { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::GoalGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::GoalList { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::GoalReview { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        _ => {}
    }
}

pub(super) fn reject_queued_dag(request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::DagGetCurrent { response, .. }
        | ForgeControlRequest::DagGetRevision { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagNodeWorkspace { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagNodeCompletionReceiptGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagNodeCompletionReceiptRefsListCurrent { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagNodeAssignmentSnapshot { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagNodeStart { response, .. }
        | ForgeControlRequest::DagNodeComplete { response, .. }
        | ForgeControlRequest::DagNodeUpdate { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagNodeSealCandidate { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagSettle { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        _ => {}
    }
}

pub(super) fn reject_queued_dag_run(request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::DagRunWorkspaceProvision { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunCandidateAdmit { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunCandidateAdmissionGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunCandidateSettle { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunCandidateSettlementGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunWorkspaceGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunMemberCapture { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunConverge { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunSettle { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunSettlementGet { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DagRunPurge { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        _ => {}
    }
}

pub(super) fn reject_queued_diff(request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::DiffList { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DiffRead { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        ForgeControlRequest::DiffDoctor { response, .. } => {
            let _ignored = response.send(worker_shutting_down());
        }
        _ => {}
    }
}

pub(super) fn worker_shutting_down<T>() -> Result<T, ControlError> {
    Err(ControlError::new(ControlErrorCode::WorkerShuttingDown))
}
