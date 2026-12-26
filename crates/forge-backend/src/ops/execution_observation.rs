//! Projection of one recorded execution for the DAG node receipt.

use base64::Engine as _;

use forge_domain::{VerificationOutputIntegrity, VerificationRunDisposition, VerificationRunState};
use forge_persistence::ExecutionEvidenceRecord;

use serde_json::{Value, json};

pub(super) fn record_json(record: &ExecutionEvidenceRecord) -> Value {
    let header = record.header();
    json!({"execution_id":header.id().into_uuid(),"workspace_id":header.workspace_id().into_uuid(),
        "activity_id":header.activity_id().into_uuid(),"mode":match header.mode() {
            forge_domain::ExecutionMode::Shell=>"shell", forge_domain::ExecutionMode::Structured=>"structured"},
        "request_digest":super::encode_hex(header.request_digest().as_bytes()),
        "cwd_base64":header.cwd().map(|path|base64::engine::general_purpose::STANDARD.encode(path.as_path().as_os_str().as_encoded_bytes())),
        "timeout_ms":header.limits().timeout().get(),"output_limit":header.limits().output().get(),
        "permissions":{"workspace_read":header.permissions().workspace_read(),"workspace_write":header.permissions().workspace_write(),
            "network":header.permissions().network()},
        "state":execution_state_name(header.state()),"revision":header.revision().get(),
        "created_at_ms":header.timestamps().created_at().get(),"updated_at_ms":header.timestamps().updated_at().get(),
        "terminal":header.state().is_terminal(),"failure_code":header.failure_code().map(execution_failure_name),
        "outcome":header.terminal().map(terminal_json),"provenance":header.provenance().map(provenance_json),
        "verification":record.verification().map(verification_json)})
}

fn terminal_json(value: forge_domain::ExecutionTerminalSummary) -> Value {
    json!({"status":match value.termination().status() { forge_domain::ExecutionCompletionStatus::Exited=>"exited",
        forge_domain::ExecutionCompletionStatus::TimedOut=>"timed_out",forge_domain::ExecutionCompletionStatus::Cancelled=>"cancelled"},
        "exit_code":value.termination().exit_code(),"signal":value.termination().signal(),"duration_ms":value.duration_millis(),
        "stdout":output_summary_json(value.stdout()),"stderr":output_summary_json(value.stderr())})
}

fn output_summary_json(value: forge_domain::ExecutionOutputSummary) -> Value {
    json!({"retained_bytes":value.retained_bytes(),"total_bytes":value.total_bytes(),"truncated":value.truncated()})
}

fn provenance_json(value: &forge_domain::ExecutionAgentProvenance) -> Value {
    let attribution = value.attribution();
    json!({"session_id":value.session_id().map(forge_domain::AgentSessionId::into_uuid),"agent_id":value.agent_id().into_uuid(),
        "agent_revision":value.agent_revision().get(),"principal":super::encode_principal_json(value.principal()),
        "goal_id":attribution.goal_id().into_uuid(),"goal_revision":attribution.expected_goal_revision().get(),
        "dag_revision":attribution.dag_revision().get(),"node_id":attribution.node_id().into_uuid(),
        "node_revision":attribution.expected_node_revision().get(),"command_id":value.command_id().as_str(),
        "project_command":value.project_command().map(|command| json!({"class":match command.class() {
            forge_domain::ProjectCommandClass::Verify=>"verify",
            forge_domain::ProjectCommandClass::GeneratedPackage=>"generated_package"},
            "catalog_fingerprint":command.catalog_fingerprint().hash().to_string()}))})
}

fn verification_json(value: &forge_domain::VerificationEvidenceSnapshot) -> Value {
    let run = value.run();
    let input = run.input();
    let terminal = match run.state() {
        VerificationRunState::Starting => None,
        VerificationRunState::Terminal(status) => Some(status),
    };
    json!({"execution_id":run.execution_id().into_uuid(),"workspace_id":run.workspace_id().into_uuid(),"revision":value.revision(),
        "created_at_ms":value.created_at().get(),"updated_at_ms":value.updated_at().get(),
        "state":if terminal.is_some(){"terminal"}else{"starting"},
        "disposition":terminal.map(|status|match status.disposition(){VerificationRunDisposition::Accepted=>"accepted",
            VerificationRunDisposition::Rejected=>"rejected",VerificationRunDisposition::Incomplete=>"incomplete",
            VerificationRunDisposition::RecoveryRequired=>"recovery_required"}),
        "output_integrity":terminal.and_then(forge_domain::VerificationRunTerminalStatus::output_integrity).map(|integrity|match integrity {
            VerificationOutputIntegrity::Complete=>"complete",VerificationOutputIntegrity::Gapped=>"gapped",
            VerificationOutputIntegrity::Truncated=>"truncated",VerificationOutputIntegrity::GappedAndTruncated=>"gapped_and_truncated"}),
        "output_fingerprint":terminal.and_then(forge_domain::VerificationRunTerminalStatus::output_fingerprint).map(|hash|hash.to_string()),
        "catalog_fingerprint":run.catalog_fingerprint().map(|catalog|catalog.hash().to_string()),
        "input":{"input_id":input.input_id().into_uuid(),"fingerprint":input.fingerprint().to_string(),
            "policy":input.policy().version(),"file_count":input.file_count(),"total_bytes":input.total_bytes().get()},
        "requirements":value.requirements().iter().map(|link|json!({"execution_id":link.execution_id().into_uuid(),
            "goal_id":link.goal_id().into_uuid(),"goal_revision":link.goal_revision().get(),
            "requirement_index":link.requirement_index()})).collect::<Vec<_>>()})
}

const fn execution_state_name(value: forge_domain::ExecutionState) -> &'static str {
    match value {
        forge_domain::ExecutionState::Starting => "starting",
        forge_domain::ExecutionState::Running => "running",
        forge_domain::ExecutionState::Completed => "completed",
        forge_domain::ExecutionState::Failed => "failed",
        forge_domain::ExecutionState::TimedOut => "timed_out",
        forge_domain::ExecutionState::Cancelled => "cancelled",
        forge_domain::ExecutionState::Interrupted => "interrupted",
    }
}

const fn execution_failure_name(value: forge_domain::ExecutionFailureCode) -> &'static str {
    match value {
        forge_domain::ExecutionFailureCode::Admission => "admission",
        forge_domain::ExecutionFailureCode::SandboxUnavailable => "sandbox_unavailable",
        forge_domain::ExecutionFailureCode::InvalidWorkingDirectory => "invalid_working_directory",
        forge_domain::ExecutionFailureCode::ProcessSpawn => "process_spawn",
        forge_domain::ExecutionFailureCode::Supervision => "supervision",
    }
}
