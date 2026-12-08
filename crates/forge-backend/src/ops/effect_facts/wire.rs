pub use forge_wire::ops::effect_facts::wire::*;

#[cfg(test)]
mod tests {
    use forge_domain::{
        ActivityId, AgentInstanceId, AgentSessionId, DagRunId, TimestampMillis, WorkspaceId,
    };
    use forge_persistence::{DagRunSettledEffectFact, DagRunSettledEffectFactParts, EffectFact};
    use uuid::Uuid;

    use super::*;

    #[test]
    fn dag_run_settled_wire_projects_native_fact_and_round_trips_json()
    -> Result<(), Box<dyn std::error::Error>> {
        let native = DagRunSettledEffectFact::from_parts(DagRunSettledEffectFactParts {
            settlement_id: Uuid::from_u128(0x7001),
            workspace_id: WorkspaceId::from_uuid(Uuid::from_u128(0x7002)),
            activity_id: Some(ActivityId::from_uuid(Uuid::from_u128(0x7003))),
            dag_run_id: DagRunId::from_uuid(Uuid::from_u128(0x7004)),
            settled_file_count: 5,
            settled_tree_digest: [0xaa; 32],
            converged_diff_digest: [0xbb; 32],
            coordinator_agent_id: AgentInstanceId::from_uuid(Uuid::from_u128(0x7005)),
            coordinator_session_id: Some(AgentSessionId::from_uuid(Uuid::from_u128(0x7006))),
            settled_at: TimestampMillis::new(9_000)?,
        })?;
        let projected = EffectFactWire::from_native(&EffectFact::DagRunSettled(Box::new(native)))?;
        let json = serde_json::to_value(&projected)?;
        assert_eq!(json["kind"], "dag_run_settled");
        assert_eq!(json["settled_tree_digest"], "aa".repeat(32));
        assert_eq!(json["converged_diff_digest"], "bb".repeat(32));
        let decoded: EffectFactWire = serde_json::from_value(json)?;
        assert_eq!(decoded, projected);
        Ok(())
    }
}
