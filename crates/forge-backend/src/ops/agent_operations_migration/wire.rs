pub use forge_wire::ops::agent_operations_migration::wire::*;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use uuid::Uuid;

    fn scope() -> Value {
        json!({
            "workspace_id": Uuid::from_u128(1),
            "workspace_revision": 1,
            "locator": {
                "location_id": Uuid::from_u128(2),
                "expected_revision": 1,
                "relative_root": "."
            }
        })
    }

    #[test]
    fn missing_freeze_readback_is_rejected() {
        let value = json!({
            "scope": scope(),
            "backend_id": Uuid::from_u128(3),
            "workspace_id": Uuid::from_u128(1),
            "migration_id": Uuid::from_u128(4),
            "destination_id": Uuid::from_u128(5),
        });
        assert!(serde_json::from_value::<AgentOperationsFreezeGetResponseWire>(value).is_err());
    }
}
