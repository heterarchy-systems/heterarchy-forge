//! Test-only downgrade of empty later-generation tables when constructing legacy fixtures.
#![cfg(test)]

use rusqlite::Connection;

const TABLES: &[&str] = &[
    "workspace_evaluation_review_cut_members",
    "workspace_evaluation_review_cuts",
    "workspace_evaluation_t1_cut_members",
    "workspace_evaluation_t1_cuts",
    "workspace_evaluation_review_receipts",
    "workspace_evaluation_submission_receipts",
    "workspace_evaluation_manifest_members",
    "workspace_evaluation_manifests",
    "workspace_evaluation_original_bindings",
    "workspace_evaluation_source_state",
];

const POST_V74_DAG_VERIFICATION_TABLES: &[&str] = &[
    "dag_node_candidate_verifications",
    "dag_node_candidates",
    "goal_dag_node_verification_paths",
    "goal_dag_node_verification_declarations",
    "dag_node_completion_receipts",
];

const HOME_TABLES: &[&str] = &[
    "home_transfer_source_activities",
    "home_transfer_source_agents",
    "home_transfer_source_sessions",
    "home_transfer_source_subjects",
    "home_transfer_source_operations",
    "approval_agent_provenance",
];

fn drop_empty_tables(
    connection: &Connection,
    tables: &[&str],
    label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    for table in tables {
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
            [table],
            |row| row.get(0),
        )?;
        if exists {
            let populated: bool = connection.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
                [],
                |row| row.get(0),
            )?;
            if populated {
                return Err(format!("refusing to downgrade a populated {label} ({table})").into());
            }
        }
    }
    for table in tables {
        connection.execute_batch(&format!("DROP TABLE IF EXISTS {table}"))?;
    }
    Ok(())
}

pub(crate) fn remove_empty_evaluation_schema(
    connection: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {
    let transaction = connection.unchecked_transaction()?;
    drop_empty_tables(
        &transaction,
        POST_V74_DAG_VERIFICATION_TABLES,
        "post-v74 DAG verification fixture",
    )?;
    drop_empty_tables(&transaction, HOME_TABLES, "Home source fixture")?;
    drop_empty_tables(&transaction, TABLES, "evaluation fixture")?;
    transaction.commit()?;
    Ok(())
}

#[allow(
    dead_code,
    reason = "shared test fixture is included by crates that only downgrade evaluation tables"
)]
pub(crate) fn remove_empty_home_transfer_schema(
    connection: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {
    let transaction = connection.unchecked_transaction()?;
    drop_empty_tables(
        &transaction,
        POST_V74_DAG_VERIFICATION_TABLES,
        "post-v74 DAG verification fixture",
    )?;
    drop_empty_tables(&transaction, HOME_TABLES, "Home source fixture")?;
    transaction.commit()?;
    Ok(())
}
