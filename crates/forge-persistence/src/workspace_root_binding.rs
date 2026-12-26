//! Durable persistent-volume root binding for Workspace schema v79+.
//!
//! Schema v79 binds each Workspace root to its persistent volume identity
//! (macOS APFS `IOMedia` Volume UUID, Linux `/dev/disk/by-uuid` or `f_fsid`,
//! or fallback ephemeral device) plus its 64-bit directory inode. The derived
//! stable v2 fingerprint stored in `workspace.root_fingerprint` must match
//! `derive_stable_root_fingerprint(volume_identity, root_inode_le)` on every
//! open, read-only inspection, health check, and relocation.

use forge_domain::{RegisteredWorkspace, WorkspaceId};
use forge_workspace::{
    ObservedRootBinding, VolumeIdentity, VolumeIdentityKind, derive_stable_root_fingerprint,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::schema_sql::schema_sql_matches;
use crate::workspace_store::{
    WorkspaceStoreError, bounded_schema_sql, collect_bounded_metadata, table_columns,
};

pub(crate) const WORKSPACE_ROOT_BINDING_TABLE_SQL: &str = "CREATE TABLE workspace_root_binding (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), workspace_id BLOB NOT NULL UNIQUE REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), fingerprint_version INTEGER NOT NULL CHECK(fingerprint_version = 2), volume_identity_kind INTEGER NOT NULL CHECK(volume_identity_kind IN (1, 2, 3)), volume_identity BLOB NOT NULL CHECK((volume_identity_kind = 1 AND length(volume_identity) = 16) OR (volume_identity_kind = 2 AND length(volume_identity) = 8) OR (volume_identity_kind = 3 AND length(volume_identity) = 8)), root_inode_le BLOB NOT NULL CHECK(length(root_inode_le) = 8))";

const FINGERPRINT_VERSION_V2: i64 = 2;
const WORKSPACE_ID_LEN_I64: i64 = 16;
const MAX_VOLUME_IDENTITY_LEN_I64: i64 = 16;
const ROOT_INODE_LEN_I64: i64 = 8;

const EXPECTED_COLUMNS: [(&str, &str, i64, i64); 6] = [
    ("singleton", "INTEGER", 0, 1),
    ("workspace_id", "BLOB", 1, 0),
    ("fingerprint_version", "INTEGER", 1, 0),
    ("volume_identity_kind", "INTEGER", 1, 0),
    ("volume_identity", "BLOB", 1, 0),
    ("root_inode_le", "BLOB", 1, 0),
];

pub(crate) const fn schema_objects() -> [(&'static str, &'static str); 1] {
    [("table", "workspace_root_binding")]
}

pub(crate) fn create_schema(connection: &Connection) -> Result<(), WorkspaceStoreError> {
    connection.execute_batch(WORKSPACE_ROOT_BINDING_TABLE_SQL)?;
    Ok(())
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), WorkspaceStoreError> {
    let table_sql = bounded_schema_sql(
        connection,
        "table",
        "workspace_root_binding",
        "workspace_root_binding table",
    )?
    .ok_or_else(|| WorkspaceStoreError::DamagedSchema {
        detail: "required workspace_root_binding table is missing".to_owned(),
    })?;
    if !schema_sql_matches(&table_sql, WORKSPACE_ROOT_BINDING_TABLE_SQL) {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail:
                "workspace_root_binding table SQL definition does not match the expected policy"
                    .to_owned(),
        });
    }
    let columns = table_columns(connection, "workspace_root_binding")?;
    let columns_match = columns.len() == EXPECTED_COLUMNS.len()
        && columns.iter().zip(EXPECTED_COLUMNS).all(
            |((name, data_type, not_null, primary_key), expected)| {
                name == expected.0
                    && data_type == expected.1
                    && *not_null == expected.2
                    && *primary_key == expected.3
            },
        );
    if !columns_match {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "workspace_root_binding table columns do not match the expected shape"
                .to_owned(),
        });
    }
    let mut foreign_keys = connection.prepare("PRAGMA foreign_key_list(workspace_root_binding)")?;
    let mut foreign_key_rows = foreign_keys.query([])?;
    let foreign_key_columns = collect_bounded_metadata(
        &mut foreign_key_rows,
        "workspace_root_binding foreign keys",
        |row| {
            Ok((
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        },
    )?;
    let valid_foreign_key = foreign_key_columns.len() == 1
        && foreign_key_columns[0].0 == "workspace"
        && foreign_key_columns[0].1 == "workspace_id"
        && foreign_key_columns[0].2 == "workspace_id"
        && foreign_key_columns[0].3 == "NO ACTION"
        && foreign_key_columns[0].4 == "NO ACTION"
        && foreign_key_columns[0].5 == "NONE";
    if !valid_foreign_key {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "workspace_root_binding foreign-key shape is invalid".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn insert_binding(
    transaction: &Transaction<'_>,
    workspace_id: WorkspaceId,
    binding: &ObservedRootBinding,
) -> Result<(), WorkspaceStoreError> {
    let workspace_id_bytes = workspace_id.into_uuid().into_bytes();
    let volume_bytes = binding.volume().to_stored_bytes();
    let inode_bytes = binding.inode().to_le_bytes();
    let inserted = transaction.execute(
        "INSERT INTO workspace_root_binding (
            singleton, workspace_id, fingerprint_version,
            volume_identity_kind, volume_identity, root_inode_le
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5)",
        params![
            workspace_id_bytes.as_slice(),
            FINGERPRINT_VERSION_V2,
            binding.volume().kind().as_i64(),
            volume_bytes.as_slice(),
            inode_bytes.as_slice(),
        ],
    )?;
    if inserted != 1 {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "failed to insert workspace_root_binding singleton row".to_owned(),
        });
    }
    Ok(())
}

struct StoredRootBindingRow {
    workspace_id: Vec<u8>,
    fingerprint_version: i64,
    volume_identity_kind: i64,
    volume_identity: Vec<u8>,
    root_inode: Vec<u8>,
}

fn load_binding_row(connection: &Connection) -> Result<StoredRootBindingRow, WorkspaceStoreError> {
    let row = connection
        .query_row(
            "SELECT length(CAST(workspace_id AS BLOB)),
                    length(CAST(volume_identity AS BLOB)),
                    length(CAST(root_inode_le AS BLOB)),
                    workspace_id, fingerprint_version,
                    volume_identity_kind, volume_identity, root_inode_le
             FROM workspace_root_binding
             WHERE singleton = 1",
            [],
            |row| {
                let workspace_id_len: i64 = row.get(0)?;
                let volume_identity_len: i64 = row.get(1)?;
                let root_inode_len: i64 = row.get(2)?;
                if workspace_id_len != WORKSPACE_ID_LEN_I64
                    || !(0..=MAX_VOLUME_IDENTITY_LEN_I64).contains(&volume_identity_len)
                    || root_inode_len != ROOT_INODE_LEN_I64
                {
                    return Ok(None);
                }
                Ok(Some(StoredRootBindingRow {
                    workspace_id: row.get(3)?,
                    fingerprint_version: row.get(4)?,
                    volume_identity_kind: row.get(5)?,
                    volume_identity: row.get(6)?,
                    root_inode: row.get(7)?,
                }))
            },
        )
        .optional()?
        .ok_or_else(|| WorkspaceStoreError::DamagedSchema {
            detail: "workspace_root_binding row is missing".to_owned(),
        })?;
    row.ok_or_else(|| WorkspaceStoreError::DamagedSchema {
        detail: "workspace_root_binding column byte length is invalid".to_owned(),
    })
}

pub(crate) fn validate_row_matches_binding(
    connection: &Connection,
    workspace: &RegisteredWorkspace,
    observed: &ObservedRootBinding,
) -> Result<(), WorkspaceStoreError> {
    let row = load_binding_row(connection)?;
    if row.workspace_id.as_slice() != workspace.id().into_uuid().as_bytes() {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "workspace_root_binding workspace_id does not match workspace row".to_owned(),
        });
    }
    if row.fingerprint_version != FINGERPRINT_VERSION_V2 {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: format!(
                "workspace_root_binding fingerprint_version {} is unsupported",
                row.fingerprint_version
            ),
        });
    }
    let kind = VolumeIdentityKind::from_i64(row.volume_identity_kind).ok_or_else(|| {
        WorkspaceStoreError::DamagedSchema {
            detail: format!(
                "workspace_root_binding volume_identity_kind {} is invalid",
                row.volume_identity_kind
            ),
        }
    })?;
    let volume = VolumeIdentity::from_stored(kind, &row.volume_identity).ok_or_else(|| {
        WorkspaceStoreError::DamagedSchema {
            detail: "workspace_root_binding volume_identity payload is invalid".to_owned(),
        }
    })?;
    let inode_raw: [u8; 8] =
        row.root_inode
            .as_slice()
            .try_into()
            .map_err(|_| WorkspaceStoreError::DamagedSchema {
                detail: "workspace_root_binding root_inode_le width is invalid".to_owned(),
            })?;
    let inode = u64::from_le_bytes(inode_raw);
    let derived = derive_stable_root_fingerprint(&volume, inode);
    if derived != workspace.root_fingerprint()
        || volume != observed.volume()
        || inode != observed.inode()
    {
        return Err(WorkspaceStoreError::DamagedSchema {
            detail: "workspace_root_binding does not match workspace root fingerprint".to_owned(),
        });
    }
    Ok(())
}
