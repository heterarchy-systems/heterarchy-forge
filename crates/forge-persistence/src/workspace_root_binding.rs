//! Binding of a Workspace root to its volume identity and directory inode.
//!
//! The fingerprint stored in `workspace.root_fingerprint` must be the one
//! derived from this row on every open, inspection and relocation.

use forge_domain::{RegisteredWorkspace, WorkspaceId};
use forge_workspace::{
    ObservedRootBinding, VolumeIdentity, VolumeIdentityKind, derive_stable_root_fingerprint,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::workspace_store::WorkspaceStoreError;

const FINGERPRINT_VERSION_V2: i64 = 2;
const WORKSPACE_ID_LEN_I64: i64 = 16;
const MAX_VOLUME_IDENTITY_LEN_I64: i64 = 16;
const ROOT_INODE_LEN_I64: i64 = 8;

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
