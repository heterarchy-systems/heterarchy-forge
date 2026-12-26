//! Bounded decoding of the singleton `workspace` row.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use forge_domain::{
    LocationId, RegisteredWorkspace, TimestampMillis, WorkspaceId, WorkspaceRevision,
    WorkspaceRoot, WorkspaceRootFingerprint,
};
use rusqlite::{Connection, Row};
use uuid::Uuid;

use super::WorkspaceStoreError;

const MAX_WORKSPACE_ROOT_BYTES: usize = 4_096;

// Lengths come first so that a damaged value is refused before it is read.
const WORKSPACE_QUERY: &str = "SELECT length(CAST(workspace_id AS BLOB)),
            length(CAST(location_id AS BLOB)),
            length(CAST(root_path AS BLOB)),
            length(CAST(root_fingerprint AS BLOB)),
            workspace_id, location_id, root_path, root_fingerprint,
            created_at_ms, updated_at_ms, revision
        FROM workspace
        WHERE singleton = 1";

pub(super) fn read_workspace(
    connection: &Connection,
) -> Result<Option<RegisteredWorkspace>, WorkspaceStoreError> {
    let mut statement = connection.prepare(WORKSPACE_QUERY)?;
    let mut rows = statement.query([])?;
    rows.next()?.map(decode_workspace).transpose()
}

pub(super) fn require_workspace(
    connection: &Connection,
) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
    read_workspace(connection)?.ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
}

fn decode_workspace(row: &Row<'_>) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
    validate_width("workspace_id", row.get(0)?)?;
    validate_width("location_id", row.get(1)?)?;
    let root_bytes: i64 = row.get(2)?;
    let root_bytes = usize::try_from(root_bytes).unwrap_or(usize::MAX);
    if root_bytes > MAX_WORKSPACE_ROOT_BYTES {
        return Err(WorkspaceStoreError::PersistedFieldTooLarge {
            field: "root_path",
            actual: root_bytes,
            maximum: MAX_WORKSPACE_ROOT_BYTES,
        });
    }
    validate_width("root_fingerprint", row.get(3)?)?;
    Ok(RegisteredWorkspace::from_parts_with_revision(
        WorkspaceId::from_uuid(Uuid::from_bytes(row.get(4)?)),
        LocationId::from_uuid(Uuid::from_bytes(row.get(5)?)),
        WorkspaceRoot::from_canonical(PathBuf::from(OsString::from_vec(row.get(6)?)))
            .map_err(|source| corrupt("root_path", &source))?,
        WorkspaceRootFingerprint::from_bytes(row.get(7)?),
        TimestampMillis::new(row.get(8)?).map_err(|source| corrupt("created_at_ms", &source))?,
        TimestampMillis::new(row.get(9)?).map_err(|source| corrupt("updated_at_ms", &source))?,
        WorkspaceRevision::new(row.get(10)?).map_err(|source| corrupt("revision", &source))?,
    ))
}

/// Every identifier and fingerprint column is 16 bytes wide.
fn validate_width(field: &'static str, length: i64) -> Result<(), WorkspaceStoreError> {
    if length == 16 {
        Ok(())
    } else {
        Err(WorkspaceStoreError::PersistedFieldLengthInvalid {
            field,
            actual: usize::try_from(length).unwrap_or(usize::MAX),
            expected: 16,
        })
    }
}

fn corrupt(field: &'static str, source: &dyn std::error::Error) -> WorkspaceStoreError {
    WorkspaceStoreError::CorruptRecord {
        field,
        detail: source.to_string(),
    }
}

pub(super) fn root_path_bytes(path: &Path) -> Result<&[u8], WorkspaceStoreError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > MAX_WORKSPACE_ROOT_BYTES {
        return Err(WorkspaceStoreError::InputRootTooLarge {
            actual: bytes.len(),
            maximum: MAX_WORKSPACE_ROOT_BYTES,
        });
    }
    Ok(bytes)
}
