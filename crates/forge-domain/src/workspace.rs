use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::location::{LocationId, TimestampMillis};
use thiserror::Error;
use uuid::Uuid;

/// Stable opaque identity for a durable Workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkspaceId(Uuid);

impl WorkspaceId {
    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for WorkspaceId {
    type Err = WorkspaceIdParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value)
            .map(Self)
            .map_err(WorkspaceIdParseError::InvalidUuid)
    }
}

#[derive(Debug, Error)]
pub enum WorkspaceIdParseError {
    #[error("invalid Workspace UUID")]
    InvalidUuid(#[source] uuid::Error),
}

/// Stable opaque identity for an application Activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ActivityId(Uuid);

impl ActivityId {
    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for ActivityId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for ActivityId {
    type Err = ActivityIdParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value)
            .map(Self)
            .map_err(ActivityIdParseError::InvalidUuid)
    }
}

#[derive(Debug, Error)]
pub enum ActivityIdParseError {
    #[error("invalid Activity UUID")]
    InvalidUuid(#[source] uuid::Error),
}

/// Absolute filesystem identity observed as canonical at effect ingress.
///
/// Constructing this value performs no filesystem I/O. The effect boundary
/// must canonicalize and validate the path before calling `from_canonical`;
/// the domain only preserves the observed absolute value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkspaceRoot(PathBuf);

impl WorkspaceRoot {
    /// Wrap an absolute path already canonicalized by an effect boundary.
    pub fn from_canonical(path: PathBuf) -> Result<Self, WorkspaceRootError> {
        if !path.is_absolute() {
            return Err(WorkspaceRootError::NotAbsolute(path));
        }
        Ok(Self(path))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkspaceRootError {
    #[error("Workspace root must be an absolute canonical path: {0}")]
    NotAbsolute(PathBuf),
}

/// Fixed-width physical identity observed for a Workspace root.
///
/// The domain treats this as opaque evidence. It never derives, reads, or
/// revalidates the fingerprint itself; platform/filesystem adapters own that
/// observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkspaceRootFingerprint([u8; 16]);

impl WorkspaceRootFingerprint {
    pub const fn from_bytes(value: [u8; 16]) -> Self {
        Self(value)
    }

    pub const fn into_bytes(self) -> [u8; 16] {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Monotonic revision for a durable Workspace projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceRevision(i64);

impl WorkspaceRevision {
    pub const INITIAL: Self = Self(1);

    pub const fn new(value: i64) -> Result<Self, WorkspaceRevisionError> {
        if value < 1 {
            Err(WorkspaceRevisionError::Invalid { actual: value })
        } else {
            Ok(Self(value))
        }
    }

    pub const fn get(self) -> i64 {
        self.0
    }

    pub const fn checked_next(self) -> Result<Self, WorkspaceRevisionError> {
        match self.0.checked_add(1) {
            Some(value) => Ok(Self(value)),
            None => Err(WorkspaceRevisionError::Overflow { current: self.0 }),
        }
    }
}

impl fmt::Display for WorkspaceRevision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceRevisionError {
    #[error("Workspace revision must be at least 1, got {actual}")]
    Invalid { actual: i64 },
    #[error("Workspace revision overflowed at {current}")]
    Overflow { current: i64 },
}

/// Validated command for establishing an owner-approved Workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstablishWorkspace {
    id: WorkspaceId,
    location_id: LocationId,
    root: WorkspaceRoot,
    root_fingerprint: WorkspaceRootFingerprint,
    observed_at: TimestampMillis,
}

impl EstablishWorkspace {
    pub const fn new(
        id: WorkspaceId,
        location_id: LocationId,
        root: WorkspaceRoot,
        root_fingerprint: WorkspaceRootFingerprint,
        observed_at: TimestampMillis,
    ) -> Self {
        Self {
            id,
            location_id,
            root,
            root_fingerprint,
            observed_at,
        }
    }

    pub const fn id(&self) -> WorkspaceId {
        self.id
    }

    pub const fn location_id(&self) -> LocationId {
        self.location_id
    }

    pub fn root(&self) -> &WorkspaceRoot {
        &self.root
    }

    pub const fn root_fingerprint(&self) -> WorkspaceRootFingerprint {
        self.root_fingerprint
    }

    pub const fn observed_at(&self) -> TimestampMillis {
        self.observed_at
    }
}

/// Durable Workspace projection returned by the workspace authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredWorkspace {
    id: WorkspaceId,
    location_id: LocationId,
    root: WorkspaceRoot,
    root_fingerprint: WorkspaceRootFingerprint,
    created_at: TimestampMillis,
    updated_at: TimestampMillis,
    revision: WorkspaceRevision,
}

impl RegisteredWorkspace {
    pub const fn from_parts_with_revision(
        id: WorkspaceId,
        location_id: LocationId,
        root: WorkspaceRoot,
        root_fingerprint: WorkspaceRootFingerprint,
        created_at: TimestampMillis,
        updated_at: TimestampMillis,
        revision: WorkspaceRevision,
    ) -> Self {
        Self {
            id,
            location_id,
            root,
            root_fingerprint,
            created_at,
            updated_at,
            revision,
        }
    }

    pub const fn id(&self) -> WorkspaceId {
        self.id
    }

    pub const fn location_id(&self) -> LocationId {
        self.location_id
    }

    pub fn root(&self) -> &WorkspaceRoot {
        &self.root
    }

    pub const fn root_fingerprint(&self) -> WorkspaceRootFingerprint {
        self.root_fingerprint
    }

    pub const fn created_at(&self) -> TimestampMillis {
        self.created_at
    }

    pub const fn updated_at(&self) -> TimestampMillis {
        self.updated_at
    }

    pub const fn revision(&self) -> WorkspaceRevision {
        self.revision
    }
}

/// Pure result of comparing an observed Workspace root with its durable
/// registration.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceRootDecision {
    /// The path and physical identity still agree with durable state.
    Confirmed,
    /// The same physical root was observed at a new canonical path.
    Rebind {
        root: WorkspaceRoot,
        observed_at: TimestampMillis,
        next_revision: WorkspaceRevision,
    },
}

impl WorkspaceRootDecision {
    pub const fn next_revision(&self) -> Option<WorkspaceRevision> {
        match self {
            Self::Confirmed => None,
            Self::Rebind { next_revision, .. } => Some(*next_revision),
        }
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceRootDecisionError {
    #[error("Workspace root fingerprint mismatch")]
    FingerprintMismatch {
        expected: WorkspaceRootFingerprint,
        observed: WorkspaceRootFingerprint,
    },
    #[error("Workspace revision overflowed at {current}")]
    RevisionOverflow { current: WorkspaceRevision },
}

/// Compare a filesystem observation with durable Workspace identity.
///
/// This function is deterministic and performs no filesystem, clock, random,
/// or process-global reads. The caller supplies all observations explicitly.
pub fn decide_workspace_root(
    registered: &RegisteredWorkspace,
    observed_root: WorkspaceRoot,
    observed_fingerprint: WorkspaceRootFingerprint,
    observed_at: TimestampMillis,
) -> Result<WorkspaceRootDecision, WorkspaceRootDecisionError> {
    if observed_fingerprint != registered.root_fingerprint() {
        return Err(WorkspaceRootDecisionError::FingerprintMismatch {
            expected: registered.root_fingerprint(),
            observed: observed_fingerprint,
        });
    }

    if observed_root == *registered.root() {
        return Ok(WorkspaceRootDecision::Confirmed);
    }

    let next_revision = registered.revision().checked_next().map_err(|_| {
        WorkspaceRootDecisionError::RevisionOverflow {
            current: registered.revision(),
        }
    })?;
    Ok(WorkspaceRootDecision::Rebind {
        root: observed_root,
        observed_at,
        next_revision,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uuid::Uuid;

    use super::{
        RegisteredWorkspace, TimestampMillis, WorkspaceId, WorkspaceRevision, WorkspaceRoot,
        WorkspaceRootDecision, WorkspaceRootDecisionError, WorkspaceRootFingerprint,
        decide_workspace_root,
    };
    use crate::location::LocationId;

    fn workspace_id(value: u128) -> WorkspaceId {
        WorkspaceId::from_uuid(Uuid::from_u128(value))
    }

    fn location_id(value: u128) -> LocationId {
        LocationId::from_uuid(Uuid::from_u128(value))
    }

    fn root(path: &str) -> Result<WorkspaceRoot, Box<dyn std::error::Error>> {
        Ok(WorkspaceRoot::from_canonical(PathBuf::from(path))?)
    }

    fn fingerprint(value: u8) -> WorkspaceRootFingerprint {
        WorkspaceRootFingerprint::from_bytes([value; 16])
    }

    fn workspace_with(
        revision: WorkspaceRevision,
        workspace_root: WorkspaceRoot,
        root_fingerprint: WorkspaceRootFingerprint,
    ) -> Result<RegisteredWorkspace, Box<dyn std::error::Error>> {
        Ok(RegisteredWorkspace::from_parts_with_revision(
            workspace_id(1),
            location_id(2),
            workspace_root,
            root_fingerprint,
            TimestampMillis::new(10)?,
            TimestampMillis::new(11)?,
            revision,
        ))
    }

    #[test]
    fn workspace_root_is_absolute_and_fingerprint_round_trips()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(WorkspaceRoot::from_canonical(PathBuf::from("relative/path")).is_err());
        let root = root("/tmp/forge-workspace")?;
        assert_eq!(root.as_path(), std::path::Path::new("/tmp/forge-workspace"));
        let fingerprint = WorkspaceRootFingerprint::from_bytes([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ]);
        assert_eq!(
            fingerprint.into_bytes(),
            [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ]
        );
        Ok(())
    }

    #[test]
    fn revisions_validate_increment_and_report_overflow() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(WorkspaceRevision::INITIAL.get(), 1);
        assert!(WorkspaceRevision::new(0).is_err());
        assert_eq!(WorkspaceRevision::new(7)?.checked_next()?.get(), 8);
        assert!(WorkspaceRevision::new(i64::MAX)?.checked_next().is_err());
        assert_eq!(WorkspaceRevision::new(12)?.to_string(), "12");
        Ok(())
    }

    #[test]
    fn root_binding_confirms_rebinds_or_rejects_without_io()
    -> Result<(), Box<dyn std::error::Error>> {
        let registered = workspace_with(
            WorkspaceRevision::INITIAL,
            root("/tmp/old")?,
            fingerprint(7),
        )?;

        assert_eq!(
            decide_workspace_root(
                &registered,
                root("/tmp/old")?,
                fingerprint(7),
                TimestampMillis::new(20)?,
            )?,
            WorkspaceRootDecision::Confirmed,
        );

        let decision = decide_workspace_root(
            &registered,
            root("/tmp/new")?,
            fingerprint(7),
            TimestampMillis::new(21)?,
        )?;
        assert_eq!(
            decision,
            WorkspaceRootDecision::Rebind {
                root: root("/tmp/new")?,
                observed_at: TimestampMillis::new(21)?,
                next_revision: WorkspaceRevision::new(2)?,
            }
        );
        assert_eq!(decision.next_revision(), Some(WorkspaceRevision::new(2)?));

        let conflict = decide_workspace_root(
            &registered,
            root("/tmp/new")?,
            fingerprint(8),
            TimestampMillis::new(22)?,
        );
        assert!(matches!(
            conflict,
            Err(WorkspaceRootDecisionError::FingerprintMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn root_binding_reports_revision_overflow() -> Result<(), Box<dyn std::error::Error>> {
        let registered = workspace_with(
            WorkspaceRevision::new(i64::MAX)?,
            root("/tmp/old")?,
            fingerprint(9),
        )?;
        let result = decide_workspace_root(
            &registered,
            root("/tmp/new")?,
            fingerprint(9),
            TimestampMillis::new(23)?,
        );
        assert!(matches!(
            result,
            Err(WorkspaceRootDecisionError::RevisionOverflow { .. })
        ));
        Ok(())
    }
}
