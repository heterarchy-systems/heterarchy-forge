//! Canonical, bounded correlation tokens for discovered Workspace candidates.
//!
//! Pure data and wire codec with zero filesystem I/O.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use forge_domain::{LocationId, LocationRevision};
use thiserror::Error;
use uuid::Uuid;

const MAX_LOCATOR_WIRE_BYTES: usize = 4_096;
const MAX_LOCATOR_PATH_BYTES: usize = 1_024;
const MAX_LOCATOR_ENCODED_PATH_BYTES: usize = 1_368;
const LOCATOR_VERSION: &str = "hf1";

/// Canonical, bounded correlation token for a discovered Workspace candidate.
///
/// The wire form is `hf1:<location-uuid>:<revision>:<base64url-path>`. The
/// path component is encoded from its native Unix bytes, not from a lossy
/// UTF-8 display label. Only the Location root (`.`) and one direct child
/// are valid paths. A locator never grants authority by itself.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkspaceLocator {
    location_id: LocationId,
    expected_revision: LocationRevision,
    relative_root: PathBuf,
}

impl WorkspaceLocator {
    pub fn new(
        location_id: LocationId,
        expected_revision: LocationRevision,
        relative_root: impl AsRef<Path>,
    ) -> Result<Self, WorkspaceLocatorError> {
        Ok(Self {
            location_id,
            expected_revision,
            relative_root: validate_locator_path(relative_root.as_ref())?.to_path_buf(),
        })
    }

    pub const fn location_id(&self) -> LocationId {
        self.location_id
    }

    pub const fn expected_revision(&self) -> LocationRevision {
        self.expected_revision
    }

    pub fn relative_root(&self) -> &Path {
        &self.relative_root
    }

    pub fn encode(&self) -> String {
        format!(
            "{LOCATOR_VERSION}:{}:{}:{}",
            self.location_id,
            self.expected_revision,
            URL_SAFE_NO_PAD.encode(self.relative_root.as_os_str().as_bytes())
        )
    }

    pub fn decode(value: &str) -> Result<Self, WorkspaceLocatorError> {
        if value.is_empty() {
            return Err(WorkspaceLocatorError::Empty);
        }
        if value.len() > MAX_LOCATOR_WIRE_BYTES {
            return Err(WorkspaceLocatorError::WireTooLong {
                actual: value.len(),
                maximum: MAX_LOCATOR_WIRE_BYTES,
            });
        }
        let mut fields = value.split(':');
        let (
            Some(version),
            Some(location_text),
            Some(revision_text),
            Some(encoded_relative_root),
            None,
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            return Err(WorkspaceLocatorError::MalformedWire);
        };
        if version != LOCATOR_VERSION {
            return Err(WorkspaceLocatorError::MalformedWire);
        }

        let location_id = Uuid::parse_str(location_text)
            .map(LocationId::from_uuid)
            .map_err(|_| WorkspaceLocatorError::InvalidLocationId)?;
        if location_id.to_string() != location_text {
            return Err(WorkspaceLocatorError::NonCanonicalLocationId);
        }
        let revision_value = revision_text
            .parse::<i64>()
            .map_err(|_| WorkspaceLocatorError::InvalidRevision)?;
        let expected_revision = LocationRevision::new(revision_value)
            .map_err(|_| WorkspaceLocatorError::InvalidRevision)?;
        if expected_revision.to_string() != revision_text {
            return Err(WorkspaceLocatorError::NonCanonicalRevision);
        }
        Ok(Self {
            location_id,
            expected_revision,
            relative_root: decode_locator_path(encoded_relative_root)?,
        })
    }
}

fn decode_locator_path(encoded: &str) -> Result<PathBuf, WorkspaceLocatorError> {
    if encoded.is_empty() {
        return Err(WorkspaceLocatorError::EncodedPathEmpty);
    }
    if encoded.len() > MAX_LOCATOR_ENCODED_PATH_BYTES {
        return Err(WorkspaceLocatorError::EncodedPathTooLong {
            actual: encoded.len(),
            maximum: MAX_LOCATOR_ENCODED_PATH_BYTES,
        });
    }
    // This engine refuses padding and non-zero trailing bits, so a path has one encoding.
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| WorkspaceLocatorError::MalformedEncodedPath)?;
    Ok(validate_locator_path(Path::new(OsStr::from_bytes(&bytes)))?.to_path_buf())
}

fn validate_locator_path(path: &Path) -> Result<&Path, WorkspaceLocatorError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(WorkspaceLocatorError::PathEmpty);
    }
    if bytes.len() > MAX_LOCATOR_PATH_BYTES {
        return Err(WorkspaceLocatorError::PathTooLong {
            actual: bytes.len(),
            maximum: MAX_LOCATOR_PATH_BYTES,
        });
    }
    if bytes.contains(&0) {
        return Err(WorkspaceLocatorError::PathContainsNul);
    }
    if bytes == b"." {
        return Ok(path);
    }
    if bytes[0] == b'/' {
        return Err(WorkspaceLocatorError::AbsolutePath);
    }
    if bytes.contains(&b'/') {
        return Err(WorkspaceLocatorError::MultiComponentPath);
    }
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(path),
        (Some(Component::ParentDir), None) => Err(WorkspaceLocatorError::TraversalPath),
        (Some(Component::CurDir), None) => Err(WorkspaceLocatorError::NonCanonicalPath),
        _ => Err(WorkspaceLocatorError::InvalidPath),
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkspaceLocatorError {
    #[error("Workspace locator must not be empty")]
    Empty,
    #[error("Workspace locator wire value is malformed")]
    MalformedWire,
    #[error("Workspace locator wire value has {actual} bytes; maximum is {maximum}")]
    WireTooLong { actual: usize, maximum: usize },
    #[error("Workspace locator contains an invalid Location id")]
    InvalidLocationId,
    #[error("Workspace locator Location id is not canonical")]
    NonCanonicalLocationId,
    #[error("Workspace locator contains an invalid Location revision")]
    InvalidRevision,
    #[error("Workspace locator Location revision is not canonical")]
    NonCanonicalRevision,
    #[error("Workspace locator path encoding must not be empty")]
    EncodedPathEmpty,
    #[error("Workspace locator path encoding is malformed")]
    MalformedEncodedPath,
    #[error("Workspace locator path encoding has {actual} bytes; maximum is {maximum}")]
    EncodedPathTooLong { actual: usize, maximum: usize },
    #[error("Workspace locator path must not be empty")]
    PathEmpty,
    #[error("Workspace locator path has {actual} bytes; maximum is {maximum}")]
    PathTooLong { actual: usize, maximum: usize },
    #[error("Workspace locator path contains a NUL byte")]
    PathContainsNul,
    #[error("Workspace locator path must be relative")]
    AbsolutePath,
    #[error("Workspace locator path must contain only one direct child component")]
    MultiComponentPath,
    #[error("Workspace locator path contains traversal")]
    TraversalPath,
    #[error("Workspace locator path is not canonical")]
    NonCanonicalPath,
    #[error("Workspace locator path is invalid")]
    InvalidPath,
}

#[cfg(test)]
mod tests {
    use forge_domain::{LocationId, LocationRevision};
    use uuid::Uuid;

    use super::{WorkspaceLocator, WorkspaceLocatorError};

    #[test]
    fn locator_rejects_malformed_noncanonical_oversized_and_unsafe_paths()
    -> Result<(), WorkspaceLocatorError> {
        let id = LocationId::from_uuid(Uuid::from_u128(1));
        let locator = |path| WorkspaceLocator::new(id, LocationRevision::INITIAL, path);
        assert!(matches!(
            locator("/absolute"),
            Err(WorkspaceLocatorError::AbsolutePath)
        ));
        assert!(matches!(
            locator("../escape"),
            Err(WorkspaceLocatorError::MultiComponentPath | WorkspaceLocatorError::TraversalPath)
        ));
        assert!(matches!(
            locator("one/two"),
            Err(WorkspaceLocatorError::MultiComponentPath)
        ));

        let canonical = locator("child")?;
        assert_eq!(canonical.encode(), format!("hf1:{id}:1:Y2hpbGQ"));
        assert_eq!(WorkspaceLocator::decode(&canonical.encode())?, canonical);
        // Padding and non-zero trailing bits would give one path a second spelling.
        for encoded_path in ["Y2hpbGQ=", "aR"] {
            assert!(matches!(
                WorkspaceLocator::decode(&format!("hf1:{id}:1:{encoded_path}")),
                Err(WorkspaceLocatorError::MalformedEncodedPath)
            ));
        }
        assert!(matches!(
            WorkspaceLocator::decode(&"x".repeat(4_097)),
            Err(WorkspaceLocatorError::WireTooLong { .. })
        ));
        Ok(())
    }
}
