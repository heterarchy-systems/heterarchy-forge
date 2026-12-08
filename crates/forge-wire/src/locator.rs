//! Canonical, bounded correlation tokens for discovered Workspace candidates.
//!
//! Pure data and wire codec with zero filesystem I/O.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use base64::Engine;
use forge_domain::{LocationId, LocationRevision};
use thiserror::Error;

const MAX_LOCATOR_WIRE_BYTES: usize = 4_096;
const MAX_LOCATOR_PATH_BYTES: usize = 1_024;
const MAX_LOCATOR_ENCODED_PATH_BYTES: usize = 1_368;
const LOCATOR_VERSION: &str = "hf1";

/// Opaque native-path key for re-resolving a previously discovered candidate.
///
/// The constructor remains hidden so callers obtain keys only from an actual
/// discovery result. A later scan must still resolve the key again before any
/// effect; possession of this value is not a capability or Workspace authority.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkspaceCandidateKey {
    location_id: LocationId,
    relative_root: PathBuf,
}

impl WorkspaceCandidateKey {
    /// Project the registered Location root into correlation state.
    ///
    /// This never grants filesystem authority: effectful callers must still
    /// resolve the key through the current Location revision and live scan.
    pub fn location_root(location_id: LocationId) -> Self {
        Self {
            location_id,
            relative_root: PathBuf::from("."),
        }
    }

    #[doc(hidden)]
    pub fn from_discovered_parts(location_id: LocationId, relative_root: PathBuf) -> Self {
        Self {
            location_id,
            relative_root,
        }
    }

    pub const fn location_id(&self) -> LocationId {
        self.location_id
    }

    pub fn relative_root(&self) -> &Path {
        &self.relative_root
    }

    /// Bind this opaque candidate key to the exact Location revision observed
    /// by the discovery caller. The resulting locator is correlation data,
    /// not a capability; service resolution re-scans and revalidates it.
    pub fn locator(
        &self,
        expected_revision: LocationRevision,
    ) -> Result<WorkspaceLocator, WorkspaceLocatorError> {
        WorkspaceLocator::from_candidate_key(self, expected_revision)
    }
}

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
    encoded_relative_root: String,
    relative_root: PathBuf,
}

impl WorkspaceLocator {
    pub fn new(
        location_id: LocationId,
        expected_revision: LocationRevision,
        relative_root: impl AsRef<Path>,
    ) -> Result<Self, WorkspaceLocatorError> {
        let relative_root = validate_locator_path(relative_root.as_ref())?.to_path_buf();
        let encoded_relative_root = encode_locator_path(&relative_root)?;
        Ok(Self {
            location_id,
            expected_revision,
            encoded_relative_root,
            relative_root,
        })
    }

    pub fn from_candidate_key(
        key: &WorkspaceCandidateKey,
        expected_revision: LocationRevision,
    ) -> Result<Self, WorkspaceLocatorError> {
        Self::new(key.location_id, expected_revision, &key.relative_root)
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

    pub fn relative_root_bytes(&self) -> &[u8] {
        self.relative_root.as_os_str().as_bytes()
    }

    pub fn encoded_relative_root(&self) -> &str {
        &self.encoded_relative_root
    }

    pub fn encode(&self) -> String {
        format!(
            "{LOCATOR_VERSION}:{}:{}:{}",
            self.location_id, self.expected_revision, self.encoded_relative_root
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
        let Some(version) = fields.next() else {
            return Err(WorkspaceLocatorError::MalformedWire);
        };
        let Some(location_text) = fields.next() else {
            return Err(WorkspaceLocatorError::MalformedWire);
        };
        let Some(revision_text) = fields.next() else {
            return Err(WorkspaceLocatorError::MalformedWire);
        };
        let Some(encoded_relative_root) = fields.next() else {
            return Err(WorkspaceLocatorError::MalformedWire);
        };
        if fields.next().is_some() || version != LOCATOR_VERSION {
            return Err(WorkspaceLocatorError::MalformedWire);
        }

        let location_id = LocationId::from_str(location_text)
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
        let relative_root = decode_locator_path(encoded_relative_root)?;
        let locator = Self {
            location_id,
            expected_revision,
            encoded_relative_root: encoded_relative_root.to_owned(),
            relative_root,
        };
        if locator.encode() != value {
            return Err(WorkspaceLocatorError::NonCanonicalWire);
        }
        Ok(locator)
    }

    pub fn candidate_key(&self) -> WorkspaceCandidateKey {
        WorkspaceCandidateKey {
            location_id: self.location_id,
            relative_root: self.relative_root.clone(),
        }
    }
}

impl fmt::Display for WorkspaceLocator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.encode())
    }
}

impl FromStr for WorkspaceLocator {
    type Err = WorkspaceLocatorError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::decode(value)
    }
}

impl TryFrom<(&WorkspaceCandidateKey, LocationRevision)> for WorkspaceLocator {
    type Error = WorkspaceLocatorError;

    fn try_from(value: (&WorkspaceCandidateKey, LocationRevision)) -> Result<Self, Self::Error> {
        Self::from_candidate_key(value.0, value.1)
    }
}

impl TryFrom<(WorkspaceCandidateKey, LocationRevision)> for WorkspaceLocator {
    type Error = WorkspaceLocatorError;

    fn try_from(value: (WorkspaceCandidateKey, LocationRevision)) -> Result<Self, Self::Error> {
        Self::from_candidate_key(&value.0, value.1)
    }
}

fn encode_locator_path(path: &Path) -> Result<String, WorkspaceLocatorError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > MAX_LOCATOR_PATH_BYTES {
        return Err(WorkspaceLocatorError::PathTooLong {
            actual: bytes.len(),
            maximum: MAX_LOCATOR_PATH_BYTES,
        });
    }
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    if encoded.len() > MAX_LOCATOR_ENCODED_PATH_BYTES {
        return Err(WorkspaceLocatorError::EncodedPathTooLong {
            actual: encoded.len(),
            maximum: MAX_LOCATOR_ENCODED_PATH_BYTES,
        });
    }
    Ok(encoded)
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
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| WorkspaceLocatorError::MalformedEncodedPath)?;
    if bytes.len() > MAX_LOCATOR_PATH_BYTES {
        return Err(WorkspaceLocatorError::PathTooLong {
            actual: bytes.len(),
            maximum: MAX_LOCATOR_PATH_BYTES,
        });
    }
    let canonical = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
    if canonical != encoded {
        return Err(WorkspaceLocatorError::NonCanonicalEncodedPath);
    }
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
    #[error("Workspace locator wire value is not canonical")]
    NonCanonicalWire,
    #[error("Workspace locator path encoding must not be empty")]
    EncodedPathEmpty,
    #[error("Workspace locator path encoding is malformed")]
    MalformedEncodedPath,
    #[error("Workspace locator path encoding is not canonical")]
    NonCanonicalEncodedPath,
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
