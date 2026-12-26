use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use thiserror::Error;
use uuid::Uuid;

/// Maximum native-byte length accepted for one Workspace-relative path.
pub const MAX_WORKSPACE_RELATIVE_PATH_BYTES: usize = 4_096;

macro_rules! uuid_identity {
    ($name:ident, $error:ident, $message:literal) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(Uuid);

        impl $name {
            pub const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            pub const fn into_uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }

        impl FromStr for $name {
            type Err = $error;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(value)
                    .map(Self)
                    .map_err($error::InvalidUuid)
            }
        }

        #[derive(Debug, Error)]
        pub enum $error {
            #[error($message)]
            InvalidUuid(#[source] uuid::Error),
        }
    };
}

uuid_identity!(ChangeSetId, ChangeSetIdParseError, "invalid ChangeSet UUID");
uuid_identity!(
    FileMutationId,
    FileMutationIdParseError,
    "invalid file mutation UUID"
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChangeSetRevision(i64);

impl ChangeSetRevision {
    pub const fn new(value: i64) -> Result<Self, ChangeSetRevisionError> {
        if value < 1 {
            Err(ChangeSetRevisionError::Invalid { actual: value })
        } else {
            Ok(Self(value))
        }
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

impl fmt::Display for ChangeSetRevision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ChangeSetRevisionError {
    #[error("ChangeSet revision must be at least 1, got {actual}")]
    Invalid { actual: i64 },
}

/// Collision-resistant content digest used for file CAS and evidence linkage.
///
/// Hash computation belongs to the filesystem adapter. The domain preserves
/// only the fixed-width result and its canonical lower-hex wire form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileContentHash([u8; 32]);

impl FileContentHash {
    pub const BYTE_LEN: usize = 32;
    pub const HEX_LEN: usize = Self::BYTE_LEN * 2;
    pub const ALGORITHM: &str = "blake3-256";
    pub const ENCODED_LEN: usize = Self::ALGORITHM.len() + 1 + Self::HEX_LEN;

    pub const fn from_bytes(value: [u8; Self::BYTE_LEN]) -> Self {
        Self(value)
    }

    pub const fn into_bytes(self) -> [u8; Self::BYTE_LEN] {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; Self::BYTE_LEN] {
        &self.0
    }
}

impl fmt::Display for FileContentHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(Self::ALGORITHM)?;
        formatter.write_str(":")?;
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for FileContentHash {
    type Err = FileContentHashParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != Self::ENCODED_LEN {
            return Err(FileContentHashParseError::InvalidLength {
                actual: value.len(),
            });
        }
        let Some(hex) = value.strip_prefix("blake3-256:") else {
            return Err(FileContentHashParseError::InvalidAlgorithm);
        };
        let bytes = hex.as_bytes();
        let mut decoded = [0_u8; Self::BYTE_LEN];
        for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let high = decode_lower_hex(pair[0])?;
            let low = decode_lower_hex(pair[1])?;
            decoded[index] = (high << 4) | low;
        }
        Ok(Self(decoded))
    }
}

const fn decode_lower_hex(value: u8) -> Result<u8, FileContentHashParseError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(FileContentHashParseError::InvalidEncoding),
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum FileContentHashParseError {
    #[error("file content hash has {actual} encoded bytes; expected 75")]
    InvalidLength { actual: usize },
    #[error("file content hash algorithm must be blake3-256")]
    InvalidAlgorithm,
    #[error("file content hash must use canonical lower hexadecimal")]
    InvalidEncoding,
}

/// Canonical native Workspace-relative path.
///
/// Construction is lexical and performs no I/O. The filesystem adapter must
/// additionally validate every existing component and the Workspace root at
/// the moment an effect is performed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkspaceRelativePath(PathBuf);

impl WorkspaceRelativePath {
    pub fn new(path: PathBuf) -> Result<Self, WorkspaceRelativePathError> {
        let actual = path.as_os_str().as_encoded_bytes().len();
        if actual == 0 {
            return Err(WorkspaceRelativePathError::Empty);
        }
        if actual > MAX_WORKSPACE_RELATIVE_PATH_BYTES {
            return Err(WorkspaceRelativePathError::TooLong {
                actual,
                maximum: MAX_WORKSPACE_RELATIVE_PATH_BYTES,
            });
        }
        if path.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(WorkspaceRelativePathError::ContainsNul);
        }

        let mut canonical = PathBuf::new();
        for component in path.components() {
            match component {
                Component::Normal(value) => canonical.push(value),
                Component::Prefix(_)
                | Component::RootDir
                | Component::CurDir
                | Component::ParentDir => {
                    return Err(WorkspaceRelativePathError::NotConfined);
                }
            }
        }
        if canonical.as_os_str().is_empty() {
            return Err(WorkspaceRelativePathError::Empty);
        }
        if canonical.as_os_str().as_encoded_bytes() != path.as_os_str().as_encoded_bytes() {
            return Err(WorkspaceRelativePathError::NonCanonical);
        }
        Ok(Self(path))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }

    pub fn components(&self) -> impl Iterator<Item = &OsStr> {
        self.0.components().filter_map(|component| match component {
            Component::Normal(value) => Some(value),
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => None,
        })
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkspaceRelativePathError {
    #[error("Workspace-relative path is empty")]
    Empty,
    #[error("Workspace-relative path has {actual} native bytes; maximum is {maximum}")]
    TooLong { actual: usize, maximum: usize },
    #[error("Workspace-relative path is absolute or contains traversal")]
    NotConfined,
    #[error("Workspace-relative path is not in canonical lexical form")]
    NonCanonical,
    #[error("Workspace-relative path contains a NUL byte")]
    ContainsNul,
}

/// Byte count observed for a regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileByteCount(u64);

impl FileByteCount {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Exact path state used by CAS and `ChangeSet` derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilePathState {
    Absent,
    Regular {
        hash: FileContentHash,
        size: FileByteCount,
    },
}

impl FilePathState {
    pub const fn hash(self) -> Option<FileContentHash> {
        match self {
            Self::Absent => None,
            Self::Regular { hash, .. } => Some(hash),
        }
    }
}

/// Durable lifecycle of one `ChangeSet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeSetState {
    Starting,
    Applied,
    Failed,
}

/// Stable terminal reason recorded only when the adapter knows no effect was
/// committed. Uncertain outcomes intentionally remain `Starting` for recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileMutationFailureCode {
    InvalidPath,
    ProtectedPath,
    PathConflict,
    StaleWrite,
    CapacityExceeded,
    IoFailure,
}

/// File-system object classification from a no-follow metadata observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileEntryKind {
    Directory,
    RegularFile,
    SymbolicLink,
    Other,
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::str::FromStr;

    use super::*;

    fn hash(fill: u8) -> FileContentHash {
        FileContentHash::from_bytes([fill; FileContentHash::BYTE_LEN])
    }

    #[test]
    fn content_hash_round_trips_only_canonical_lower_hex() -> Result<(), Box<dyn std::error::Error>>
    {
        let original = hash(0xab);
        let encoded = original.to_string();
        assert_eq!(encoded.len(), FileContentHash::ENCODED_LEN);
        assert_eq!(FileContentHash::from_str(&encoded)?, original);
        assert!(FileContentHash::from_str(&encoded.to_uppercase()).is_err());
        assert!(FileContentHash::from_str("00").is_err());
        Ok(())
    }

    #[test]
    fn workspace_relative_path_rejects_escape_and_noncanonical_forms()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = WorkspaceRelativePath::new(PathBuf::from("src/lib.rs"))?;
        assert_eq!(valid.as_path(), Path::new("src/lib.rs"));
        for invalid in ["", "/tmp/x", "../x", "src/../x", "./x", "src//lib.rs", "x/"] {
            assert!(
                WorkspaceRelativePath::new(PathBuf::from(invalid)).is_err(),
                "{invalid}"
            );
        }
        Ok(())
    }
}
