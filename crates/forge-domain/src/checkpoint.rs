use std::fmt;
use std::str::FromStr;

use thiserror::Error;
use uuid::Uuid;

const SHA1_BYTES: usize = 20;
const SHA1_HEX_BYTES: usize = SHA1_BYTES * 2;
const SHA1_ENCODED_BYTES: usize = "sha1:".len() + SHA1_HEX_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheckpointId(Uuid);

impl CheckpointId {
    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for CheckpointId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for CheckpointId {
    type Err = CheckpointIdParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value)
            .map(Self)
            .map_err(CheckpointIdParseError::InvalidUuid)
    }
}

#[derive(Debug, Error)]
pub enum CheckpointIdParseError {
    #[error("invalid Checkpoint UUID")]
    InvalidUuid(#[source] uuid::Error),
}

/// Git object format supported by the checkpoint cleanup adapter.
///
/// The adapter must explicitly query Git and reject any other repository
/// object format before it inspects or deletes a checkpoint ref.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GitObjectFormat {
    Sha1,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GitObjectId([u8; SHA1_BYTES]);

impl GitObjectId {
    pub const BYTE_LEN: usize = SHA1_BYTES;
    pub const ENCODED_LEN: usize = SHA1_ENCODED_BYTES;

    pub const fn from_sha1_bytes(value: [u8; SHA1_BYTES]) -> Self {
        Self(value)
    }

    pub const fn format(self) -> GitObjectFormat {
        GitObjectFormat::Sha1
    }

    pub const fn as_bytes(&self) -> &[u8; SHA1_BYTES] {
        &self.0
    }
}

impl fmt::Debug for GitObjectId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitObjectId")
            .field("format", &self.format())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for GitObjectId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("sha1:")?;
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for GitObjectId {
    type Err = GitObjectIdParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != SHA1_ENCODED_BYTES {
            return Err(GitObjectIdParseError::InvalidLength {
                actual: value.len(),
            });
        }
        let Some(hex) = value.strip_prefix("sha1:") else {
            return Err(GitObjectIdParseError::UnsupportedFormat);
        };
        let mut decoded = [0_u8; SHA1_BYTES];
        for (index, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            decoded[index] = (decode_lower_hex(pair[0])? << 4) | decode_lower_hex(pair[1])?;
        }
        Ok(Self(decoded))
    }
}

const fn decode_lower_hex(value: u8) -> Result<u8, GitObjectIdParseError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(GitObjectIdParseError::InvalidEncoding),
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum GitObjectIdParseError {
    #[error("Git object identifier has {actual} encoded bytes; expected 45")]
    InvalidLength { actual: usize },
    #[error("Git object format is unsupported")]
    UnsupportedFormat,
    #[error("Git object identifier must use canonical lower hexadecimal")]
    InvalidEncoding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GitBlobId(GitObjectId);

impl GitBlobId {
    pub const fn from_sha1_bytes(value: [u8; SHA1_BYTES]) -> Self {
        Self(GitObjectId::from_sha1_bytes(value))
    }

    pub const fn object_id(self) -> GitObjectId {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GitCommitId(GitObjectId);

impl GitCommitId {
    pub const fn from_sha1_bytes(value: [u8; SHA1_BYTES]) -> Self {
        Self(GitObjectId::from_sha1_bytes(value))
    }

    pub const fn object_id(self) -> GitObjectId {
        self.0
    }
}

/// Sanitized regular-file permission bits preserved by checkpoint records.
/// File type, set-id, sticky, ACL, xattr, and platform flags are deliberately
/// excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheckpointFileMode(u16);

impl CheckpointFileMode {
    pub const MAX: u16 = 0o777;

    pub const fn new(value: u16) -> Result<Self, CheckpointFileModeError> {
        if value & !Self::MAX == 0 {
            Ok(Self(value))
        } else {
            Err(CheckpointFileModeError::UnsupportedBits { actual: value })
        }
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointFileModeError {
    #[error("Checkpoint file mode {actual:#o} contains unsupported bits")]
    UnsupportedBits { actual: u16 },
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn git_object_ids_are_format_explicit_canonical_and_redacted_in_debug()
    -> Result<(), Box<dyn std::error::Error>> {
        let id = GitObjectId::from_sha1_bytes([0xab; SHA1_BYTES]);
        let encoded = format!("{id}");
        assert_eq!(encoded, format!("sha1:{}", "ab".repeat(SHA1_BYTES)));
        assert_eq!(GitObjectId::from_str(&encoded)?, id);
        assert!(!format!("{id:?}").contains(&"ab".repeat(4)));
        assert!(matches!(
            GitObjectId::from_str(&encoded.to_uppercase()),
            Err(GitObjectIdParseError::UnsupportedFormat | GitObjectIdParseError::InvalidEncoding)
        ));
        assert!(matches!(
            GitObjectId::from_str(&format!("sha256:{}", "00".repeat(32))),
            Err(GitObjectIdParseError::InvalidLength { .. })
        ));
        Ok(())
    }

    #[test]
    fn checkpoint_modes_reject_file_type_and_privileged_bits() {
        assert_eq!(
            CheckpointFileMode::new(0o755).map(CheckpointFileMode::get),
            Ok(0o755)
        );
        assert!(matches!(
            CheckpointFileMode::new(0o4755),
            Err(CheckpointFileModeError::UnsupportedBits { .. })
        ));
        assert!(CheckpointFileMode::new(0o1000).is_err());
        assert!(CheckpointFileMode::new(0o2000).is_err());
    }
}
