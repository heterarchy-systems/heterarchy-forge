//! Deterministic identity and manifest for frozen verification input.

use std::fmt;

use std::str::FromStr;

use thiserror::Error;
use uuid::Uuid;

use crate::{FileContentHash, FileContentHashParseError};

pub const MAX_VERIFICATION_INPUT_FILES: usize = 4_096;
pub const MAX_VERIFICATION_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Opaque snapshot identity; generation belongs to the calling effect boundary.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerificationInputId(Uuid);

impl VerificationInputId {
    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }
    pub const fn into_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for VerificationInputId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for VerificationInputId {
    type Err = VerificationInputIdError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let id = Uuid::parse_str(value).map_err(VerificationInputIdError::InvalidUuid)?;
        if id.hyphenated().to_string() != value {
            return Err(VerificationInputIdError::NonCanonical);
        }
        Ok(Self(id))
    }
}

#[derive(Debug, Error)]
pub enum VerificationInputIdError {
    #[error("verification input identity is invalid")]
    InvalidUuid(#[source] uuid::Error),
    #[error("verification input identity must be canonical lowercase UUID text")]
    NonCanonical,
}

/// Coverage/manifest policy is persisted; an unknown policy is never guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationInputPolicy {
    V1,
}

impl VerificationInputPolicy {
    pub const fn version(self) -> u32 {
        match self {
            Self::V1 => 1,
        }
    }
    pub const fn from_version(value: u32) -> Result<Self, VerificationInputManifestError> {
        match value {
            1 => Ok(Self::V1),
            _ => Err(VerificationInputManifestError::UnsupportedPolicy),
        }
    }
}

/// Manifest fingerprint, deliberately distinct from an individual file hash.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerificationInputFingerprint([u8; 32]);

impl VerificationInputFingerprint {
    pub const fn from_bytes(value: [u8; 32]) -> Self {
        Self(value)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for VerificationInputFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        FileContentHash::from_bytes(self.0).fmt(f)
    }
}

impl FromStr for VerificationInputFingerprint {
    type Err = VerificationInputFingerprintError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let hash = FileContentHash::from_str(value).map_err(VerificationInputFingerprintError)?;
        Ok(Self(*hash.as_bytes()))
    }
}

#[derive(Debug, Error)]
#[error("verification input fingerprint is invalid")]
pub struct VerificationInputFingerprintError(#[source] FileContentHashParseError);

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum VerificationInputManifestError {
    #[error("verification input policy is unsupported")]
    UnsupportedPolicy,
}
