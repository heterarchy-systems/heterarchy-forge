use thiserror::Error;

use crate::{DiffByteCount, DiffId, DiffPayloadHash};

const MAX_ARTIFACT_INVENTORY_RESULTS: u32 = 1_024;
const MAX_ARTIFACT_NAME_BYTES: usize = 255;

/// Bounded descriptor inventory size for Diff artifact doctor/cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiffArtifactInventoryLimit(u32);

impl DiffArtifactInventoryLimit {
    pub const DEFAULT: Self = Self(256);

    pub const fn new(value: u32) -> Result<Self, DiffRetentionBoundError> {
        if value == 0 || value > MAX_ARTIFACT_INVENTORY_RESULTS {
            Err(DiffRetentionBoundError::InventoryLimit {
                actual: value,
                maximum: MAX_ARTIFACT_INVENTORY_RESULTS,
            })
        } else {
            Ok(Self(value))
        }
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DiffRetentionBoundError {
    #[error("Diff artifact inventory limit {actual} is outside 1..={maximum}")]
    InventoryLimit { actual: u32, maximum: u32 },
}

/// Native single-component artifact name retained without lossy conversion.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DiffArtifactInventoryName(Vec<u8>);

impl DiffArtifactInventoryName {
    pub fn new(value: Vec<u8>) -> Result<Self, DiffArtifactInventoryNameError> {
        if value.is_empty()
            || value.len() > MAX_ARTIFACT_NAME_BYTES
            || value == b"."
            || value == b".."
            || value.iter().any(|byte| matches!(*byte, 0 | b'/'))
        {
            Err(DiffArtifactInventoryNameError::Invalid)
        } else {
            Ok(Self(value))
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DiffArtifactInventoryNameError {
    #[error("Diff artifact inventory name is invalid")]
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DiffArtifactInvalidReason {
    Symlink,
    NonRegular,
    Hardlink,
}

/// Descriptor-observed Diff-directory entry that is not eligible for the
/// hash-bound artifact inventory or deletion authority.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffArtifactInvalidInventoryEntry {
    name: DiffArtifactInventoryName,
    diff_id: Option<DiffId>,
    reason: DiffArtifactInvalidReason,
}

impl DiffArtifactInvalidInventoryEntry {
    pub const fn new(
        name: DiffArtifactInventoryName,
        diff_id: Option<DiffId>,
        reason: DiffArtifactInvalidReason,
    ) -> Self {
        Self {
            name,
            diff_id,
            reason,
        }
    }

    pub const fn name(&self) -> &DiffArtifactInventoryName {
        &self.name
    }

    pub const fn diff_id(&self) -> Option<DiffId> {
        self.diff_id
    }

    pub const fn reason(&self) -> DiffArtifactInvalidReason {
        self.reason
    }
}

/// Hash-bound descriptor inventory entry used for orphan diagnosis and
/// explicit cleanup.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffArtifactInventoryEntry {
    name: DiffArtifactInventoryName,
    diff_id: Option<DiffId>,
    compressed_hash: DiffPayloadHash,
    compressed_size: DiffByteCount,
}

impl DiffArtifactInventoryEntry {
    pub const fn new(
        name: DiffArtifactInventoryName,
        diff_id: Option<DiffId>,
        compressed_hash: DiffPayloadHash,
        compressed_size: DiffByteCount,
    ) -> Self {
        Self {
            name,
            diff_id,
            compressed_hash,
            compressed_size,
        }
    }

    pub const fn name(&self) -> &DiffArtifactInventoryName {
        &self.name
    }

    pub const fn diff_id(&self) -> Option<DiffId> {
        self.diff_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_bounds_and_native_names_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(DiffArtifactInventoryLimit::new(1_024)?.get(), 1_024);
        assert!(DiffArtifactInventoryName::new(Vec::new()).is_err());
        assert!(DiffArtifactInventoryName::new(b"../escape".to_vec()).is_err());
        assert_eq!(
            DiffArtifactInventoryName::new(b"diff_safe.diff.zst".to_vec())?.as_bytes(),
            b"diff_safe.diff.zst"
        );
        Ok(())
    }
}
