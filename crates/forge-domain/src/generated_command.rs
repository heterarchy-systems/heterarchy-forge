//! Typed provenance for sealed project commands that can emit Forge-owned
//! generated artifacts.
//!
//! These values describe server-selected command semantics. They never carry
//! a program path, shell text, output directory, or caller-selected filename.

use crate::FileContentHash;

/// Closed semantic class for one server-owned project command descriptor.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectCommandClass {
    /// A Rust verification target that reads the Workspace and produces only
    /// disposable Rust-CI runtime output.
    Verify,
    /// A local macOS installer package emitted into the Forge-owned generated
    /// output cache. It never writes the user Workspace or installs the app.
    GeneratedPackage,
}

/// Fixed-width digest of one exact discovered command catalog snapshot.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProjectCommandCatalogFingerprint(FileContentHash);

impl ProjectCommandCatalogFingerprint {
    pub const fn from_hash(value: FileContentHash) -> Self {
        Self(value)
    }

    pub const fn hash(self) -> FileContentHash {
        self.0
    }
}

/// Immutable evidence that an execution was resolved from one exact
/// server-owned project-command catalog snapshot.
///
/// The class and fingerprint are recorded together: a fingerprint without its
/// semantic class could otherwise be reinterpreted by a later command catalog.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProjectCommandEvidence {
    class: ProjectCommandClass,
    catalog_fingerprint: ProjectCommandCatalogFingerprint,
}

impl ProjectCommandEvidence {
    pub const fn new(
        class: ProjectCommandClass,
        catalog_fingerprint: ProjectCommandCatalogFingerprint,
    ) -> Self {
        Self {
            class,
            catalog_fingerprint,
        }
    }

    pub const fn class(self) -> ProjectCommandClass {
        self.class
    }

    pub const fn catalog_fingerprint(self) -> ProjectCommandCatalogFingerprint {
        self.catalog_fingerprint
    }
}
