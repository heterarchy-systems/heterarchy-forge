//! Bounded read access to the immutable evidence attributed to one DAG node.

use forge_domain::{DagNodeId, DagRevisionNumber, GoalEvidenceRef, GoalId, TimestampMillis};
use thiserror::Error;

/// Maximum number of node-evidence entries returned by one page.
pub const MAX_DAG_NODE_EVIDENCE_PAGE_SIZE: usize = 128;

pub use forge_wire::DagNodeEvidenceScope;

/// One canonical Goal evidence reference and the timestamp at which it was
/// associated with the selected DAG node.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagNodeEvidenceEntry {
    evidence: GoalEvidenceRef,
    associated_at: TimestampMillis,
}

impl DagNodeEvidenceEntry {
    pub(crate) const fn new(evidence: GoalEvidenceRef, associated_at: TimestampMillis) -> Self {
        Self {
            evidence,
            associated_at,
        }
    }

    pub const fn evidence(&self) -> GoalEvidenceRef {
        self.evidence
    }

    pub const fn associated_at(&self) -> TimestampMillis {
        self.associated_at
    }
}

/// Cursor for the next page of one exact DAG node scope.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagNodeEvidenceCursor {
    scope: DagNodeEvidenceScope,
    entry: DagNodeEvidenceEntry,
}

impl DagNodeEvidenceCursor {
    pub const fn new(
        scope: DagNodeEvidenceScope,
        associated_at: TimestampMillis,
        evidence: GoalEvidenceRef,
    ) -> Self {
        Self {
            scope,
            entry: DagNodeEvidenceEntry::new(evidence, associated_at),
        }
    }

    pub const fn scope(self) -> DagNodeEvidenceScope {
        self.scope
    }

    pub const fn associated_at(self) -> TimestampMillis {
        self.entry.associated_at
    }

    pub const fn evidence(self) -> GoalEvidenceRef {
        self.entry.evidence
    }
}

/// One bounded page of immutable node-evidence references.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeEvidencePage {
    scope: DagNodeEvidenceScope,
    entries: Vec<DagNodeEvidenceEntry>,
    next_cursor: Option<DagNodeEvidenceCursor>,
}

impl DagNodeEvidencePage {
    pub const fn scope(&self) -> DagNodeEvidenceScope {
        self.scope
    }

    pub fn entries(&self) -> &[DagNodeEvidenceEntry] {
        &self.entries
    }

    pub const fn next_cursor(&self) -> Option<DagNodeEvidenceCursor> {
        self.next_cursor
    }

    /// Whether another page exists after this one.
    pub const fn truncated(&self) -> bool {
        self.next_cursor.is_some()
    }
}

#[derive(Debug, Error)]
pub enum DagNodeEvidenceError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Goal(#[from] crate::GoalStoreError),
    #[error("DAG node evidence limit {limit} is outside 1..={maximum}")]
    InvalidLimit { limit: usize, maximum: usize },
    #[error("DAG node evidence cursor does not match the requested scope")]
    CursorScopeMismatch,
    #[error("DAG revision {dag_revision:?} is missing for Goal {goal_id}")]
    DagRevisionMissing {
        goal_id: GoalId,
        dag_revision: DagRevisionNumber,
    },
    #[error("DAG node {node_id} is missing from Goal {goal_id} revision {dag_revision:?}")]
    NodeMissing {
        goal_id: GoalId,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
    },
    #[error("DAG node evidence limit exceeds SQLite integer range")]
    IntegerOverflow,
}
