//! Cataloged verification command enforcement and adaptive per-`(workspace, command)`
//! verification timeout policy (`2-7d`).
//!
//! Policy contract:
//! - Only cataloged verification command identities (`ExecutionCommandId`) may
//!   be queried or recorded; unregistered IDs and raw shell strings fail closed.
//! - Each `(WorkspaceId, ExecutionCommandId)` tracks a bounded rolling window
//!   (default 32 samples) of recent successful verification durations (ms).
//! - Fewer than 3 samples returns [`COLD_START_VERIFICATION_TIMEOUT_MS`] (`120s`,
//!   clamped to `[min, max]`).
//! - With at least 3 samples, computes exact nearest-rank `p95` (`ceil(0.95 * n)`
//!   over sorted durations) and returns `clamp(3 * p95_ms, 60_000, 600_000)`
//!   using saturating arithmetic.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use forge_domain::{
    ExecutionCommandId, ExecutionCommandIdError, ExecutionTimeoutError, ExecutionTimeoutMillis,
    WorkspaceId,
};
use thiserror::Error;

/// Minimum adaptive verification timeout floor (60 seconds).
pub const MIN_VERIFICATION_TIMEOUT_MS: u64 = 60_000;
/// Maximum adaptive verification timeout ceiling (600 seconds / 10 minutes).
pub const MAX_VERIFICATION_TIMEOUT_MS: u64 = 600_000;
/// Cold-start verification timeout when fewer than 3 samples exist (120 seconds).
pub const COLD_START_VERIFICATION_TIMEOUT_MS: u64 = 120_000;
/// Minimum number of successful samples before switching from cold-start to empirical `p95`.
pub const MIN_VERIFICATION_LATENCY_SAMPLES: usize = 3;
/// Default rolling sample count retained per `(WorkspaceId, ExecutionCommandId)`.
pub const DEFAULT_VERIFICATION_LATENCY_WINDOW_CAPACITY: usize = 32;
/// Default maximum number of `(WorkspaceId, ExecutionCommandId)` windows retained in memory.
pub const DEFAULT_MAX_TRACKED_VERIFICATION_WINDOWS: usize = 256;
/// Multiplier applied to empirical `p95` verification duration (`3 * p95`).
pub const VERIFICATION_TIMEOUT_P95_MULTIPLIER: u64 = 3;

/// Typed fail-closed error from verification command catalog validation or
/// adaptive timeout computation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerificationTimeoutError {
    #[error("raw shell commands are forbidden in cataloged verification execution")]
    RawShellCommandForbidden,
    #[error("invalid verification command id: {0}")]
    InvalidCommandId(#[from] ExecutionCommandIdError),
    #[error(
        "verification command id {command_id:?} is not registered in the active verification catalog"
    )]
    UnregisteredCommandId { command_id: String },
    #[error(
        "invalid verification timeout bounds: min={min_ms}ms, cold_start={cold_start_ms}ms, max={max_ms}ms"
    )]
    InvalidBounds {
        min_ms: u64,
        cold_start_ms: u64,
        max_ms: u64,
    },
    #[error("invalid verification latency window capacity: {capacity}")]
    InvalidWindowCapacity { capacity: usize },
    #[error("computed verification timeout {timeout_ms}ms exceeds execution timeout limits")]
    TimeoutOutOfRange {
        timeout_ms: u64,
        #[source]
        source: ExecutionTimeoutError,
    },
}

/// Stable key partitioning rolling verification latency history.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerificationTimeoutKey {
    workspace_id: WorkspaceId,
    command_id: ExecutionCommandId,
}

impl VerificationTimeoutKey {
    pub fn new(workspace_id: WorkspaceId, command_id: ExecutionCommandId) -> Self {
        Self {
            workspace_id,
            command_id,
        }
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn command_id(&self) -> &ExecutionCommandId {
        &self.command_id
    }
}

/// Basis for an adaptive verification timeout decision.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationTimeoutSource {
    ColdStart { sample_count: usize },
    EmpiricalP95 { sample_count: usize, p95_ms: u64 },
}

/// Resolved bounded verification timeout and provenance of the calculation.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationTimeoutDecision {
    timeout: ExecutionTimeoutMillis,
    source: VerificationTimeoutSource,
}

impl VerificationTimeoutDecision {
    pub const fn timeout(&self) -> ExecutionTimeoutMillis {
        self.timeout
    }

    pub const fn timeout_ms(&self) -> u64 {
        self.timeout.get()
    }

    pub const fn source(&self) -> VerificationTimeoutSource {
        self.source
    }
}

/// Bounded rolling sample window of recent successful verification durations
/// (in milliseconds) for one `(WorkspaceId, ExecutionCommandId)` pair.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationLatencyWindow {
    capacity: usize,
    samples_ms: VecDeque<u64>,
}

impl VerificationLatencyWindow {
    pub fn new(capacity: usize) -> Result<Self, VerificationTimeoutError> {
        if capacity == 0 {
            return Err(VerificationTimeoutError::InvalidWindowCapacity { capacity });
        }
        Ok(Self {
            capacity,
            samples_ms: VecDeque::with_capacity(capacity),
        })
    }

    pub fn with_default_capacity() -> Self {
        Self {
            capacity: DEFAULT_VERIFICATION_LATENCY_WINDOW_CAPACITY,
            samples_ms: VecDeque::with_capacity(DEFAULT_VERIFICATION_LATENCY_WINDOW_CAPACITY),
        }
    }

    pub fn record_sample(&mut self, duration_ms: u64) {
        if self.samples_ms.len() == self.capacity {
            let _evicted = self.samples_ms.pop_front();
        }
        self.samples_ms.push_back(duration_ms);
    }

    pub fn len(&self) -> usize {
        self.samples_ms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples_ms.is_empty()
    }

    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn samples_ms(&self) -> impl Iterator<Item = u64> + '_ {
        self.samples_ms.iter().copied()
    }

    /// Compute empirical nearest-rank `p95` duration in milliseconds (`ceil(0.95 * n)`)
    /// using exact integer arithmetic over sorted samples.
    pub fn p95_ms(&self) -> Option<u64> {
        let count = self.samples_ms.len();
        if count == 0 {
            return None;
        }
        let mut sorted: Vec<u64> = self.samples_ms.iter().copied().collect();
        sorted.sort_unstable();
        let rank_1_based = count.saturating_mul(95).saturating_add(99) / 100;
        let index = rank_1_based.saturating_sub(1).min(count - 1);
        Some(sorted[index])
    }

    /// Compute adaptive timeout in milliseconds under explicit `[min_ms, max_ms]`
    /// and `cold_start_ms` bounds.
    pub fn adaptive_timeout_ms(&self, min_ms: u64, cold_start_ms: u64, max_ms: u64) -> u64 {
        if self.samples_ms.len() < MIN_VERIFICATION_LATENCY_SAMPLES {
            return cold_start_ms.clamp(min_ms, max_ms);
        }
        let p95_ms = self.p95_ms().unwrap_or(0);
        p95_ms
            .saturating_mul(VERIFICATION_TIMEOUT_P95_MULTIPLIER)
            .clamp(min_ms, max_ms)
    }

    /// Compute adaptive timeout in milliseconds using the canonical Forge bounds
    /// (`[60s, 600s]`, `120s` cold-start when `< 3` samples).
    pub fn recommended_timeout_ms(&self) -> u64 {
        self.adaptive_timeout_ms(
            MIN_VERIFICATION_TIMEOUT_MS,
            COLD_START_VERIFICATION_TIMEOUT_MS,
            MAX_VERIFICATION_TIMEOUT_MS,
        )
    }

    /// Compute the canonical adaptive [`VerificationTimeoutDecision`].
    pub fn recommended_decision(
        &self,
    ) -> Result<VerificationTimeoutDecision, VerificationTimeoutError> {
        self.decision_with_bounds(
            MIN_VERIFICATION_TIMEOUT_MS,
            COLD_START_VERIFICATION_TIMEOUT_MS,
            MAX_VERIFICATION_TIMEOUT_MS,
        )
    }

    fn decision_with_bounds(
        &self,
        min_ms: u64,
        cold_start_ms: u64,
        max_ms: u64,
    ) -> Result<VerificationTimeoutDecision, VerificationTimeoutError> {
        let sample_count = self.samples_ms.len();
        let (timeout_ms, source) = if sample_count < MIN_VERIFICATION_LATENCY_SAMPLES {
            (
                cold_start_ms.clamp(min_ms, max_ms),
                VerificationTimeoutSource::ColdStart { sample_count },
            )
        } else {
            let p95_ms = self.p95_ms().unwrap_or(0);
            let clamped = p95_ms
                .saturating_mul(VERIFICATION_TIMEOUT_P95_MULTIPLIER)
                .clamp(min_ms, max_ms);
            (
                clamped,
                VerificationTimeoutSource::EmpiricalP95 {
                    sample_count,
                    p95_ms,
                },
            )
        };
        let timeout = ExecutionTimeoutMillis::new(timeout_ms)
            .map_err(|source| VerificationTimeoutError::TimeoutOutOfRange { timeout_ms, source })?;
        Ok(VerificationTimeoutDecision { timeout, source })
    }
}

/// Per-`(WorkspaceId, ExecutionCommandId)` adaptive verification timeout policy
/// with fail-closed cataloged command enforcement.
#[must_use]
#[derive(Debug, Clone)]
pub struct VerificationTimeoutPolicy {
    min_timeout_ms: u64,
    cold_start_timeout_ms: u64,
    max_timeout_ms: u64,
    window_capacity: usize,
    max_tracked_windows: usize,
    registered_commands: BTreeSet<ExecutionCommandId>,
    workspace_catalogs: BTreeMap<WorkspaceId, BTreeSet<ExecutionCommandId>>,
    windows: BTreeMap<VerificationTimeoutKey, VerificationLatencyWindow>,
    window_order: VecDeque<VerificationTimeoutKey>,
}

impl Default for VerificationTimeoutPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl VerificationTimeoutPolicy {
    /// Create a fail-closed adaptive timeout policy with canonical Forge bounds
    /// (`min = 60s`, `cold_start = 120s`, `max = 600s`, window = 32 samples).
    ///
    /// Starts with an empty command catalog; callers must either register
    /// cataloged commands or supply a freshly discovered catalog slice per lookup.
    pub fn new() -> Self {
        Self {
            min_timeout_ms: MIN_VERIFICATION_TIMEOUT_MS,
            cold_start_timeout_ms: COLD_START_VERIFICATION_TIMEOUT_MS,
            max_timeout_ms: MAX_VERIFICATION_TIMEOUT_MS,
            window_capacity: DEFAULT_VERIFICATION_LATENCY_WINDOW_CAPACITY,
            max_tracked_windows: DEFAULT_MAX_TRACKED_VERIFICATION_WINDOWS,
            registered_commands: BTreeSet::new(),
            workspace_catalogs: BTreeMap::new(),
            windows: BTreeMap::new(),
            window_order: VecDeque::new(),
        }
    }

    /// Create a policy pre-populated with a validated catalog of command IDs.
    pub fn with_catalog<I, S>(command_ids: I) -> Result<Self, VerificationTimeoutError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut policy = Self::new();
        for command_id in command_ids {
            let _ = policy.register_command(command_id.as_ref())?;
        }
        Ok(policy)
    }

    /// Create a policy with explicit validated timeout bounds and rolling window capacity.
    pub fn with_bounds(
        min_timeout_ms: u64,
        cold_start_timeout_ms: u64,
        max_timeout_ms: u64,
        window_capacity: usize,
    ) -> Result<Self, VerificationTimeoutError> {
        if window_capacity == 0 {
            return Err(VerificationTimeoutError::InvalidWindowCapacity {
                capacity: window_capacity,
            });
        }
        if min_timeout_ms > max_timeout_ms {
            return Err(VerificationTimeoutError::InvalidBounds {
                min_ms: min_timeout_ms,
                cold_start_ms: cold_start_timeout_ms,
                max_ms: max_timeout_ms,
            });
        }
        ExecutionTimeoutMillis::new(min_timeout_ms).map_err(|source| {
            VerificationTimeoutError::TimeoutOutOfRange {
                timeout_ms: min_timeout_ms,
                source,
            }
        })?;
        ExecutionTimeoutMillis::new(max_timeout_ms).map_err(|source| {
            VerificationTimeoutError::TimeoutOutOfRange {
                timeout_ms: max_timeout_ms,
                source,
            }
        })?;
        let clamped_cold_start = cold_start_timeout_ms.clamp(min_timeout_ms, max_timeout_ms);
        Ok(Self {
            min_timeout_ms,
            cold_start_timeout_ms: clamped_cold_start,
            max_timeout_ms,
            window_capacity,
            ..Self::new()
        })
    }

    pub const fn min_timeout_ms(&self) -> u64 {
        self.min_timeout_ms
    }

    pub const fn cold_start_timeout_ms(&self) -> u64 {
        self.cold_start_timeout_ms
    }

    pub const fn max_timeout_ms(&self) -> u64 {
        self.max_timeout_ms
    }

    pub const fn window_capacity(&self) -> usize {
        self.window_capacity
    }

    pub fn tracked_window_count(&self) -> usize {
        self.windows.len()
    }

    /// Register one cataloged command ID at policy scope. Raw shell strings and
    /// malformed IDs are rejected fail-closed.
    pub fn register_command(
        &mut self,
        command_id: &str,
    ) -> Result<ExecutionCommandId, VerificationTimeoutError> {
        let parsed = parse_catalog_command_id(command_id)?;
        self.registered_commands.insert(parsed.clone());
        Ok(parsed)
    }

    /// Replace the authoritative catalog of allowed verification commands for
    /// one workspace.
    pub fn register_workspace_catalog<I, S>(
        &mut self,
        workspace_id: WorkspaceId,
        command_ids: I,
    ) -> Result<(), VerificationTimeoutError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut catalog = BTreeSet::new();
        for raw_id in command_ids {
            catalog.insert(parse_catalog_command_id(raw_id.as_ref())?);
        }
        self.workspace_catalogs.insert(workspace_id, catalog);
        Ok(())
    }

    /// Validate that `command_id` is a well-formed, non-shell command identity
    /// present in the active registered catalog for `workspace_id`.
    pub fn validate_cataloged_command(
        &self,
        workspace_id: WorkspaceId,
        command_id: &str,
    ) -> Result<ExecutionCommandId, VerificationTimeoutError> {
        let parsed = parse_catalog_command_id(command_id)?;
        let active_catalog = self
            .workspace_catalogs
            .get(&workspace_id)
            .unwrap_or(&self.registered_commands);
        if !active_catalog.contains(&parsed) {
            return Err(VerificationTimeoutError::UnregisteredCommandId {
                command_id: parsed.as_str().to_owned(),
            });
        }
        Ok(parsed)
    }

    /// Resolve the adaptive verification timeout for a command registered in the
    /// policy's active catalog.
    pub fn resolve_timeout(
        &self,
        workspace_id: WorkspaceId,
        command_id: &str,
    ) -> Result<VerificationTimeoutDecision, VerificationTimeoutError> {
        let parsed = self.validate_cataloged_command(workspace_id, command_id)?;
        self.decision_for_validated_key(&VerificationTimeoutKey::new(workspace_id, parsed))
    }

    /// Resolve the adaptive verification timeout against an explicit freshly
    /// discovered workspace verification catalog slice (e.g., from
    /// `ProjectCommandListResult`), rejecting unregistered IDs and raw shell
    /// strings fail-closed.
    pub fn resolve_timeout_with_catalog(
        &self,
        workspace_id: WorkspaceId,
        command_id: &str,
        catalog: &[ExecutionCommandId],
    ) -> Result<VerificationTimeoutDecision, VerificationTimeoutError> {
        let parsed = validate_command_in_slice(command_id, catalog)?;
        self.decision_for_validated_key(&VerificationTimeoutKey::new(workspace_id, parsed))
    }

    /// Record one successful verification duration (in milliseconds) for a
    /// command present in the policy's registered catalog and return the
    /// updated timeout decision.
    pub fn record_success(
        &mut self,
        workspace_id: WorkspaceId,
        command_id: &str,
        duration_ms: u64,
    ) -> Result<VerificationTimeoutDecision, VerificationTimeoutError> {
        let parsed = self.validate_cataloged_command(workspace_id, command_id)?;
        self.record_validated_sample(workspace_id, parsed, duration_ms)
    }

    /// Record one successful verification duration (in milliseconds) after
    /// verifying membership in an explicit freshly discovered catalog slice.
    pub fn record_success_with_catalog(
        &mut self,
        workspace_id: WorkspaceId,
        command_id: &str,
        catalog: &[ExecutionCommandId],
        duration_ms: u64,
    ) -> Result<VerificationTimeoutDecision, VerificationTimeoutError> {
        let parsed = validate_command_in_slice(command_id, catalog)?;
        self.record_validated_sample(workspace_id, parsed, duration_ms)
    }

    /// Record one successful verification duration for an execution whose
    /// command ID was already attested against the server-owned verification
    /// catalog at admission (for example, from durable `ExecutionAgentProvenance`).
    pub fn record_attested_success(
        &mut self,
        workspace_id: WorkspaceId,
        command_id: &ExecutionCommandId,
        duration_ms: u64,
    ) -> Result<VerificationTimeoutDecision, VerificationTimeoutError> {
        self.record_validated_sample(workspace_id, command_id.clone(), duration_ms)
    }

    /// Inspect the retained rolling latency window for `(workspace_id, command_id)`.
    pub fn window(
        &self,
        workspace_id: WorkspaceId,
        command_id: &ExecutionCommandId,
    ) -> Option<&VerificationLatencyWindow> {
        let key = VerificationTimeoutKey::new(workspace_id, command_id.clone());
        self.windows.get(&key)
    }

    fn record_validated_sample(
        &mut self,
        workspace_id: WorkspaceId,
        command_id: ExecutionCommandId,
        duration_ms: u64,
    ) -> Result<VerificationTimeoutDecision, VerificationTimeoutError> {
        let key = VerificationTimeoutKey::new(workspace_id, command_id);
        let is_new = !self.windows.contains_key(&key);
        if is_new && self.windows.len() >= self.max_tracked_windows {
            while let Some(oldest_key) = self.window_order.pop_front() {
                if self.windows.remove(&oldest_key).is_some() {
                    break;
                }
            }
        }
        let capacity = self.window_capacity;
        let window = self
            .windows
            .entry(key.clone())
            .or_insert_with(|| VerificationLatencyWindow {
                capacity,
                samples_ms: VecDeque::with_capacity(capacity),
            });
        window.record_sample(duration_ms);
        if is_new {
            self.window_order.push_back(key);
        }
        window.decision_with_bounds(
            self.min_timeout_ms,
            self.cold_start_timeout_ms,
            self.max_timeout_ms,
        )
    }

    fn decision_for_validated_key(
        &self,
        key: &VerificationTimeoutKey,
    ) -> Result<VerificationTimeoutDecision, VerificationTimeoutError> {
        if let Some(window) = self.windows.get(key) {
            window.decision_with_bounds(
                self.min_timeout_ms,
                self.cold_start_timeout_ms,
                self.max_timeout_ms,
            )
        } else {
            let timeout_ms = self
                .cold_start_timeout_ms
                .clamp(self.min_timeout_ms, self.max_timeout_ms);
            let timeout = ExecutionTimeoutMillis::new(timeout_ms).map_err(|source| {
                VerificationTimeoutError::TimeoutOutOfRange { timeout_ms, source }
            })?;
            Ok(VerificationTimeoutDecision {
                timeout,
                source: VerificationTimeoutSource::ColdStart { sample_count: 0 },
            })
        }
    }
}

fn contains_raw_shell_syntax(raw: &str) -> bool {
    raw.chars().any(|ch| {
        ch.is_whitespace()
            || matches!(
                ch,
                ';' | '|' | '&' | '$' | '`' | '(' | ')' | '<' | '>' | '/' | '\\' | '\'' | '"'
            )
    })
}

fn parse_catalog_command_id(raw: &str) -> Result<ExecutionCommandId, VerificationTimeoutError> {
    if contains_raw_shell_syntax(raw) {
        return Err(VerificationTimeoutError::RawShellCommandForbidden);
    }
    Ok(ExecutionCommandId::new(raw.to_owned())?)
}

fn validate_command_in_slice(
    command_id: &str,
    catalog: &[ExecutionCommandId],
) -> Result<ExecutionCommandId, VerificationTimeoutError> {
    let parsed = parse_catalog_command_id(command_id)?;
    if !catalog.iter().any(|entry| entry == &parsed) {
        return Err(VerificationTimeoutError::UnregisteredCommandId {
            command_id: parsed.as_str().to_owned(),
        });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn workspace(id: u128) -> WorkspaceId {
        WorkspaceId::from_uuid(Uuid::from_u128(id))
    }

    #[test]
    fn adaptive_timeout_enforces_cold_start_floor_medium_ceiling_and_saturating_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = VerificationTimeoutPolicy::with_catalog([
            "make:fast",
            "make:medium",
            "make:slow",
            "make:overflow",
        ])?;
        let ws = workspace(1);

        // Cold start (< 3 samples): 0, 1, 2 samples all return 120s even if
        // individual samples are fast (5s) or slow (250s).
        let d0 = policy.resolve_timeout(ws, "make:fast")?;
        assert_eq!(d0.timeout_ms(), COLD_START_VERIFICATION_TIMEOUT_MS);
        assert_eq!(
            d0.source(),
            VerificationTimeoutSource::ColdStart { sample_count: 0 }
        );

        let d1 = policy.record_success(ws, "make:fast", 5_000)?;
        assert_eq!(d1.timeout_ms(), 120_000);
        assert_eq!(
            d1.source(),
            VerificationTimeoutSource::ColdStart { sample_count: 1 }
        );

        let d2 = policy.record_success(ws, "make:fast", 5_000)?;
        assert_eq!(d2.timeout_ms(), 120_000);
        assert_eq!(
            d2.source(),
            VerificationTimeoutSource::ColdStart { sample_count: 2 }
        );

        // Fast p95 = 5s -> 3 * 5s = 15s -> clamped to 60s floor.
        let fast = policy.record_success(ws, "make:fast", 5_000)?;
        assert_eq!(fast.timeout_ms(), MIN_VERIFICATION_TIMEOUT_MS);
        assert_eq!(
            fast.source(),
            VerificationTimeoutSource::EmpiricalP95 {
                sample_count: 3,
                p95_ms: 5_000,
            }
        );

        // Medium p95 = 45s -> 3 * 45s = 135s.
        let _ = policy.record_success(ws, "make:medium", 30_000)?;
        let _ = policy.record_success(ws, "make:medium", 40_000)?;
        let medium = policy.record_success(ws, "make:medium", 45_000)?;
        assert_eq!(medium.timeout_ms(), 135_000);
        assert_eq!(
            medium.source(),
            VerificationTimeoutSource::EmpiricalP95 {
                sample_count: 3,
                p95_ms: 45_000,
            }
        );

        // Slow p95 = 250s -> 3 * 250s = 750s -> clamped to 600s ceiling.
        let _ = policy.record_success(ws, "make:slow", 200_000)?;
        let _ = policy.record_success(ws, "make:slow", 240_000)?;
        let slow = policy.record_success(ws, "make:slow", 250_000)?;
        assert_eq!(slow.timeout_ms(), MAX_VERIFICATION_TIMEOUT_MS);
        assert_eq!(
            slow.source(),
            VerificationTimeoutSource::EmpiricalP95 {
                sample_count: 3,
                p95_ms: 250_000,
            }
        );

        // Saturating arithmetic: u64::MAX must clamp cleanly to 600s without overflow.
        let _ = policy.record_success(ws, "make:overflow", u64::MAX)?;
        let _ = policy.record_success(ws, "make:overflow", u64::MAX)?;
        let overflow = policy.record_success(ws, "make:overflow", u64::MAX)?;
        assert_eq!(overflow.timeout_ms(), MAX_VERIFICATION_TIMEOUT_MS);
        Ok(())
    }

    #[test]
    fn rolling_window_computes_nearest_rank_p95_evicts_old_samples_and_isolates_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut window = VerificationLatencyWindow::with_default_capacity();
        // 20 samples: 1..=19 at 40s, plus 1 outlier at 250s.
        // Nearest-rank ceil(0.95 * 20) = 19 -> 19th sorted element is 40_000ms (outlier ignored!).
        for _ in 0..19 {
            window.record_sample(40_000);
        }
        window.record_sample(250_000);
        assert_eq!(window.len(), 20);
        assert_eq!(window.p95_ms(), Some(40_000));
        assert_eq!(window.recommended_timeout_ms(), 120_000);

        // Push 32 fast samples (10s) to evict all earlier entries from the 32-sample window.
        for _ in 0..32 {
            window.record_sample(10_000);
        }
        assert_eq!(window.len(), DEFAULT_VERIFICATION_LATENCY_WINDOW_CAPACITY);
        assert_eq!(window.p95_ms(), Some(10_000));
        assert_eq!(window.recommended_timeout_ms(), MIN_VERIFICATION_TIMEOUT_MS);

        // Per-(workspace_id, command_id) isolation.
        let mut policy = VerificationTimeoutPolicy::with_catalog(["make:ci", "make:test"])?;
        let ws_a = workspace(10);
        let ws_b = workspace(20);
        for _ in 0..3 {
            let _ = policy.record_success(ws_a, "make:ci", 90_000)?;
        }
        assert_eq!(
            policy.resolve_timeout(ws_a, "make:ci")?.timeout_ms(),
            270_000
        );
        // Same workspace, different command -> still cold start (120s).
        assert_eq!(
            policy.resolve_timeout(ws_a, "make:test")?.timeout_ms(),
            120_000
        );
        // Different workspace, same command -> still cold start (120s).
        assert_eq!(
            policy.resolve_timeout(ws_b, "make:ci")?.timeout_ms(),
            120_000
        );
        Ok(())
    }

    #[test]
    fn rejects_unregistered_command_ids_and_raw_shell_strings_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = VerificationTimeoutPolicy::with_catalog(["make:ci", "make:test"])?;
        let ws = workspace(99);

        // Well-formed but unregistered command IDs fail closed on both lookup and record.
        for unregistered in ["make:unknown", "make:clean", "cargo:clippy"] {
            assert!(matches!(
                policy.resolve_timeout(ws, unregistered),
                Err(VerificationTimeoutError::UnregisteredCommandId { command_id })
                    if command_id == unregistered
            ));
            assert!(matches!(
                policy.record_success(ws, unregistered, 10_000),
                Err(VerificationTimeoutError::UnregisteredCommandId { command_id })
                    if command_id == unregistered
            ));
        }

        // Raw shell strings fail closed before catalog lookup.
        for raw_shell in [
            "cargo test",
            "sh -c 'make test'",
            "make:test; rm -rf /",
            "make:ci | cat",
            "/usr/bin/make ci",
        ] {
            assert_eq!(
                policy.resolve_timeout(ws, raw_shell),
                Err(VerificationTimeoutError::RawShellCommandForbidden),
                "expected RawShellCommandForbidden for {raw_shell:?}"
            );
            assert_eq!(
                policy.record_success(ws, raw_shell, 10_000),
                Err(VerificationTimeoutError::RawShellCommandForbidden),
                "expected RawShellCommandForbidden on record for {raw_shell:?}"
            );
            assert_eq!(
                policy.register_command(raw_shell),
                Err(VerificationTimeoutError::RawShellCommandForbidden),
                "expected RawShellCommandForbidden on register for {raw_shell:?}"
            );
        }

        // Empty or invalid uppercase IDs also fail closed.
        assert!(matches!(
            policy.resolve_timeout(ws, ""),
            Err(VerificationTimeoutError::InvalidCommandId(_))
        ));
        assert!(matches!(
            policy.resolve_timeout(ws, "MAKE:CI"),
            Err(VerificationTimeoutError::InvalidCommandId(_))
        ));

        // Explicit workspace catalog overrides policy defaults fail-closed.
        policy.register_workspace_catalog(ws, ["make:test"])?;
        assert_eq!(
            policy.resolve_timeout(ws, "make:test")?.timeout_ms(),
            120_000
        );
        assert!(matches!(
            policy.resolve_timeout(ws, "make:ci"),
            Err(VerificationTimeoutError::UnregisteredCommandId { command_id })
                if command_id == "make:ci"
        ));

        // Explicit catalog slice lookup rejects unregistered IDs fail-closed.
        let slice_catalog = [ExecutionCommandId::new("make:check".to_owned())?];
        assert_eq!(
            policy
                .resolve_timeout_with_catalog(ws, "make:check", &slice_catalog)?
                .timeout_ms(),
            120_000
        );
        assert!(matches!(
            policy.resolve_timeout_with_catalog(ws, "make:test", &slice_catalog),
            Err(VerificationTimeoutError::UnregisteredCommandId { command_id })
                if command_id == "make:test"
        ));
        Ok(())
    }
}
