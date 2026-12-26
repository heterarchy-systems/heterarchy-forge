<p align="center">
  <img src="./docs/assets/hf-image.png" alt="Heterarchy Forge workspace" width="100%" />
</p>

# Heterarchy Forge

[![CI](https://github.com/heterarchy-systems/heterarchy-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/heterarchy-systems/heterarchy-forge/actions/workflows/ci.yml)
[![Releases](https://img.shields.io/github/v/release/heterarchy-systems/heterarchy-forge?include_prereleases)](https://github.com/heterarchy-systems/heterarchy-forge/releases)

Heterarchy Forge is a GUI-less, Rust-only repository workspace and evidence backend: typed HTTP JSON commands over loopback, with no GUI surface in the product.

The product is being built from the accepted V1 architecture in Alexandria. The
current verified foundation includes a typed runtime lifecycle, owned Tokio
background runtime, structured logging, an addressable backend host, explicit
Location/Workspace flows, and the canonical Rust `xtask` quality gate.

## Accepted migration target (2026-09-09)

The accepted target moves all GUI and external MCP
entry points, Agent/session operations, approvals, scheduling, and team
coordination into Orchestration. GroupCoordinator will be a separate module
inside Orchestration. Forge retains Workspace storage, isolated worktrees,
Goal/DAG, leases and Diff evidence, exposed through an addressable HTTP JSON
backend. It does not run commands. Broker retains
generic membership, claims and fencing; its membership facade is distinct from
team elections.

The GUI retirement is now the product shape, not a migration stage: the
Slint `forge-ui` projection crate and the `forge-desktop` application crate
are removed, and the default build/run/package path is the headless backend
host. The [HTTP backend host](crates/forge-backend/README.md)
provides typed commands and remote Orchestration session resolution.
The current worktree exposes 90 backend operations; the Forge MCP crate and
desktop MCP server host are removed, and full API/consumer parity and
deployment recovery remain incomplete.
The capability descriptions below retain some
historical MCP terminology; they do not describe an available Forge MCP server.
Goal/DAG deletion and durable cleanup recovery preserve
shared checkpoints and pending-request readback.
Architecture and feature plans are saved in Alexandria under Agent Platform,
Architecture and Plans / Heterarchy Control Plane Cutover / 2026-09-09.

## Current implemented foundation

```text
Cargo workspace
├─ crates/forge-domain       # typed Location, Workspace, Activity, runtime domain
├─ crates/forge-workspace    # Location discovery, Workspace resolution, state layout
├─ crates/forge-persistence  # global Location registry + Workspace-local SQLite
├─ crates/forge-control      # bounded transport/UI-neutral application control plane
├─ crates/forge-backend      # standalone typed HTTP commands
└─ xtask                     # canonical bounded Rust verification harness
```

The implemented foundation is Rust-only and keeps authority explicit:

- The global SQLite registry owns Location discovery/approval metadata only.
  Each explicitly established Workspace owns its durable `WorkspaceId`, root
  binding, revisions, and Activity records in
  `<workspace>/.heterarchy-forge/state.sqlite3`.
- Location and Workspace selection are explicit; there is no process-global
  active Workspace fallback.
- Filesystem, Git, SQLite, and process effects stay behind Rust adapter
  boundaries with typed errors and bounded ingress/output.
- Runtime projections use owned Tokio tasks and a bounded/latest-value transport
  so a slow observer cannot create unbounded backlog.
- The backend doctor boots the real headless product path: init-registry,
  serve on loopback with file-backed bearer secrets, a real `/healthz` and
  `/readyz` probe, and bounded graceful SIGTERM shutdown inside a throwaway
  sandbox.
- Bounded request handling keeps filesystem/database work off any interactive
  thread. Add Location, durable Location list projection,
  Workspace discovery, and durable Workspace establishment are implemented.
  Selection happens through explicit registration flows; there is no window-local
  candidate state in the product.
- Location state uses schema-v2 revision CAS. Workspace/Activity records use
  independent typed revisions and fail-closed root fingerprints. A committed
  Workspace selection is still not a filesystem/process/network effect grant.
- Workspace-local state initialization serializes concurrent writers and writes
  exact nested-worktree rules to `.git/info/exclude` without modifying tracked
  `.gitignore` files.
- Activity schema v2 separates durable Open/Closed/Interrupted state from a
  process-owned runtime lease. Heartbeats and graceful close are grouped into
  one bounded transaction per Workspace; expired leases reconcile to
  Interrupted and cannot be silently reattached.
- WorkspaceStore keeps Activity-attributed Diff Evidence, Agent bindings and
  Activity-local Coordinator planning authority. Tables written by older
  binaries for executions, approvals and checkpoints stay in the schema and are
  no longer written. Redacted Diff bodies are bounded Workspace-local
  `.diff.zst` artifacts with exact compressed/uncompressed BLAKE3 hashes and
  sizes rather than SQLite BLOBs. Schemas v30 to v78 migrate forward to the
  current v79; any other schema is rejected without rewriting it.
- Goal DAG persistence uses immutable revision/head/node/edge storage with exact
  SQL validation and no synthetic reconstruction of missing authority.
  The pure domain already rejects cycles, self/duplicate/unknown edges and
  derives ALL-of readiness deterministically. Persistence now provides immutable
  revision insertion/readback, head CAS, current-head-only node lifecycle CAS,
  completed-node/evidence carry-forward, typed split/replace/merge lineage, and
  a Goal completion gate.
  Trusted-local control and bounded worker dispatch are active with explicit
  revision/head/node requests and shutdown rejection. Planning submits flow
  through the authenticated current Coordinator while the durable projection
  remains read-only to every consumer.
- Durable Goal contracts are active in trusted local control. Goals are
  Activity-scoped, contract-revision-CAS guarded, restart
  durable, and explicitly lifecycle controlled. Hard completion
  verifies `FilePresent` requirements through the descriptor-confined Workspace
  boundary, then recomputes the stored evidence links in the write transaction.
  No current operation adds a link: Approval, Execution and ChangeSet links
  written by older binaries still count, and a Checkpoint requirement can no
  longer pass. A Goal creates no
  background task, scheduler, implicit continuation, or execution authority.
- Plan 11A Doctor-01 adds a typed, exact-scope, read-only Workspace integrity
  report without a schema bump. It validates the current schema/application/
  Workspace binding, runs bounded `quick_check(1)` plus first-row foreign-key
  diagnosis, and reports up to 256 stale Starting/Running Executions with an
  explicit truncation bit. Existing
  DB/WAL/SHM identity, size, and modification observations are rechecked; an
  active WAL is inspected through a temporary DB+WAL snapshot capped at
  512MiB, and the source is never migrated, checkpointed, or reconciled.
  Trusted-local control and
  its bounded worker revalidate the exact Location/Workspace root around the
  report.
- Plan 11A Doctor-02 composes that same read-only observation with the
  Workspace's local Git visibility contract and bounded Diff database/artifact
  evidence. Git inspection distinguishes a non-Git Workspace from verified
  local exclusion, missing exact `.git/info/exclude` coverage, tracked Forge
  state, state made visible by an ignore negation, and unavailable Git
  observation without repairing any of them. Diff inspection preloads at most
  256 canonical database references with explicit truncation, joins them to a
  bounded filesystem inventory, fully verifies owned zstd/UTF-8 payload hashes
  and sizes, and classifies available, missing, corrupt, orphan, conflicting,
  pending, not-applicable, and unverified evidence. The aggregate result is
  typed as Healthy, RecoveryRequired, Damaged, or Incomplete. The existing
  artifact inventory path now uses the same fixed-query preload instead of up
  to roughly 2,048 per-entry SQLite lookups. No schema, MCP tool, background
  task, repair, purge, or reconciliation authority was added.
- `--doctor` variants inspect an existing Global Registry before any
  Application Support creation, logging initialization, or write-capable open.
  A missing Registry is a truthful `NOT_INITIALIZED` warning and an active
  Registry WAL fails closed without touching sidecars. Repository `xtask doctor`
  boots the headless backend inside an isolated HOME/sandbox registry and
  proves health, readiness, and graceful shutdown, so canonical verification
  never reads or mutates operator state.
- Diff read and doctor paths reverify hashes, sizes, UTF-8, zstd decoding,
  directory identity, and missing/corrupt state.
- MCP/worker authority time is captured at execution rather than accepted from
  wire input. The lease tracker acknowledges registration, keeps recovery per
  Activity, migrates an entire Workspace group on scope rebind without revision
  downgrade, and deliberately caps one process at two Workspace heartbeat
  groups / 128 Activities so the single-owner heartbeat lane stays within its
  lease budget.
- Activity projection is explicit about liveness: only fresh leased Open
  Activities are Live; Closed/Interrupted/recovery records surface as History.
  An expired Open lease is projected as explicit `Expired` history and is not
  rewritten to `Interrupted` merely because an observer refreshed; semantic
  reconciliation stays behind the separate trusted recovery operation. Change
  reads stay bounded (at most 50 durable changes per selection equivalent) and
  every Diff read is a verified read-only evidence query with explicit
  binary/oversized/missing/corrupt states.
- The Slint workbench projection (adaptive three-region topology, Inspector,
  Harness read-only observation surface, UI quality passes, and the checked-in
  screenshot corpus) was retired with the `forge-ui`/`forge-desktop` crates.
- MCP ingress frames, worker queues, catalog/activity lists, Git/doctor output,
  and heartbeat batches are explicitly bounded. SQLite/state roots are guarded
  against symlink, hardlink, parent replacement, and stale-handle races.

## Development

```bash
cargo xtask rules
cargo xtask fmt
cargo xtask check
cargo xtask test
cargo xtask ci
cargo xtask harness
make harness
cargo xtask msrv
cargo xtask doctor
cargo xtask supply-chain
cargo xtask extended
cargo xtask package
cargo run --locked -p forge-backend -- init-registry /absolute/path/registry.sqlite3
cargo run --locked -p forge-backend -- serve /absolute/path/backend.json
```

`make ci` is the public-source gate and must run without `.agents`. The strict
local-only check is available as `make harness` or `cargo xtask harness`; it
requires the ignored local agent Harness and fails if that material is missing
or invalid. Keep `.agents/` ignored and out of source commits, CI inputs, and
release artifacts.

The test runner requires `TMPDIR` to name an absolute, existing real directory;
it creates private test sandboxes beneath that directory and has no system-temp
fallback. `FORGE_VERIFY_TMPDIR` is an optional verification override. It must
name an existing real directory equal to or below the canonical `TMPDIR` path.
Verification commands force the validated base or override through Cargo
command-line configuration, including MSRV checks and inherited `[env]` entries
that force another `TMPDIR`. The outer Cargo must also receive the approved
`TMPDIR` when launching xtask:

```bash
TMPDIR=/absolute/task/tmp \
FORGE_VERIFY_TMPDIR=/absolute/task/tmp/forge-verify \
cargo --config 'env.TMPDIR.value="/absolute/task/tmp"' --config env.TMPDIR.force=true xtask ci
```

Both directories must already exist. The override changes only the verification
process temporary path; it does not edit Cargo configuration, select Cargo or
Rustup homes, alter product startup storage policy or skip gates. The copied
test executable receives its own private `TMPDIR`, and the override is removed
before that executable starts.

The [backend host instructions](crates/forge-backend/README.md) specify exact
Registry, Workspace, backend/destination identity and separate service credentials.
External MCP ingress and logical-session issuance belong to Orchestration.

`cargo xtask doctor` boots the headless backend product path inside a
throwaway sandbox: build, init-registry, real loopback serve, `/healthz` and
`/readyz` probes, and bounded graceful SIGTERM shutdown.
The reviewed `deny.toml` policy requires current `cargo-deny` and
`cargo-audit`; the final local evidence used versions 0.20.2 and 0.22.2.
`cargo xtask perf` deliberately reports `unconfigured` until a reviewed
benchmark target and workload exist; that result is not a performance PASS.

### Local backend package

`cargo xtask package` builds the locked release `forge-backend` binary and
assembles a bounded tarball with the binary and the operations guide:

```text
dist/forge-backend-v<version>-<os>-<arch>.tar.gz
dist/forge-backend-v<version>-<os>-<arch>.tar.gz.sha256
```

There is no installer and no GUI bundle; unpack the tarball and follow
`OPERATIONS.md` inside it.

### GitHub Releases

Public macOS arm64 backend builds are published from Git tags by
`.github/workflows/release.yml`. Download the versioned backend tarball and
`SHA256SUMS.txt` from:

https://github.com/heterarchy-systems/heterarchy-forge/releases

The release workflow is fail-closed: a tag must exactly match the workspace
Cargo version (`v<version>`), `make ci` must pass, and only then is the
versioned backend tarball attached to the GitHub Release. To publish a version,
update the workspace version, land it on `main`, then create and push the
matching tag, for example `v0.2.0`.

Private Linux container images are built and smoke-tested on `main`; only a
matching `container-v<version>` tag publishes them to
`ghcr.io/heterarchy-systems/heterarchy-forge` with numeric `<version>` and
`latest` tags. The numeric image tag is never overwritten, GHCR visibility is
checked before and after publication, and the published digest is pulled for a
second startup smoke. The public macOS tarball continues to use `v<version>`.

Not yet complete: deployment evidence on Linux and the remaining Orchestration
consumer cutover. The retired Forge MCP server, Slint workbench, desktop
Connection/token lifecycle, command execution, approvals and source-file
operations are unavailable. Durable Agent work bindings, explicit
Goal/current-DAG reads, Activity-local Coordinator-authorized DAG
planning/replanning, durable Activity lifecycle and isolated DAG-run worktrees
are active. Exact verification
evidence is recorded in the dated development log rather than copied here as a
count that immediately becomes stale. The canonical completion commands are
`cargo xtask ci`, `cargo xtask msrv`, `cargo xtask doctor`, and
`cargo xtask extended`; supply-chain output retains reviewed duplicate-version
and four transitive unmaintained warnings.

## Non-negotiable boundaries

- Production application/runtime code is Rust.
- There is no process-global active workspace authority.
- Durable semantic state will not exist only in memory: Location metadata is
  global-registry authority, while Workspace/Activity semantics are
  Workspace-local SQLite authority.
- A Workspace candidate index is window-local UI state. Only a successfully
  revalidated and committed `WorkspaceId` is durable selection evidence, and
  even that identity cannot authorize filesystem, process, network, or other
  effects without a later explicit capability.
- Deterministic domain logic does not read hidden filesystem, network, clock, random, process, UI, or SQLite state.
- The backend is the only product surface: HTTP JSON over loopback, with no
  GUI projection layer in the workspace.
- Commit and push are explicit operator actions.
