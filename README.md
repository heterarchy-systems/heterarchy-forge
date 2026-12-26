<p align="center">
  <img src="./docs/assets/hf-image.png" alt="Heterarchy Forge workspace" width="100%" />
</p>

# Heterarchy Forge

[![CI](https://github.com/heterarchy-systems/heterarchy-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/heterarchy-systems/heterarchy-forge/actions/workflows/ci.yml)
[![Releases](https://img.shields.io/github/v/release/heterarchy-systems/heterarchy-forge?include_prereleases)](https://github.com/heterarchy-systems/heterarchy-forge/releases)

Heterarchy Forge is the Workspace registry of the Heterarchy system: a GUI-less,
Rust-only backend that records which project folders exist and which Workspace
each one is, served as typed HTTP JSON commands over loopback.

Orchestration and the Gateway call it to list folders, register new ones and
resolve a folder to its Workspace identity. Forge runs no commands, edits no
project source, and owns no goals, plans, leases or sessions.

## What it consists of

```text
Cargo workspace
├─ crates/forge-domain       # typed Location and Workspace identities
├─ crates/forge-wire         # request types shared with Orchestration
├─ crates/forge-workspace    # folder discovery, root fingerprint, state layout
├─ crates/forge-persistence  # global Location registry + Workspace-local SQLite
├─ crates/forge-control      # single-owner control worker and bounded queue
├─ crates/forge-backend      # standalone HTTP host
└─ xtask                     # canonical Rust verification harness
```

- A **Location** is a registered project folder. The global SQLite registry owns
  it. Removing one only disables the listing; no file is touched.
- A **Workspace** is a Location root, or a direct child of it, with a durable ID.
  Its identity and root binding live in
  `<workspace>/.heterarchy-forge/state.sqlite3`, so they travel with the folder.
- Registration checks the physical root fingerprint before it creates anything
  and again after commit. A replaced, moved or symlinked root is refused.
- State creation adds exact rules to `.git/info/exclude` and never edits a
  tracked `.gitignore`.
- One worker owns the registry; requests reach it through bounded queues, so
  slow work is refused instead of piling up.

The [HTTP backend host](crates/forge-backend/README.md) lists the commands. The
[operations guide](docs/BACKEND_OPERATIONS.md) covers configuration and running.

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

The canonical completion commands are `cargo xtask ci`, `cargo xtask msrv`,
`cargo xtask doctor`, and `cargo xtask extended`; supply-chain output retains
reviewed duplicate-version and four transitive unmaintained warnings.

## Non-negotiable boundaries

- Production application/runtime code is Rust.
- There is no process-global active workspace: every request names its Location
  and revision.
- Location metadata is global-registry authority; Workspace identity is
  Workspace-local SQLite authority. Neither exists only in memory.
- A registered identity grants no filesystem, process or network effect.
- Deterministic domain logic does not read hidden filesystem, network, clock,
  random, process or SQLite state.
- The backend is the only product surface: HTTP JSON over loopback, with no
  GUI projection layer in the workspace.
- Commit and push are explicit operator actions.
