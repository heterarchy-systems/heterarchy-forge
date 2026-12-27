# Forge HTTP backend

This crate serves Forge's Workspace registration over typed HTTP JSON commands.
It registers project folders (Locations), registers the Workspaces inside them,
lists both, and resolves a registered Workspace for its callers. It runs no
commands and edits no project source.

Running, configuring and packaging the binary is described in the
[operations guide](../../docs/BACKEND_OPERATIONS.md).

## Private container image

The private GHCR image is `ghcr.io/heterarchy-systems/heterarchy-forge`.
Trusted `container-v<Cargo version>` tags publish the numeric Cargo version
and `latest` after the full Rust CI and Compose smoke pass; the numeric version
is not overwritten. Pull by numeric version or manifest digest, then provide
the strict backend configuration, an initialized Registry and the bearer file.

## Commands

Commands use `POST /api/v1/commands/{op}` with the envelope
`{"forge_api":1,"request_id":"<uuid>","op":"<op>","payload":{...}}`.
The URL and envelope operation must match, and unknown payload fields are
rejected. `GET /api/v1/capability` lists the same operations.

| Operation | Payload | Behavior |
| --- | --- | --- |
| `location.list` | `{}` | List registered Locations, including disabled ones. |
| `location.register` | `location_id`, `name`, absolute `path`, `observed_at_ms` | Register one folder. A duplicate root or identity is a typed conflict. |
| `location.remove` | `location_id`, `expected_revision`, `mode: {"kind":"list_only"}` | Disable the listing. No file is touched. |
| `workspace.registration_probe` | `locator` | Read the current root fingerprint and registered identity without writing anything. |
| `workspace.register` | `locator`, `proposed_workspace_id`, `expected_root_fingerprint`, `observed_at_ms` | Register the root, or reopen its existing registration. |
| `workspace.inventory` | `location_id`, `expected_revision` | List registered root and direct-child Workspaces, plus diagnostics for broken ones. |
| `workspace.find` | `workspace_id` | Find one Workspace in all enabled Locations; the reply has the inventory shape with one entry. |
| `workspace.resolve` | `location_id`, `expected_revision`, `relative_root` | Return the current Workspace ID and revision. |

`locator` is the lossless encoding
`hf1:<location UUID>:<revision>:<URL-safe unpadded Base64 native relative path>`.
Native root paths in replies use `root_path_base64`.

### Workspace registration

The proposed UUID applies only to a fresh store; an already registered root
keeps its UUID, revision and timestamps. The Location, candidate and physical
fingerprint are checked before anything is created and again after commit.
`status: "committed_but_unconfirmed"` with `confirmed: false` reports a record
that was committed while a later check failed; read the current state back
before using it.

`workspace.inventory` omits folders that were never registered and reports
corrupt, foreign or duplicate identities as `unavailable`.

`workspace.find` prefers a registered match, then the error of an unavailable
entry with that ID. Without either, it answers `WORKSPACE_NOT_REGISTERED` only
if every enabled Location could be read, and `FORGE_UNAVAILABLE` otherwise.
`workspace.resolve` answers `WORKSPACE_NOT_REGISTERED` for an unknown or
disabled Location and for a folder without Forge state; an old Location
revision is still `STALE_REVISION`.

### Location removal

The reply carries the disabled `location` and `cleanup: "listing_only"`.
Repeating the request with the current revision returns the same result; an old
revision is `STALE_REVISION`.

## Authentication and unknown outcomes

`/healthz`, `/readyz` and `/api/v1/capability` need no credential. Every command
requires the configured API bearer.

A command that was admitted but whose reply was lost or late returns HTTP 202
`UNKNOWN_OUTCOME`: the change may have committed. So does a command whose commit
could not be confirmed: the commit itself failed, or a check after it did. For
`workspace.register` and `location.remove` the error carries a `readback` with
the original identities; `location.register` has none, because the caller chose
the ID to look for. A registry that fails before the commit is
`FORGE_UNAVAILABLE`, and nothing was changed.
Read the current state before deciding whether to send the command again.

## Limits and shutdown

- 128 connections; excess connections are closed without queueing.
- 32 KiB and 64 headers, 1 MiB bodies, each with an absolute five-second
  deadline; the capability document advertises these bounds.
- 64 admitted commands; overflow is `CAPACITY_EXCEEDED`.
- `/readyz` runs one bounded control-worker read at a time. A timed-out probe
  keeps its slot until the read really ends.

Ctrl-C and SIGTERM stop admission, drain admitted commands, join the control
worker and release the Registry serve fence last. The five-second budget bounds
each observation, not total exit time: a worker that may be committing is never
detached or aborted.
