# Forge HTTP backend

This crate provides typed HTTP JSON commands over the existing
Forge control worker. The standalone host uses Orchestration's logical-session
authority. HTTP API parity and deployment cutover are still in progress; the
capability endpoint lists the operations implemented by the current binary.

## Private container image

The private GHCR image is `ghcr.io/heterarchy-systems/heterarchy-forge`.
Trusted `container-v<Cargo version>` tags publish the numeric Cargo version
and `latest` after the full Rust CI and Compose smoke pass; the numeric version
is not overwritten. Pull by numeric version or manifest digest, then provide
the strict backend configuration, initialized Registry and separate bearer
secret files described below.

## Start the two services

Use an existing Forge Registry and an existing Orchestration session catalog.
These service entrypoints reject missing catalogs; they do not bootstrap a new
workspace or issue a logical session. Keep both service credentials in private
files and use a different credential for each direction.

From the Orchestration checkout:

```sh
cargo run --locked -p heterarchy-orchestration-backend -- \
  session-authority serve 9101 \
  --catalog /absolute/path/orchestration-sessions.sqlite3 \
  --secret-file /absolute/path/session-service.secret
```

The session authority binds to loopback and prints
`session_authority_endpoint=http://127.0.0.1:9101`. Port `0` selects an available
port. Use that actual numeric address in the Forge configuration:

```json
{
  "listen": "127.0.0.1:9102",
  "registry_path": "/absolute/path/registry.sqlite3",
  "product_cache_root": "/absolute/product/cache/rust-ci",
  "backend_id": "00000000-0000-0000-0000-000000000001",
  "issuer_id": "00000000-0000-0000-0000-000000000002",
  "destination_id": "00000000-0000-0000-0000-000000000003",
  "api_bearer_file": "/absolute/path/forge-api.secret",
  "session_authority": "127.0.0.1:9101",
  "session_bearer_file": "/absolute/path/session-service.secret"
}
```

Use the backend and issuer identities selected for the deployment. The values
above illustrate the JSON shape; they do not establish approval authority.
From the Forge checkout:

```sh
cargo run --locked -p forge-backend -- serve /absolute/path/backend.json
```

Forge prints its bound numeric address. Both endpoints are loopback-only. The
host accepts at most 64 KiB of configuration and 4 KiB per credential file, with
an optional single trailing LF or CRLF. Registry and credential paths must be
absolute; unknown configuration fields and nil identities are rejected. The required
`product_cache_root` is the host-owned isolated Rust CI cache used by execution,
alongside required absolute non-SSD `node_worktrees_root` and
`dag_run_worktrees_root` paths. These roots are passed explicitly by the host
and are never accepted in an HTTP command payload.

Standalone Rust CI mode is required explicitly via `rust_ci`: either
`{"mode": "disabled"}` or `{"mode": "enabled", ...}` with absolute `host_home`,
`local_cache_root`, and an explicit `storage_policy` (`{"kind": "local_only"}`
or `{"kind": "ssd_preferred", "ssd_root": "/absolute/ssd/root"}`). For example:

```json
"rust_ci": {
  "mode": "enabled",
  "host_home": "/Users/example",
  "local_cache_root": "/Users/example/Library/Caches/forge/rust-ci",
  "storage_policy": { "kind": "local_only" }
}
```

When `ssd_preferred` is configured, the storage policy attempts that SSD root
four times before selecting the local `rust-ci-1.98.0-local` sibling.
`product_cache_root` must exactly match the selected canonical view; unavailable
inputs or a mismatch stop startup. Preparation runs under the serve fence before
admission. Capability reports `execution.rust_ci_available` and `/readyz`
reports `checks.rust_ci.enabled`; enabling it does not issue approvals or
grant execution authority. Commands still require the current session and grant.

Verification retains its durable Workspace snapshot and runs a validated copy
under the isolated execution cache, outside the live Workspace's Cargo ancestry.
The sandbox denies source writes and live Workspace reads. The copy is checked
against the retained manifest before and after execution, then removed through
the existing runtime cleanup path after confirmed process-group termination.
Replica directory modes match the sealed snapshot; cleanup changes those
permissions only through the owned runtime descriptors after termination.
An embedded host may carry an absent cleanup-root authority when its toolchain
is unavailable. Package cleanup then remains pending with
`product_cache_unavailable`, preserving the artifact until a known root is
available; SQL-only and Workspace-local cleanup continue normally.

## Authority and lifecycle

Optional host-owned Activity lease renewal and same-Activity restart recovery
are described in [Activity lease supervision](activity-lease-supervision.md).

The capability endpoint reports the current command surface:

| Operations | Behavior |
| --- | --- |
| `location.list`, `location.register`, `location.state` | Observe and manage explicit revision-fenced Location registrations. |
| `location.removal_probe`, `location.remove` | Observe or remove a registered Location-root listing/state through the existing confined owner; direct-child Workspace deletion and process stop are separate. |
| `workspace.list`, `workspace.discover`, `workspace.doctor` | Observe registered Workspaces, discover candidates and read bounded diagnostics. |
| `workspace.registration_probe`, `workspace.register` | Read current identity without mutation, or explicitly establish/open a physically fenced root through the shared application owner. |
| `workspace.inventory` | Read all registered root/direct-child Workspaces plus per-candidate diagnostics. Startup recovery uses this inventory. |
| `workspace.resolve` | Resolve the explicit Location/Workspace revision. |
| `goal.list`, `goal.read`, `dag.read_current` | Read full Goal contracts and DAG nodes, readiness, dependencies, lineage and evidence counts. |
| `goal.create`, `goal.revise`, `goal.transition`, `goal.complete` | Apply Coordinator-fenced Goal changes with immutable request receipts. |
| `goal.review`, `goal.mutation_readback` | Inspect completion checks or the exact historical Goal mutation receipt. |
| `dag.plan_commit`, `dag.plan_readback` | Commit a full bounded DAG draft or observe the existing planning ledger. |
| `node.assignment_read` | Read exact Goal/DAG/node metadata, its active assignment and current DAG head in one SQLite snapshot. |
| `dag.node_receipt.get` | Read version-1 request-bound node completion, exact Forge execution/Verification evidence, the host manifest delta, and a separately scoped Goal/DAG settlement observation. |
| `agent.assignment_offer_seal`, `agent.assignment_offer_seal_get` | Seal future admission for one exact Activity/Assignment key and read back the seal plus the current global Assignment row. |
| `node.start`, `node.complete` | Apply the existing authority-checked node transitions. |
| `command.list` | Read the sealed command catalog and fingerprint. |
| `command.submit` | Submit exact session-bound sealed project command requests through the host-owned approval coordinator. Submission is separate from an execution success receipt. |
| `approval.get`, `approval.pending` | Read an exact approval audit or bounded pending projection; pending observation reconciles only elapsed authority through the existing owner. |
| `execution.begin`, `execution.read`, `execution.output`, `execution.cancel` | Start preapproved execution through the approval application owner and execution admission owner, read bounded binary-safe output, and cancel with current session and provenance checks. |
| `execution.get`, `execution.wait` | Read native execution metadata with generated evidence in one authorized snapshot, or wait asynchronously for bounded output/progress. |
| `diff.read` | Read full durable Diff evidence and verified text content, or explicit missing/corrupt/summary health. |
| `diff.inventory` | Read100 compact Activity-scoped GUI rows with exact scope, revision and aggregate metadata; selected full evidence remains in diff.read. |
| `diff.list`, `diff.doctor`, `diff.artifact_doctor` | Read bounded Diff inventory and metadata/artifact diagnostics. |
| `verification.projection` | Read bounded verification evidence and actual run disposition. |
| `execution.inventory`, `execution.observe` | Issuer/operator read-only Activity/Goal-scoped execution metadata and actual Verification evidence; selected bounded output comes from the same SQLite snapshot. |
| `activity.bootstrap`, `activity.successor_create`, `activity.successor_get`, `activity.coordinator_get`, `activity.coordinator_claim` | Bootstrap and observe work Activities and manage session-fenced successor/Coordinator work facts. |
| `activity.list` | Read server-timed, bounded Activity lifecycle/liveness projections for one exact Workspace locator, UUID and revision. |
| `activity.get`, `activity.close` | Read one exact Activity or administratively close the current runtime-owned lease with exact owner/revision CAS and typed uncertain-outcome readback. |
| `activity.lease.renew`, `activity.lease.release`, `activity.lease.renew_batch`, `activity.lease.release_batch` | Renew or release exact caller-owned lease revisions through the dedicated bounded lane, preserving native atomic batch order and rollback. |
| `agent.list`, `agent.get_context`, `agent.coordination_get`, `agent.inbox_list`, `agent.set_focus`, `agent.publish_work` | Observe work bindings and update session-fenced focus/work evidence; logical session issuance remains external. |
| `agent.assignment.mutate`, `agent.assignment.get`, `agent.assignment.list` | Apply tagged assignment mutations and observe current assignment records through existing control authority. |
| `agent.operations.delegate`, `agent.operations.delegation_get` | Seal the trusted destination manifest against an exact existing source freeze, or observe the durable delegation. |
| `agent.operations.freeze`, `agent.operations.freeze_get`, `agent.operations.freeze_release` | Create or replay the source freeze, read its exact durable row, or release the pre-delegation fence with exact revision/timestamp CAS. |
| `agent.binding.reserve`, `agent.binding.reservation_get` | Reserve an immutable future binding or observe its receipt under current session authority. Reservation creates no active Agent or work rights. |
| `agent.binding.activate`, `agent.binding.activation_get` | Activate the reserved binding through the existing delegated owner or observe its immutable receipt. |
| `agent.session.reconcile`, `agent.session.reconciliation_get` | Reconcile an existing Agent session with native revision fences or observe its immutable receipt. |
| `agent.departure.reconcile`, `agent.departure.reconciliation_get` | Apply tagged detach/handoff through native session and Coordinator fences or observe its immutable receipt. |
| `effect_fact.outbox` | Read the immutable destination-fenced work/effect fact outbox. |
| `file.list`, `text.search`, `file.read_slice` | Perform bounded confined source reads through Forge control. |
| `writer_lease.acquire`, `writer_lease.renew`, `writer_lease.release`, `writer_lease.get`, `writer_lease.list` | Manage revision-fenced Writer Leases and read bounded scope pages. |
| `writer_lease.recovery_release` | Perform the control-owned expired/orphaned lease recovery with exact revision checks. |
| `file.apply_patch` | Apply one bounded Add, Update or Delete through the existing source authority. |
| `source_tree.apply`, `source_tree.readback` | Apply a bounded journaled tree mutation group and observe its historical result. |
| `file.mutation_readback` | Observe the recorded outcome and Diff identity of one historical file mutation. |

`node.complete` may include `execution_id` and `provider_snapshot_id`. The first is a Forge execution identity and is accepted only when its durable provenance matches the exact Workspace, Activity, Goal revision, DAG revision, node and active node revision and the execution is terminal. The second is a canonical non-nil UUID supplied by Orchestration as correlation only; Forge does not attest a provider model or resolve this ID to a provider attempt. Both values and the original command envelope `request_id` are bound into the durable receipt. Exact replay with a different identity conflicts.

`dag.node_receipt.get` requires `schema_version: 1`, the exact completion request ID, node generation and `expected_goal_created_at_ms` lifetime selector, the same `scope` locator used by other Forge commands, and explicit `execution_id` / `provider_snapshot_id` keys whose values are UUIDs or `null`. The Goal creation timestamp distinguishes a deleted/recreated Goal whose numeric revisions repeat. A missing receipt returns `receipt.kind: "absent"` and unknown evidence; Forge does not synthesize receipts for earlier completed nodes. A found receipt reports `pending` or `sealed`. Provider snapshot data is tagged `caller_correlation` with `trust: "unverified"` and is not model evidence.

A sealed handoff compares the persisted node-workspace input and output manifests and reports their commit/tree fingerprints, file counts, and up to 256 exact changed/deleted paths with before/after content BLAKE3 and mode. Paths are base64-encoded UTF-8 manifest paths; counts and truncation flags cover the full delta. The input manifest is an observed node-workspace preimage, not live authorization to apply those changes. `live_application_binding` and node acceptance remain unknown unless a separately durable source proves them. Exact terminal state, exit code and VerificationRun are read from the bound execution record; SHA-256 stdout digest is reported only for complete durable captured output, or explicitly as a captured prefix when Forge's execution limit truncated it. Gaps and truncated output pages produce an unknown digest.

`goal_settlement` is a separate Goal/DAG-scoped observation with `attempt_proof: false`. An Applied sink settlement does not by itself prove that an exact node attempt or node acceptance gate was applied to the canonical Workspace.

All ten delegated Agent lifecycle payloads carry `scope`, `issuer_id` and
`destination_id`. The authenticated service issuer and configured destination
must match before a control call. These IDs are selectors and fences; they do
not authenticate the caller. The service credential must belong to the trusted
Orchestration composition that verifies manifest and membership attestations.
Forge does not issue logical sessions or membership through these endpoints.

Freeze references contain `migration_id` and `expected_freeze_revision`;
delegation references also contain the exact 32-byte hex `manifest_digest`.
Forge resolves its existing durable freeze/delegation and checks the Workspace,
destination, revision and digest. The API cannot create a freeze or construct
opaque authority from a caller-supplied status. Reserve, activate and reconcile,
including their receipt reads, require current session/principal authority.
Receipt reads return `found` with immutable fields when present. An absent
receipt does not authorize retrying an uncertain mutation. Lost admitted replies
carry operation-specific readback keys; callers retain their original principal
and use those keys to inspect durable state before deciding what to do next.
Departure closes or hands off the native binding; it does not implicitly cancel
an execution or change logical membership.

The three source-migration operations are the bootstrap exception to the
existing-freeze-only delegation boundary. They remain service-bearer and
destination-fenced, re-resolve the current Workspace scope through
`forge-control`, and return the source Workspace/migration/destination/revision
identity on every success. A lost admitted freeze or release reply is `UNKNOWN_OUTCOME` with the migration
readback identity; callers read `agent.operations.freeze_get` before retrying.

`workspace.registration_probe` takes a lossless encoded `locator` from the
existing WorkspaceLocator codec (`hf1:<location UUID>:<revision>:<URL-safe
unpadded Base64 native relative path>`). It reads current root fingerprint and
optional Workspace metadata without creating state, changing Git excludes or
migrating SQLite. Absence is current observation, never a historical non-commit
receipt. Native root paths in replies use `root_path_base64`.

`workspace.register` takes the same `locator`, `expected_root_fingerprint`
(32 hex characters), non-nil `proposed_workspace_id`, and `observed_at_ms`.
The proposed UUID applies only to a fresh store; an existing registered root
retains its actual UUID/revision/timestamps. The application checks Location,
candidate eligibility and physical fingerprint before initialization, then
revalidates read-only after commit. A post-commit replacement never initializes
the replacement directory. `status: "committed_but_unconfirmed"` and
`confirmed: false` preserve the actual committed record while withholding a
confirmed selection. They do not grant source or execution authority.
Lost replies and potentially partial initialization/upgrade errors carry
`UNKNOWN_OUTCOME` with original locator/proposal/fingerprint readback guidance;
read current state and authority before retrying.

`workspace.inventory` takes `location_id` and `expected_revision`. It returns
registered root/direct-child entries in root-first/native-path order plus
explicit unavailable diagnostics for corrupt/foreign/duplicate identities.
Uninitialized candidates are omitted without mutation. This wider inventory
feeds standalone startup recovery, so registered child Workspaces are no
longer skipped. `workspace.list` retains its existing exact-Location-root
contract for current consumers; inventory is the all-registered query.

`activity.list` takes an encoded `locator`, non-nil `workspace_id`, positive
`workspace_revision`, and `limit` in `1..=256`. It validates the Location and
Workspace through the existing control owner and echoes the resolved scope.
Observation time is server supplied; the operation does not bootstrap,
heartbeat, close or recover Activities. Rows retain their durable lifecycle,
revision, timestamps and lease fields, with distinct Available/Live/Expired
Open projections. GUI Live rows require both Open state and Live liveness.

`node.assignment_read` takes `scope`, `goal_id`, positive `dag_revision`, and
`node_id`. A missing Goal, revision or node returns `found: false`. A found
node includes its Activity, Goal creation timestamp (`goal_created_at_ms`),
Goal and node revisions, current DAG/head revisions,
and the exact Offered, Running or Submitted assignment when present, including
its target Agent/session and cancellation flag. Historical nodes remain readable;
consumers must compare the requested revision with `current_dag_revision` before
sending new work. This observation grants no assignment or work authority.

`agent.assignment_offer_seal` and `agent.assignment_offer_seal_get` take the
exact Coordinator `authority`, `assignment_id`, and `observed_at_ms`. Both are
session-bound; Forge revalidates the Coordinator session and current Activity
Coordinator. The seal is a future-admission fence and creates no work authority.
Get returns `found: false` only when no seal row exists; that result proves
nothing about assignment history or current presence. A found reply with
`state: "absent_now_sealed"` and a null `present_registered_assignment` means
the global Assignment row is currently absent while fresh offers for that
Activity/ID are permanently blocked. It does not mean the assignment was never
offered or completed. When a row is present, `present_registered_assignment`
reports its actual `activity_id` and `activity_relation` (`same_activity` or
`foreign_activity`). Readback also preserves the first sealer authority kind
and Coordinator agent/session/revision; it returns no report or credential data.

Commands use `POST /api/v1/commands/{op}` with the envelope
`{"forge_api":1,"request_id":"<uuid>","op":"<op>","payload":{...}}`.
The URL and envelope operation must match.

Source-read payloads share `scope` and `activity`. Scope contains
`workspace_id`, `workspace_revision`, and a `locator` object with `location_id`,
`expected_revision`, and `relative_root`. Activity contains `activity_id`,
`runtime_instance_id`, and `observed_at_ms`. Source results return the same
scope shape. The existing control boundary revalidates the supplied scope and
Open Activity; the transport does not access the filesystem directly.

- `file.list`: optional `directory_base64`, `max_results`, `max_output_bytes`.
- `text.search`: literal `query`, optional `root_base64`, `max_results`,
  `max_output_bytes`.
- `file.read_slice`: `path_base64`, one-based inclusive `start_line` and
  `end_line`.

Path tokens use canonical URL-safe base64 without padding over native relative
path bytes. Absolute, parent, empty, and noncanonical paths are rejected.
Omitted read bounds use the existing domain defaults. Slice replies retain exact
UTF-8 content, separate whole-file/range/line hashes, and EOL values
`lf`, `crlf`, `cr`, `mixed`, or `none`. No lossy content conversion is used.

Writer Lease mutations take `scope`, `activity_id`, `actor` (session/principal/
agent IDs), and `writer_lease_id`. Acquire additionally takes `duration_ms` and
`scopes` entries with `kind` (`exact_path` or `directory_subtree`) and
`path_base64`. Renew takes `expected_revision` and `duration_ms`; release takes
`expected_revision`. The valid duration is 1,000–300,000 ms. Caller timestamps
and absolute expiry are not accepted. The control worker refreshes observation
time after queue admission, preserving duration.

Get accepts `scope`, `writer_lease_id`, optional `expected_revision` and
`scope_offset`. List accepts `scope`, optional `cursor` and a `limit` of 1–4.
Each returned lease contains at most four scope entries and a
`next_scope_offset` for subsequent get calls. Lease state is durable: an
`active` lease can already be expired according to `lease_until_ms` and remains
a conflict fence until release/recovery. Observation does not grant write authority.

`file.apply_patch` takes `scope`, `activity`, an `actor` with session/principal/
workspace/Agent ID and expected Agent revision, exact Goal/DAG/node IDs and
revisions, Writer Lease ID/revision, ChangeSet ID, mutation ID, and a tagged
`operation`. Activity observation time is refreshed by the control worker after
admission. The operation is one of:

- `add`: `path_base64` and UTF-8 `content`.
- `update`: `path_base64`, `expected_whole_file_hash`, and `hunks` containing
  one-based inclusive `start_line`/`end_line`, `expected_range_hash`, and exact
  UTF-8 `replacement` text.
- `delete`: `path_base64` and `expected_whole_file_hash`.

Hashes use the canonical domain format returned by `file.read_slice`. NUL text,
noncanonical/conflicting paths and invalid/overlapping hunks are rejected.
Compact JSON payloads are limited to 16 KiB before typed decoding; the outer
HTTP envelope retains the configured 1 MiB transport ceiling. The domain also
bounds source size to 1 MiB and hunks to 128. Hash and source-request conflicts
return `SOURCE_CONFLICT` (HTTP 409) with source-read recovery guidance.
Source-size/output limits return non-retryable `CAPACITY_EXCEEDED` (HTTP 503);
reduce the requested work instead of retrying the same mutation.

A successful command response preserves mutation status (`applied`,
`already_applied`, `recovery_required`, or `terminal_failed`) and PRE/POST
metadata. `ok` means the command returned a result; callers must inspect
`status` to know whether the file effect applied. A committed-but-unconfirmed
result becomes `UNKNOWN_OUTCOME`, carrying the exact mutation readback identity.
No response grants automatic retry authority. In particular, replaying an
Update is rejected because its original hunks/request digest are not persisted.

`file.mutation_readback` takes current `scope` plus original `activity_id`,
`change_set_id`, and `mutation_id`. It reads the journal and optional Diff
metadata from one database snapshot without requiring the original lease to
remain active. `retry_authorized` and `request_equivalence_proven` are false:
the stored fields do not prove an identical resubmitted Update patch. A missing
record does not establish that an admitted operation can never commit later.

Unknown-outcome replies carry a tagged `readback` identity (`execution`,
`writer_lease`, `file_mutation`, or `tree_change_set`) from the admitted request. A lease operation never receives a
fabricated execution ID. Read the exact identity before deciding the next
action; mutation requests are not automatically retried. The `file_mutation`
hint contains Workspace, Activity, ChangeSet and mutation IDs; retain the
original exact scope to call `file.mutation_readback`.

`source_tree.apply` uses the same flat source-authority fields as
`file.apply_patch`, with `change_set_id` and `mutations` instead of a single
`mutation_id`/`operation`. The strict mutation kinds are `create_directory`,
`create_file`, `update_file`, `patch_file`, `delete_file`, `move_file`,
`move_directory`, and `delete_directory`. Each has a unique non-nil
`mutation_id` and `path_base64`, or `source_base64`/`destination_base64` for
moves. Hash and patch fields match the single-file operation. Whole-file
create/update content is at most 8 KiB. There are at most 256 mutations, within
the 1 MiB HTTP envelope/payload ceiling and existing domain aggregate bounds.

The caller cannot supply a request digest. MCP and HTTP derive the same
canonical digest from the ordered typed mutations through Forge control.
Responses and `tree_change_set` unknown-outcome hints retain that digest with
the Workspace/Activity/ChangeSet identity. Exact native replay still requires
fresh current source authority; it is not an automatic retry policy.

Tree effects are journaled individually; the operation does not promise an
all-or-nothing filesystem rollback. `applied_mutations` contains journal-
acknowledged progress. If a filesystem effect or its journal acknowledgement
is uncertain, `uncertain_mutation` identifies that mutation and status remains
`recovery_required`. A later durable observation can resolve that uncertainty.

`source_tree.readback` takes current exact `scope`, original `activity_id` and
`change_set_id`, plus optional `expected_request_digest` as 64 lowercase hex
characters. ID-only observation supports a caller that lost the entire write
response. A supplied digest must match. The read uses one SQLite snapshot for
the persisted request/header, bounded mutation flags and optional Diff, then
revalidates scope/root. It needs no live source lease or session and grants no
retry authority. It reports journal-confirmed IDs, not inferred filesystem
completion for unmarked rows. `found:false` means no supported source-tree
request journal was observed; it does not prove a prior effect cannot commit or
that an older generic tree ChangeSet never existed.

Planning writes use nested `authority`: `scope`, `activity_id`, and `actor`
with `session_id`, `principal`, `agent_id`, and `expected_coordinator_revision`.
The existing control/SQLite owners validate current session and Coordinator
identity; these fields are not grants by themselves.

Goal writes take caller-visible `mutation_request_id`, `goal_id`, and
`observed_at_ms`. Create adds a bounded `contract`; revise adds the expected
Goal revision and replacement contract; transition takes the expected Goal
revision and a tagged pause/resume/block/fail/cancel action. Complete takes the
expected revision and `review_id`, and obtains its own actual evidence review.
Callers cannot provide a passing review or a request digest. `goal.review`
returns current hard checks, blockers and manual-assessment information.

Schema49 adds immutable request receipts in the same transaction as Goal state
and semantic events. The canonical digest covers the full semantic command,
including actor, revisions, ordered contract fields and observation time.
Exact replay needs the original unchanged command and current write authority;
changed intent with the same request ID conflicts. Fresh request IDs do not
claim creation of an already-existing Goal. Mutation replies separate the
original `receipt` from `current_goal`, which can be newer, recreated, or absent
within the original Activity scope. Never treat it as the original snapshot.

`goal.mutation_readback` takes current `scope`, original `activity_id`,
`goal_id`, `mutation_request_id` and optional `expected_request_digest`.
Historical readback requires no current session/Coordinator and grants no retry
authority. Unknown replies carry the exact Goal request identity and digest before admission.

`dag.plan_commit` takes the same planning authority plus `plan_request_id`,
Goal ID/revision, optional expected parent/head, history ID/sequence,
observation time and full bounded `draft` (revision ID/number, nodes with
acceptance/lifecycle, edges and lineage). Its digest is derived from the native
draft. `dag.plan_readback` takes scope/Activity/Goal/plan request IDs and optional
`expected_draft_digest`, and returns the existing immutable ledger metadata
without inventing a replay flag. A missing record is not proof the request
never committed.

Planning conflicts use `PLANNING_CONFLICT`. A result lost after commit retains
`UNKNOWN_OUTCOME` and a command-owned `goal_mutation` or `dag_plan` readback
hint. Do not automatically retry mutations after unknown outcomes; inspect the
original receipt and current authority first.

`/healthz` reports liveness; `/readyz` performs a bounded control-worker probe;
`/api/v1/capability` reports the API version and
supported commands. Other endpoints require the configured Forge API service
bearer. That bearer identifies the service issuer, while each session-bound
command carries its separate agent/session/principal and work authority.

Forge resolves logical sessions afresh through
`POST /internal/v1/sessions/resolve`. Closed sessions, unavailable authority,
and mismatched identities cannot fall back to Forge's local session catalog.
The remote request has a maximum five-second deadline and bounded headers/body.
Forge's existing Workspace, Activity, Agent, Goal/DAG, approval, and lease
checks remain authoritative for effects.

Ctrl-C and SIGTERM stop HTTP admission and drain admitted work,
then join the approval coordinator before stopping its execution dependency.
Pending approval cleanup and execution cancellation retain the control worker.
The control worker stops last. HTTP cleanup is observed again if work remained
pending. A failed or incomplete cleanup produces a failing process exit.
The five-second shutdown budget bounds each observation, not total process
exit. A noncancellable blocking authority worker remains owned and is joined
before its dependency stops; a budget overrun emits a pending diagnostic.
The host does not detach or forcibly abort a worker that may be committing an
effect. An operator-forced process termination still requires durable recovery.

Readiness permits remain attached to the actual blocking probe until it exits,
including after a timeout or disconnected caller. Shutdown accounts for these
probes through its owned task tracker; a pending probe
prevents a successful drain report. Health remains independent of readiness.

HTTP/1 ingress is owned by a bounded listener over the same Axum Router. The default is 128 admitted connection tasks, including
idle connections. Excess connections are immediately closed
before HTTP/application admission; there is no additional waiting queue. The
accept loop can hold one transient socket while rejecting it, in addition to
the listener and admitted connections; it allocates no request task for it. The
capability response advertises these bounds, and embedded hosts can inspect
`AppState::http_connection_stats()` for active/admitted/rejected/failed sockets.

Headers have a 32 KiB buffer, 64-header limit and absolute five-second read
deadline. Each body retains the existing 1 MiB limit with its own absolute
five-second acquisition deadline. Trickle traffic does not renew either input
deadline. Body deadline/size failures return 408/413 before application work
and close the connection; shutdown also stops incomplete body acquisition.
Admitted effects retain their existing unknown-outcome and readback semantics.
The total connection cap is shared: a request's control route cannot be known
before its headers arrive. The existing cancellation application lane remains
independent of the command bridge; privileged acceptance during total socket
saturation is not claimed.

Output writes that make no progress for five seconds close their connection.
Shutdown stops the
accept loop, gracefully closes each owned Hyper connection and joins all
connection tasks. A pending root drain report keeps its server handle; it does
not abort admitted work to manufacture a successful shutdown.

This host does not provide public TLS ingress or proof of a complete
Orchestration/GUI consumer cutover. The Forge MCP crate has been removed from
the current worktree. The Forge desktop now has an explicit HTTP consumer mode
for Location, Workspace, Activity, Goal/review, DAG and verified Diff observations. Its default
mode still composes local control/execution/approval workers. Mutation and full verification evidence remain incomplete; those local owners cannot
yet be retired on the strength of the observation path alone.

Run the existing Slint surface with
`forge-desktop --backend /absolute/path/client-config.json`. The strict client
configuration is `{ "authority": "127.0.0.1:9102", "bearer_file": "/absolute/path/api.secret" }`.
The authority must be loopback and the file contains the service credential.
`--doctor` uses the same HTTP worker without opening a local Registry. A
connection or configuration failure does not switch to local authority.
Workspace selection rechecks its captured UUID, revision, root and fingerprint
before requesting server-timed Activity projections. Refresh/selection replies
are generation checked. Closing this mode joins its observation worker and
does not issue server cancellation. Read-only observation I/O checks shutdown
or a newer admitted generation at 100 ms polling intervals (connect remains
bounded to three seconds). One 32-second deadline covers the complete refresh,
including all Location inventories. Observation cancellation is unavailable
for mutations; their existing unknown-outcome semantics remain intact.
The native GUI smoke gate exercises the
real window and checks that the server's opened Activity remains unchanged;
it does not establish running-process, reconnect or mutation parity.

Activity selection now loads `goal.list`; Goal selection loads the full Goal,
completion review and current DAG, followed by a full Goal readback to reject
changed contracts/lifecycle/revisions. The existing Goal rows and DAG readiness,
dependency layout and evidence-count reducer are reused. Rows retain typed
revisions, timestamps, verification requirements and lineage. `status.blocker_kind`
preserves the durable Goal blocker category; it is null for other Goal states.
No category is invented when reading a blocked Goal.

Selection changes cancel obsolete observation I/O, clear descendant detail state
and withhold stale replies. A failed Workspace refresh leaves no old selectable
frame. Registration and runtime-owner controls stay unavailable
in this mode until their actual command/session consumers are connected. Native
planning smoke uses a real activated Coordinator fixture and checks displayed
node readiness/waiting, exact edge endpoints and dependency columns. It does
not prove an atomic Goal+DAG snapshot.
Shared planning ScopeDto still requires a UTF-8 relative root; native locators
that cannot be represented losslessly return an explicit error, never a lossy
scope or local fallback. Full native-path transport parity remains outstanding.
Client response bounds retain 2 MiB for ordinary operations, with 8 MiB for a
full `goal.list` page and 16 MiB for `dag.read_current`. These accommodate the
existing domain maxima without reducing the100-Goal/128-node limits. Header,
framing, cancellation and aggregate deadline checks still apply; no unbounded
response or mutation retry is enabled.

`diff.inventory` consumes the existing100-record Activity query and returns a
compact UI projection with exact Workspace scope, Activity and Diff/ChangeSet
identity, revision, first entry, entry count, uniform/mixed kind and aggregate
line counts. It retains100 rows without serializing every path of every Diff.
`diff.read` returns full entries, attribution, payload state, actual Base64
artifact references, both hashes/sizes, renderer/redaction versions and verified
text content when available. It preserves explicit missing/corrupt/summary or
archived health instead of inventing content. The client validates scope, selected
revision/metadata, content byte count and BLAKE3 digest before showing the dialog.
Its full Diff reply limit is4MiB; inventory uses the ordinary2MiB bound.

Workspace/Activity changes clear evidence state. Closing an in-flight Diff view
supersedes only its observation and cannot cancel server work. Diff query errors
do not clear healthy Goal/DAG observations. `verification.projection` is still
workspace-wide latest-per-command; this Diff consumer does not present it as
selected-Goal verification or claim a successful verification run.

## Execution observations

The service/operator observation API is distinct from Agent execution control.
`execution.inventory` accepts `scope`, `activity_id`, optional `goal` with
`goal_id`/`expected_revision`, and `limit` (1–256). It validates the Activity and
current Goal revision in one read transaction, filters actual Goal execution
refs before the limit, and returns compact metadata with `has_more`. It never
loads stdout/stderr BLOBs into an inventory. The GUI response bound is8MiB for
256 headers, native cwd metadata and up to32 exact requirement links each.

`execution.observe` takes that same selection plus `execution_id`,
`after_sequence`, `max_bytes` and `max_events`. It binds the selected execution
and output cursor, returning immutable request/provenance, terminal counters,
VerificationInput/Run/revision/output-integrity/fingerprint, requirement links
and bounded binary-safe ledger events from one snapshot. A missing Verification
is explicit. Historical/shared Goal evidence retains its original attribution;
an accepted run describes its frozen input, not current Goal completion.

These operations use the host's existing issuer credential for observation.
They do not create an Agent/session, grant, acknowledgement, source mutation or
server cancellation. Agent execution/get/read/control keep the full authority
tuple described below. Observation does not transfer execution ownership;
server work remains owned by the backend when an observer disconnects.

The ignored native `standalone_native_rust_ci_project_command_reaches_verified_terminal`
gate checks standalone admission, terminal execution, verification, observation,
and source/cache retention with a real host toolchain and external Orchestration
session-authority binary. `generated_package_execution_survives_location_disable`
retains the backend lifecycle proof for a running generated-package execution.
Neither gate requires the retired Forge Desktop or WindowServer. Their external
prerequisites must be supplied before either can be reported as executed.

Workspace-wide `verification.projection` remains unchanged for the Harness and
must not be relabeled selected-Goal evidence. Goal review/completion semantics
continue to use their existing linked evidence and request-digest checks.

`execution.get` takes only the shared `authority` object. It returns execution,
Workspace and Activity IDs, lowercase state/failure codes, revision/timestamps,
terminal status and optional generated-package metadata. Current logical session,
Agent and execution provenance are checked; record and manifest share one SQLite
snapshot. The metadata response does not include artifact file bytes.

`execution.wait` takes the same authority, `after_sequence`, `max_bytes`, and
`max_events` as `execution.read`, plus required `timeout_ms` in `0..=30000`.
The result includes bounded binary-safe events/cursor, state/revision, terminal,
`changed` and `timed_out`. Native timeout performs a final durable read. Waits
have their own HTTP admission bound (at most16, also limited by configured
command capacity) and retain the existing native16-waiter bound. The request
owns a cancellable native Future; no general command bridge worker is held
while waiting. Dropping the request or server shutdown cancels this observation,
not the underlying execution. A delivery watchdog allows the requested native
wait budget plus the configured command response budget; expiry reports an
unconfirmed observation with the original execution ID and no automatic retry.

`goal.list` takes `scope`, `activity_id` and `limit` (`1..=100`).

## Goal identity reuse

Schema 52 retains a per-Workspace/Goal creation watermark, including for Goals
deleted by earlier versions.
A newly created Goal using a previously observed UUID must have a strictly later
creation timestamp; an unchanged existing Goal remains replayable. The server
rejects a nonadvancing timestamp with `GOAL_CONFLICT` and does not silently replace
the caller's time. Goal creation, watermark advancement and the GoalCreated event
commit together.

Migration preserves creation timestamps known from current Goals, pending cleanup
records and retained GoalCreated events. Deleted pre-event lifetimes cannot be
reconstructed. Consumers must not attach unversioned legacy node messages or Team
bindings to a newly observed Goal generation. Node assignment reads reject an
active assignment whose stored Goal creation time differs from the current Goal.

## Registered Location-root removal

`location.removal_probe` takes only non-nil `location_id`, including disabled
Locations. It returns current Location metadata/revision, `root_fingerprint` and
`expected_state` (`absent`, `uninitialized`, or `workspace` with UUID/revision).
Observation does not initialize/migrate state or establish a deletion receipt.

`location.remove` takes `location_id`, `expected_revision` and a nested `mode`:

```json
{
  "location_id": "00000000-0000-0000-0000-000000000001",
  "expected_revision": 1,
  "mode": {
    "kind": "delete_state",
    "expected_root_fingerprint": "0123456789abcdef0123456789abcdef",
    "expected_state": {
      "kind": "workspace",
      "workspace_id": "00000000-0000-0000-0000-000000000002",
      "workspace_revision": 1
    }
  }
}
```

`mode: {"kind":"list_only"}` disables the listing and preserves every file.
DeleteState additionally confirms the exact physical root and state under the
exclusive gate before disable. It deletes only the registered Location root's
owned `.heterarchy-forge`; source, Git and direct-child state remain. It does
not cancel processes or change logical membership. Disabling a parent hides
future child discovery; cohort stop/terminalization remains a separate contract.
IDs/fingerprint are confirmation selectors, not authentication. Caller paths,
timestamps, unknown fields and nil identities are rejected.

Successful replies carry the actual disabled `location` and `cleanup`:
`listing_only`, `state_removed` or `state_already_absent`, with retry/equivalence
flags false. DeleteState rejects active durable work/maintenance or a busy root
gate before cleanup. Incomplete or unconfirmed cleanup becomes `UNKNOWN_OUTCOME` with exact
original Location/revision/mode/fingerprint/state keys; internal error detail is
not exposed. COMMIT uncertainty stops further filesystem work. Never re-enable
automatically or retry using the original revision. After a confirmed deletion,
an old workspace expectation is stale; probe current state to form any new
intent. Current absence/disabled state cannot prove request causality.

Existing `location.state` unknown outcomes also retain Location ID, expected
revision and desired state. The general native worker supplies transition time
after admission; direct deterministic control retains explicit clock inputs.

## Activity lifecycle observations

Activity bootstrap, get, close and all four lease commands use a dedicated
transport worker with a maximum of four admitted commands, backed by the narrow
native `ActivityLeaseClient`. They never fall back to the general command bridge.
General work can wait on another Workspace without consuming this admission
budget. Both bridges close admission and retain unfinished joins on bounded
shutdown; the lease bridge drains first. The host retains the native lease worker
and Registry serve fence through startup failure and shutdown.

`activity.lease.renew` takes `scope`, `activity_id`, `runtime_instance_id`,
`expected_lease_revision` and positive `duration_ms`. Release takes the same
fields without duration. Batch routes take `scope` and `commands` containing
one to256 corresponding entries. All entries must have unique Activity IDs and
the same runtime owner; renewal durations may differ. Native preflight and CAS
are atomic and preserve requested order. The worker supplies observation time
after admission; caller absolute timestamps and unknown fields are rejected.

These are authenticated service/operator operations. Runtime IDs are selectors
and revision fences, not authentication. Renew keeps the Activity open; release
keeps it open and unleased. Neither implicitly cancels an admitted process or
changes logical membership. Confirmed single replies contain `activity`; batch
replies always contain `activities`, including a batch ofone. Bootstrap now
returns the same full native Activity metadata as get, including timestamps.

An uncertain single mutation uses the existing `activity_lifecycle` readback key.
An uncertain batch uses `activity_lease_batch`, retaining operation and every
ordered Activity/runtime/revision key. Bootstrap uncertainty retains Workspace,
Activity and runtime IDs in `activity_bootstrap`. Read original IDs with
`activity.get`; observation neither establishes causal commit nor permits retry.
Missing, reordered or inconsistent post-commit rows cannot become confirmed
success. Known stale/foreign/batch conflicts have no unknown-outcome hint.

In embedded composition, `assemble(config, BackendClients { ... })` requires
the narrow client alongside control, execution and approval clients. Retain the
native lease worker until HTTP owners drain and it is explicitly shut down.
`AppState::new` remains a test port seam and does not establish host readiness.

`activity.get` takes `{scope, activity_id}`. It reads one actual durable row and
returns an exact scope echo, lifecycle/revision/timestamps and lease owner,
revision and expiry. `found:false` is explicit; this observation authorizes no
retry and proves no request equivalence.

`activity.close` takes `{scope, activity_id, runtime_instance_id,
expected_lease_revision}`. The configured issuer/operator credential authorizes
runtime-lease administration; the supplied runtime ID is a selector and CAS
fence, not caller authentication. The existing control owner closes the Activity
and releases its lease atomically with server-assigned observation time.
Execution cancellation remains its separate session/Agent/provenance operation.
A lost reply or committed-but-unconfirmed result is HTTP202 `UNKNOWN_OUTCOME`
with the exact `activity_lifecycle` readback tuple. Renew/close/release conversion
preserves uncertainty even when a post-commit scope fence yields no Activity
projection. A matching current row never proves which concurrent request won.

`approval.pending` takes `{scope}` and returns `{pending, limit: 256, bounded: true}`.
Each item carries Approval/Workspace/Activity/Execution IDs, action class, expiry
and `local_payload_available`, which describes cached execution payload presence
and does not grant approval authority. The owner reconciles one bounded page of
elapsed approvals, unused grants and AutoScopes before reading pending rows.
Server time and immutable before/after plans govern expiry; active nonexpired
authority remains unchanged. The projection does not claim a full inventory or
full reconciliation. Listing never attaches administrative cleanup ownership.
Disable or revision drift blocks new expiry effects; uncertain results retain
the original plan for exact owner readback before any identical retry. This is
a live-owner protocol, not a durable causal stop or restart receipt.

Approval/scheduling policy and grant issuance remain Orchestration-owned target
contracts. Existing `command.submit` still traverses the transitional
Forge-local approval coordinator; it does not establish completed ownership
cutover. Approval decision/auto-policy mutation routes are not added as a parity
shortcut. Native Agent binding/delegation/departure,
Workspace removal and complete downstream HTTP caller parity remain open.
