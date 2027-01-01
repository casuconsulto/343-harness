# durable dev-run kernel (slices 1–2)

`crates/kernel` is the durable execution layer under the router:
tasks and runs persist in sqlite (WAL) under the harness state
home (`HARNESS_HOME`, else platform data dir + `harness`, else
`./.harness`), with an append-only event log, content-addressed
artifacts, scoped approvals/grants, git worktree isolation for
writing runs, a managed process runtime, and verification gates.

- writing runs get one worktree + branch
  `harness/<task-short>-<run-short>`; no auto-commit, no
  auto-merge; diff captured as artifacts.
- unknown tools require approval; kernel runs load no MCP
  (below). grants are scoped (run/task/checkout, tool/risk,
  path, capability, expiry) and revocable.
- waiting-approval runs park without consuming scheduler
  permits; approvals survive restart.
- restart recovery: previous-boot active runs become
  `interrupted`, unresolved tool calls/processes become
  `interrupted_unknown` and are never auto-replayed or killed
  by pid. resume creates a new linked run.
- secrets are redacted from events/artifacts/api responses;
  key aliases only. process env is allowlisted.

## named defaults (parent defaults, 2026-12-20 — oz can overturn)

These are the defaults chosen for the slice-1 review's
oz-decision items. Each is a named, reversible call, not a
silent behavior:

1. **web-turn existing-checkout = one checkout card.**
   a web turn creates an existing-checkout task with no silent
   grants. the first benign write/shell parks on one checkout
   approval card (capability + canonical checkout path, a
   well-formed scope; prep parks before the first turn's
   model work, including read-only turns, so the card is
   answered once up front rather than mid-turn). "approve once for this run" covers
   benign write/patch/shell/process calls in that checkout for
   that run only. "always for this checkout (24h)" mints a
   recorded checkout grant (task/run NULL, capability + path,
   24h expiry) covering the same benign calls in that checkout
   across web turns/tasks until expiry/revoke — a typical
   edit+test turn is one card. destructive, external,
   outside-workspace, secret, unknown, keep-alive,
   and process-kill calls are never covered by a checkout
   grant and prompt per action; protected-path writes are
   denied outright, not carded. `harness ui --yes` is the
   explicit recorded form of the same grant: each web turn
   mints/reuses the 24h checkout grant for the session's
   checkout (source `web_ui_yes`, surfaced as
   `approval_mode: "checkout_grant_24h"` with the grant in the
   response); it is not a silent bypass and destructive/etc.
   still prompt. `--grant-existing-checkout-write` on task
   create mints/reuses that same grant explicitly
   (`grant_existing_checkout_write: true`, existing mode only).
2. **approve-always labels name their exact scope.** web
   checkout card: once-for-this-run / always-for-this-checkout
   (24h). web tool card: once / always-for-this-run (this
   tool/scope, 24h) / always-for-this-task/turn (24h; next web
   turn asks again). cli `--scope once|run|task|checkout`
   (checkout only from a checkout card). legacy tui/cli
   approve-always is this tool class, this session/process,
   24h max, never persisted; destructive/external/secret/
   protected classes record nothing. there is no
   session-wide-forever or expiry-less approve-always.
3. **runs naming kept.** the cli command is `harness runs`
   because interactive `harness run` keeps its name; no `run`
   alias for kernel runs, since it would shadow the interactive
   command.
4. **budgets are durable per task.** steps/tools/tokens/cost/
   wall accumulate across runs of a task (persisted at each
   checkpoint, seeded on resume); a resume does not mint a
   fresh budget. approval-park time and in-flight deadlines
   follow the executor's wall accounting.
5. **verification in read-only mode requires approval.**
   task-declared verification is not a creator-trusted
   exemption from read-only: write-risk verification in a
   read-only task parks for approval like any write.
6. **agent-proposed verification is recorded, not replacing.**
   a verification the agent proposes is recorded as a proposal
   event/artifact; it never replaces or satisfies the
   task-declared verification gate.
7. **checksum policy: refuse downgrade, record forward
   updates.** opening a database newer than the binary refuses
   (no older-binary writes against a migrated schema). a
   migration checksum change whose schema still verifies is
   auto-updated and recorded as an event (a deliberate
   registry update, not a silent re-hash); a checksum
   mismatch whose schema does not verify refuses to open.
8. **shell gating = destructive-pattern + confinement, no
   sandbox claim.** shell runs with the user's access inside
   the workspace confinement and approval rules; destructive /
   external-side-effect patterns require approval. this is a
   tripwire plus confinement, explicitly not a sandbox, until
   a sandbox slice says otherwise.
9. **failed required process: explicit user waive, or
   supersede by rerun.** a required process that exited
   nonzero / was killed / failed / is `interrupted_unknown`
   blocks `succeeded_*` task-wide until either a later
   required process rerunning the same work (identical
   stored argv/shell/command/cwd; exact match, no
   shell-string normalization) exits 0 (supersede, spawn
   order — a different command exiting 0 supersedes
   nothing) or a human waives that specific process
   (`POST /api/tasks/{id}/processes/{pid}/waive`,
   `harness task waive-process <task> <process> [--reason …]`;
   recorded `process.required_waived` event with actor +
   optional reason, idempotent replay). the agent cannot
   waive: no tool surface, and agent-ish actors refuse in the
   store. no permanent brick, no silent bypass.
10. **interpreter inline code cards on pattern match.**
    `python -c` / `node -e` / `ruby -e` / `perl -e` (and
    similar inline shapes) classify by payload: destructive,
    secret, or network patterns card hash-bound and are never
    checkout-grant-covered; benign inline code is allowed
    under a checkout grant. script files (`python3 x.py`,
    `bash script.sh`, `make`) and obfuscation are not
    pattern-scanned — tripwire, not sandbox (default 8).
11. **secret-like `@file` requires a card.** legacy mention
    expansion cards each secret-like `@file` by path before
    attaching; denial attaches nothing and names the path.
    approve-always on that card covers that mention only,
    never remembered. autocomplete does not name secret-like
    or hardlink-to-secret files.
12. **legacy MCP auto-trust: global user config only.**
    legacy cli/tui loads only trusted global-user-config MCP
    servers; workspace-configured servers never spawn, in
    legacy or kernel. spawn cwd is checked outside the
    workspace (config dir / home / temp candidates all
    verified; no outside dir = refuse spawn).
13. **`--yes` revoke stickiness: revoke wins.** revoking a
    checkout grant stops covered calls immediately, including
    mid-run (covered calls recheck grant/approval validity
    per call). `--yes` / `--grant-existing-checkout-write`
    is an explicit per-invocation re-grant and says so in
    its output (`grant_note`); it does not silently undo a
    revoke within a replayed request.
14. **hardlink-to-secret: inode check.** on unix, read /
    grep / glob / list / diff-preview / `@file` compare
    dev+inode against secret-like files (same/parent dir,
    known home locations, bounded workspace walk) so a
    hardlink alias does not leak secret content. diff capture
    scans identities without the `.git`/`target`/`node_modules`
    skips (once per capture, lazy on multi-link, bounded;
    an incomplete scan excludes multi-link files fail-closed).
    residuals: non-unix name checks only; a secret source
    outside those locations can be missed on the read path,
    whose walk keeps the heavy-dir skips; check-then-read
    TOCTOU stands.
15. **watchdog / setsid: deferred, named.** a hung executor
    heartbeats forever; there is no watchdog, so a wedged
    run holds its lease until operator action. a `setsid`
    grandchild escapes process-tree kill and can hold output
    pipes past finalize (post-finalize output events are
    suppressed). shutdown stays bounded with named numbers:
    on SIGTERM/SIGINT the sse streams close first, the http
    drain gets at most 5s, then awaited kernel shutdown runs
    inside its 15s budget (20s outer guard) — worst-case
    stop 25s, inside `TimeoutStopSec=30` (deploy section
    below). a second signal force-exits. on shutdown timeout
    the daemon exits and the OS releases the instance flock,
    so a systemd-restarted successor can open beside a
    shutdown-timeout survivor — the lock does not stay held
    under live work once the process is gone.

16. **child caps: depth 3, fanout 8, children 32, tree 64.**
    a child is an ordinary task with `parent_task_id` /
    `parent_run_id` / `root_task_id` / `depth` / `spawn_seq`
    (schema v2; existing tasks migrate to roots of one).
    config `[kernel] max_child_depth` (default 3, 0 disables
    spawning), `max_fanout_per_run` (8 concurrent
    non-terminal children per parent run),
    `max_children_per_task` (32 total per parent task),
    `max_tree_tasks` (64 per tree, root included),
    `max_concurrent_runs_per_tree` (unset = global cap only).
    caps are counted and enforced inside the spawn
    transaction; hitting one fails the `spawn_child` tool
    call with a named error (`child.spawn_rejected` event),
    never queues silently and never kills siblings. a brief
    byte-identical to an ancestor's is rejected
    (`recursive_brief`) unless the spawn records
    `allow_recursive_brief`.
17. **child policy: allow / approve_each / deny, stricter
    wins.** operator-created roots default `allow`; web-turn
    roots are `deny` until the web ui renders trees (unknown
    tree events are ignored by the ui, never a turn error);
    read-only children default `deny`. a child inherits the
    stricter of its parent's policy and its own — `deny`
    subtrees cannot spawn and `approve_each` cannot be
    relaxed from below. under `approve_each` **every** spawn
    cards to the user, always: a prior approval or a minted
    run/task grant never covers the next spawn. when one
    spawn needs both the approve_each card and the
    existing-checkout shared-write card, they collapse into
    one combined card naming both reasons, scoped to the
    stricter existing-workspace scope (hash-bound to the
    exact spawn args), so a grant minted from it covers no
    benign write and no different spawn. secret-like context
    attachments still card per file, exact-path, before any
    content is read.
18. **budgets subdivide; the tree ledger is reservations.**
    the root budget is the tree budget. each spawn allocates
    from the parent's remainder (allocation − own consumed −
    active sibling allocations − released children's
    consumption); the parent keeps a 25% reserve of its
    remainder unless the spawn/topup records
    `use_reserve: true`. an omitted child budget defaults to
    a quarter of the post-reserve remainder. allocation is a
    hard cap for the subtree; `topup_child` is the explicit,
    recorded way to raise a live child from the parent's
    remainder. unused allocation returns on child terminal
    state (`budget.released`); consumed stays charged;
    resume mints nothing (default 4, tree-wide). exhaustion
    parks the child `needs_attention`
    (`budget_exhausted`), resumable after topup — nothing is
    killed mid-tool-call. **tree wall accounting is by
    subdivision, not by a separate tree clock:** wall secs
    allocate and release like every other dimension, a
    parent's own-spend cap is its consumption plus its
    unreserved remainder, and approval-park /
    waiting-children time is excluded from each run's wall
    clock — so no subtree can outlive the root wall budget,
    and parked time is never charged twice. the deviation
    from a literal "root creation + max_wall_secs" deadline
    is deliberate: a tree whose root sat parked on approvals
    does not expire underneath its children.
19. **grants attenuate only; the parent never approves.**
    a spawn may pass grant scopes the parent currently
    holds; each must be a subset (`is_subset_of`, every
    dimension) of a live parent grant, expiry no later than
    the source. inherited grants record
    `inherited_from_grant_id`, are revocable independently,
    and void automatically when the source is revoked or
    expires (rechecked per covered call). a worktree child
    does not inherit the parent's checkout grant — its
    worktree is its own workspace; an existing-mode child
    may rely on the same checkout grant only when spawn
    records that reliance, and revoke then cards the child
    mid-run like the parent. destructive / external / secret
    / unknown / keep-alive / process-kill are never
    grant-covered at any depth. every approval in the tree
    bubbles to the user surface labeled with its tree path;
    the parent is notified but has no decide path, and the
    store refuses agent-surface decisions.
20. **wait settles on needs_attention / interrupted, not
    only terminal.** `wait_children` parks the parent in
    `waiting_children` holding no scheduler slot and no
    writing bucket (park is state + checkpoint, re-entry
    through admission ahead of fresh claims). the wait
    settles when every named child is terminal **or** parked
    in `needs_attention` / `interrupted` — states only the
    parent (topup / resume / cancel) or the operator can
    move. waiting for terminal-only would deadlock a
    budget-exhausted child against its waiting parent. the
    result names each child's status and `settled` flag, so
    partial results are first-class; timeout is not an
    error. failure does not cascade up: a failed child is a
    handoff the parent handles. cancellation does cascade
    down (depth-first, `ancestor_cancelled`, pending
    approvals voided in the same tree transaction; a crash
    mid-cascade is reconciled on recovery). a parent cannot
    reach `succeeded_*` over live descendants — it waits,
    cancels, or explicitly abandons them
    (`parent_completed_abandon`, recorded).
21. **integration is marking, not merging.** a terminal
    child gets a kernel-computed handoff artifact +
    `child.handoff` event (status/budget/verification/routing
    are kernel fields; the agent summary is bounded text,
    never trusted for state). handoff writes are serialized
    in-process between the executor finish path and the
    scheduler sweep that heals terminal children whose
    transition bypassed an executor (queued/parked cancel)
    and the crash window between handoff artifact create
    and its event (`record_child_handoff` is idempotent per
    artifact, so healing appends exactly the missing event,
    never a second handoff). the
    review queue is a query (terminal children, pending
    integration, unintegrated diff); `mark_integrated` (tool)
    and `POST /api/tasks/{id}/integration` /
    `harness task integrate` (operator) set
    `pending|integrated|rejected|superseded` as an event and
    move no code. integrating a child that did not succeed
    verified requires `accept_unverified` with a recorded
    reason. no auto-merge, no auto-commit, at any depth; the
    parent applies diffs in its own worktree and its own
    verification gates its success.

## child agents (slice 2)

the agent-facing surface is kernel-mediated tools, present
in every kernel run unless policy disables spawning:
`spawn_child`, `wait_children`, `message_child`,
`cancel_child`, `list_children`, `topup_child`,
`mark_integrated`, `resume_child`, `finish`. a parent can
only address its own descendants (ancestry checked in the
store); messaging a terminal child is a named error, not a
resume; a parent may resume its own interrupted /
needs-attention children, force-resume of terminal-verified
stays operator-only. spawn is idempotent on
(parent run, tool call): a replayed spawn returns the
original child instead of a twin.

context is a stand-alone brief, never inherited transcript.
the brief (≤128KiB) is stored as a redacted artifact and
hashed into the spawn event; the child's first message is
kernel-composed from brief + workspace facts. explicit
attachments only: tree artifact ids, repo file paths
snapshotted at spawn (secret-like paths card first), a
bounded `parent_summary` (≤16KiB); total attachments
≤256KiB, each named in the spawn event.

workspace modes: `worktree` (writing default, own worktree
+ branch off the pinned base), `read_only` (no worktree,
write/process denied by policy, default 5), `existing`
(child writes in the parent's checkout; only with a
covering checkout grant or the shared-write card, and
serialized — at most one active existing writer per
checkout in the tree, parent included).

routing attenuates: child `minimum_tier` is at least the
parent's unless a role default is lower and the spawn
explicitly records `allow_lower_tier` (`implement` /
`review` / `research` default standard, `test` /
`mechanical` may go weak, no role inherits);
`allowed_entries` intersect, `denied_entries` union, a
requested-model pin does not inherit, priority may lower
but never rise above the root's. `prefer_distinct_entry`
is a soft ranking penalty, never a starvation constraint.
kernel runs still load no MCP at any depth (default 12).

tree state is queryable and streamable: `GET
/api/tasks/{id}/tree` (nested, or `?flat=true` preorder
pages by node `seq` via `after_seq`/`limit`; any node id
resolves to its root; `snapshot_seq` names the event seq
the snapshot is consistent with), `GET
/api/tasks/{id}/children` (direct children, spawn_seq
pagination, review queue), `GET /api/roots` (aggregates:
task count, counts by status, pending approvals, budget
allocated/consumed), `POST /api/tasks/{id}/integration`,
and `GET /api/events/stream?root_task_id=` (tree-filtered
sse; any node id resolves to its root, unknown id is a 404
before the stream opens, reconnect with `after_seq`
unchanged; the plain `/api/events` list takes the same
filter). auth is the existing shape: bearer everywhere,
query token sse-only. cli mirrors it: `harness task tree
<id> [--flat] [--after-seq n] [--limit n] [--watch]`,
`harness task children <id>`, `harness roots list`,
`harness task integrate <child> --status … [--note …]
[--accept-unverified]`. `--direct` read-only inspection
works for tree/children/roots (lock-free, refuses to create
state); integrate is a daemon mutation with deliberately
no `--direct` form. a pre-v2 database opened read-only
reads every task as a root of one, with consumed budget
synthesized from recorded run usage.

schema v2 migration is additive (tree columns +
`budget_reservations` + indexes), forward-only under the
default-7 checksum policy: existing tasks become roots,
reservations backfill from task budget + latest run usage,
a `schema.migrated` event records it, and an older binary
refuses the migrated db. rollback is the slice-1 binary
plus the pre-migration db backup, never the old binary on
the migrated db.

## trust model

- **http surface.** bearer token auth on every kernel/compat
  handler; the query token is accepted only on sse endpoints
  (`/api/events/stream`, `/api/agent/events`). a whitespace-only
  token is unset everywhere (bind refusal, auth, cli). loopback
  binds (`127.0.0.1`, `127.x`, `::1`, `localhost`) may run
  tokenless; non-loopback without a token refuses to start
  unless `--allow-insecure-local-network` is passed.
- **no privileged fields over http.** `POST /api/tasks` rejects
  `grants`, `grant_expires_at_ms`, `seed_session_json`,
  `source_kind`, `session_id`, and any unknown top-level field
  (including a verification `command` key — use `shell` or
  `argv`) with a 400 naming the field. nested `routing` keys
  are allowlisted and typed: an unknown nested key or a
  wrong-typed value (`routing.requires_vision`, top-level
  `priority`/`requires_vision`, …) is a named 400, never a
  silent default. budget keys are likewise closed. the one
  grant-shaped create field is the explicit boolean
  `grant_existing_checkout_write` (above). provenance
  (`source_kind`) is derived from the authenticated surface
  (`http`, `web`), never asserted by the client. `decided_by`
  likewise comes from the surface.
- **grants.** minted only by approval decisions or the two
  explicit recorded checkout-grant paths above. a grant scope
  must be well-formed: tool+risk pinned (path/capability/
  command_hash as the risk requires — destructive/external/
  unknown/process-kill bind a command hash), or the checkout
  shape (checkout capability + absolute non-root path, benign
  calls only). capability-only, root-path, and non-checkout
  capability+path scopes are rejected everywhere (store,
  executor, http) and cover nothing if already persisted;
  no-expiry and >30-day grants likewise cover nothing.
  decided scope must be a subset of the requested scope in
  every dimension (tool/risk/capability/network/command_hash
  exact, path/cost may only narrow, no invented pins); a tool
  card cannot widen to a checkout grant. run/task/checkout
  grants require an explicit expiry (max 30 days, default
  24h). grants are revocable
  (`POST /api/grants/{id}/revoke`, `harness approval revoke`)
  and listable (`GET /api/grants` lists all incl. checkout
  grants; `?task_id=&run_id=` together scopes to that run
  plus checkout grants covering its repo — a single param
  is a named 400; `harness runs grants`). reusing an
  identical checkout grant extends its expiry to the
  requested expiry (capped at created + 30 days, recorded
  `grant.expiry_extended`), so "24h" means 24h from the
  latest explicit mint, not minutes left on an old grant.
  revocation is recorded in the event log. a narrower decided
  scope is enforced on the live pending call itself: the call
  executes under the decided scope and re-parks/denies if it
  exceeds it; approval expiry and run cancellation are
  rechecked after any admission/slot wait, before execution.
  web approve binds the exact `approval_id` end to end:
  missing/stale/mismatched/not-pending ids error and never
  decide the latest pending approval.
- **MCP trust.** kernel runs load no MCP servers, ever:
  there is no MCP approval/grant path in the kernel and no
  grant enables one; MCP-shaped tool calls in a kernel run
  are unknown tools. legacy cli/tui MCP is separate: only
  trusted global-user-config servers load, workspace-configured
  servers do not spawn, and spawn cwd is verified outside
  the workspace (global servers run from their config dir,
  otherwise home/temp — every candidate checked, including
  the workspace=`/tmp` case; no outside dir refuses spawn) — so a relative command, `python -m`,
  or `npx` no longer resolves against repo-controlled files
  (behavior change, re-review B1: servers that relied on
  workspace cwd must use absolute paths). spawn env is
  allowlisted with cwd-relative PATH entries dropped.
- **single instance.** one kernel owns a state home: an
  exclusive advisory lock (`kernel.lock` in the state home) is
  held for the kernel's lifetime and a second build against
  the same home fails naming the holder. boot recovery assumes
  it is the only live kernel. `--direct` inspection is the
  lock-free read path (below).

## commands, idempotency, errors

- mutating cli commands (create/resume/cancel/decide/message)
  send an `Idempotency-Key` — generated when not supplied with
  `--idempotency-key` — and print it in the response json, so a
  retry replays instead of duplicating. the api accepts the
  header on create/resume/queue/cancel/decision/message,
  process input/kill, and the web compat turn/approve/cancel,
  and echoes it. replay is checked before guards: a same-key
  retry of a successful create/resume/queue/decide/web turn
  replays the original result instead of 409ing on its own
  success (server-computed grant expiry and the
  server-derived seed checkpoint are excluded from request
  hashes; keys are trimmed, capped, empty = unkeyed).
  duplicate/no-op commands report `event_seq: null`.
  residuals: a web-turn retry after restart still needs the
  session loaded to rebuild the create request; and the
  web-turn replay's `approval_mode` / `grants` /
  `grant_note` are derived from current state (the
  currently active checkout grant), not stored from the
  original response — the turn/run/task ids and
  `event_seq` are the original's, but if the checkout
  grant was revoked or minted since, the replayed
  approval fields say so rather than repeating the
  original. exception: replay-before-guards does not hold
  once shutdown drain has begun (kernel closed) — a keyed
  retry in that window can conflict/error instead of
  replaying; retry after restart with the same key to get
  the replay. process
  input/kill with a key record the command (input: byte count
  only, never the data) and replay without re-applying; same
  key with different input data conflicts. command responses
  carry `event_seq` naming the command's own event (the
  replayed original's seq on replay), not the latest seq.
- resume/queue of a queued/preparing/running/waiting-approval/
  verifying run, or of a task with another active run, is a
  409 `invalid_transition` naming `current_status` and
  `allowed_transitions`. resuming `succeeded_verified` /
  `failed_verification` requires explicit force
  (`"force": true`, cli `--force`). `from_run_id` must belong
  to the task in the path.
- one active run per web session: a concurrent second turn is
  a 409 `session_turn_active` with `active_run_id`.
- errors are `{"error": {"code", "message", ...}}`, messages
  redacted and capped; raw store/sqlite detail never reaches
  the wire. list `cursor` is rejected explicitly where
  unsupported (events paginate with `after_seq`); sse streams
  batch reads, bound consecutive db errors, cap lifetime, and
  close immediately on shutdown signal (`stream_closed` /
  `turn_finished`, reason `server shutting down`) —
  reconnect with `after_seq`.
- cleanup is explicit and guarded: `POST /api/runs/{id}/cleanup`
  / `harness runs cleanup` refuses active runs, keeps the
  branch unless `delete_branch` / `--delete-branch`.

## api + cli surface

api: `/api/tasks`, `/api/tasks/{id}/runs`,
`/api/tasks/{id}/tree`, `/api/tasks/{id}/children`,
`/api/tasks/{id}/integration`, `/api/roots`, `/api/runs`
(+`/events`, `/cancel`, `/resume`, `/message`, `/cleanup`,
`/session` export), `/api/events` (+`/stream` sse replay, both taking a
`root_task_id` tree filter),
`/api/approvals` (+`/{id}/decision`), `/api/grants`
(+`/{id}/revoke`), `/api/artifacts`, `/api/processes`,
`/api/kernel/health`, `/api/kernel/recover/dry-run`,
`POST /api/tasks/{id}/processes/{pid}/waive` (default 9).
unauthenticated `GET /health` is status-only
(`{"ok":true,"status":"ok"}`; closed kernel = 503
`status:"closed"`, no boot id / counts / router detail);
authenticated `GET /api/health` carries the detail. web ui
turns create kernel task+runs (turn_id = run_id) with
`approval_mode: "per_action"` and no grants, or
`"checkout_grant_24h"` with the recorded grant when one is
active / `--yes` minted it; one active run per session.
session load/turn seed sync from the latest kernel checkpoint
first, so a restart mid-turn does not seed the stale file
cache. process output artifacts are bounded head+tail
windows (head + omission marker + tail) with true byte totals
in metadata — not the full stream.

cli: `harness task create|list|show|tree|children|integrate`,
`harness roots list`, `harness runs
list|show|events|cancel|resume|message|grants|cleanup|
export-session`, `harness task waive-process`,
`harness approval list|decide|revoke`,
`harness kernel health|recover --dry-run`. task create takes
`--verify <shell>` / `--verify-argv '["cargo","test"]'`
(repeatable), `--tier weak|standard|strong` (validated),
`--base-ref`, budget flags (`--max-cost-usd`,
`--max-model-steps`, `--max-tool-calls`, `--max-wall-secs`,
`--max-input-tokens`, `--max-output-tokens`), `--priority`,
and `--idempotency-key`. approval decide takes
`--scope once|run|task|checkout` with `--grant-expires-hours`
for run/task/checkout grants (checkout only from a checkout
card). `--grant-existing-checkout-write` (existing mode only)
explicitly mints/reuses the recorded 24h checkout grant for
the repo; raw client-supplied grants over http stay rejected.
mutations go through the daemon (`HARNESS_URL`, default
`http://127.0.0.1:8085`); `--direct` is read-only store
inspection and refuses to create the state home/database for
inspection. `events --follow` terminates on terminal,
`needs_attention`, and `interrupted`. `kernel recover
--dry-run` reports what recovery would reconcile without
mutating state, via daemon or `--direct`.

session export is `harness runs export-session <run_id>
[--out file]` (checkpoint session json). session import stays
deferred (M13): seeding a session is a privileged operation
that must not ride the http create shape (H2). it requires a
local-only command channel (same-machine, authenticated as
the operator, not the http api) that keeps
scheduler/single-instance coherence; until that channel
exists there is no import path, and import will land there,
not as an http field. legacy session saves are redacted
(known secrets + secret patterns) before writing; shell logs
name program + cwd + length, never command args.

config: optional `[kernel]` in providers.toml
(`max_concurrent_runs`, `max_concurrent_writing_runs_per_repo`,
`lease_secs`, `heartbeat_secs`, `approval_timeout_secs`,
`verification_repair_loops`, and the slice-2 child caps
`max_child_depth`, `max_fanout_per_run`,
`max_children_per_task`, `max_tree_tasks`,
`max_concurrent_runs_per_tree` — default 16). unknown keys, wrong types, and
out-of-range values are named startup errors
(`invalid kernel config in <path>: [kernel] <key> …`), never
silent defaults. `verification_repair_loops` is global kernel
config (default 1, 0 disables repair loops), not a per-task
policy. kernel start failure refuses to serve; SIGTERM and SIGINT
both run the bounded stop sequence below before exit (systemd
stop included) and kernel shutdown's error is surfaced;
`/health` reports 503 `status: "closed"` after shutdown.

## views (slice 3 representation layer, kernel side)

`crates/kernel/src/views.rs` is the kernel half of the view
contract v1 (spec
`slice-3-representation-spec-2026-12-20.md`); serving, shell,
and cli are harness-cli's. A view is a client: snapshot +
sequenced events in, commands through the same api out. The
kernel stores bundles and never executes view code.

- **registry** (schema migration 3, additive: `views`,
  `view_versions`, `view_patches`, `view_sessions`, same
  checksum discipline as migration 1; a v1 DB upgrades in
  place, a checksum mismatch that does not verify refuses).
  A view is a slug `view_id`, monotonic integer versions, at
  most one pin, soft retire. Bundles are content-addressed
  artifacts (kind `view_bundle`, sha256 of canonical bundle
  JSON, deduped); registry row + artifact row + event commit
  in one transaction. Events: `view.registered`,
  `view.pinned`, `view.retired`, `view.patch_proposed`,
  `view.patched`, `view.patch_rolled_back`. Rollback is a pin
  move with its own event, never a history rewrite.
- **no privileged built-in path.** `ensure_builtin_view`
  registers the shipped base chat only when its hash changed
  and pins only if no pin exists, so an operator pin
  (including operator-patched versions) survives a binary
  upgrade. Everything else is a generated bundle through the
  same register/patch/pin loop.
- **validation gate** (`validate_bundle`, default cap 2mb):
  manifest schema + slug, contract version 1, capabilities
  subset of `read|command|approve|registry` with `read`
  required, no external urls/fonts, no
  `eval`/`Function`/`importScripts`/`document.write`, no
  color-only status hooks (protanomaly floor), vocabulary
  component types or `code:true` + `sandboxed:true` +
  label + focusable, unique ids, single reachable root,
  children refs resolve. Capability widening past the pinned
  manifest is flagged in the diff and refused at pin/apply
  without explicit operator confirmation. Secret-like bundle
  content is rejected named, never silently redacted into a
  different bundle than the one hashed.
- **patch loop.** `propose_view_patch` records description,
  author, base version, and generating task before apply,
  with the computed diff (`diff_bundles`: components by
  layer, binding, capabilities, skin tokens, files, size
  delta, `skin_only`). `apply_view_patch` creates the new
  version and moves the pin atomically. If the pin moved
  past the patch base, apply conflicts unless `rebase` is set
  and changed component ids / skin tokens / files do not
  overlap the intervening changes, in which case a three-way
  merge preserves both. The `auto_skin` path is the
  auto-apply gate: skin-only patches only; anything else
  requires preview + operator confirm.
- **generation format.** Compact component lines
  (`root = Panel(children=[floor])`, `floor =
  OfficeFloor(floors=2)`), parsed by
  `parse_generation_lines` with line-named errors;
  `prompt_from_vocabulary` generates the view-author brief's
  vocabulary section from the component schemas (spec §6.3
  list plus chat/input/output layer components), so prompt
  and validator cannot drift.
- **snapshot + fold.** `views_snapshot(all, tree_id, status)`
  is one read transaction at a seq: trees (degraded solo
  shape until slice 2 — `parent_task_id: null`, `tree_id` =
  task id, `depth: 0`, present from v1), tasks, runs
  (activity/provider/model/branch/budget derived from named
  kernel truth), pending approvals, active grants,
  processes, views with pins; redacted; default bound is
  live + terminal-within-24h. `fold_snapshot_event` is the
  pure fold: snapshot(S) + events(S+1..T) ≡ snapshot(T) for
  contract fields (tested on seeded store events;
  `taken_at_ms` does not fold). Render fields were added to
  existing event payloads for this (`task.created`
  budget/routing, approval scope/risk/expiry, run
  started/finished, resumed provider/model/budget) — older
  events render those fields unknown, never guessed.
- **presence** (`presence_for_run`) maps run status/activity
  + pending-approval truth to a presence claim with shape +
  label, never color alone: raised hand iff a pending
  approval row exists, empty cubicle for terminal runs with
  the outcome as nameplate, unknown stays unknown.
- **view sessions** (`mint_view_session` /
  `validate_view_session` / `revoke_view_session`):
  short-lived (60s–24h), scoped to view+version, carrying
  only manifest-declared capabilities, revocable; only the
  token hash is stored, and validation fails closed for
  expired/revoked/retired alike.

## deploy / systemd stop

set `TimeoutStopSec=30` explicitly in the unit. the stop
sequence on SIGTERM (systemd stop) or SIGINT, identical for
`serve` and `ui`:

1. signal handlers are registered before the kernel is built
   or started, so a signal in the startup window queues for
   this sequence instead of default-killing mid-startup.
2. both sse surfaces (`/api/events/stream`,
   `/api/agent/events`) close first — an attached browser
   cannot hold the stop open.
3. axum's graceful http drain is bounded at **5s**; stuck
   non-sse connections are dropped when it expires.
4. awaited kernel shutdown (abort scheduler/executors,
   kill/reap non-keep-alive children, release the instance
   lock only when nothing can still write) runs inside its
   **15s** budget, with a 20s outer guard in the server so
   total stop stays bounded even if kernel shutdown wedges
   past its budget.

worst case is 5s + 20s = **25s**, so `TimeoutStopSec=30`
covers the bounded drain + kernel shutdown budget with
headroom and sits well under the 90s systemd default —
systemd should never need to SIGKILL a healthy stop. a
second SIGTERM/SIGINT at any point force-exits immediately
(rc 143 / 130), abandoning graceful shutdown; that is the
operator escape hatch, not the normal path. journal shape
of a healthy stop: `received SIGTERM; closing sse streams,
stopping http server, then awaited kernel shutdown` →
`http server stopped (SIGTERM); running awaited kernel
shutdown` → `kernel shutdown complete; exiting`, rc=0,
typically under a second with a browser attached.

## accretion defaults (slice 4, cli/api lane — oz can overturn)

appended 2026-12-20 with the slice-4 lane C build; full
surface in `docs/accretion.md`.

- **prod decide is oz-only at every layer**: gate policy,
  api operator-only classification, and the kernel store's
  actor-surface check all refuse agent/view/policy, hotfix
  included. no config exception exists. scope, corrected
  after the slice-4 review (B1): those layers distinguish
  actors inside the daemon; a same-uid task shell is not
  separated from the operator surface (loopback principal,
  daemon environ, direct db write all probed), and shell
  protected-path scanning is a tripwire, not confinement.
  full separation is slice 9 (process isolation /
  operator-surface separation); see `docs/accretion.md`,
  "security boundary, honestly".
- **`auto_preview` defaults off**: dev → preview waits for oz
  per request until oz enables the recorded policy switch;
  when on, policy decisions record basis
  `recorded_policy:auto_preview`.
- **gates read the log**: test count parsed from
  `test result:` lines, ≥ baseline or justified removals;
  weakened tests and policy-surface diffs are flagged by
  name, policy diffs need a separate request + oz review,
  new deps need source + license.
- **preview is a shadow or it does not spawn**: own home/
  port/token/ledger copy; prod home/db/port/token refused by
  name before spawn; verification steps recorded, SIGTERM
  stop bounded.
- **deploy execution is operator-only guarded** (oz surface +
  recorded rollback target + confirmation naming the
  artifact); checklist evidence is recorded, tests never
  execute a prod deploy. deploy records are file-backed
  (`accretion-deploys.json`) until a kernel deploys table
  lands.
- **`[accretion]` loads cannot diverge**: cli and kernel
  parse the same closed key set with the same defaults and
  named errors; cli validates at serve/ui startup.
