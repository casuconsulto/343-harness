# durable dev-run kernel (slice 1)

`crates/kernel` is the durable execution layer under the router:
tasks and runs persist in sqlite (WAL) under the harness state
home (`HARNESS_HOME`, else platform data dir + `harness`, else
`./.harness`), with an append-only event log, content-addressed
artifacts, scoped approvals/grants, git worktree isolation for
writing runs, a managed process runtime, and verification gates.

- writing runs get one worktree + branch
  `harness/<task-short>-<run-short>`; no auto-commit, no
  auto-merge; diff captured as artifacts.
- unknown tools (including MCP tools without declared risk)
  require approval. grants are scoped (run/task, tool/risk,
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

1. **web-turn existing-checkout = real approval card.** a web
   turn creates an existing-checkout task with no grants;
   write/shell in the real checkout parks on an approval card.
   no silent self-grant, ever. the only alternative shape is an
   explicit per-turn user confirmation recorded as an expiring
   run-scoped grant surfaced in the ui response — not built;
   the approval card is the default.
2. **legacy approve-always is scoped task/run.** "always" in
   the web ui is a task-scoped grant, "always for run" a
   run-scoped one; both expire (24h from the compat endpoint).
   there is no session-wide or expiry-less approve-always.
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
   migration checksum change is a recorded, deliberate update
   to the migration registry, never a silent re-hash; corrupt
   or mismatched checksums refuse to open.
8. **shell gating = destructive-pattern + confinement, no
   sandbox claim.** shell runs with the user's access inside
   the workspace confinement and approval rules; destructive /
   external-side-effect patterns require approval. this is a
   tripwire plus confinement, explicitly not a sandbox, until
   a sandbox slice says otherwise.

## trust model

- **http surface.** bearer token auth on every kernel/compat
  handler; the query token is accepted only on sse endpoints
  (`/api/events/stream`, `/api/agent/events`). a whitespace-only
  token is unset everywhere (bind refusal, auth, cli). loopback
  binds (`127.0.0.1`, `127.x`, `::1`, `localhost`) may run
  tokenless; non-loopback without a token refuses to start
  unless `--allow-insecure-local-network` is passed.
- **no privileged fields over http.** `POST /api/tasks` rejects
  `grants`, `seed_session_json`, `source_kind`, `session_id`,
  and any unknown field (including a verification `command`
  key — use `shell` or `argv`) with a 400 naming the fields.
  provenance (`source_kind`) is derived from the authenticated
  surface (`http`, `web`), never asserted by the client.
  `decided_by` likewise comes from the surface.
- **grants.** minted only by approval decisions. decided scope
  must be a subset of the requested scope (every pinned
  dimension stays pinned, path/cost may narrow, capability may
  not be invented). run/task grants require an explicit expiry
  (max 30 days); expiry-less grants are not minted from any
  surface. grants are revocable (`POST /api/grants/{id}/revoke`,
  `harness approval revoke`), listable per run
  (`GET /api/grants?task_id=&run_id=`, `harness runs grants`),
  and revocation is recorded in the event log. a narrower
  decided scope is enforced on the pending call itself by the
  executor, not just on future calls.
- **MCP trust.** workspace-configured MCP servers are
  untrusted code: they do not spawn without an explicit
  approval/grant naming server + command + args, never in
  read-only mode without that grant, and spawn with an env
  allowlist. MCP tool names may not collide with builtin or
  kernel-reserved names; risk comes from the tool's declared
  risk class, not its name.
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
  header on create/resume/queue/cancel/decision/message and
  echoes it; command responses include `event_seq` where one
  exists.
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
  batch reads, bound consecutive db errors, and cap lifetime —
  reconnect with `after_seq`.
- cleanup is explicit and guarded: `POST /api/runs/{id}/cleanup`
  / `harness runs cleanup` refuses active runs, keeps the
  branch unless `delete_branch` / `--delete-branch`.

## api + cli surface

api: `/api/tasks`, `/api/tasks/{id}/runs`, `/api/runs`
(+`/events`, `/cancel`, `/resume`, `/message`, `/cleanup`,
`/session` export), `/api/events` (+`/stream` sse replay),
`/api/approvals` (+`/{id}/decision`), `/api/grants`
(+`/{id}/revoke`), `/api/artifacts`, `/api/processes`,
`/api/kernel/health`, `/api/kernel/recover/dry-run`. web ui
turns create kernel task+runs (turn_id = run_id) with
`approval_mode: "per_action"` and no grants; one active run
per session.

cli: `harness task create|list|show`, `harness runs
list|show|events|cancel|resume|message|grants|cleanup|
export-session`, `harness approval list|decide|revoke`,
`harness kernel health|recover --dry-run`. task create takes
`--verify <shell>` / `--verify-argv '["cargo","test"]'`
(repeatable), `--tier weak|standard|strong` (validated),
`--base-ref`, budget flags (`--max-cost-usd`,
`--max-model-steps`, `--max-tool-calls`, `--max-wall-secs`,
`--max-input-tokens`, `--max-output-tokens`), `--priority`,
and `--idempotency-key`. approval decide takes
`--scope once|run|task` with `--grant-expires-hours` for
run/task grants. `--grant-existing-checkout-write` exists but
is refused with instructions: grants are minted by approval
decisions (scoped, expiring), never silently at create over
http — approve the first write with scope run/task instead.
mutations go through the daemon (`HARNESS_URL`, default
`http://127.0.0.1:8085`); `--direct` is read-only store
inspection and refuses to create the state home/database for
inspection. `events --follow` terminates on terminal,
`needs_attention`, and `interrupted`. `kernel recover
--dry-run` reports what recovery would reconcile without
mutating state, via daemon or `--direct`.

session export is `harness runs export-session <run_id>
[--out file]` (checkpoint session json). session import is
deferred: seeding a session is a privileged operation that
must not ride the http create shape (H2), and there is no
local-only command channel yet for a cli-only import that
keeps scheduler/single-instance coherence. when that channel
exists, import lands there, not as an http field.

config: optional `[kernel]` in providers.toml
(`max_concurrent_runs`, `max_concurrent_writing_runs_per_repo`,
`lease_secs`, `heartbeat_secs`, `approval_timeout_secs`).
