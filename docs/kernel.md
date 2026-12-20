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

api: `/api/tasks`, `/api/runs`, `/api/events` (+`/stream` sse
replay), `/api/approvals`, `/api/artifacts`, `/api/processes`,
`/api/kernel/health`. web ui turns create kernel task+runs
(turn_id = run_id); one active run per session.

cli: `harness task create|list|show`, `harness runs
list|show|events|cancel|resume|message`, `harness approval
list|decide`, `harness kernel health|recover --dry-run`.
mutations go through the daemon (`HARNESS_URL`, default
`http://127.0.0.1:8085`); `--direct` is read-only store
inspection. non-loopback bind without a token refuses to start
unless `--allow-insecure-local-network` is passed.

config: optional `[kernel]` in providers.toml
(`max_concurrent_runs`, `max_writing_runs_per_repo`,
`lease_secs`, `heartbeat_secs`, `approval_timeout_secs`).
