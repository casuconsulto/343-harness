# history / design notes

the previous readme for this repo, preserved verbatim when the
readme was rewritten for newcomers. it carries deployment
history, design rationale, and operational detail that the
readme no longer repeats; some of it is dated, and local paths
in it refer to the author's own machines.

---

# 343-harness

a local multi-provider coding and inference harness. one binary — `harness` — doing three jobs, presumably because giving it one job and a hobby felt insufficient:

1. **an interactive coding partner.** a terminal loop (`run` / `resume`), a full-screen TUI (`tui`), and an embedded Antigravity-style web UI (`ui`) that drive agentic coding turns against a workspace: read, write, patch and search files, run shell commands, plan steps, and call MCP servers, with an approval gate on every tool call. nothing runs unasked unless you explicitly tell it to stop asking.
2. **an OpenAI-compatible HTTP inference gateway.** `serve` puts the whole provider pool behind `POST /v1/chat/completions` (plus `/v1/models`, `/health`, `/usage`, `/quota`) on `127.0.0.1:8085` by default, so anything that speaks OpenAI — tcpbot, the gigglebitch builder, a local script — can use it without knowing which provider is underneath. the client asks for a completion; the harness does the provider wrangling in the back room.
3. **a usage ledger and quota tracker.** every call is recorded in SQLite with its caller, provider, key, requested and served model, token counts, and estimated cost, and each provider gets harness-side quota rails with pause / resume / reset controls. receipts, because "it was probably free" is not an accounting method.

the governing rule is simple: **never hardcode a model name.** every model is negotiated live from the provider's own `/models` list, cheapest capable model first, and the harness records what was actually served — including when the provider substitutes a different model than the one requested. model names rot; the negotiation doesn't care.

## why it exists

all cloud inference for everything else routes through this harness as the single source: tcpbot (the IRC bot) was the first client, the gigglebitch preset builder is another, and the local variant is the engine for a self-built AntiGravity round-robin clone. the point is to swap providers on the fly, pool and rotate API keys, survive a provider going down or hitting a quota wall, and always be able to see what was spent, where, and by whom — without any client having to know or care which provider answered. one throat to choke, except the throat is a router and it routes around the choking.

it grew out of tcpbot's ledger system and Ollama call structure, which were extracted to seed it. tcpbot kept the IRC; the harness took the bookkeeping and ran.

## status

`main` is at `78f676e` (Dec 5, 2026). the per-model and per-caller accounting extensions (by-model and by-caller breakdowns in `GET /usage`, and `?period=` filtering) live on branch `harness-accounting-finish` and are not in `main` yet. they exist, they just haven't been invited in.

## workspace crates

| crate | what it does |
|---|---|
| `crates/agy-session` | Canonical session model, discovery and import of Antigravity sessions, JSON session storage |
| `crates/router` | Provider pool, live model negotiation, routing and failover, ledger, quota caps |
| `crates/tools` | Tool execution primitives, builtin tools, MCP support, permission gate |
| `crates/harness-cli` | The `harness` binary: CLI, TUI, embedded web UI, HTTP server |

Rust edition 2021. key dependencies: `tokio`, `axum` (HTTP gateway), `ratatui` + `crossterm` (TUI), `rusqlite` (bundled SQLite), `clap`, `reqwest`, `serde`, `chrono`, `uuid`. the usual suspects, assembled for questioning.

## installation

prerequisites: a Rust toolchain (`cargo`, stable). no other runtime dependencies — providers are reached over HTTPS, Ollama over HTTP. that's the whole shopping list.

```sh
git clone https://github.com/ozmos343/343-harness.git
cd 343-harness
cargo build --release
```

the binary is `target/release/harness`. or install it onto your path, where binaries go to feel important:

```sh
cargo install --path crates/harness-cli
```

run the test suite with:

```sh
cargo test
```

### Windows

the checked-in `.cargo/config.toml` targets `x86_64-pc-windows-gnu` (LLVM-MinGW). build and test the usual way:

```powershell
cargo test
cargo run -p harness-cli -- status
```

### Linux

the checked-in `.cargo/config.toml` hardcodes a Windows target, so a Linux checkout must override it on every cargo invocation. every. single. one. (see sharp edges; this is the harness's favorite party trick.)

```sh
cargo test --target x86_64-unknown-linux-gnu
cargo run --target x86_64-unknown-linux-gnu -p harness-cli -- status
```

## quick start

a subcommand is required — a bare `cargo run -p harness-cli` with no subcommand fails. the harness wants to know what you want before it does anything, which is honestly a healthy boundary.

```sh
# see the pool, health, and ledger summary (works with no config file;
# a sample pool is generated in memory — see Configuration)
harness status

# start a new interactive coding session in the current directory
harness run

# resume a session, or import it from Antigravity if it isn't local
harness resume <session-id>

# list native and discovered Antigravity sessions
harness sessions

# run the HTTP gateway (127.0.0.1:8085 by default)
harness serve
curl http://127.0.0.1:8085/health
curl http://127.0.0.1:8085/v1/models

# full-screen TUI coding partner
harness tui

# embedded web UI (same server, opens the browser)
harness ui
```

## CLI reference

`harness [--config <path>] <subcommand>`. the global `--config` flag points at a `providers.toml` (see configuration); without it the config resolution below applies.

| subcommand | what it does |
|---|---|
| `sessions [-w <workspace>]` | List native sessions in `<workspace>/.harness/sessions` plus Antigravity sessions discovered under `~/.gemini/antigravity/brain` |
| `resume <session-id> [-w <workspace>] [-p <provider>] [-y]` | Resume a session, importing it from Antigravity first if it isn't stored locally; then start the interactive loop |
| `run [-w <workspace>] [-p <provider>] [-m <prompt>] [-y]` | Start a new session in the workspace and enter the interactive loop; `-m` gives the first prompt on the command line |
| `status` | Print pool entries with health and cooldown state, then the ledger summary |
| `ledger [-w <workspace>]` | Print persistent API token usage, costs, and per-key quota state |
| `serve [--host <host>] [-p <port>] [-t <token>]` | Run the OpenAI-compatible HTTP gateway daemon. Host defaults to `127.0.0.1`; port from `-p`, else `HARNESS_PORT`, else `8085`; token from `-t`, else `HARNESS_API_TOKEN` |
| `tui [session-id] [-w <workspace>] [-p <provider>] [-y]` | Full-screen ratatui coding partner; with a session id it resumes or imports that session, without one it starts fresh |
| `ui [-w <workspace>] [--host <host>] [-p <port>] [-t <token>] [-y] [--no-open]` | Serve the embedded web UI on the same port (default 8085) and open it in the browser. If the port is already bound it prints that the server is already running and exits cleanly |

`-p` pins one pool entry for the session (by pool entry name). `-y` sets the permission policy to auto-approve tool calls; without it every tool call asks first. `-y` is you signing the waiver.

## configuration — `providers.toml`

the router config is resolved in this order — first hit wins, the rest are decorative:

1. the path given by global `--config`
2. `<current-directory>/.harness/providers.toml`
3. `<current-directory>/providers.toml`
4. the OS config directory — `~/.config/harness/providers.toml` on Linux, `%APPDATA%\harness\providers.toml` on Windows
5. if none of those exists, a built-in sample pool is generated in memory (local Ollama + Gemini + OpenRouter + Groq, keys from environment variables)

there is no `.env.example` in this repo; API keys come from the environment (see below). never put a live key in `providers.toml` and commit it — use `api_key_env`. git history is forever and so is regret.

a minimal `providers.toml`:

```toml
[routing]
ollama_first = true
default_cooldown_secs = 300
rate_limit_cooldown_secs = 90

[[pool]]
name = "local-ollama"
protocol = "ollama"
base_url = "http://127.0.0.1:11434"
model = ""            # empty (or "auto") = negotiate live from the provider
priority = 5

[[pool]]
name = "gemini"
protocol = "gemini"
base_url = "https://generativelanguage.googleapis.com/v1beta"
api_key_env = "GEMINI_API_KEY"
priority = 10

[[pool]]
name = "openrouter"
protocol = "openai"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"
priority = 20

[[pool]]
name = "groq"
protocol = "openai"
base_url = "https://api.groq.com/openai/v1"
api_key_env = "GROQ_API_KEY"
priority = 30
```

### pool entry fields

| field | meaning |
|---|---|
| `name` | Pool entry name. Used for pinning (`-p <name>`, `/api/provider`, or a `model` value of `<name>` / `<name>/<model>` in a chat completion) |
| `protocol` | `openai`, `anthropic`, `gemini`, or `ollama`. `cloudflare` and anything else goes through the OpenAI-compatible adapter |
| `base_url` | Provider base URL. May contain `{account_id}`, substituted from `account_id` / `account_id_env` (Cloudflare Workers AI) |
| `model` | Empty or `"auto"` = negotiate live from the provider's `/models` list, cheapest capable first. A value pins that model |
| `priority` | Lower runs first (after the Ollama-first boost, see Routing) |
| `context_window` | Context window in tokens for compaction decisions (default `128000`) |
| `supports_tools` | Whether this entry may be used for tool-calling turns (default `true`) |
| `api_key` / `api_keys` | Literal key(s). Prefer environment variables |
| `api_key_env` / `api_key_envs` | Environment variable name(s) holding the key(s) |
| `key_aliases` | Map from key value (or `key_<n>`) to a short alias, shown in the ledger and in `X-Harness-Key` |
| `extra_headers` | Extra headers sent with every request to this entry |
| `account_id` / `account_id_env` | Account id for `{account_id}` in `base_url` |

multiple keys per entry are pooled and rotated; each key has its own cooldown, so one key hitting a rate limit doesn't take the whole entry down. the pool absorbs the punch so the entry doesn't have to.

### routing

- **Ollama first.** `routing.ollama_first` defaults to `true`: when local Ollama is confirmed up, Ollama entries sort ahead of cloud entries regardless of priority. otherwise entries sort by `priority` ascending. local and free beats remote and billed, when local is actually awake.
- **failover.** a turn tries pool entries in order, then keys within an entry. a provider that errors, 429s, or is exhausted is skipped and the next candidate is tried. if every entry is exhausted, in cooldown, paused, or missing keys, the turn fails with `All provider entries are exhausted, in cooldown, paused, or missing API keys`. that's the harness telling you the whole bench is injured.
- **cooldowns.** `default_cooldown_secs` (300) after a failure, `rate_limit_cooldown_secs` (90) after a 429. cooldowns are per entry and per key, persisted in router state. everyone gets a timeout corner; the timeout is remembered across restarts.
- **model negotiation.** with an empty or `auto` model, the negotiator fetches the provider's live model list (cached with a TTL), filters to models that support the turn (tools or not), and picks the cheapest by advertised per-1M-token pricing. free (`:free`) and local Ollama models sort first. providers whose model list advertises no pricing (e.g. Gemini, Anthropic) carry `pricing_source = "unknown"` with null costs — pricing is never guessed from a model-family name — and unknown-priced models rank after every model with an advertised price, ordered among themselves by advertised size/tier signals in the id. unknown-priced usage is recorded in the ledger as zero cost with source `unknown`, so cost totals understate it rather than fabricating a number. the model actually served — which can differ from the one requested, when a provider substitutes — is recorded in the ledger and returned in `X-Harness-Model`. unknown stays unknown; the ledger would rather understate than lie with confidence.
- **compaction.** when a session passes 80% of the candidate's context window (`compact_threshold_ratio`, default `0.80`), older turns are compacted down, keeping the 12 most recent messages (`keep_recent_messages`). the transcript gets summarized before it eats the whole window, as transcripts are wont to do.

## the HTTP gateway (`harness serve`)

`harness serve` binds `--host` (default `127.0.0.1`) and the resolved port (default `8085`). it prints the address and the route table on startup. **by default there is no token and the gateway is open to anyone who can reach it — the gate is the bind address.** bind `127.0.0.1` for local-only use; set a token (`--token` / `HARNESS_API_TOKEN`) before exposing it any further. with a token set, every route except `/` and `/health` requires `Authorization: Bearer <token>` (the SSE events route also accepts `?token=`). localhost is the lock; act accordingly.

| route | method | what it does |
|---|---|---|
| `/` | GET | The embedded web UI |
| `/health` | GET | `{"status": "ok", "service": "343-harness", ...}` plus Ollama liveness and per-provider rotation state (`in_rotation`, `paused`, `cooling_down`). No auth |
| `/v1/models` | GET | OpenAI-style model list, negotiated live from every configured provider, with per-1M-token pricing and its source |
| `/v1/chat/completions` | POST | OpenAI-compatible chat completions. `model` is optional — omit it (or pass `"auto"`) and the harness picks; pass a pool entry name (`"openrouter"`) or entry/model (`"openrouter/<model>"`) to pin. `stream: true` returns SSE chunks ending in `[DONE]`. Tools are supported via the OpenAI `tools` shape |
| `/usage` | GET | Ledger totals, per-provider breakdown, and daily + monthly summaries. `?provider=` filters the daily summary; `?period=` is accepted but currently only echoed — the response always includes both daily and monthly summaries |
| `/quota` | GET | Per-provider quota status: tokens/requests used vs caps, percentages, paused and cooldown state, and `cap_source` (where the cap came from) |
| `/quota/action` | POST | `{"provider", "action": "pause" \| "resume" \| "reset" \| "set_quota", "quota_type", "limit"}` |
| `/api/sessions` | GET | Sessions for a workspace (`?workspace=`, defaults to the server's working directory) |
| `/api/sessions/load` | POST | Load a session (or create a fresh one when no `session_id` is given) |
| `/api/files` | GET | Workspace file listing (depth 4, max 250 files; skips `.git`, `target`, `node_modules`, `.harness`) |
| `/api/provider` | POST | Pin (or clear) the provider entry for subsequent turns |
| `/api/agent/turn` | POST | Start an agentic turn (`{"session_id", "prompt"}`); returns a `turn_id` |
| `/api/agent/events` | GET | SSE stream of a turn's events (`?turn_id=`, auth via header or `?token=`) |
| `/api/agent/approve` | POST | Answer a pending tool approval (`{"turn_id", "decision": "approve" \| "always" \| "deny"}`) |
| `/api/agent/cancel` | POST | Cancel a running turn (`{"turn_id"}`) |

caller identity is tracked per request from the `X-Harness-Client` and `X-Harness-User` headers (defaults `http` / `anonymous`). responses carry `X-Harness-Provider`, `X-Harness-Model`, and `X-Harness-Key` so a client can see exactly who answered and with which key. no anonymous completions; someone always signs the work.

example:

```sh
harness serve &
curl -s http://127.0.0.1:8085/health
curl -s -X POST http://127.0.0.1:8085/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -H 'X-Harness-Client: my-script' -H 'X-Harness-User: oz' \
  -d '{"messages": [{"role": "user", "content": "say hi"}]}'
```

## the ledger and quotas

every completed call lands in a SQLite ledger (`ai_usage_ledger`) with the client, user, provider entry, key alias, requested model, served model, prompt/completion/total tokens, estimated cost, pricing source, status, and turn type (`agent_step` for CLI/TUI turns, `http_chat` for gateway calls). quota state lives in `ai_quotas` in the same database. one database, two jobs, zero vibes-based accounting.

the ledger file resolves to `<workspace>/.harness/ledger.sqlite3` when one exists there, otherwise the OS config directory (`~/.config/harness/ledger.sqlite3` on Linux, `%APPDATA%\harness\ledger.sqlite3` on Windows), otherwise `./ledger.sqlite3`.

`harness status` and `harness ledger` print the summary from the terminal; `GET /usage` and `GET /quota` expose it over HTTP. summaries break down by provider, by model (requested → served pairs, including substitutions), and by caller (client + user).

**the quota caps are harness-side safety rails, not provider limits.** defaults (`[quotas.<provider>]` in `providers.toml`, all values per day unless noted):

| provider | daily tokens | daily requests | monthly tokens |
|---|---|---|---|
| groq | 500,000 | 14,400 | — |
| openrouter | — | 200 | — |
| gemini | 1,000,000 | 1,500 | — |
| cerebras | 1,000,000 | 14,400 | — |
| mistral | 150,000 | 1,000 | — |
| nvidia | 100,000 | 500 | — |
| cohere | 100,000 | 1,000 | — |
| cloudflare | 100,000 | 1,000 | — |
| ollama | unlimited | unlimited | unlimited |

(`—` is 0, meaning unlimited in that dimension.) note the openrouter rail (200 requests/day) is looser than OpenRouter's own free-tier wall (50/day) — the harness cap is not the provider's cap. pause, resume, reset-cooldown, and set-quota are available from `POST /quota/action` and are reflected in `/quota`'s `cap_source` field, which says whether a cap came from the config file, the harness default, or the provider's own reported limits. the rail keeps you from falling off the harness's cliff; the provider keeps its own cliff and does not consult you about it.

## sessions

sessions are canonical JSON documents stored at `<workspace>/.harness/sessions/<session-id>.json`, holding the message transcript, provider events, plan state, system prompt, and active skills. `harness sessions` lists two kinds:

- **native** — sessions created by this harness in the workspace.
- **Antigravity** — sessions discovered under `~/.gemini/antigravity/brain` and imported on demand. the importer reads the Antigravity transcript JSONL (see `docs/agy_format.md`), maps turns to user / assistant / tool roles, and synthesises a tool response for orphaned tool calls from an abruptly terminated session so strict provider validators stay happy. even the orphans get paperwork.

workspace rules come from the global `~/.gemini/GEMINI.md` (if present) and the workspace's `AGENTS.md` (if present), both folded into the session's system prompt. skills are discovered from `<workspace>/.gemini/skills`, `<workspace>/skills`, and `~/.gemini/antigravity/builtin/skills` (a `SKILL.md` per skill directory, with optional YAML frontmatter for name and description).

## tools and the permission gate

builtin tools: read, write, and patch files; list directories; glob and grep search; run shell commands; update plan focus and steps. MCP servers configured in the workspace are loaded alongside them. every tool call goes through a permission gate: the default policy asks before running (the TUI and web UI show the call with a diff preview for approval), and `-y` / `--yes` switches the session to auto-approve. the gate is the point; `-y` is you telling the gate to take the day off.

## the TUI and the web UI

- **TUI** (`harness tui`): a ratatui full-screen partner. the sidebar cycles with `Ctrl+L` between Ledger & Quotas, Plan & Files, and Sessions. tool calls pause for approval inline.
- **web UI** (`harness ui`): the same server with an Antigravity-style three-pane UI at `http://127.0.0.1:8085/` — sessions on the left, the turn stream in the middle, approvals and files on the right. it is a single self-contained `ui/index.html` embedded in the binary. one file, no build step, no node_modules summoning circle.

## deployment

the live instance runs on a small cloud box (`cloud.casuconsulto.click`) under systemd (`harness.service`), bound to `127.0.0.1:8085` with no token — localhost-only is the gate. other hosts on the same private network reach it through an SSH tunnel (`ssh -N -L 18085:127.0.0.1:8085 <box>`), which is how the gigglebitch host talks to it. the box also runs tcpbot and the IRC bouncer; see those repos for the other side of the setup.

note, for the record: 343-harness has no deploy-budget registry entry yet, so there is no deployment-driver slug to run and no preview vhost to preview on. the bootstrap for that is a preview vhost (`<label>.preview.casuconsulto.click`) plus a registry entry in `~/workspace/deploy-budget/registry.json`; once those exist, deploys go through `~/workspace/deploy-budget/driver/deploy.py <slug> [--channel preview]` with `--what` / `--why-prod` / `--verified` reason fields, preview-first, and success means the driver token observed live at `/.deploy-token`. until then, the systemd setup above is the spec a future manifest would encode — it is described here so the manifest has something true to encode, not because hand-deploying is the plan.

## sharp edges

- **a subcommand is required.** `cargo run -p harness-cli` (or `harness` with no arguments) fails — use `harness status`, `harness serve`, `harness tui`, etc.
- **the checked-in `.cargo/config.toml` is Windows-shaped.** it sets the build target to `x86_64-pc-windows-gnu` and hardcodes a linker path under `C:\Users\oz\…` that exists only on oz's machine. on Linux, pass `--target x86_64-unknown-linux-gnu` to every cargo command. on another Windows machine, the linker/ar paths in `.cargo/config.toml` will need updating to where LLVM-MinGW actually lives.
- **the CLI about-string says "for Windows".** the code is cross-platform (Linux is a first-class target for `serve`), but the framing, the default config, and `docs/agy_format.md` were all written Windows-first.
- **`?period=` on `GET /usage` doesn't filter yet.** it is accepted and echoed; the response always carries both daily and monthly summaries. (per-model / per-caller breakdowns and real period filtering are on `harness-accounting-finish`.)
- **no token means open on localhost.** `serve` without `--token` / `HARNESS_API_TOKEN` accepts any request that can reach the port. don't bind `0.0.0.0` without setting a token.
- **quota caps are not provider limits.** see the ledger section — the harness rails are its own numbers and can be looser than the provider's real walls.
- **sessions and the ledger are local files.** sessions live in the workspace's `.harness/` directory and the ledger in the config directory (or the workspace's `.harness/`). they are never synced anywhere by the harness itself.

## cross-references

- [tcpbot](https://github.com/ozmos343/tcpbot) — the IRC bot, first harness client. it sends `X-Harness-Client: tcpbot` and `X-Harness-User: irc:<nick>` on every call so the ledger can attribute usage per IRC user.
- [gigglebitch](https://github.com/ozmos343/gigglebitch) — the glitch-engine API; its preset builder talks to the harness through the same gateway.
- [streaming-irc](https://github.com/ozmos343/streaming-irc) — the streaming IRC daemon the harness's IRC work grew alongside.
- `docs/agy_format.md` — the Antigravity transcript format and discovery layout the session importer is built against.

## license

WTFPL v2 — see [LICENSE](LICENSE). do what the fuck you want to.
