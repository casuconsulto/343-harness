# 343-harness

a local multi-provider coding and inference harness, written in Rust.
one binary — `harness` — does three jobs:

1. **interactive coding partner.** a terminal loop, a full-screen
   terminal ui (tui), and an embedded web ui that drive agentic
   coding turns against a workspace: read, write, patch and search
   files, run shell commands, plan steps, and call mcp servers
   (external tool servers speaking the model context protocol).
   every tool call passes an approval gate; nothing runs unasked
   unless you explicitly tell it to stop asking.
2. **openai-compatible http inference gateway.** `harness serve`
   puts a pool of ai providers behind `POST /v1/chat/completions`
   (plus `/v1/models`, `/health`, `/usage`, `/quota`) on
   `127.0.0.1:8085` by default, so anything that speaks the openai
   api can use it without knowing which provider answered.
3. **usage ledger and quota tracker.** every call is recorded in
   sqlite with its caller, provider, key, requested and served
   model, token counts, and estimated cost, and each provider gets
   harness-side quota rails with pause/resume/reset controls.

the governing rule: **never hardcode a model name.** models are
negotiated live from each provider's own model list, cheapest
capable first, and the harness records what was actually served —
including when a provider substitutes a different model than the
one requested.

the full earlier readme, with complete cli/config/routing/ledger
reference and deployment history, is preserved in
[docs/history.md](docs/history.md).

## what it does

- routes turns across a configurable pool of providers (openai-
  compatible, anthropic, gemini, and local ollama protocols), with
  multiple api keys per entry pooled and rotated
- fails over on errors and rate limits, with per-entry and per-key
  cooldowns persisted across restarts
- prefers local ollama when it is confirmed up, otherwise sorts by
  configured priority
- compacts long sessions before they overflow a model's context
  window
- stores sessions as json in the workspace and can import sessions
  from antigravity (google's agentic ide) — see
  [docs/agy_format.md](docs/agy_format.md)
- tracks caller identity per http request (`X-Harness-Client` /
  `X-Harness-User` headers) and reports provider/model/key on every
  response; per-caller routing overrides (`caller_local_first`,
  `x-harness-routing`) flip local-first per caller class
- routes by capability: image requests only go to vision-capable
  models, and `/v1/embeddings` + `/v1/rerank` on the gateway route
  to whichever configured provider offers them
- archives rotated context windows verbatim in sqlite at compaction
  time (turn-pair chunks, deterministic tags, secret scrubbing),
  searchable via `/api/archive/*` with drill-down to the verbatim
  window; a typed javascript sdk in `sdk/` wraps the http api

## structure

| crate | what it does |
|---|---|
| `crates/agy-session` | session model, discovery/import of antigravity sessions, json storage |
| `crates/router` | provider pool, live model negotiation, routing/failover, ledger, quota caps |
| `crates/tools` | tool execution, builtin tools, mcp support, permission gate |
| `crates/harness-cli` | the `harness` binary: cli, tui, embedded web ui, http server |

rust edition 2021; key dependencies are tokio, axum (http), ratatui +
crossterm (tui), rusqlite (bundled sqlite), clap, and reqwest.

## run / use

prerequisite: a rust toolchain (`cargo`, stable). providers are
reached over https, ollama over http; there are no other runtime
dependencies.

```sh
git clone https://github.com/casuconsulto/343-harness.git
cd 343-harness
cargo build --release        # binary: target/release/harness
# or: cargo install --path crates/harness-cli
cargo test
```

**platform note:** the checked-in `.cargo/config.toml` targets
windows (`x86_64-pc-windows-gnu`, llvm-mingw) with a linker path from
the author's machine. on linux, pass
`--target x86_64-unknown-linux-gnu` to every cargo command; on
another windows machine, update the linker/ar paths to your
llvm-mingw install.

a subcommand is required — bare `harness` fails:

```sh
harness status               # pool, health, ledger summary (no config needed)
harness run                  # new interactive coding session here
harness resume <session-id>  # resume, importing from antigravity if needed
harness sessions             # list native + discovered antigravity sessions
harness ledger               # token usage, costs, quota state
harness tui                  # full-screen terminal coding partner
harness ui                   # embedded web ui, opens the browser
harness serve                # http gateway on 127.0.0.1:8085
curl http://127.0.0.1:8085/health
curl -s -X POST http://127.0.0.1:8085/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"messages": [{"role": "user", "content": "say hi"}]}'
```

common flags: `-w <workspace>`, `-p <provider>` pins one pool entry,
`-y` auto-approves tool calls (default is ask-first), and the global
`--config <path>` points at a `providers.toml`.

## configuration

the router config is a `providers.toml`, resolved in order:
`--config` path, then `.harness/providers.toml` in the current
directory, then `providers.toml` there, then the os config directory
(`~/.config/harness/` on linux). with none present, a sample pool
(local ollama + gemini + openrouter + groq, keys from environment
variables) is generated in memory, so `harness status` works with
zero setup. api keys come from the environment via `api_key_env` —
never commit a live key in `providers.toml`. a minimal example and
the full field/routing reference are in
[docs/history.md](docs/history.md).

## http gateway

`harness serve [--host <host>] [-p <port>] [-t <token>]` — host
defaults to `127.0.0.1`, port to `HARNESS_PORT` or `8085`, token to
`HARNESS_API_TOKEN`. **with no token set, anyone who can reach the
port can use the gateway**; the bind address is the gate, so set a
token before binding beyond localhost. routes: `/` (web ui),
`/health`, `/v1/models`, `/v1/chat/completions` (streaming and tools
supported; omit `model` to let the harness pick, or pass a pool
entry name to pin), `/usage`, `/quota`, `/quota/action`, and
`/api/*` session/agent endpoints used by the web ui.

## status / notes

personal infrastructure, actively used as the single inference
source for the author's other projects, but shaped around that use:
the cli still describes itself as "for windows", config defaults are
windows-first, and quota caps are the harness's own safety rails,
not provider limits (they can be looser than a provider's real
wall). sessions and the ledger are local files and are never synced
anywhere by the harness itself.

license: WTFPL v2 — see [LICENSE](LICENSE).
