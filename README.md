# rust-coding-harness

Multi-provider Rust coding & inference harness (`agy-session`, `router`, `tools`, `harness-cli`) with `ratatui` TUI, `axum` HTTP gateway, `rusqlite` persistence, and `tokio` async runtime.

## Workspace Crates

- `crates/agy-session` — session & transcript management
- `crates/router` — multi-provider LLM routing & failover
- `crates/tools` — tool execution primitives
- `crates/harness-cli` — CLI / TUI / HTTP server entrypoint

## Quick Start

```powershell
# Build & test on local SSD (Windows LLVM-MinGW toolchain)
cargo test
cargo run -p harness-cli
```

## Model negotiation & pricing

With an empty or `auto` model (no pin), the negotiator fetches the
provider's live model list (cached with a TTL), filters to models that
support the turn (tools/vision), and picks the cheapest available by
advertised per-1M-token pricing. Free (`:free`) and local Ollama models
sort first. Providers whose model list advertises no pricing (e.g.
Gemini, Anthropic) carry `pricing_source = "unknown"` with null costs —
pricing is never guessed from a model-family name — and unknown-priced
models rank after every model with an advertised price, ordered among
themselves by advertised size/tier signals in the id (e.g. flash-lite
before flash before pro). Unknown-priced usage is recorded in the ledger
as zero cost with source `unknown`, so cost totals understate it rather
than fabricating a number.

## Provider families and the model selector

Pool entries are per account (`gemini`, `gemini-2`, ... `gemini-9`,
`nvidia-qwen`, `nvidia-ultra`, ...). Each entry belongs to a provider
family: the optional `provider` config field wins, otherwise the
family derives from the entry (protocol `gemini` -> `gemini`,
protocol `ollama` -> `ollama`, otherwise the name up to the first
`-`, so `nvidia-qwen` -> `nvidia`).

A pin (`pinned_entry`, task routing `provider`, the stateless
`POST /api/provider` pin, or a requested model naming a family)
matches an entry name exactly, or a whole family. A family pin
round-robins across the family's entries — least-recently-selected
key first, in-flight aware — skipping paused, cooling-down, or
quota-exhausted entries. A pinned model is never substituted with a
different model. Lanes (nim child-only, gemini root) and capability
opt-ins (`embed`/`rerank`) are unchanged; an explicit pin bypasses
lane rules.

`GET /api/models/grouped` returns one section per family in priority
order — `{family, entry_count, configured_count, available_count,
lanes, capabilities, state, models}` — with chat models deduplicated
across the family's entries (embed/rerank models excluded). A failed
model fetch degrades that section with a named `state`
(`ok`/`degraded`/`unavailable`/`not_configured`), never hangs. The
chat view's input panel renders these sections as the model selector
(auto default, search, lane labels); the shell fetches them and the
view never holds a token. Selecting a family + model sends
`routing: {provider, model}` on `POST /api/tasks`.

## Infra reporting

Read-only reporting for the infra panel; bearer auth like the other
`/api/*` routes, operator token only (view sessions are refused).
Key aliases only — no key material, base urls, or env values ever
ride these payloads, and ledger errors are redacted on read.

- `GET /api/infra/report` — `{v, generated_at, service, providers,
  usage, quotas, health}`: families with per-entry configured /
  in-rotation / paused / cooling state, usage totals (all-time and
  today) by provider, family, and model, quota snapshots, and
  health (active inferences, ollama liveness).
- `GET /api/infra/ledger` — newest-first ledger rows with composed
  filters: `limit` (default 100, capped 500), `offset`, `provider`
  (entry), `family`, `model`, `status`, `turn_type`, `client`,
  `since`, `until`, `q` (substring across model/client/user/entry).
  Time bounds accept unix seconds, RFC 3339, or `YYYY-MM-DD` (UTC;
  `until` covers the whole day). Malformed values are a named 400,
  never a silent default.
