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
