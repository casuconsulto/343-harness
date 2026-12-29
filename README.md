# 343-harness

a multi-provider llm harness in Rust: one binary that talks to several
model providers through a single pool, keeps the books on what each call
cost, and offers the pool three ways — a coding-agent cli/tui, an
embedded web ui, and an OpenAI-compatible http gateway other tools can
point at instead of a provider directly.

the deployed gateway sits behind a login at
https://harness.casuconsulto.click.

## what it does

- **provider pool with failover** — adapters for Anthropic, Gemini,
  OpenAI, and Ollama (local models) behind one routing layer: health
  and cooldown tracking per pool entry, capability routing (image
  requests only go to vision-capable models), and a ranked local-first
  autopick when no model is named explicitly.
- **accounting** — every call lands in a persistent usage ledger
  (sqlite via `rusqlite`): token counts, cost, and per-key quota state,
  broken down by model and caller. `harness ledger` and `harness
  status` read it back; the gateway serves the same data at `/usage`
  and `/quota`.
- **coding sessions** — interactive agent sessions in a workspace, with
  tool execution behind a permission policy. sessions can be resumed,
  including importing existing agy (Antigravity) sessions found on the
  machine.
- **embeddings and rerank** — `/v1/embeddings` and `/v1/rerank` on the
  gateway, routed to whichever configured provider offers them
  (Gemini, Cohere, OpenAI, Ollama adapters).

## structure

a cargo workspace of four crates:

- `crates/router` — the pool: provider adapters, routing/negotiation,
  health, capability checks, the usage ledger, config loading.
- `crates/agy-session` — session and transcript management, including
  discovery/import of agy sessions.
- `crates/tools` — tool execution primitives and the permission gate
  the agent loop runs behind.
- `crates/harness-cli` — the `harness` binary: cli, `ratatui` tui,
  embedded web ui, and the `axum` http gateway (`tokio` runtime).

`docs/` holds design and audit notes (provider adapters, local-first
routing, accounting). `index.md` and `manifest.md` are registration
metadata for oz's project complex, not user docs.

## run it

needs a Rust toolchain; on Windows the build targets the LLVM-MinGW
toolchain (`x86_64-pc-windows-gnu`).

```sh
cargo test
cargo run -p harness-cli -- --help
```

provider config is read from `.harness/providers.toml` or
`providers.toml` in the working directory (or `--config <path>`); with
no config file present, a sample config is generated so the binary
still starts. api keys live in that config and are never committed.

subcommands:

- `harness run` — new coding session in a workspace (`-m` for a
  one-shot prompt, `--provider` to pin a provider)
- `harness sessions` / `harness resume <id>` — list, resume, or import
  sessions
- `harness tui` — full-screen terminal coding partner
- `harness ui` — embedded graphical web ui
- `harness serve` — the OpenAI-compatible gateway daemon
  (`--host`/`--port`/`--token`); serves `/v1/models`,
  `/v1/chat/completions`, `/v1/embeddings`, `/v1/rerank`, plus
  `/health`, `/usage`, and `/quota`
- `harness status` / `harness ledger` — pool health and the usage
  books

## glossary

| term | meaning |
|---|---|
| oz | the maintainer |
