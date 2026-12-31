# rust-coding-harness — index

Multi-provider Rust coding & inference harness workspace (`agy-session`, `router`, `tools`, `harness-cli`). Active Git repo lives at `C:\projects\rust-coding-harness`.

## key files & directories
- `Cargo.toml`, `Cargo.lock` — Rust workspace manifest & lockfile
- `crates/agy-session/` — session management crate
- `crates/router/` — multi-provider LLM router crate
- `crates/tools/` — tool execution crate
- `crates/harness-cli/` — CLI, TUI (`ratatui`), and HTTP (`axum`) entrypoint
- `sdk/` — typed bun/javascript client over the http api (archive queries included); `casu harness` verb on top
- `docs/` — architecture & design documentation
- `manifest.md`, `README.md` — Ozmos Project Complex registration & usage docs
