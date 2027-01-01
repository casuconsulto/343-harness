# harness accounting build notes — 2026-12-05

per-model + per-caller accounting, finishing antigravity's partial build
(commit `78f676e`, parent `d506151`). design:
`~/workspace/gigglebitch-api/specs/harness-accounting-design.md`; brief:
`~/workspace/your_files/harness-accounting-antigravity-prompt.md`.
branch: `harness-accounting-finish`. `cargo test` green on this VM
(linux target `x86_64-unknown-linux-gnu` — the checked-in
`.cargo/config.toml` still targets windows, so linux builds need the
explicit `--target`).

## changelog (brief §15)

- `/usage` gains `by_model` (requested → served pairs, with a substitution
  count) and `by_caller` (keyed by user, with per-client, per-served-model,
  and per-turn-type breakdowns).
- `?period=daily | monthly | all-time` now scopes the `by_*` views
  (default all-time — this changes the old behaviour, which echoed
  `"daily"` while computing all-time stats); an unrecognised value is a
  400 listing the accepted values.
- the chat response's `model` field now echoes the **served** model, not
  the requested one (stream chunks, non-stream body, and the
  `x-harness-model` header).
- new rows are priced off the **served** model's advertised pricing, with
  `pricing_source` recorded per row; a $0 requested model served by a paid
  model now costs what the served model costs. historical rows keep their
  recorded costs.
- `/quota` caps are labelled by source (provider-reported vs
  harness-configured) following the quota audit below.
- no auth, routing, quota-enforcement, or retention changes.

## the `~` prefix — finding

**the negotiator never adds a `~`.** no code in this repo produces one,
and it appears nowhere in the repo's history. the only place it is known
to exist is the gigglebitch builder, which strips it defensively
(`builder.py`, `pick_free_models` / `pick_models_by_cost`,
`.lstrip("~")`) before calling the harness, on the observation that some
ids advertised by `/v1/models` carry a leading `~`. it can therefore only
arrive verbatim from a provider's `/models` listing (most likely
openrouter) or from a caller passing it through, and it carries no
accounting meaning: `~x` and `x` are the same model.

**decision:** ids are stored verbatim in the ledger
(`record_full` untouched); aggregation keys canonicalise by stripping
leading `~`s (`ledger::canonical_model_id`), so `~x -> y` and `x -> y`
do not split into two entries and a `~x` requested / `x` served pair is
not counted as a substitution. the negotiator's cached-pricing lookup
tries the exact id, then the canonicalised id, for the same reason.
this was not verified against a live `/v1/models` response — no live
provider was reachable from the build machine with keys.

## quota audit (§10) — where every cap comes from

all caps are **harness-configured safety rails**, not provider limits.
enforcement is unchanged (`available_for_rotation`, cooldowns, rotation).

| provider | daily tokens | daily requests | monthly tokens | origin |
|---|---|---|---|---|
| groq | 500,000 | 14,400 | 0 | `config.rs::default_quota_caps`, or `[quotas.groq]` in providers.toml |
| openrouter | 0 | 200 | 0 | same (default). note: the real provider limit for `:free` models is 50/day (1000/day after $10 lifetime purchases) — the harness rail (200) is **looser** than the real wall, so it does not protect against it |
| gemini | 1,000,000 | 1,500 | 0 | same (default). gemini publishes per-model rpm/tpm/rpd in ai studio; there is no programmatic remaining-quota endpoint |
| cerebras | 1,000,000 | 14,400 | 0 | same (default) |
| mistral | 150,000 | 1,000 | 0 | same (default) |
| nvidia | 100,000 | 500 | 0 | same (default) |
| cohere | 100,000 | 1,000 | 0 | same (default) |
| cloudflare | 100,000 | 1,000 | 0 | same (default) |
| ollama / local-ollama | 0 | 0 | 0 | no quota at all — local |

file + line (this repo):

- defaults: `crates/router/src/config.rs`, `default_quota_caps()` — the
  literal table. these are the fallback when providers.toml has no
  `[quotas.<provider>]`; they are documented as editable there.
- file override: `crates/router/src/config.rs`, `RouterConfig.quotas`
  (`#[serde(default = "default_quota_caps")]`) + `load_router_config()`,
  which reads `[quotas.<provider>]` from providers.toml and records the
  per-provider origin in `quotas_from_file`. providers the file does not
  mention keep the compiled defaults (serde would otherwise drop them
  entirely when `[quotas]` is present but partial — fixed in this build;
  previously a partial `[quotas]` section also mislabelled every other
  provider's default cap as file-sourced, because the origin was one
  global bool).
- seeding into sqlite: `crates/router/src/ledger.rs`,
  `seed_quotas_from_config()` — file-sourced caps upsert into
  `ai_quotas`; defaults are `INSERT OR IGNORE`, so an existing live row
  is never clobbered by a compiled default. consequence: changing a
  default in `config.rs` does **not** move a live cap; only a
  providers.toml entry (upsert) or `POST /quota/action set_quota` does.
- runtime override: `POST /quota/action set_quota`
  (`crates/harness-cli/src/server.rs`, `handle_quota_action`) →
  `ledger.set_quota()` — labelled `runtime (POST /quota/action set_quota)`.

`/quota` labelling (`cap_source`, enforced cap only):

- `harness_config (providers.toml)` / `harness_default
  (config.rs::default_quota_caps)` / `runtime (POST /quota/action
  set_quota)` / `harness_config:unlimited` / `none (local)`.
- provider-reported numbers are **not** caps and are never folded into
  `cap_source` (the partial build's
  `provider_reported:<mech>+harness_config` form conflated the two and
  is dropped). they ride in the separate `provider_reported` field.

provider-reported sources wired up:

- openai-protocol (openrouter, groq, mistral, cerebras, cohere, nvidia,
  cloudflare): `x-ratelimit-*` response headers, parsed by
  `adapters/openai.rs::extract_openai_rate_limits`, stored per entry in
  `pool.last_rate_limits`, surfaced by `/quota` via
  `pool.reported_quotas()`. groq needs no separate adapter — `pool.rs`
  dispatches every non-anthropic/gemini/ollama protocol to the openai
  adapter, and groq's entries use protocol `"openai"`.
- anthropic: `anthropic-ratelimit-*` headers
  (`adapters/anthropic.rs`). ollama: none (local).
- gemini: **no rate-limit headers exist.** google documents none, and a
  successful `generateContent` response's `usageMetadata` carries only
  per-call token counts. `adapters/gemini.rs::extract_gemini_rate_limits`
  parses `retry-after` when present (normally only on 429s) plus any
  `x-ratelimit-*` defensively, and returns `None` — the normal case —
  otherwise. gemini's `provider_reported` in `/quota` is therefore
  usually absent, and that absence is honest, not a missing wire-up.
  the only programmatic gemini quota source is google cloud monitoring
  (`generativelanguage.googleapis.com/quota/...`), which needs gcp
  credentials the harness does not have — not wired.
- openrouter key endpoint: `GET https://openrouter.ai/api/v1/key`
  (`pool.rs::refresh_openrouter_key_quota`, 60s cache, 4s timeout,
  best-effort — a failure just omits it). reports
  `data.free_model_daily_requests` `{limit, remaining, used}` (50/day
  under $10 lifetime purchases, 1000/day after) and the key's USD
  credit-cap remainder (`data.limit_remaining`) as
  `budget_remaining_usd`. mechanism `openrouter:/api/v1/key`.

## what was verified on this VM (no live providers, no live ledger)

- `cargo test --target x86_64-unknown-linux-gnu --workspace`: 20
  passed, 0 failed (14 router, 4 harness-cli, 1 agy-session, 1 tools).
- a scratch `harness serve` on 127.0.0.1:18099 with an isolated
  `HOME`/`XDG_CONFIG_HOME` and a legacy-schema ledger copy (3 rows):
  migration + backfill left totals identical (3 calls, 6140 tokens,
  $0.0009107); `/usage` shows `by_model`/`by_caller` with
  `"<requested> -> unknown"` pairs; `?period=daily` scopes `by_*` to
  today's 2 rows while totals stay all-time; `?period=bogus` is a 400
  listing accepted values; `/quota` labels groq
  `harness_config (providers.toml)` (14400/500000 from the file) and
  openrouter `harness_default (config.rs::default_quota_caps)` (200).
- no live ledger file was touched; the scratch server was killed and
  its port confirmed closed afterwards.

## still needs a live check (cloudzy, after deploy)

- a real chat completion through a configured provider: response
  `model` echoes the served id, the row lands in the right pair with
  the right `pricing_source`, and a known substitution shows
  `substitutions: 1` with cost off the served model.
- identity precedence end-to-end (header > body `user` > anonymous)
  against the live ledger — covered by unit tests here, not by a live
  call.
- `/quota` `provider_reported` populated after real calls (openai/groq
  headers; openrouter key counter — needs the live openrouter key).
- gemini `provider_reported` staying absent after real gemini calls.
- the gigglebitch builder identity step (separate repo, not available
  here) — skipped, per the build brief.

## deploy (oz)

1. `cargo build --release --target x86_64-unknown-linux-gnu`
   (or the windows target on the build machine — the checked-in
   `.cargo/config.toml` targets `x86_64-pc-windows-gnu`).
2. copy the binary to cloudzy, restart `harness.service`.
3. before/after: capture `GET /usage` and `GET /quota` before the
   restart and compare after — `totals`, `by_provider`, `daily`,
   `monthly` must be byte-identical in value (the migration must not
   move a single existing total); `by_model`/`by_caller` appear, with
   historical rows under `"<requested> -> unknown"` and caller
   `"anonymous"`.
4. no providers.toml change is required — the defaults above are the
   live caps unless `[quotas.<provider>]` overrides them.
