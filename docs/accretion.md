# self-building accretion (slice 4, cli/api surface)

spec: `slice-4-self-building-and-roadmap-spec-2026-12-20.md`
§§5.3–5.6, 10, 11, 13. this doc covers lane C: promotion
gates, the preview shadow manager, the §11 api/cli, and the
`[accretion]` config load. registry/candidate/promotion state
lives in the kernel store tables (kernel lane); probe/benchmark
evidence machinery lives in the router lane
(`router::accretion`).

## invariants, mechanized

- **prod promotion is oz's, unconditionally** — hotfix
  included. agent/view/policy actors are refused by name
  (`prod_promotion_oz_only`) in the gate policy
  (`accretion::authorize_promotion`), at the api surface
  (operator-only routes, view sessions classified
  `OperatorOnly`), and again in the kernel store by actor
  surface. there is no config switch for this. **scope of
  that claim, corrected after the slice-4 review (B1):** it
  holds for actors the daemon can distinguish. it does not
  hold against a same-uid shell process on the box — see
  "security boundary, honestly" below. "unreachable from
  every surface" was false as written and is not claimed
  anymore.
- **dev → preview may be policy-approved**: `[accretion]
  auto_preview` (default **off**). when on, a gates-passing
  dev→preview promotion request is decided immediately with
  basis `recorded_policy:auto_preview`; when off it waits for
  oz per request. views never promote anything.
- **rollback target before execution**: every promotion
  records its rollback target (prior version/channel, plus
  binary hash / db backup when supplied) before the channel
  moves. a promotion without one refuses; a rollback with no
  recorded target is an operator incident, not a command.
- **the harness cannot approve its own homework**: gate 4
  requires an independent reviewer (reviewer ≠ author) with an
  approval verdict artifact.

## security boundary, honestly (review B1)

the daemon, its kernel tasks, and their shell processes run
as the **same uid** on the same box. there is no process
isolation between a task shell and the operator surface
today, and every claim in this doc is bounded by that fact:

- a kernel-task shell is loopback, and tokenless loopback is
  an operator principal on the general routes. with a token
  configured, a same-uid shell can read it from the daemon's
  environ (`/proc/*/environ`) or skip the api entirely and
  write the kernel db directly. the review probed both
  shapes as Allow.
- the protected-path shell check is **exact-substring
  scanning: a tripwire, not a boundary**. relative paths,
  variable expansion, string concatenation, symlinks, and
  script-on-stdin shapes all evade it (probed). it catches
  the honest/direct shape and names it; it does not confine
  a process that wants around it. the structured
  write_file/process-cwd path checks are stronger (lexical
  normalization, symlink resolution) but they only govern
  the tools that call them.
- verification commands and the legacy agent-turn/tui/mcp
  gate historically bypassed the protected registry
  entirely; the fix batch classifies them through it, which
  raises the tripwire, not the ceiling.

mitigations in the fix batch (operator token unreachable
from task shells, `/proc` environ shapes denied, protected
registry in the legacy gate, verification classified
through protected paths) shrink the hole. they do not close
it: same-uid is same-uid. **the real boundary is process
isolation, and it is its own future slice — slice 9,
process isolation / operator-surface separation** (spec
amendment §17): operator surface on a separate uid or a
unix socket with peer credentials task processes cannot
satisfy, task shells under a uid that cannot read the
daemon environ, token file, state home, or db, and
protected paths enforced by the filesystem instead of
string scanning. until slice 9 lands, treat every
"oz-only" / "denied outright" statement in this doc and the
spec as *policy enforced against distinguishable actors,
tripwire against same-uid shells* — and do not let registry
artifacts start executing on the strength of the stronger
reading.

## promotion gates (§5.3)

`accretion::evaluate_gates` reads evidence that the api
derives server-side / hash-binds to the task worktree
(review B2): caller JSON cannot set `server_derived`, omit
the diff, or replay another task's log. detector evasions
from the review (policy-surface execution/config files,
tautology/dummy/cfg-gated/early-return test weakening,
deleted-file attribution, empty justification paths,
workspace/table-form dependencies, lockfile source changes,
duplicate/malformed test-log lines) are fixed and pinned as
live tests in
`crates/harness-cli/tests/accretion_detectors_slice4.rs` —
zero ignored tests remain in the slice-4 suites.

1. **build** — ok + sha256 binary hash recorded.
2. **tests** — full-suite count **parsed from the run log**
   (`test result:` lines summed), never the exit code alone;
   failing tests inside a green log fail the gate. count must
   be ≥ baseline unless removed tests carry named
   justification covering the shortfall.
3. **lint/format** — fmt + clippy evidence; new warnings are
   named in the report (`flagged`, not hidden, not failing).
4. **diff review** — independent reviewer + approval verdict;
   weakened tests (assertions removed without replacement,
   `#[ignore]` added, `#[should_panic]` removed, test fns
   removed, `assert!(true)` / tautology / dummy-literal
   replacements, `cfg(any())` gating, early returns in test
   files) are flagged per file — deleted files under their
   own path — and fail without per-test justification (an
   empty justification path justifies nothing).
5. **migration** — schema/config/event-shape paths
   (store.rs, config.rs, migrations, schema, events) require
   the migration named with downgrade behavior + the backup
   rollback restores.
6. **provider quirk** — adapter/negotiator/roundtrip paths
   require quirk contract evidence passing.
7. **policy + supply chain (§§5.6, 10)** — policy-surface
   diffs (`policy.rs`, grant, redaction, approval, protected,
   promotion/accretion, deploy paths, and the execution/
   config surfaces `executor.rs`, `store.rs`, `server.rs`,
   `views_api.rs`, `config.rs`, `build.rs`,
   `.github/workflows/`) require a **separate request**
   (`separate_policy_request`) **and recorded oz review**.
   new dependencies detected in the diff (Cargo.lock
   `[[package]]` and `source =` changes, Cargo.toml dep
   lines incl. workspace-inherited and `[dependencies.x]`
   table form) must be named with source + license;
   undeclared ones fail by name.

a promotion request is created **only when every gate
passes**; failing gates return 422 with the full named report
and create nothing.

## decision atomicity

deciding a request and applying its channel move is **one
store transaction** (`decide_and_apply_promotion_request`):
artifact/provider move, promotion history, events, and the
request's decided state commit together or roll back
together — no moved-but-pending or decided-but-unmoved
window. precise residual outside that transaction, by
nature: (1) the deploy-kind file record
(`accretion-deploys.json`) is created before the transaction,
so a failed/crashed decision leaves an *awaiting* deploy
record with the request still pending and the artifact
unmoved (retryable; the record names the request); (2)
preview-shadow verification runs before the transaction as
evidence, in its own home/process; (3) the
`deploy.promoted` event append after the file record is its
own store write. none of these can move a channel or decide
a request on their own.

## preview shadow (§5.4)

`accretion::spawn_preview` / `verify_preview`: the candidate
binary runs as a shadow with its own `HARNESS_HOME`, loopback
port, token, and ledger **copy**. spec validation refuses, by
name, before spawn: preview home overlapping prod home (either
direction), preview db = prod db, preview port = prod port,
preview token = prod token or empty. verification steps are
recorded on the handle: ledger copy, spawn, health, models,
stateless completion, one kernel task against a scratch repo
(`skipped_named` when none configured — never silently
absent), sse attach, SIGTERM bounded stop (kill only past the
bound, recorded as failed). failures are named, not retried
creatively.

## deploy checklist + rollback (§§5.4–5.5)

prod approval of a deploy-kind request records the checklist
as evidence steps (rollback target recorded, preflight
config names-only, before-state, timestamped backups,
hash-matched swap, single first start, health/models/usage/
quota, real task demo when kernel behavior changed, journal
secret scan) in `accretion-deploys.json` in the state home.
**execution is operator-only and guarded**: oz surface,
recorded rollback target, and a confirmation naming the
artifact are all required before a deploy record exists; the
binary swap itself is the operator's deploy machinery, never
an agent surface and never exercised by tests.
`harness deploy rollback` returns the recorded target + the
operator commands (restore prior binary/backups, move kernel
home aside named never deleted, restore db backup before the
prior binary when a migration rode along) and marks the
deploy rolled back. registry rollback
(`harness registry rollback` / `harness promote rollback`)
goes through the kernel store's recorded promotion history.

hook for the kernel lane: a `deploys` table with the
`DeployRecord` shape replaces the file backend; nothing else
changes.

## api (§11)

- `GET /api/registry` (`?kind=&channel=`), `GET
  /api/registry/{kind}/{name}` — Read capability.
- `POST /api/registry/{id}/promote|revoke|rollback` —
  OperatorOnly.
- `GET /api/providers/candidates` — Read. `POST
  /api/providers/candidates` (add, disabled/absent from
  rotation), `POST /api/providers/candidates/{name}/probe`
  (router probe suite; report recorded as a kernel artifact,
  state candidate→probing→probed, failure returns to
  candidate with evidence) — OperatorOnly.
- `GET /api/promotions` — Read. `POST /api/promotions`
  (create; gates first; view sessions refused), `POST
  /api/promotions/{id}/decide` — OperatorOnly.
- `POST /api/deploy/rollback` — OperatorOnly.

mutating calls take `Idempotency-Key`; **replay is checked
before state guards**, so a retry returns the original record
(`replayed: true`) instead of 409ing on the moved channel.
privileged fields (`actor`, `decided_by`, `state`, `tier`,
secret values, …) and unknown fields are rejected by name.
candidate definitions carry env-var names only; literal key
fields are privileged-rejected, key values in env-name fields
fail definition validation. tier is never set by probe:
benchmark evidence or recorded oz override only (§6.3).

view-session classification (`views_api::classify`): registry/
candidate/promotion reads = `Read`; promote/revoke/rollback/
probe/decide/deploy = `OperatorOnly`, unsatisfiable by any
view capability set.

## cli (§11)

```
harness registry list|show|promote|revoke|rollback [--direct]
harness provider candidate add|probe|list [--direct]
harness promote request|list|decide|rollback [--direct]
harness deploy rollback
```

mutations go through the daemon with idempotency keys
(generated + printed when omitted); `--direct` is read-only
store inspection of the registry tables. `promote request`
takes gates evidence (and optionally a manifest) as JSON
files.

## [accretion] config

closed key set, same shape/defaults/named errors as the
kernel lane's parse (cli validates at serve/ui startup so the
two loads cannot diverge silently):

```toml
[accretion]
preview_port = 18085          # 1..=65535; unset = free port
preview_home = "/path/prev"   # default "<prod home>-preview"
auto_preview = false          # policy switch, default off
benchmark_pack = "pack/bench@1.0.0"
# kernel-lane keys, accepted + validated identically:
protected_paths = ["/srv/live"]
harness_repo_remote = "…"
harness_repo_key = "…"
live_binary_path = "…"        # + live_checkout/unit/providers/
                              #   env/home/ledger/kernel_db paths
```

unknown/duplicate keys and wrong-typed values are named
startup errors. `benchmark_pack` must be a registry ref;
secret-shaped values are refused.
