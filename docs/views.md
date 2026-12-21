# views — representation layer http/cli (slice 3, lane B)

spec: `slice-3-representation-spec-2026-12-20.md` §4–6, §9.3, §15.
kernel registry/snapshot/session state is lane A (`kernel::views` +
store view methods); shipped shell/chat assets are lane C. this
document is the http/cli surface (`crates/harness-cli/src/views_api.rs`,
routes in `server.rs`, `harness views …` in `cli_kernel.rs`).

a view is a client. it reads snapshot + events and issues commands
through the same authenticated api as every other surface. the daemon
serves static bundle bytes under a strict csp and never executes view
code. exactly one component ships: the base conversational interface
(`chat`, §9.3), registered idempotently on start with `builtin`
provenance and no other privilege. terminal/cubicles/editor are
generated proof instances, never shipped; a fresh registry contains
`chat` and nothing else.

## routes

shell + serving (secret-free shipped shell; data routes below are gated):

- `GET /views`, `GET /views/{view_id}`, `GET /views/shell` — the
  shipped shell document (lane C `ui/views/shell/`, embedded via
  `include_str!` with `ui/views/shared/fold.js` +
  `vocabulary.js`). the shell holds the operator token in memory
  only, mints a view session with it, owns the snapshot+SSE fold,
  fetches the bundle document with the session token, and loads it
  into `<iframe sandbox="allow-scripts">` as a blob with an
  injected bundle-csp meta. view code issues typed postMessage
  intents; the shell executes them (session token for commands,
  operator token for registry intents — seed views do not carry
  `registry`) and swaps/patches the frame when the pin moves
  (hot patch; kernel state never moves). which view opens:
  `?view=` wins, else the `/views/{view_id}` path, else `chat`.
- `GET /views/shell/{path}`, `GET /views/shared/{path}`,
  `GET /views/chat/{path}` — embedded shipped asset files
  (shell.html/js/css, fold.js, vocabulary.js, chat.html/js/css,
  manifest.json) under strict csp, secret-free (anonymous loads
  render the shell before any token prompt; view sessions are
  refused `operator_only`). `shell`/`shared`/`chat` are reserved
  segments: bundle/versioned paths under them delegate to the
  registry handlers, so a view registered under a reserved name
  still serves its bundle (only its shell page is shadowed).
- `GET /views/{view_id}/bundle[?version=N]` — pinned/named bundle
  json `{view_id, version, manifest, components, skin, files,
  bundle_hash, contract_version}`; `?format=html` serves the
  entry document itself (what the shell loads into the frame —
  a frame navigation could not carry the credential, and tokens
  never ride in urls). operator, or that view's own read
  session (one view cannot read another's source). the shipped
  chat bundle is a single self-contained `index.html`: chat
  css/js + shared fold/vocabulary inlined, asset refs stripped;
  manifest/components derive from `ui/views/chat/manifest.json`
  + its structure lines, narrowed to the kernel manifest shape
  (extra descriptive fields dropped, entry `index.html`,
  binding sections filtered to snapshot sections).
- `GET /views/{view_id}/v/{version}/{path}` — explicit-version asset,
  immutable cache, strict csp, content-type by extension. empty path
  serves the manifest entry. retired views refuse bundle serving entirely (kernel);
  version/patch history stays readable via the detail route.

contract + registry:

- `GET /api/views[?include_retired=true]` — registry list.
- `POST /api/views` — register `{bundle:{manifest,components,skin,
  files}, pin}` or `{generation_lines, manifest, pin}`. author
  provenance is derived from the authenticated principal; claiming
  `builtin` from the wire is refused.
- `GET /api/views/{view_id}` — record + version/patch history
  (never bundle files).
- `GET /api/views/snapshot[?tree_id=&status=&all=true]` — consistent
  snapshot at a seq (§5.1), kernel-shaped and redacted.
  `?seq=N` is the §12 replay snapshot: the log folded from empty
  to exactly N in the http layer (`events_after` batches +
  kernel `empty_snapshot`/`fold_snapshot_event`); past-head
  targets report the head seq, and seq does not combine with
  tree_id/status filters (named 400).
- `GET /api/events?after_seq=N&until_seq=M` — whole event range
  (N, M] as `{events, latest_seq, until_seq}`, batching past the
  page limit so replay ranges are never silently truncated.
  without `until_seq` it is the plain paged list.
- `POST /api/views/{view_id}/session` — mint a view session
  (operator-only). body `{version?}`. returns `{token, session_id, view_id,
  version, capabilities, operator, expires_at_ms, contract_version}`.
- `POST /api/views/{view_id}/session/revoke` — revoke by `{session_id}`
  (the token itself is only hashed in the store)
  (operator-only).
- `POST /api/views/{view_id}/patch/describe` — `{description, layer}`
  spawns an ordinary kernel task (role view-author, standard tier
  minimum) with a stand-alone brief: current bundle + manifest,
  contract rules, and the vocabulary prompt generated from component
  schemas (`prompt_from_vocabulary`). returns task/run ids. the
  generating task runs concurrently with the work being visualized.
- `POST /api/views/{view_id}/patch/propose` — `{description, layer,
  base_version?, author_task_id?, bundle|generation_lines}`.
  mechanical validation first (size, contract version, entry, kernel
  `validate_bundle`: manifest schema, external urls, eval-shaped
  constructs, vocabulary, color-only hooks); failures are named 400s,
  never a broken view. capability widening is flagged in the
  response. skin-layer patches auto-apply only when
  `[views] patch_auto_apply_skin = true` (default false) and nothing
  widened.
- `POST /api/views/{view_id}/patches/{patch_id}/apply` — pin move to
  the patch version. widening past the pinned manifest requires
  `{confirm_capability_widening: true}`, else 409 naming the added
  capabilities.
- `POST /api/views/{view_id}/rollback` — `{to_version?}` pin move
  back (previous version by default). rollback is a new pin event,
  never history rewrite.
- `POST /api/views/{view_id}/pin` — `{version,
  confirm_capability_widening?}`.
- `POST /api/views/{view_id}/retire` — soft retire; bundles/history
  remain, no new sessions, unlisted by default.
- `GET /api/views/{view_id}/export[?version=N]` — static fallback:
  one read-only html file, bundle + embedded snapshot, banner-labeled
  with view/version/seq, commands disabled by a bridge stub that
  serves the snapshot and refuses mutations by name
  (`static_export_read_only`). renders with no daemon.

patch layers are `binding|structure|skin` (§6.1); code is a component
type inside a bundle, not a layer.

## auth + capabilities (§5.3, §5.4)

- operator: bearer == configured api token, or tokenless loopback
  (bind validation already refuses non-loopback tokenless binds).
  identity `operator` / `local`.
- view session: short-lived token scoped to view_id+version carrying
  exactly the manifest capabilities (`read|command|approve|registry`).
  presented as bearer, or `?token=` on the two sse routes only
  (`/api/events/stream`, `/api/agent/events`), same rule as the
  operator token. a presented token that is neither operator nor a
  live view session is 401 everywhere, including tokenless loopback:
  presenting a bogus token never silently upgrades to operator.
- one middleware classifies every route and enforces it for view
  sessions, fail-closed (unknown route = operator-only):
  - `read`: snapshot, event stream, tasks/runs/approvals/grants/
    artifacts/process reads, registry list/detail, own bundle/assets,
    export.
  - `command`: create task, queue run, cancel/resume/message/
    cleanup run, process input/kill, agent turn/cancel.
  - `approve`: approval decision, grant revoke, process waive,
    agent approve.
  - `registry`: register, patch describe/propose/apply,
    rollback/pin/retire.
  - operator-only (view token always 403 `operator_only`): session
    mint/revoke, shells, `/v1/*`, usage/quota, sessions/files/
    provider, kernel health/recover, anything unclassified.
  - missing capability is 403 `capability_required` naming the
    capability. seed views do not get `registry` by default; the
    patch surface is the shell (operator credential), not a
    capability sprinkled into every view. the shipped chat declares
    `read+command+approve`.
- on success the middleware rewrites the credential to the operator
  credential for the existing handlers and stamps
  `x-harness-principal: view:{view_id}@{version}` (client-supplied
  principal headers are always stripped). approval decisions, waives,
  and task creation record that provenance (`decided_by` / actor /
  `source_kind`); operator surfaces keep `http`/`web`.
- the view token is held by the shell and attached per request
  when the shell executes a frame intent. it is never in the
  bundle, the url (except the sse query-token rule above), or
  frame-readable storage. a leaked token can do only what the
  view declared, until ttl or revocation, and its commands are
  attributable.
- intent mapping (shell `intentToRequest`, bodies are the closed
  server shapes, idempotency is the `Idempotency-Key` header):
  message.send/task.create/run.cancel/run.resume/approval.decide
  (scope vocabulary mapped: always_run->run, always_task->task,
  checkout_24h->checkout)/grant.revoke/process.waive
  (`/api/tasks/{task}/processes/{process}/waive`, task_id
  required, shell derives it from its fold as fallback) run with
  the session token; view.describe_patch -> patch/describe,
  view.propose_patch -> patch/propose, view.pin -> pin,
  view.rollback -> rollback, surface.promote -> pin (promote =
  pin; no promote route, an unregistered slug 404s by name) run
  with the operator token. `attachment.add` and attachments
  riding an intent are refused by name
  (`attachments_unsupported` — no attachment route in contract
  v1), never silently dropped or faked.

## csp / sandbox (§6.5)

- shell + shell/shared assets: `default-src 'none'; script-src
  'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';
  img-src data: blob:; connect-src 'self'; frame-src 'self'
  blob:; base-uri 'none'; form-action 'none'`. shell code is
  same-origin files; `'unsafe-inline'` exists only because a
  blob bundle document inherits the shell policy container and
  bundles are single self-contained html files — the shell
  injects the bundle csp meta into every bundle document,
  which intersects and removes the network in the frame.
- bundle documents + export: `script-src 'unsafe-inline';
  style-src 'unsafe-inline'; connect-src 'none'` (inline only,
  self-contained). chat asset files served directly:
  `script-src 'self'; style-src 'self'; connect-src 'none'`.
  no external fonts/images/fetches, ever. `nosniff`,
  `referrer-policy: no-referrer` on every views response;
  `no-store` except immutable versioned assets.
- generation-lines bundles with no files get a synthesized entry
  html rendering the component list from `harness.state`
  postMessages (ready/heartbeat/request_state protocol), so a
  catalog-composed view is visible through the same shell;
  bundles with files serve their own entry. static export
  embeds both `window.__HARNESS_STATIC__` (shipped chat) and
  the snapshot bridge stub.

## config (§15)

`[views]` in providers.toml, same file/candidates as `[kernel]`.
unknown keys, wrong types, and out-of-range values are named startup
errors, never silent defaults.

```toml
[views]
enabled = true              # false: no builtin registration, views routes 404 views_disabled, view tokens refused
max_bundle_bytes = 2097152  # >= 1024
patch_auto_apply_skin = false
view_token_ttl_secs = 3600  # 60..=86400 (kernel mint range)
```

## cli

```
harness views list [--include-retired]
harness views show <view_id>
harness views patch <view_id> "<description>" [--layer binding|structure|skin]
harness views patch <view_id> "<description>" --bundle bundle.json [--author-task-id ID]
harness views patch <view_id> "<description>" --generation lines.txt
harness views apply <view_id> <patch_id> [--confirm-capability-widening]
harness views rollback <view_id> [--to-version N]
harness views pin <view_id> <version> [--confirm-capability-widening]
harness views retire <view_id>
harness views export <view_id> [--version N] [--out file.html]
```

daemon url/token follow the existing kernel cli (`HARNESS_URL`,
`HARNESS_TOKEN`); mutating patch commands send an idempotency key and
print it.

## kernel interface this layer codes against (lane A)

types (`kernel::views`): `ViewManifest{view_id,name,description,
author,contract_version:i64,capabilities:Vec<String>,binding,entry}`,
`ViewComponent{id,type,layer,props,binding,children}`,
`ViewBundle{manifest,components,skin,files:Vec<{path,content}>}`,
`ViewRecord`, `ViewVersionRecord`, `ViewPatchRecord`,
`ViewSessionRecord`; functions `parse_generation_lines(text) ->
Result<Vec<ViewComponent>,Vec<String>>`, `validate_bundle(bundle,
max_bytes, previous) -> Result<Value,Vec<String>>`,
`prompt_from_vocabulary() -> String`.

store methods used: `register_view(bundle, actor, pin, confirm,
max_bytes)`, `ensure_builtin_view(bundle, max_bytes)` (idempotent;
pin survival across upgrade registration), `list_views`,
`get_view`, `get_view_version`, `list_view_versions`,
`get_view_bundle`, `list_view_patches`, `get_view_patch`,
`pin_view(id, version, actor, confirm)`, `retire_view`,
`propose_view_patch(id, base, description, author, task_id, bundle,
max_bytes)`, `apply_view_patch(patch_id, actor, auto_skin, confirm,
rebase, max_bytes)`, `rollback_view(id, to_version, actor,
confirm)`, `views_snapshot(all, tree_id, status)`,
`mint_view_session(id, version, capabilities, ttl_secs, operator)
-> (token, record)`, `validate_view_session(token)`,
`revoke_view_session(session_id)`. capability widening is gated in
the kernel pin/apply/register; this layer maps the refusal to 409
`capability_widening_unconfirmed`.

## owed / named gaps

- describe→propose harvest is explicit: the view-author task emits
  generation lines / bundle json, an operator or agent surface posts
  it to patch/propose. no auto-harvest from task completion yet.
- surface.promote is pin-only: promoting a surface to a brand-new
  registry view (register from component) is not wired; the slug
  must already be registered or the pin 404s by name.
- attachments have no contract route: intents carrying them are
  refused by name (`attachments_unsupported`), content upload is
  a later contract decision.
- a view registered as `shell`/`shared` has its shell page
  shadowed by the shipped shell assets (its bundle/assets still
  serve via reserved-name delegation).
- demo mode through the daemon (`?demo=1`) loads chat.html as a
  direct document under the chat-asset csp; verified only as
  static-file demo serving, not in a live browser.
