# fixtures — generated proof instances + acceptance demo script

`terminal.lines`, `office.lines`, `editor.lines` are **generation-format
proof instances, not shipped views** (§9.1–9.2, §13). each is what a
view-author task emits when the representation is described in words:
component lines (grammar in `views/shared/vocabulary.js`):

```
view <view_id> title="..." capabilities=read,command,approve
surface <id> component=<catalog-name|code:slug> title="..." bind=<section>
input <id> component=message-box bind=runs
layout main=<id> rail=<id>,<id>
```

catalog first, `code:<slug>` escape hatch second (editor's file-tree),
raw bundle never by default (§6.9). `sample-snapshot.json` +
`sample-events.json` feed the fold tests and static-export checks.

## demo script (acceptance steps, frontend-checkable subset of §13)

serve `crates/harness-cli/ui/` as document root for the local steps;
steps marked [daemon] need the backend lane live.

0. fresh install is chat only [daemon]: registry lists shell + chat,
   nothing else. open `/views` — plain conversation, provider strip
   in the rail, approval cards inline when pending.
1. local shape check: open `/views/shell/shell.html?demo=1`. labeled
   demo banner; parent waiting-children (◐), child active (● tool),
   child parked (✋ raised hand, striped), approval card inline with
   exact `approval-demo-1`, deny present, nothing pre-selected.
   choose an option → review → confirm; shell notice logs the intent
   (demo: not sent). no single click decides.
2. input layer: switch modes (message run / new task / describe
   patch / command) — routing line always says what will send.
   type `/patch add a budget panel` in any mode: prefix routing is
   shown before send. attach a file named `.env`: secret-like card
   blocks send until explicitly confirmed. @file mention adds a
   chip. dictate button enabled only where the browser supports it,
   labeled unavailable otherwise.
3. output surfaces: "add surface" → office-floor, budget-meter,
   task-tree, event-log, terminal-pane, diff-viewer… each mounts
   inline live-bound; expand full-screen, collapse, pin to rail,
   promote (slug prompt → `surface.promote` intent). office cubicles
   show posture + label + provider nameplate; empty cubicle is
   dashed and labeled; budget bar exists only with a real fraction.
4. describe a representation [daemon]: in chat, describe-patch mode,
   "build me cubicles: 2d overhead office for the tree" → patch task
   runs as an ordinary task → preview frame (shell button) renders
   it on live data with approvals inert and labeled → apply hot:
   seq continuity + approval identity reported in shell notices,
   conversation and draft uninterrupted. rollback is a pin back.
5. generate terminal + editor [daemon]: describe each; the emitted
   component lines should match the shape of `terminal.lines` /
   `editor.lines` here (catalog composition, code:file-tree flagged).
   same tree, same seq, same facts across chat/office/terminal;
   answer an approval from the office cubicle — chat folds the
   decision, card settles with `decided_by`.
6. replay [daemon]: open shell with `?seq=<before approval>` —
   read-only banner with seq, commands disabled in frame and
   refused by shell, hand down; scrub forward past the request,
   hand up. static export at that seq, stop the daemon, open the
   downloaded file: same rendering, static banner, inert controls.
7. watchdog: kill/wedge the frame (devtools) — shell labels it
   frozen within ~6s, fold continues, reload-to-pin re-renders
   current state. restart daemon mid-demo [daemon]: views reconnect
   from last seq, pending approval still raised-hand everywhere.
8. accessibility pass: 390px wide — no horizontal page scroll,
   approval card full-width, office pans inside its frame only.
   keyboard only: tab to a card, arrow through options, review,
   confirm — no stray keypress decides. protanopia simulation:
   every status still reads by icon + label + pattern. reduced
   motion: no animation carries meaning. 200% text: still usable.

demo fails if any step needs a reload that loses fold state, a
second command path, or shows a fact another view contradicts (§13).

## tests

```
node --test crates/harness-cli/ui/views/tests/fold.test.js crates/harness-cli/ui/views/tests/vocabulary.test.js
```

fold/patch-continuity/approval-identity/presence, vocabulary +
generation format, fixture parsing, no-external-assets and
sandbox/token discipline scans.
