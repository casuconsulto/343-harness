'use strict';
/* node --test views/tests/fold.test.js views/tests/vocabulary.test.js  (from crates/harness-cli/ui) */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Fold = require('../shared/fold.js');

const fixtures = path.join(__dirname, '..', '..', 'fixtures');
const snapshot = JSON.parse(fs.readFileSync(path.join(fixtures, 'sample-snapshot.json'), 'utf8'));
const events = JSON.parse(fs.readFileSync(path.join(fixtures, 'sample-events.json'), 'utf8'));

test('snapshot folds to state; toSnapshot round-trips contract fields', () => {
  const state = Fold.applySnapshot(snapshot);
  assert.equal(state.seq, 10);
  assert.equal(Object.keys(state.tasks).length, 2);
  const back = Fold.toSnapshot(state);
  assert.equal(back.seq, 10);
  assert.equal(back.tasks.length, 2);
  assert.equal(back.runs.find((r) => r.run_id === 'run-parent').provider_alias,
    'provider-a');
});

test('applyEvent is pure and advances seq', () => {
  const before = Fold.applySnapshot(snapshot);
  const after = Fold.applyEvent(before, events[0]);
  assert.equal(before.seq, 10);
  assert.equal(after.seq, 11);
  assert.equal(Fold.pendingApprovals(before).length, 0);
  assert.equal(Fold.pendingApprovals(after).length, 1);
});

test('seq continuity: next / duplicate / gap / unsequenced', () => {
  const state = Fold.applySnapshot(snapshot);
  assert.equal(Fold.checkSeq(state, events[0]), 'next');
  assert.equal(Fold.checkSeq(state, { seq: 10, kind: 'x' }), 'duplicate');
  assert.equal(Fold.checkSeq(state, { seq: 99, kind: 'x' }), 'gap');
  assert.equal(Fold.checkSeq(state, { kind: 'x' }), 'unsequenced');
});

test('unknown event kinds and fields are tolerated, still logged', () => {
  const state = Fold.applySnapshot(snapshot);
  const after = Fold.applyEvent(state,
    { seq: 11, kind: 'future.thing', payload: { novel_field: [1, 2] } });
  assert.equal(after.seq, 11);
  assert.equal(after.events[after.events.length - 1].kind, 'future.thing');
  assert.equal(Object.keys(after.tasks).length, 2);
});

test('approval identity: requested -> pending card -> decided, same id', () => {
  let state = Fold.foldEvents(Fold.applySnapshot(snapshot), events.slice(0, 3));
  const pending = Fold.pendingApprovals(state);
  assert.equal(pending.length, 1);
  assert.equal(pending[0].approval_id, 'approval-1');
  state = Fold.applyEvent(state, events[3]);
  assert.equal(Fold.pendingApprovals(state).length, 0);
  assert.equal(state.approvals['approval-1'].status, 'approved');
  assert.equal(state.approvals['approval-1'].decided_by, 'view:chat@2');
});

test('patch continuity: view.patched keeps seq and pending approval', () => {
  const before = Fold.foldEvents(Fold.applySnapshot(snapshot), events.slice(0, 2));
  const after = Fold.applyEvent(before, events[2]); // view.patched v2
  const check = Fold.validatePatchContinuity(before, after);
  assert.equal(check.ok, true);
  assert.equal(check.seq_before, 12);
  assert.equal(check.seq_after, 13);
  assert.deepEqual(check.approvals_preserved, ['approval-1']);
  assert.equal(after.views.chat.pinned_version, 2);
});

test('patch continuity checker catches a lost approval', () => {
  const before = Fold.foldEvents(Fold.applySnapshot(snapshot), events.slice(0, 1));
  const broken = Fold.applySnapshot(snapshot); // approval vanished, seq back
  const check = Fold.validatePatchContinuity(before, broken);
  assert.equal(check.ok, false);
  assert.deepEqual(check.approvals_lost, ['approval-1']);
});

test('presence: waiting-children parent, raised hand only with approval row', () => {
  let state = Fold.applySnapshot(snapshot);
  let rows = Fold.derivePresence(state, snapshot.taken_at_ms);
  const parent = rows.find((r) => r.run_id === 'run-parent');
  const child = rows.find((r) => r.run_id === 'run-child');
  assert.equal(parent.presence, 'waiting-children');
  assert.equal(child.presence, 'active');
  assert.equal(child.activity, 'tool');
  assert.equal(child.raised_hand, false);

  state = Fold.applyEvent(state, events[0]); // approval requested
  rows = Fold.derivePresence(state, snapshot.taken_at_ms);
  const parked = rows.find((r) => r.run_id === 'run-child');
  assert.equal(parked.presence, 'waiting-approval');
  assert.equal(parked.raised_hand, true);
  assert.deepEqual(parked.pending_approval_ids, ['approval-1']);
  assert.match(parked.label, /approval/);
  assert.ok(parked.icon && parked.pattern); // non-color encoding present
});

test('presence honesty: unknown stays unknown, terminal is a nameplate', () => {
  const state = Fold.applySnapshot({
    seq: 1,
    tasks: [{ task_id: 't1', title: 'mystery' }, { task_id: 't2', title: 'done', status: 'completed' }],
    runs: [
      { run_id: 'r1', task_id: 't1' },
      { run_id: 'r2', task_id: 't2', status: 'failed' }
    ]
  });
  const rows = Fold.derivePresence(state, Date.now());
  assert.equal(rows[0].presence, 'unknown');
  assert.equal(rows[0].activity, 'unknown');
  assert.equal(rows[1].presence, 'terminal');
  assert.equal(rows[1].outcome, 'failed');
  assert.equal(rows[1].raised_hand, false);
});

test('office: cubicles grouped by tree, empty cubicle for run-less task', () => {
  const state = Fold.applySnapshot({
    seq: 1,
    tasks: [
      { task_id: 't1', tree_id: 'tree-1', title: 'has run', status: 'running' },
      { task_id: 't2', tree_id: 'tree-1', title: 'no run yet', status: 'queued' }
    ],
    runs: [{ run_id: 'r1', task_id: 't1', status: 'running', activity: 'inference' }]
  });
  const office = Fold.deriveOffice(state, Date.now());
  assert.equal(office.length, 1);
  assert.equal(office[0].cubicles.length, 2);
  const empty = office[0].cubicles.find((c) => c.task_id === 't2');
  assert.equal(empty.empty, true);
  assert.match(empty.label, /empty cubicle/);
});

test('budget fraction only from real numerator/denominator', () => {
  assert.equal(Fold.budgetFraction({ used: 30, total: 100 }), 0.3);
  assert.equal(Fold.budgetFraction({ fraction: 0.5 }), 0.5);
  assert.equal(Fold.budgetFraction({ used: 30 }), null);
  assert.equal(Fold.budgetFraction(null), null);
  assert.equal(Fold.budgetFraction({ used: 5, total: 0 }), null);
});

test('replay foldToSeq stops at the target seq', () => {
  const at11 = Fold.foldToSeq(snapshot, events, 11);
  assert.equal(at11.seq, 11);
  assert.equal(Fold.pendingApprovals(at11).length, 1);
  const at10 = Fold.foldToSeq(snapshot, events, 10);
  assert.equal(Fold.pendingApprovals(at10).length, 0);
  const fromEmpty = Fold.foldToSeq(null, events, 12);
  assert.equal(fromEmpty.seq, 12);
});

test('task tree nests children; degraded flat shape renders as roots', () => {
  const tree = Fold.taskTree(Fold.applySnapshot(snapshot));
  assert.equal(tree.length, 1);
  assert.equal(tree[0].children[0].task_id, 'task-child');
  const flat = Fold.taskTree(Fold.applySnapshot({
    seq: 1, tasks: [{ task_id: 'a' }, { task_id: 'b', parent_task_id: null, tree_id: null }]
  }));
  assert.equal(flat.length, 2);
});

test('provider strip counts live runs, unknown provider labeled', () => {
  const state = Fold.applySnapshot(snapshot);
  const strip = Fold.providerStrip(state, Date.now());
  assert.deepEqual(strip.map((r) => r.provider_alias), ['provider-a', 'provider-b']);
});

/* Slice 2 tree wiring: kernel-shaped payloads. Root
 * task.created carries root_task_id=id/depth 0 and no parent
 * key; child task.created carries tree_fields and no
 * budget/routing/repo; child.spawned carries spawn_seq +
 * allocated_budget. */
const treeEvents = [
  { seq: 1, kind: 'task.created', task_id: 'task-root', run_id: 'run-root',
    payload: { title: 'root task', workspace_mode: 'worktree',
      repo_path: '/tmp/repo', root_task_id: 'task-root', depth: 0,
      budget: { max_model_steps: 100, max_estimated_cost_usd: 4 },
      routing: { provider: 'provider-a', model: 'model-a' } } },
  { seq: 2, kind: 'task.created', task_id: 'task-child', run_id: 'run-child',
    payload: { title: 'child task', workspace_mode: 'worktree',
      root_task_id: 'task-root', parent_task_id: 'task-root',
      parent_run_id: 'run-root', depth: 1, role: 'implement' } },
  { seq: 3, kind: 'child.spawned', task_id: 'task-child', run_id: 'run-child',
    payload: { root_task_id: 'task-root', parent_task_id: 'task-root',
      parent_run_id: 'run-root', depth: 1, role: 'implement',
      child_task_id: 'task-child', child_run_id: 'run-child',
      spawn_seq: 1, title: 'child task', workspace_mode: 'worktree',
      allocated_budget: { max_model_steps: 18, max_estimated_cost_usd: 0.75 } } },
  { seq: 4, kind: 'budget.allocated', task_id: 'task-child',
    payload: { root_task_id: 'task-root', parent_task_id: 'task-root',
      parent_run_id: 'run-root', depth: 1, role: 'implement',
      task_id: 'task-child',
      allocated: { max_model_steps: 18, max_estimated_cost_usd: 0.75 } } }
];

test('tree fold: root+child payloads dedupe to one tree, nesting on tasks', () => {
  const state = Fold.foldEvents(Fold.emptyState(), treeEvents);
  const snap = Fold.toSnapshot(state);
  assert.deepEqual(snap.trees,
    [{ tree_id: 'task-root', root_task_id: 'task-root' }]);
  const root = snap.tasks.find((t) => t.task_id === 'task-root');
  const child = snap.tasks.find((t) => t.task_id === 'task-child');
  assert.equal(root.parent_task_id, null);
  assert.equal(root.tree_id, 'task-root');
  assert.equal(root.depth, 0);
  assert.equal(root.role, null);
  assert.equal(root.spawn_seq, null);
  assert.equal(child.parent_task_id, 'task-root');
  assert.equal(child.tree_id, 'task-root');
  assert.equal(child.depth, 1);
  assert.equal(child.role, 'implement');
  assert.equal(child.spawn_seq, 1);
  assert.equal(child.repo, '/tmp/repo'); // inherited, payload omits it
  assert.equal(child.budget.max_model_steps, 18); // allocated caps
  const childRun = snap.runs.find((r) => r.run_id === 'run-child');
  assert.equal(childRun.task_id, 'task-child');
  assert.equal(childRun.budget.max_model_steps, 18);
  const tree = Fold.taskTree(state);
  assert.equal(tree.length, 1);
  assert.equal(tree[0].children[0].task_id, 'task-child');
  const office = Fold.deriveOffice(state, Date.now());
  assert.equal(office.length, 1);
  assert.equal(office[0].tree_id, 'task-root');
  assert.equal(office[0].cubicles.length, 2);
});

test('tree fold: snapshot(S) + child spawn events = snapshot(T) shape', () => {
  const atS = Fold.foldEvents(Fold.emptyState(), treeEvents.slice(0, 1));
  const folded = Fold.foldEvents(
    Fold.applySnapshot(Fold.toSnapshot(atS)), treeEvents.slice(1));
  const direct = Fold.foldEvents(Fold.emptyState(), treeEvents);
  assert.deepEqual(Fold.toSnapshot(folded).trees, Fold.toSnapshot(direct).trees);
  assert.deepEqual(Fold.toSnapshot(folded).tasks, Fold.toSnapshot(direct).tasks);
});

test('tree fold: child.spawned alone ensures task/tree/run, idempotently', () => {
  let state = Fold.applyEvent(Fold.emptyState(), treeEvents[2]);
  assert.equal(Object.keys(state.trees).length, 1);
  assert.equal(state.tasks['task-child'].parent_task_id, 'task-root');
  assert.equal(state.tasks['task-child'].depth, 1);
  assert.equal(state.runs['run-child'].status, 'queued');
  state = Fold.applyEvent(state,
    { seq: 5, kind: 'run.started', payload: { run_id: 'run-child', status: 'running' } });
  state = Fold.applyEvent(state, Object.assign({}, treeEvents[2], { seq: 6 }));
  assert.equal(Object.keys(state.tasks).length, 1);
  assert.equal(Object.keys(state.runs).length, 1);
  assert.equal(state.runs['run-child'].status, 'running'); // never reset
});

test('tree fold: pre-slice-2 task.created folds degraded solo root', () => {
  const state = Fold.applyEvent(Fold.emptyState(),
    { seq: 1, kind: 'task.created', task_id: 'task-old', run_id: 'run-old',
      payload: { title: 'old task', workspace_mode: 'worktree' } });
  assert.deepEqual(Fold.toSnapshot(state).trees,
    [{ tree_id: 'task-old', root_task_id: 'task-old' }]);
  assert.equal(state.tasks['task-old'].parent_task_id, null);
  assert.equal(state.tasks['task-old'].depth, 0);
});

test('tree fold: grant.inherited lands task-bound, void revokes', () => {
  let state = Fold.foldEvents(Fold.emptyState(), treeEvents.slice(0, 2));
  state = Fold.applyEvent(state,
    { seq: 7, kind: 'grant.inherited', task_id: 'task-child',
      payload: { root_task_id: 'task-root', parent_task_id: 'task-root',
        depth: 1, role: 'implement', grant_id: 'grant-1',
        inherited_from_grant_id: 'grant-0',
        scope: { tool_name: 'read_file' }, expires_at_ms: 999 } });
  assert.equal(state.grants['grant-1'].task_id, 'task-child');
  assert.equal(state.grants['grant-1'].run_id, null);
  assert.equal(state.grants['grant-1'].source, 'inherited');
  assert.equal(state.grants['grant-1'].status, 'active');
  state = Fold.applyEvent(state,
    { seq: 8, kind: 'grant.inheritance_void', task_id: 'task-child',
      payload: { grant_id: 'grant-1', inherited_from_grant_id: 'grant-0' } });
  assert.equal(state.grants['grant-1'].status, 'revoked');
});

test('floor: message.user content renders as user text, not empty agent bubble', () => {
  let s = Fold.emptyState();
  s = Fold.applyEvent(s, { seq: 13200, kind: 'message.user', task_id: 't1', run_id: 'r1',
    created_at_ms: 1000, payload: { content: 'hello harness', queued: true } });
  assert.equal(s.messages.length, 1);
  assert.equal(s.messages[0].role, 'user');
  assert.equal(s.messages[0].text, 'hello harness');
  assert.equal(s.messages[0].task_id, 't1');
  s = Fold.applyEvent(s, { seq: 13201, kind: 'message.delivered', task_id: 't1', run_id: 'r1',
    payload: { source_seq: 13200 } });
  assert.equal(s.messages.length, 1, 'delivered is bookkeeping, no bubble');
});

test('floor: pending then assistant content settles; empty named; delta appends', () => {
  let s = Fold.emptyState();
  s = Fold.applyEvent(s, { seq: 1, kind: 'inference.started', task_id: 't1', run_id: 'r1',
    payload: { request_id: 'q1', step: 1 } });
  assert.equal(s.messages[0].status, 'pending');
  s = Fold.applyEvent(s, { seq: 2, kind: 'message.assistant.delta', task_id: 't1', run_id: 'r1',
    payload: { request_id: 'q1', delta: 'po' } });
  s = Fold.applyEvent(s, { seq: 3, kind: 'message.assistant.delta', task_id: 't1', run_id: 'r1',
    payload: { request_id: 'q1', delta: 'ng' } });
  const streaming = s.messages.find((m) => m.status === 'streaming');
  assert.equal(streaming.text, 'pong');
  s = Fold.applyEvent(s, { seq: 4, kind: 'message.assistant', task_id: 't1', run_id: 'r1',
    payload: { content: 'pong', provider_entry: 'nim', model: 'm1' } });
  assert.ok(!s.messages.some((m) => m.status === 'pending'));
  const done = s.messages[s.messages.length - 1];
  assert.equal(done.text, 'pong');
  assert.equal(done.provider_alias, 'nim');
  s = Fold.applyEvent(s, { seq: 5, kind: 'message.assistant', task_id: 't1', run_id: 'r1',
    payload: { content: '' } });
  assert.equal(s.messages[s.messages.length - 1].status, 'empty');
});

test('floor: replay from events equals live fold messages', () => {
  const evs = [
    { seq: 1, kind: 'message.user', task_id: 't1', run_id: 'r1', payload: { content: 'hi', queued: true } },
    { seq: 2, kind: 'message.assistant', task_id: 't1', run_id: 'r1', payload: { content: 'hello' } },
  ];
  const live = Fold.foldEvents(Fold.emptyState(), evs);
  const replay = Fold.foldToSeq(null, evs, 2);
  assert.deepEqual(replay.messages, live.messages);
  const snap = Fold.toSnapshot(live);
  assert.equal(Fold.applySnapshot(snap).messages.length, 2);
});
