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
