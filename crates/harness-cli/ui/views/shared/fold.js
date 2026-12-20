/*
 * fold.js — shared pure fold for the 343-harness view contract v1.
 *
 * Used identically by the shell (which owns the snapshot + SSE fold),
 * the chat bundle (which folds the same events inside the sandbox),
 * and static exports (frozen snapshot, no daemon). No DOM, no fetch,
 * no storage, no tokens. Deterministic: snapshot(S) + events(S+1..T)
 * folds to the same contract fields as snapshot(T), for the fields
 * the contract exposes (spec §5.2).
 *
 * Presence derivation (§8) lives here too, so every metaphor —
 * chat, a generated office, a generated terminal — derives the same
 * honest claims from the same events. Unknown renders unknown.
 *
 * Loads as a browser global (window.HarnessFold) or CommonJS.
 */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.HarnessFold = api;
})(typeof window !== 'undefined' ? window : null, function () {
  'use strict';

  var CONTRACT_VERSION = 1;
  var MAX_LOG_ENTRIES = 1000;

  var TERMINAL_RUN_STATUSES = {
    completed: 1, complete: 1, succeeded: 1, success: 1, failed: 1,
    failure: 1, cancelled: 1, canceled: 1, interrupted: 1,
    interrupted_unknown: 1, error: 1, done: 1
  };
  var TERMINAL_TASK_STATUSES = {
    completed: 1, complete: 1, succeeded: 1, failed: 1, cancelled: 1,
    canceled: 1, interrupted_unknown: 1, done: 1
  };
  var ACTIVITIES = {
    inference: 1, tool: 1, process: 1, waiting_approval: 1,
    waiting_children: 1, verifying: 1, idle: 1
  };

  function clone(value) {
    if (value === undefined) return undefined;
    if (typeof structuredClone === 'function') return structuredClone(value);
    return JSON.parse(JSON.stringify(value));
  }

  function emptyState() {
    return {
      contract_version: CONTRACT_VERSION,
      seq: 0,
      taken_at_ms: null,
      trees: {}, tasks: {}, runs: {}, approvals: {}, grants: {},
      processes: {}, views: {}, surfaces: {},
      messages: [],       // derived thread entries, in seq order
      events: [],         // bounded event log (see log_truncated)
      log_truncated: false,
      patches: []         // view.patch_* provenance, in seq order
    };
  }

  function indexBy(rows, idField, statusDefault) {
    var out = {};
    (rows || []).forEach(function (row) {
      if (!row || row[idField] == null) return;
      var copy = clone(row);
      if (statusDefault && copy.status == null) copy.status = statusDefault;
      out[String(copy[idField])] = copy;
    });
    return out;
  }

  /* Snapshot (spec §5.1) -> fold state. Arrays become id maps;
   * approvals in a snapshot are the pending set, so a missing
   * status means pending. Tree fields may be present-but-null
   * before slice 2 (§4.6) and stay null — never guessed. */
  function applySnapshot(snapshot) {
    var s = emptyState();
    if (!snapshot) return s;
    s.contract_version = snapshot.contract_version || CONTRACT_VERSION;
    s.seq = snapshot.seq || 0;
    s.taken_at_ms = snapshot.taken_at_ms == null ? null : snapshot.taken_at_ms;
    s.trees = indexBy(snapshot.trees, 'tree_id');
    s.tasks = indexBy(snapshot.tasks, 'task_id');
    s.runs = indexBy(snapshot.runs, 'run_id');
    s.approvals = indexBy(snapshot.approvals, 'approval_id', 'pending');
    s.grants = indexBy(snapshot.grants, 'grant_id', 'active');
    s.processes = indexBy(snapshot.processes, 'process_id');
    s.views = indexBy(snapshot.views, 'view_id');
    s.surfaces = indexBy(snapshot.surfaces, 'surface_id');
    (snapshot.messages || []).forEach(function (m) { pushMessage(s, m); });
    return s;
  }

  /* Fold state -> snapshot-shaped object (arrays, id-sorted).
   * This is what the shell posts to a frame and what a static
   * export embeds. Decided approvals are kept with their status so
   * identity survives; pendingApprovals() is the queue. */
  function toSnapshot(state) {
    function rows(map) {
      return Object.keys(map).sort().map(function (k) { return clone(map[k]); });
    }
    return {
      contract_version: state.contract_version,
      seq: state.seq,
      taken_at_ms: state.taken_at_ms,
      trees: rows(state.trees), tasks: rows(state.tasks),
      runs: rows(state.runs), approvals: rows(state.approvals),
      grants: rows(state.grants), processes: rows(state.processes),
      views: rows(state.views), surfaces: rows(state.surfaces),
      messages: clone(state.messages)
    };
  }

  function normalizeEvent(event) {
    if (!event || typeof event !== 'object') return null;
    var payload = event.payload || event.data || event;
    return {
      seq: event.seq != null ? event.seq
        : (event.event_seq != null ? event.event_seq : payload.seq),
      kind: event.kind || event.type || event.event_kind || payload.kind || 'unknown',
      ts_ms: event.ts_ms != null ? event.ts_ms
        : (event.created_at_ms != null ? event.created_at_ms
          : (event.at_ms != null ? event.at_ms : payload.ts_ms)),
      payload: payload,
      raw: event
    };
  }

  /* Seq continuity classification, used by the shell before folding:
   * 'next' fold it, 'duplicate' drop it, 'gap' re-snapshot,
   * 'unsequenced' fold without advancing seq (tolerated, labeled). */
  function checkSeq(state, event) {
    var ev = normalizeEvent(event);
    if (!ev || ev.seq == null) return 'unsequenced';
    if (ev.seq <= state.seq) return 'duplicate';
    if (ev.seq === state.seq + 1) return 'next';
    /* A fresh fold (seq 0, nothing applied) may start anywhere:
     * snapshot-at-S then stream is the norm, but replay-from-empty
     * starts at the first stored event, whose seq need not be 1. */
    if (state.seq === 0 && state.events.length === 0 &&
        Object.keys(state.tasks).length === 0) return 'next';
    return 'gap';
  }

  function upsert(map, id, fields) {
    if (id == null) return null;
    var key = String(id);
    var prev = map[key] || {};
    var next = clone(prev);
    Object.keys(fields || {}).forEach(function (k) {
      if (fields[k] !== undefined) next[k] = clone(fields[k]);
    });
    map[key] = next;
    return next;
  }

  function entityFrom(payload, singular, idField) {
    if (payload[singular] && typeof payload[singular] === 'object') {
      return payload[singular];
    }
    if (payload[idField] != null) return payload;
    return null;
  }

  function pushMessage(state, entry) {
    if (!entry) return;
    var id = entry.id != null ? String(entry.id)
      : (entry.message_id != null ? String(entry.message_id)
        : 'seq:' + (entry.seq == null ? state.seq : entry.seq));
    for (var i = 0; i < state.messages.length; i++) {
      if (String(state.messages[i].id) === id) return; // dedupe
    }
    var copy = clone(entry);
    copy.id = id;
    if (copy.kind == null) copy.kind = 'message';
    state.messages.push(copy);
    state.messages.sort(function (a, b) {
      return (a.seq || 0) - (b.seq || 0);
    });
    if (state.messages.length > MAX_LOG_ENTRIES) {
      state.messages.splice(0, state.messages.length - MAX_LOG_ENTRIES);
      state.log_truncated = true;
    }
  }

  function summarize(ev) {
    var p = ev.payload;
    return p.summary || p.title || p.message || p.text ||
      (p.task && p.task.title) || ev.kind;
  }

  /* Apply one event. Pure: returns a new state, input untouched.
   * Unknown kinds/fields are tolerated (§5.2): the event still lands
   * in the log with its seq, nothing else changes. */
  function applyEvent(state, event) {
    var ev = normalizeEvent(event);
    var s = clone(state);
    if (!ev) return s;
    if (ev.seq != null && ev.seq > s.seq) s.seq = ev.seq;
    var p = ev.payload;
    var kind = ev.kind;

    s.events.push({
      seq: ev.seq == null ? s.seq : ev.seq, kind: kind,
      ts_ms: ev.ts_ms == null ? null : ev.ts_ms,
      task_id: p.task_id || (p.task && p.task.task_id) || null,
      run_id: p.run_id || (p.run && p.run.run_id) || null,
      summary: summarize(ev)
    });
    if (s.events.length > MAX_LOG_ENTRIES) {
      s.events.splice(0, s.events.length - MAX_LOG_ENTRIES);
      s.log_truncated = true;
    }

    var task = entityFrom(p, 'task', 'task_id');
    var run = entityFrom(p, 'run', 'run_id');
    var approval = entityFrom(p, 'approval', 'approval_id');
    var grant = entityFrom(p, 'grant', 'grant_id');
    var proc = entityFrom(p, 'process', 'process_id');
    var view = entityFrom(p, 'view', 'view_id');
    var surface = entityFrom(p, 'surface', 'surface_id');

    if (/^task\./.test(kind) && task) {
      var t = upsert(s.tasks, task.task_id, task);
      if (/completed|succeeded/.test(kind)) t.status = t.status === 'failed' ? t.status : 'completed';
      if (/failed/.test(kind)) t.status = 'failed';
      if (/cancelled|canceled/.test(kind)) t.status = 'cancelled';
      if (t.tree_id != null && !s.trees[String(t.tree_id)]) {
        s.trees[String(t.tree_id)] = {
          tree_id: t.tree_id,
          root_task_id: t.parent_task_id == null ? t.task_id : null
        };
      }
    }
    if (/^run\./.test(kind) && run && !/message/.test(kind)) {
      var r = upsert(s.runs, run.run_id, run);
      if (/started|resumed/.test(kind) && !TERMINAL_RUN_STATUSES[r.status]) {
        if (r.status == null || r.status === 'queued') r.status = 'running';
      }
      if (/completed|succeeded/.test(kind)) r.status = 'completed';
      if (/failed/.test(kind)) r.status = 'failed';
      if (/cancelled|canceled/.test(kind)) r.status = 'cancelled';
      if (/waiting_approval/.test(kind)) r.activity = 'waiting_approval';
      if (/waiting_children/.test(kind)) r.activity = 'waiting_children';
      if (p.activity) r.activity = p.activity;
      if (p.provider_alias) r.provider_alias = p.provider_alias;
      if (p.model_alias) r.model_alias = p.model_alias;
    }
    if (/^approval\./.test(kind) && approval) {
      var a = upsert(s.approvals, approval.approval_id, approval);
      if (/requested|created|pending|raised/.test(kind)) {
        if (a.status == null || a.status === 'pending') a.status = 'pending';
        pushMessage(s, {
          id: 'approval:' + a.approval_id, seq: ev.seq, kind: 'approval',
          approval_id: a.approval_id, task_id: a.task_id || null,
          run_id: a.run_id || null, ts_ms: ev.ts_ms,
          text: a.summary || 'approval requested'
        });
      }
      if (/decided|approved|denied|expired/.test(kind)) {
        a.status = /expired/.test(kind) ? 'expired'
          : (p.decision === 'deny' || p.decision === 'denied' ? 'denied' : 'approved');
        if (p.decision) a.decision = p.decision;
        if (p.decided_by) a.decided_by = p.decided_by;
        if (p.scope_decided) a.scope_decided = p.scope_decided;
        a.decided_seq = ev.seq;
      }
    }
    if (/^grant\./.test(kind) && grant) {
      var g = upsert(s.grants, grant.grant_id, grant);
      if (/revoked/.test(kind)) g.status = 'revoked';
      else if (/expired/.test(kind)) g.status = 'expired';
      else if (g.status == null) g.status = 'active';
    }
    if (/^process\./.test(kind) && proc) {
      var pr = upsert(s.processes, proc.process_id, proc);
      if (/exited|completed/.test(kind) && pr.status == null) pr.status = 'exited';
      if (/waived/.test(kind)) pr.status = 'waived';
    }
    if (/^view\./.test(kind)) {
      if (view) {
        var v = upsert(s.views, view.view_id, view);
        if (/retired/.test(kind)) v.retired = true;
        if (p.pinned_version != null) v.pinned_version = p.pinned_version;
        if (p.version != null && /patched|registered/.test(kind)) {
          v.latest_version = p.version;
          if (/patched/.test(kind)) v.pinned_version = p.version;
        }
      }
      if (/patch/.test(kind)) {
        s.patches.push({
          seq: ev.seq, kind: kind, ts_ms: ev.ts_ms,
          view_id: p.view_id || (view && view.view_id) || null,
          version: p.version == null ? null : p.version,
          base_version: p.base_version == null ? null : p.base_version,
          layer: p.layer || null,
          description: p.description || null,
          author: p.author || p.task_id || null
        });
      }
    }
    if (/^surface\./.test(kind) && surface) {
      if (/removed|closed/.test(kind)) delete s.surfaces[String(surface.surface_id)];
      else upsert(s.surfaces, surface.surface_id, surface);
    }
    if (/message|tool\.|agent\./.test(kind) && !/^approval\./.test(kind)) {
      var isTool = /tool\./.test(kind);
      pushMessage(s, {
        id: p.message_id || p.entry_id || ('seq:' + ev.seq),
        seq: ev.seq, ts_ms: ev.ts_ms,
        kind: isTool ? 'tool' : 'message',
        role: p.role || (isTool ? 'tool' : 'agent'),
        text: p.text || p.message || p.summary || '',
        tool_name: p.tool_name || p.tool || null,
        status: p.status || (/result|completed/.test(kind) ? 'completed' : null),
        task_id: p.task_id || null, run_id: p.run_id || null,
        provider_alias: p.provider_alias || null,
        model_alias: p.model_alias || null
      });
    }
    if (/budget/.test(kind) && task) {
      var bt = upsert(s.tasks, task.task_id, {});
      if (p.budget) bt.budget = clone(p.budget);
    }
    return s;
  }

  function foldEvents(state, events, untilSeq) {
    var s = state;
    (events || []).forEach(function (event) {
      var ev = normalizeEvent(event);
      if (!ev) return;
      if (untilSeq != null && ev.seq != null && ev.seq > untilSeq) return;
      if (checkSeq(s, event) === 'duplicate') return;
      s = applyEvent(s, event);
    });
    return s;
  }

  /* Replay (§12): fold to exactly targetSeq from a snapshot at or
   * before it plus events. Events past the target never apply. */
  function foldToSeq(snapshot, events, targetSeq) {
    var base = snapshot && (snapshot.seq || 0) <= targetSeq
      ? applySnapshot(snapshot) : emptyState();
    return foldEvents(base, events, targetSeq);
  }

  /* ---- derived, honest views over the fold ---- */

  function pendingApprovals(state) {
    return Object.keys(state.approvals)
      .map(function (k) { return state.approvals[k]; })
      .filter(function (a) { return a.status == null || a.status === 'pending'; })
      .sort(function (a, b) {
        var ea = a.expires_at_ms == null ? Infinity : a.expires_at_ms;
        var eb = b.expires_at_ms == null ? Infinity : b.expires_at_ms;
        return ea - eb || String(a.approval_id).localeCompare(String(b.approval_id));
      });
  }

  /* Budget fraction only when the kernel gave a real numerator and
   * denominator (or an explicit fraction). Otherwise null: no bar
   * without a fraction (§8). */
  function budgetFraction(budget) {
    if (!budget || typeof budget !== 'object') return null;
    if (typeof budget.fraction === 'number') {
      return Math.min(1, Math.max(0, budget.fraction));
    }
    var used = budget.used != null ? budget.used
      : (budget.spent != null ? budget.spent : budget.consumed);
    var total = budget.total != null ? budget.total
      : (budget.limit != null ? budget.limit : budget.budget);
    if (typeof used === 'number' && typeof total === 'number' && total > 0) {
      return Math.min(1, Math.max(0, used / total));
    }
    return null;
  }

  var PRESENCE_SHAPES = {
    'active':           { icon: '●', pattern: 'solid',   label: 'active' },
    'waiting-approval': { icon: '✋', pattern: 'striped', label: 'waiting — approval needed' },
    'waiting-children': { icon: '◐', pattern: 'half',    label: 'waiting — children running' },
    'queued':           { icon: '○', pattern: 'outline', label: 'queued — not started' },
    'idle':             { icon: '◌', pattern: 'dotted',  label: 'idle' },
    'terminal':         { icon: '■', pattern: 'solid',   label: 'finished' },
    'unknown':          { icon: '?', pattern: 'hatched', label: 'unknown' }
  };

  /* One presence row per run (§8 table). A raised hand exists iff a
   * pending approval row exists for that run. Activity is the
   * kernel's activity field or 'unknown' — never invented. */
  function derivePresence(state, nowMs) {
    var pending = pendingApprovals(state);
    return Object.keys(state.runs).sort().map(function (key) {
      var run = state.runs[key];
      var task = run.task_id != null ? state.tasks[String(run.task_id)] : null;
      var mine = pending.filter(function (a) {
        return String(a.run_id) === String(run.run_id);
      });
      var status = run.status || null;
      var activity = run.activity && ACTIVITIES[run.activity] ? run.activity : null;
      var presence;
      if (status && TERMINAL_RUN_STATUSES[status]) presence = 'terminal';
      else if (mine.length > 0 || activity === 'waiting_approval' ||
               status === 'waiting_approval') presence = 'waiting-approval';
      else if (activity === 'waiting_children' || status === 'waiting_children') {
        presence = 'waiting-children';
      } else if (status === 'queued' || status === 'admission_queued' ||
                 status === 'pending') presence = 'queued';
      else if (activity === 'idle' || status === 'idle') presence = 'idle';
      else if (status === 'running' || status === 'executing' ||
               (activity && activity !== 'idle')) presence = 'active';
      else presence = 'unknown';

      var shape = PRESENCE_SHAPES[presence];
      var budget = (task && task.budget) || run.budget || null;
      return {
        run_id: run.run_id,
        task_id: run.task_id == null ? null : run.task_id,
        tree_id: task ? (task.tree_id == null ? null : task.tree_id) : null,
        parent_task_id: task ? (task.parent_task_id == null ? null : task.parent_task_id) : null,
        depth: task && task.depth != null ? task.depth : 0,
        title: (task && task.title) || run.title || run.role || String(run.run_id),
        role: run.role || null,
        status: status,
        activity: activity || 'unknown',
        presence: presence,
        icon: shape.icon, pattern: shape.pattern,
        label: presence === 'terminal'
          ? 'finished — ' + (status || 'terminal')
          : shape.label + (presence === 'active'
              ? ' · ' + (activity || 'activity unknown') : ''),
        raised_hand: mine.length > 0,
        pending_approval_ids: mine.map(function (a) { return a.approval_id; }),
        provider_alias: run.provider_alias || null,
        model_alias: run.model_alias || null,
        branch: run.branch || null,
        budget_fraction: budgetFraction(budget),
        budget: budget,
        elapsed_ms: run.started_at_ms != null && nowMs != null
          ? Math.max(0, nowMs - run.started_at_ms) : null,
        outcome: presence === 'terminal' ? status : null
      };
    });
  }

  /* Office neighborhoods: cubicles grouped by tree (§9.2). A task
   * with no live run is an empty cubicle / nameplate, not a ghost. */
  function deriveOffice(state, nowMs) {
    var presence = derivePresence(state, nowMs);
    var byTree = {};
    presence.forEach(function (row) {
      var treeKey = row.tree_id == null ? 'tree:' + (row.task_id || row.run_id)
        : String(row.tree_id);
      if (!byTree[treeKey]) {
        byTree[treeKey] = { tree_id: row.tree_id, cubicles: [] };
      }
      byTree[treeKey].cubicles.push(row);
    });
    Object.keys(state.tasks).forEach(function (key) {
      var task = state.tasks[key];
      var hasRun = presence.some(function (row) {
        return String(row.task_id) === String(task.task_id);
      });
      if (hasRun) return;
      var treeKey = task.tree_id == null ? 'tree:' + task.task_id : String(task.tree_id);
      if (!byTree[treeKey]) byTree[treeKey] = { tree_id: task.tree_id, cubicles: [] };
      var terminal = task.status && TERMINAL_TASK_STATUSES[task.status];
      byTree[treeKey].cubicles.push({
        run_id: null, task_id: task.task_id, tree_id: task.tree_id,
        parent_task_id: task.parent_task_id == null ? null : task.parent_task_id,
        depth: task.depth || 0, title: task.title || String(task.task_id),
        status: task.status || null, activity: 'unknown',
        presence: terminal ? 'terminal' : 'unknown',
        icon: terminal ? '■' : '▢', pattern: terminal ? 'solid' : 'outline',
        label: terminal ? 'finished — ' + task.status : 'empty cubicle — no live run',
        raised_hand: false, pending_approval_ids: [],
        provider_alias: null, model_alias: null, branch: null,
        budget_fraction: budgetFraction(task.budget), budget: task.budget || null,
        elapsed_ms: null, outcome: terminal ? task.status : null, empty: !terminal
      });
    });
    return Object.keys(byTree).sort().map(function (k) { return byTree[k]; });
  }

  function taskTree(state) {
    var nodes = {};
    Object.keys(state.tasks).forEach(function (key) {
      var t = clone(state.tasks[key]);
      t.children = [];
      nodes[key] = t;
    });
    var roots = [];
    Object.keys(nodes).sort().forEach(function (key) {
      var node = nodes[key];
      var parent = node.parent_task_id != null
        ? nodes[String(node.parent_task_id)] : null;
      if (parent) parent.children.push(node);
      else roots.push(node);
    });
    return roots;
  }

  function providerStrip(state, nowMs) {
    var counts = {};
    derivePresence(state, nowMs).forEach(function (row) {
      if (row.presence === 'terminal') return;
      var name = row.provider_alias || 'provider unknown';
      if (!counts[name]) counts[name] = { provider_alias: name, runs: 0, waiting: 0 };
      counts[name].runs += 1;
      if (row.presence.indexOf('waiting') === 0) counts[name].waiting += 1;
    });
    return Object.keys(counts).sort().map(function (k) { return counts[k]; });
  }

  function eventLog(state, filter) {
    var rows = state.events.slice();
    if (filter) {
      var needle = String(filter).toLowerCase();
      rows = rows.filter(function (e) {
        return (e.kind + ' ' + e.summary + ' ' + (e.task_id || '') + ' ' +
          (e.run_id || '')).toLowerCase().indexOf(needle) !== -1;
      });
    }
    return rows;
  }

  /* Patch continuity (§6.2 step 5): after a hot swap the fold seq
   * must not move backwards and every approval pending before must
   * still be pending (or decided by a real event, named) after —
   * never lost, never duplicated. */
  function validatePatchContinuity(before, after) {
    var beforeIds = pendingApprovals(before).map(function (a) {
      return String(a.approval_id);
    });
    var afterPending = {};
    pendingApprovals(after).forEach(function (a) {
      afterPending[String(a.approval_id)] = (afterPending[String(a.approval_id)] || 0) + 1;
    });
    var lost = [], duplicated = [], decided = [];
    beforeIds.forEach(function (id) {
      if (afterPending[id] > 1) duplicated.push(id);
      else if (!afterPending[id]) {
        var row = after.approvals[id];
        if (row && row.status && row.status !== 'pending') decided.push(id);
        else lost.push(id);
      }
    });
    return {
      ok: after.seq >= before.seq && lost.length === 0 && duplicated.length === 0,
      seq_before: before.seq, seq_after: after.seq,
      seq_preserved: after.seq >= before.seq,
      approvals_preserved: beforeIds.filter(function (id) { return afterPending[id] === 1; }),
      approvals_decided: decided,
      approvals_lost: lost, approvals_duplicated: duplicated
    };
  }

  return {
    CONTRACT_VERSION: CONTRACT_VERSION,
    PRESENCE_SHAPES: PRESENCE_SHAPES,
    emptyState: emptyState,
    applySnapshot: applySnapshot,
    toSnapshot: toSnapshot,
    normalizeEvent: normalizeEvent,
    checkSeq: checkSeq,
    applyEvent: applyEvent,
    foldEvents: foldEvents,
    foldToSeq: foldToSeq,
    pendingApprovals: pendingApprovals,
    budgetFraction: budgetFraction,
    derivePresence: derivePresence,
    deriveOffice: deriveOffice,
    taskTree: taskTree,
    providerStrip: providerStrip,
    eventLog: eventLog,
    validatePatchContinuity: validatePatchContinuity
  };
});
