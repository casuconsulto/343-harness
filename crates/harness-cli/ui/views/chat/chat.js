/*
 * chat.js — base conversational component (§9.3), the only shipped
 * component. It is a registry bundle like any generated view: same
 * contract, same sandbox, same patch loop, no privileged path.
 *
 * Structure is data (component lines in chat.html, §6.9): a patch
 * replaces surfaces by id and this file re-renders in place —
 * draft, approval selections, scroll, and fold seq survive.
 * Input layer emits typed intents (§6.8) to the shell by
 * postMessage; it never fetches, never holds a token, never writes
 * storage (view state goes to the shell, §7).
 *
 * Rendering is createElement/textContent throughout: kernel text
 * (titles, summaries, messages) is untrusted display data.
 */
(function () {
  'use strict';
  var Fold = window.HarnessFold;
  var Vocab = window.HarnessVocabulary;

  var MANIFEST = {
    view_id: 'chat', version: 1, provenance: 'builtin',
    contract_version: 1, vocabulary_version: Vocab.VOCABULARY_VERSION,
    capabilities: ['read', 'command', 'approve'],
    entry: 'index.html'
  };

  /* ---- patchable registry shape ---- */
  var registry = {}; // component name -> render(instance) -> element
  function registerComponent(name, render) { registry[name] = render; }

  var structureEl = document.getElementById('harness-structure');
  var structure = Vocab.parseComponentLines(
    structureEl ? structureEl.textContent : '');
  if (structure.errors.length && window.console) {
    console.warn('structure errors', structure.errors);
  }

  var state = Fold.emptyState();
  var flags = { readOnly: false, preview: false, demo: false, static: false };
  var viewState = { pinned: [], expanded: null, localSurfaces: [],
    officeZoom: 1, filters: {}, orphans: [] };
  var approvalUi = {};   // approval_id -> {choice, stage} — survives patches
  var notices = [];
  var selectedCubicle = {}; // surface id -> run_id/task_id
  var promoting = null;     // surface id awaiting a view slug
  var gotState = false;

  var $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  }
  function btn(label, onClick, attrs) {
    var b = el('button', null, label);
    b.type = 'button';
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === 'disabled') b.disabled = !!attrs[k];
      else b.setAttribute(k, attrs[k]);
    });
    b.addEventListener('click', onClick);
    return b;
  }
  function fmtTime(ms) {
    if (ms == null) return 'time unknown';
    return new Date(ms).toLocaleTimeString([], { hour12: false });
  }
  function fmtElapsed(ms) {
    if (ms == null) return 'elapsed unknown';
    var s = Math.floor(ms / 1000);
    if (s < 60) return s + 's';
    if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
    return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm';
  }
  function inert() { return flags.readOnly || flags.preview || flags.static; }
  function inertReason() {
    if (flags.preview) return 'preview — controls inert';
    if (flags.static) return 'static export — read-only';
    if (flags.readOnly) return 'replay — read-only';
    return '';
  }

  /* ---- intents out (§6.8) ---- */
  function sendIntent(intent) {
    if (!intent.idempotency_key) {
      intent.idempotency_key = (window.crypto && crypto.randomUUID)
        ? crypto.randomUUID()
        : 'id-' + Date.now() + '-' + Math.random().toString(16).slice(2);
    }
    intent.id = intent.id || intent.idempotency_key;
    if (window.parent && window.parent !== window) {
      window.parent.postMessage(
        { type: 'harness.intent', protocol: 1, intent: intent }, '*');
    } else {
      notices.push('no shell attached — intent not sent: ' + intent.kind);
      render();
    }
    return intent;
  }
  function sendViewState() {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage({ type: 'harness.view_state', protocol: 1,
        view_id: MANIFEST.view_id, view_state: viewState }, '*');
    }
  }

  /* ---- approval cards (§11) ---- */
  function approvalOptions(approval) {
    var scope = approval.scope || {};
    if (Array.isArray(approval.options) && approval.options.length) {
      return approval.options.map(function (o) {
        return typeof o === 'string'
          ? { value: o, label: o } : { value: o.value || o.scope, label: o.label || o.value };
      });
    }
    var opts = [
      { value: 'deny', label: '✕ deny' },
      { value: 'once', label: '✓ approve once (exact scope below)' },
      { value: 'always_run', label: '✓ approve always for this run' },
      { value: 'always_task', label: '✓ approve always for this task' }
    ];
    if (scope.checkout_allowed) {
      opts.push({ value: 'checkout_24h', label: '✓ approve checkout for 24h' });
    }
    return opts;
  }

  function renderApprovalCard(approval) {
    var card = el('article', 'card approval-card' +
      (approval.status === 'pending' || !approval.status ? ' pending' : ''));
    card.setAttribute('data-approval-id', approval.approval_id);
    var pending = !approval.status || approval.status === 'pending';
    var risk = approval.risk || 'risk unknown';
    var head = el('div');
    head.appendChild(el('span', 'risk',
      (pending ? '✋ approval needed' : '■ approval ' + approval.status) +
      ' · risk: ' + risk));
    card.appendChild(head);
    card.appendChild(el('p', null, approval.summary || '(no summary)'));
    var meta = el('p', 'meta mono',
      'approval_id: ' + approval.approval_id +
      (approval.task_id ? ' · task ' + approval.task_id : '') +
      (approval.run_id ? ' · run ' + approval.run_id : ''));
    card.appendChild(meta);
    if (approval.scope) {
      var scopeDetails = el('details');
      scopeDetails.appendChild(el('summary', null, 'exact scope'));
      scopeDetails.appendChild(el('pre', 'artifact mono',
        JSON.stringify(approval.scope, null, 2)));
      card.appendChild(scopeDetails);
    }
    if (approval.expires_at_ms != null && pending) {
      var expiry = el('p', 'meta');
      expiry.setAttribute('data-expires', String(approval.expires_at_ms));
      card.appendChild(expiry);
    }
    if (!pending) {
      card.appendChild(el('p', 'meta',
        'decided: ' + (approval.decision || approval.status) +
        (approval.decided_by ? ' by ' + approval.decided_by : '')));
      return card;
    }
    if (inert()) {
      card.appendChild(el('p', 'meta', '◐ ' + inertReason() +
        ' — this card is visible but not decidable here'));
      return card;
    }
    var ui = approvalUi[approval.approval_id] ||
      (approvalUi[approval.approval_id] = { choice: null, stage: 'choose' });
    var fieldset = el('fieldset');
    fieldset.appendChild(el('legend', null,
      'decision (nothing pre-selected; deny always available)'));
    approvalOptions(approval).forEach(function (opt) {
      var label = el('label', 'option');
      var radio = document.createElement('input');
      radio.type = 'radio';
      radio.name = 'approval-' + approval.approval_id;
      radio.value = opt.value;
      radio.checked = ui.choice === opt.value;
      radio.setAttribute('data-focus-key',
        'approval:' + approval.approval_id + ':' + opt.value);
      radio.addEventListener('change', function () {
        ui.choice = opt.value; ui.stage = 'choose'; render();
      });
      label.appendChild(radio);
      label.appendChild(document.createTextNode(' ' + opt.label));
      fieldset.appendChild(label);
    });
    card.appendChild(fieldset);

    if (ui.stage === 'choose') {
      card.appendChild(btn('review decision…', function () {
        ui.stage = 'confirm'; render();
        var confirmBtn = document.querySelector(
          '[data-focus-key="approval-confirm:' + approval.approval_id + '"]');
        if (confirmBtn) confirmBtn.focus();
      }, { disabled: !ui.choice,
        'data-focus-key': 'approval-review:' + approval.approval_id }));
      if (!ui.choice) {
        card.appendChild(el('span', 'meta', ' choose an option first'));
      }
    } else {
      var box = el('div', 'confirm-box');
      box.appendChild(el('p', null,
        'confirm ' + (ui.choice === 'deny' ? 'DENY' : 'APPROVE (' + ui.choice + ')') +
        ' for approval_id ' + approval.approval_id + '? ' +
        'this binds the exact id; first decision wins across surfaces.'));
      box.appendChild(btn('confirm decision', function () {
        sendIntent({
          kind: 'approval.decide', approval_id: approval.approval_id,
          decision: ui.choice === 'deny' ? 'deny' : 'approve',
          scope: ui.choice === 'deny' ? undefined : ui.choice
        });
        ui.stage = 'choose';
      }, { 'data-focus-key': 'approval-confirm:' + approval.approval_id }));
      box.appendChild(document.createTextNode(' '));
      box.appendChild(btn('back', function () {
        ui.stage = 'choose'; render();
      }));
      card.appendChild(box);
    }
    return card;
  }

  /* ---- vocabulary component renderers (§6.3) ---- */
  function presenceSpan(row) {
    var span = el('span', 'presence pattern-' + row.pattern,
      row.icon + ' ' + row.label);
    return span;
  }

  registerComponent('approval-card', function (instance) {
    var a = state.approvals[String(instance.props.approval_id)];
    return a ? renderApprovalCard(a)
      : el('p', 'muted', '? approval ' + instance.props.approval_id + ' not in fold');
  });

  registerComponent('approval-queue', function () {
    var wrap = el('div');
    var pending = Fold.pendingApprovals(state);
    if (!pending.length) {
      wrap.appendChild(el('p', 'muted', '○ no pending approvals'));
      return wrap;
    }
    pending.forEach(function (a) { wrap.appendChild(renderApprovalCard(a)); });
    return wrap;
  });

  registerComponent('task-tree', function () {
    function renderNodes(nodes, root) {
      var ul = el('ul', 'tree' + (root ? ' root' : ''));
      nodes.forEach(function (task) {
        var li = el('li');
        var terminal = ['completed', 'failed', 'cancelled'].indexOf(task.status) !== -1;
        li.appendChild(el('span', 'presence',
          (terminal ? '■' : task.status === 'running' ? '●' : '○') + ' '));
        li.appendChild(el('strong', null, task.title || task.task_id));
        li.appendChild(el('span', 'muted',
          ' · ' + (task.status || 'status unknown') +
          (task.depth != null ? ' · depth ' + task.depth : '') +
          ' · ' + task.task_id));
        if (task.children && task.children.length) {
          li.appendChild(renderNodes(task.children, false));
        }
        ul.appendChild(li);
      });
      return ul;
    }
    var roots = Fold.taskTree(state);
    return roots.length ? renderNodes(roots, true)
      : el('p', 'muted', '▢ no tasks in fold');
  });

  function runRow(row) {
    var li = el('li');
    li.appendChild(presenceSpan(row));
    li.appendChild(document.createTextNode(' '));
    li.appendChild(el('strong', null, row.title));
    li.appendChild(el('div', 'meta',
      'run ' + row.run_id + ' · task ' + (row.task_id || 'unknown') +
      ' · provider ' + (row.provider_alias || 'unknown') +
      (row.model_alias ? '/' + row.model_alias : '') +
      (row.branch ? ' · branch ' + row.branch : '') +
      ' · elapsed ' + fmtElapsed(row.elapsed_ms)));
    if (row.raised_hand) {
      li.appendChild(el('div', 'hand',
        '✋ raised hand — approval ' + row.pending_approval_ids.join(', ')));
    }
    if (!inert() && row.presence !== 'terminal' && row.run_id) {
      li.appendChild(btn('cancel run', function () {
        sendIntent({ kind: 'run.cancel', run_id: row.run_id });
      }));
    }
    return li;
  }

  registerComponent('run-list', function () {
    var rows = Fold.derivePresence(state, Date.now());
    if (!rows.length) return el('p', 'muted', '▢ no runs in fold');
    var ul = el('ul', 'plain');
    rows.forEach(function (row) { ul.appendChild(runRow(row)); });
    return ul;
  });

  registerComponent('run-card', function (instance) {
    var row = Fold.derivePresence(state, Date.now()).filter(function (r) {
      return String(r.run_id) === String(instance.props.run_id);
    })[0];
    if (!row) return el('p', 'muted', '? run ' + instance.props.run_id + ' not in fold');
    var ul = el('ul', 'plain');
    ul.appendChild(runRow(row));
    return ul;
  });

  function logLines(rows) {
    var wrap = el('div', 'log-lines');
    if (!rows.length) {
      wrap.appendChild(el('div', 'muted', '○ no events in fold yet'));
      return wrap;
    }
    rows.forEach(function (e) {
      wrap.appendChild(el('div', null,
        '#' + e.seq + ' ' + fmtTime(e.ts_ms) + ' ' + e.kind +
        (e.task_id ? ' task=' + e.task_id : '') +
        (e.run_id ? ' run=' + e.run_id : '') + ' — ' + e.summary));
    });
    return wrap;
  }

  function filterInput(instance, placeholder) {
    var input = document.createElement('input');
    input.type = 'search';
    input.placeholder = placeholder;
    input.setAttribute('aria-label', placeholder);
    input.setAttribute('data-focus-key', 'filter:' + instance.id);
    input.value = viewState.filters[instance.id] || '';
    input.addEventListener('input', function () {
      viewState.filters[instance.id] = input.value;
      render();
    });
    return input;
  }

  registerComponent('event-log', function (instance) {
    var wrap = el('div');
    wrap.appendChild(filterInput(instance, 'filter events'));
    wrap.appendChild(logLines(
      Fold.eventLog(state, viewState.filters[instance.id])));
    if (state.log_truncated) {
      wrap.appendChild(el('p', 'muted',
        '◐ log truncated to the most recent entries in this fold'));
    }
    return wrap;
  });

  registerComponent('terminal-pane', function (instance) {
    var wrap = el('div');
    wrap.appendChild(filterInput(instance, 'filter terminal lines'));
    var rows = Fold.eventLog(state, viewState.filters[instance.id]);
    if (instance.props.run_id) {
      rows = rows.filter(function (e) {
        return String(e.run_id) === String(instance.props.run_id);
      });
    }
    wrap.appendChild(logLines(rows));
    return wrap;
  });

  registerComponent('diff-viewer', function (instance) {
    var wrap = el('div');
    var diff = instance.props.diff || instance.props.text || '';
    if (!diff) {
      wrap.appendChild(el('p', 'muted',
        '? no diff bound to this surface (artifact ' +
        (instance.props.artifact_id || 'none') + ')'));
      return wrap;
    }
    /* split per file; withheld/binary files are named, never blank */
    var chunks = String(diff).split(/(?=^diff --git )/m).filter(Boolean);
    if (!chunks.length) chunks = [String(diff)];
    chunks.forEach(function (chunk) {
      var firstLine = chunk.split('\n')[0];
      var details = el('details');
      var label = firstLine.replace(/^diff --git /, '');
      if (/withheld|secret/i.test(chunk)) label += ' — ⚠ content withheld (secret-like)';
      else if (/Binary files|content_included":\s*false/i.test(chunk)) {
        label += ' — ■ binary, content not included';
      }
      details.appendChild(el('summary', null, label));
      var scroll = el('div', 'contained-scroll');
      scroll.appendChild(el('pre', 'diff mono', chunk));
      details.appendChild(el('div', 'contained-scroll-label',
        'contained scroll: diff lines only'));
      details.appendChild(scroll);
      wrap.appendChild(details);
    });
    return wrap;
  });

  registerComponent('artifact-viewer', function (instance) {
    var wrap = el('div');
    var text = instance.props.text;
    if (text == null) {
      wrap.appendChild(el('p', 'muted',
        '? artifact ' + (instance.props.artifact_id || '(unbound)') +
        ' — content loads through the authenticated artifact api in the shell'));
      return wrap;
    }
    var shown = String(text);
    var cap = 20000;
    var scroll = el('div', 'contained-scroll');
    scroll.appendChild(el('pre', 'artifact mono', shown.slice(0, cap)));
    wrap.appendChild(scroll);
    if (shown.length > cap) {
      wrap.appendChild(el('p', 'muted',
        '◐ truncated: showing ' + cap + ' of ' + shown.length + ' characters'));
    }
    return wrap;
  });

  registerComponent('process-list', function () {
    var rows = Object.keys(state.processes).sort().map(function (k) {
      return state.processes[k];
    });
    if (!rows.length) return el('p', 'muted', '○ no processes in fold');
    var ul = el('ul', 'plain');
    rows.forEach(function (p) {
      var li = el('li');
      var running = p.status === 'running';
      li.appendChild(el('span', 'presence',
        (running ? '●' : p.status === 'waived' ? '◐' : '■') + ' ' +
        (p.status || 'status unknown')));
      li.appendChild(document.createTextNode(
        ' ' + p.process_id + (p.run_id ? ' · run ' + p.run_id : '') +
        (p.required ? ' · required' : ' · optional')));
      if (!inert() && p.status !== 'waived') {
        li.appendChild(document.createTextNode(' '));
        li.appendChild(btn('waive', function () {
          sendIntent({ kind: 'process.waive', process_id: p.process_id,
            task_id: p.task_id });
        }));
      }
      ul.appendChild(li);
    });
    return ul;
  });

  registerComponent('budget-meter', function (instance) {
    var wrap = el('div');
    var budgets = [];
    Object.keys(state.tasks).forEach(function (k) {
      var t = state.tasks[k];
      if (instance.props.task_id &&
          String(t.task_id) !== String(instance.props.task_id)) return;
      if (instance.props.tree_id &&
          String(t.tree_id) !== String(instance.props.tree_id)) return;
      if (t.budget) budgets.push({ label: t.title || t.task_id, budget: t.budget });
    });
    if (!budgets.length) {
      wrap.appendChild(el('p', 'muted',
        '? budget fraction unknown — no bar without a real fraction'));
      return wrap;
    }
    budgets.forEach(function (entry) {
      var fraction = Fold.budgetFraction(entry.budget);
      wrap.appendChild(el('div', null, entry.label));
      if (fraction == null) {
        wrap.appendChild(el('p', 'muted',
          '? fraction unknown for this budget — no bar drawn'));
        return;
      }
      var meter = el('div', 'meter');
      meter.setAttribute('role', 'img');
      meter.setAttribute('aria-label',
        'budget ' + Math.round(fraction * 100) + '% used');
      var fill = el('div');
      fill.style.width = Math.round(fraction * 100) + '%';
      meter.appendChild(fill);
      wrap.appendChild(meter);
      var used = entry.budget.used != null ? entry.budget.used : entry.budget.spent;
      var total = entry.budget.total != null ? entry.budget.total : entry.budget.limit;
      wrap.appendChild(el('div', 'meta',
        Math.round(fraction * 100) + '% used' +
        (used != null && total != null ? ' (' + used + ' / ' + total + ')' : '')));
    });
    return wrap;
  });

  registerComponent('provider-strip', function () {
    var wrap = el('div');
    var rows = Fold.providerStrip(state, Date.now());
    if (!rows.length) {
      wrap.appendChild(el('span', 'muted', '○ no live runs'));
      return wrap;
    }
    rows.forEach(function (row) {
      wrap.appendChild(el('span', 'chip',
        '▣ ' + row.provider_alias + ' · ' + row.runs + ' run' +
        (row.runs === 1 ? '' : 's') +
        (row.waiting ? ' · ◐ ' + row.waiting + ' waiting' : '')));
    });
    return wrap;
  });

  registerComponent('office-floor', function (instance) {
    var wrap = el('div');
    var zoomRow = el('div', 'command-row');
    zoomRow.appendChild(el('span', 'muted', 'camera (view state):'));
    zoomRow.appendChild(btn('zoom −', function () {
      viewState.officeZoom = Math.max(0.6, (viewState.officeZoom || 1) - 0.2);
      sendViewState(); render();
    }));
    zoomRow.appendChild(btn('zoom +', function () {
      viewState.officeZoom = Math.min(2, (viewState.officeZoom || 1) + 0.2);
      sendViewState(); render();
    }));
    wrap.appendChild(zoomRow);

    var floor = el('div', 'office-floor');
    floor.style.fontSize = ((viewState.officeZoom || 1) * 100) + '%';
    var neighborhoods = Fold.deriveOffice(state, Date.now());
    if (!neighborhoods.length) {
      floor.appendChild(el('p', 'muted', '▢ empty floor — no tasks or runs'));
    }
    neighborhoods.forEach(function (hood) {
      var section = el('section', 'neighborhood');
      section.appendChild(el('h3', null,
        '⌂ ' + (hood.tree_id ? 'tree ' + hood.tree_id : 'solo tasks')));
      var grid = el('div', 'cubicles');
      hood.cubicles.forEach(function (row) {
        var cubicle = btn('', function () {
          selectedCubicle[instance.id] = row.run_id || row.task_id;
          render();
        }, { 'class': 'cubicle pattern-' + row.pattern +
          (row.empty ? ' empty' : ''),
          'aria-label': row.title + ': ' + row.label });
        cubicle.appendChild(el('div', 'worker',
          row.empty ? '▢' : row.presence === 'terminal' ? '■ nameplate' : '🐈'));
        if (row.raised_hand) {
          cubicle.appendChild(el('div', 'hand', '✋ raised hand'));
        }
        cubicle.appendChild(el('div', 'nameplate', row.title));
        cubicle.appendChild(el('div', 'sub',
          row.icon + ' ' + row.label));
        cubicle.appendChild(el('div', 'sub',
          (row.provider_alias || 'provider unknown') +
          (row.depth ? ' · depth ' + row.depth : '')));
        grid.appendChild(cubicle);
      });
      section.appendChild(grid);
      floor.appendChild(section);
    });
    var scroll = el('div', 'contained-scroll');
    scroll.appendChild(floor);
    wrap.appendChild(el('div', 'contained-scroll-label',
      'contained pan: office floor only; page does not sideways-scroll'));
    wrap.appendChild(scroll);

    var selectedId = selectedCubicle[instance.id];
    if (selectedId) {
      var detail = el('div', 'card');
      var row = Fold.derivePresence(state, Date.now()).filter(function (r) {
        return String(r.run_id) === String(selectedId) ||
          String(r.task_id) === String(selectedId);
      })[0];
      if (row) {
        detail.appendChild(el('strong', null, row.title));
        detail.appendChild(el('div', null, row.icon + ' ' + row.label));
        detail.appendChild(el('div', 'meta',
          'run ' + (row.run_id || 'none') + ' · provider ' +
          (row.provider_alias || 'unknown') + ' · elapsed ' +
          fmtElapsed(row.elapsed_ms)));
        row.pending_approval_ids.forEach(function (id) {
          var a = state.approvals[String(id)];
          if (a) detail.appendChild(renderApprovalCard(a));
        });
      } else {
        detail.appendChild(el('p', 'muted',
          '▢ empty cubicle — no live run assigned'));
      }
      wrap.appendChild(detail);
    }
    return wrap;
  });

  registerComponent('chat-thread', function () { return renderThreadEntries(); });

  registerComponent('message-box', function () {
    return el('p', 'muted', 'compose lives in the input layer below');
  });

  function renderComponent(instance) {
    var renderFn = registry[instance.component];
    if (renderFn) return renderFn(instance);
    var wrap = el('div');
    if (Vocab.isCodeComponent(instance.component)) {
      wrap.appendChild(el('p', null,
        '⚠ code component ' + instance.component +
        ' (escape hatch) — not part of the shipped base; ' +
        'a generated bundle supplies its implementation in-sandbox'));
    } else {
      wrap.appendChild(el('p', null, '? unknown component: ' + instance.component));
    }
    wrap.appendChild(el('pre', 'artifact mono',
      JSON.stringify(instance.props || {}, null, 2)));
    return wrap;
  }

  /* ---- surfaces: inline / expand / pin / promote (§6.8) ---- */
  function renderSurface(instance, where) {
    var section = el('section', 'surface' +
      (viewState.expanded === instance.id ? ' expanded' : ''));
    section.setAttribute('data-surface-id', instance.id);
    var head = el('div', 'surface-head');
    head.appendChild(el('h3', null,
      (instance.title || instance.component) + ' '));
    head.appendChild(el('span', 'meta mono', instance.component + ' · ' + instance.id));
    head.appendChild(el('span', 'spacer'));
    if (viewState.expanded === instance.id) {
      head.appendChild(btn('collapse', function () {
        viewState.expanded = null; sendViewState(); render();
      }));
    } else {
      head.appendChild(btn('expand', function () {
        viewState.expanded = instance.id; sendViewState(); render();
      }));
    }
    var pinned = viewState.pinned.indexOf(instance.id) !== -1;
    head.appendChild(btn(pinned ? 'unpin' : 'pin to rail', function () {
      if (pinned) {
        viewState.pinned = viewState.pinned.filter(function (id) {
          return id !== instance.id;
        });
      } else viewState.pinned.push(instance.id);
      sendViewState(); render();
    }));
    if (!inert()) {
      head.appendChild(btn('promote to view…', function () {
        promoting = instance.id; render();
      }));
    }
    section.appendChild(head);
    if (promoting === instance.id) {
      var row = el('div', 'command-row');
      var slug = document.createElement('input');
      slug.value = instance.component.replace(/[^a-z0-9-]/g, '-') + '-view';
      slug.setAttribute('aria-label', 'new view id');
      slug.setAttribute('data-focus-key', 'promote:' + instance.id);
      row.appendChild(slug);
      row.appendChild(btn('promote', function () {
        sendIntent({ kind: 'surface.promote', surface_id: instance.id,
          view_id: slug.value, component: instance.component,
          title: instance.title || instance.component });
        promoting = null; render();
      }));
      row.appendChild(btn('cancel', function () { promoting = null; render(); }));
      section.appendChild(row);
    }
    section.appendChild(renderComponent(instance));
    return section;
  }

  /* ---- thread entries: messages, tools, approvals, surfaces ---- */
  function renderThreadEntries() {
    var wrap = el('div');
    wrap.style.display = 'flex';
    wrap.style.flexDirection = 'column';
    wrap.style.gap = '0.6rem';
    notices.forEach(function (n) {
      wrap.appendChild(el('div', 'entry', '◐ ' + n));
    });
    if (!gotState && !flags.static) {
      wrap.appendChild(el('div', 'entry',
        '○ waiting for the shell to send state — open this bundle ' +
        'through /views (shell) or add ?demo=1 there for sample data'));
    }
    var seenApprovals = {};
    state.messages.forEach(function (m) {
      if (m.kind === 'approval' && m.approval_id) {
        var a = state.approvals[String(m.approval_id)];
        if (a) { seenApprovals[String(m.approval_id)] = 1;
          wrap.appendChild(renderApprovalCard(a)); return; }
      }
      var entry = el('article', 'entry' + (m.kind === 'tool' ? ' tool' : ''));
      if (m.kind === 'tool') {
        var details = el('details');
        details.appendChild(el('summary', null,
          '⚙ tool ' + (m.tool_name || 'unknown') +
          (m.status ? ' · ' + m.status : '')));
        details.appendChild(el('p', null, m.text || ''));
        entry.appendChild(details);
      } else {
        entry.appendChild(el('div', 'meta',
          (m.role || 'agent') + ' · ' + fmtTime(m.ts_ms) +
          (m.provider_alias ? ' · ' + m.provider_alias : '')));
        entry.appendChild(el('p', null, m.text || ''));
      }
      wrap.appendChild(entry);
    });
    /* pending approvals with no thread entry still surface inline */
    Fold.pendingApprovals(state).forEach(function (a) {
      if (!seenApprovals[String(a.approval_id)]) {
        wrap.appendChild(renderApprovalCard(a));
      }
    });
    /* generated surfaces from the fold, inline at their place */
    Object.keys(state.surfaces).sort().forEach(function (key) {
      var s = state.surfaces[key];
      wrap.appendChild(renderSurface({
        id: s.surface_id, component: s.component || 'artifact-viewer',
        title: s.title || s.component, props: s.props || {}
      }, 'thread'));
    });
    if (gotState && !state.messages.length &&
        !Fold.pendingApprovals(state).length) {
      wrap.appendChild(el('div', 'entry muted',
        '○ quiet — no messages yet. describe a task or a view below.'));
    }
    return wrap;
  }

  /* ---- input layer (§6.8): explicit modes, routing shown ---- */
  var input = {}; // built once; draft survives re-renders and patches
  function buildInputLayer() {
    var footer = $('input-layer');
    footer.innerHTML = '';

    var modeRow = el('div', 'mode-row');
    modeRow.setAttribute('role', 'radiogroup');
    modeRow.setAttribute('aria-label', 'input mode (explicit routing)');
    [['message', '💬 message run'], ['task', '＋ new task'],
     ['patch', '✎ describe patch'], ['command', '⌘ command']
    ].forEach(function (pair) {
      var label = el('label');
      var radio = document.createElement('input');
      radio.type = 'radio'; radio.name = 'input-mode'; radio.value = pair[0];
      if (pair[0] === 'message') radio.checked = true;
      radio.addEventListener('change', updateRouting);
      label.appendChild(radio);
      label.appendChild(document.createTextNode(' ' + pair[1]));
      modeRow.appendChild(label);
      input['mode_' + pair[0]] = radio;
    });
    var runLabel = el('label', null, 'target run ');
    input.targetRun = document.createElement('select');
    input.targetRun.setAttribute('aria-label', 'target run');
    runLabel.appendChild(input.targetRun);
    modeRow.appendChild(runLabel);
    footer.appendChild(modeRow);

    input.commandRow = el('div', 'command-row');
    input.commandRow.hidden = true;
    input.command = document.createElement('select');
    input.command.setAttribute('aria-label', 'structured command');
    [['run.cancel', 'cancel run'], ['run.resume', 'resume run'],
     ['view.pin', 'pin view version'], ['view.rollback', 'rollback view'],
     ['grant.revoke', 'revoke grant'], ['process.waive', 'waive process']
    ].forEach(function (pair) {
      var opt = el('option', null, pair[1]);
      opt.value = pair[0];
      input.command.appendChild(opt);
    });
    input.commandTarget = document.createElement('input');
    input.commandTarget.placeholder = 'id / version';
    input.commandTarget.setAttribute('aria-label', 'command target id or version');
    input.commandRow.appendChild(el('span', null, 'command:'));
    input.commandRow.appendChild(input.command);
    input.commandRow.appendChild(input.commandTarget);
    footer.appendChild(input.commandRow);

    input.attachments = [];
    input.attachmentRow = el('div', 'attachments');
    footer.appendChild(input.attachmentRow);
    input.secretWarn = el('div', 'secret-warn');
    input.secretWarn.hidden = true;
    footer.appendChild(input.secretWarn);

    var compose = el('div', 'compose-row');
    input.text = document.createElement('textarea');
    input.text.rows = 3;
    input.text.placeholder =
      'message, task, or view description… prefixes: /task /patch /cancel <run>';
    input.text.setAttribute('aria-label', 'compose');
    input.text.addEventListener('input', updateRouting);
    input.text.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') submitInput();
    });
    compose.appendChild(input.text);

    var tools = el('div');
    input.voiceBtn = btn('🎙 dictate', startDictation);
    var Speech = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!Speech) {
      input.voiceBtn.disabled = true;
      input.voiceBtn.title = 'dictation not available in this browser';
      input.voiceBtn.textContent = '🎙 dictate (unavailable)';
    }
    tools.appendChild(input.voiceBtn);
    var fileLabel = el('label', null, '📎 attach ');
    input.file = document.createElement('input');
    input.file.type = 'file';
    input.file.multiple = true;
    input.file.setAttribute('aria-label', 'attach files');
    input.file.addEventListener('change', function () {
      Array.prototype.forEach.call(input.file.files, function (f) {
        addAttachment({ name: f.name, size: f.size, kind: 'file' });
      });
      input.file.value = '';
    });
    fileLabel.appendChild(input.file);
    tools.appendChild(fileLabel);
    compose.appendChild(tools);
    footer.appendChild(compose);

    var mentionRow = el('div', 'command-row');
    input.mention = document.createElement('input');
    input.mention.placeholder = '@file path mention';
    input.mention.setAttribute('aria-label', 'file path mention');
    mentionRow.appendChild(input.mention);
    mentionRow.appendChild(btn('add @file', function () {
      var path = input.mention.value.trim().replace(/^@/, '');
      if (!path) return;
      addAttachment({ name: path, path: path, kind: 'mention' });
      input.mention.value = '';
    }));
    footer.appendChild(mentionRow);

    input.routing = el('div', 'routing', '');
    input.routing.setAttribute('role', 'status');
    footer.appendChild(input.routing);

    var sendRow = el('div', 'command-row');
    input.send = btn('send', submitInput);
    sendRow.appendChild(input.send);
    sendRow.appendChild(el('span', 'muted', 'ctrl+enter sends'));
    footer.appendChild(sendRow);
    updateRouting();
  }

  var SECRET_PATH = /(^|\/)(\.env(\..*)?|credentials.*|.*secret.*|id_rsa.*|.*\.pem|.*\.key)$/i;
  function addAttachment(att) {
    att.secret_like = SECRET_PATH.test(att.path || att.name);
    input.attachments.push(att);
    renderAttachments();
  }
  function renderAttachments() {
    input.attachmentRow.innerHTML = '';
    var flagged = input.attachments.filter(function (a) { return a.secret_like; });
    input.attachments.forEach(function (att, idx) {
      var chip = el('span', 'chip',
        (att.kind === 'mention' ? '@' : '📎 ') + att.name +
        (att.size != null ? ' (' + att.size + ' B)' : '') +
        (att.secret_like ? ' ⚠ secret-like' : ''));
      chip.appendChild(btn('✕', function () {
        input.attachments.splice(idx, 1); renderAttachments();
      }, { 'aria-label': 'remove attachment ' + att.name }));
      input.attachmentRow.appendChild(chip);
    });
    if (flagged.length) {
      input.secretWarn.hidden = false;
      input.secretWarn.innerHTML = '';
      input.secretWarn.appendChild(el('span', null,
        '⚠ secret-like path carded before attach (§6.8): ' +
        flagged.map(function (a) { return a.name; }).join(', ') +
        ' — remove it, or confirm explicitly: '));
      var label = el('label');
      input.secretConfirm = document.createElement('input');
      input.secretConfirm.type = 'checkbox';
      label.appendChild(input.secretConfirm);
      label.appendChild(document.createTextNode(' attach anyway'));
      input.secretWarn.appendChild(label);
    } else {
      input.secretWarn.hidden = true;
      input.secretConfirm = null;
    }
    updateRouting();
  }

  function startDictation() {
    var Speech = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!Speech) return;
    var rec = new Speech();
    rec.interimResults = false;
    input.voiceBtn.disabled = true;
    input.voiceBtn.textContent = '🎙 listening…';
    rec.onresult = function (event) {
      var transcript = event.results[0][0].transcript;
      input.text.value += (input.text.value ? ' ' : '') + transcript;
      notices.push('dictation transcript added (audio never enters events)');
      updateRouting();
    };
    rec.onend = rec.onerror = function () {
      input.voiceBtn.disabled = false;
      input.voiceBtn.textContent = '🎙 dictate';
      render();
    };
    rec.start();
  }

  function currentMode() {
    var modes = ['message', 'task', 'patch', 'command'];
    for (var i = 0; i < modes.length; i++) {
      if (input['mode_' + modes[i]] && input['mode_' + modes[i]].checked) {
        return modes[i];
      }
    }
    return 'message';
  }

  /* Routing is explicit mode or unambiguous prefix, shown before
   * send — never guessed silently (§6.8). */
  function routing() {
    var text = input.text ? input.text.value.trim() : '';
    var prefix = text.match(/^\/(task|patch|cancel|resume)\b\s*/);
    if (prefix) {
      return { via: 'prefix /' + prefix[1],
        kind: { task: 'task.create', patch: 'view.describe_patch',
          cancel: 'run.cancel', resume: 'run.resume' }[prefix[1]],
        text: text.slice(prefix[0].length) };
    }
    var mode = currentMode();
    return { via: 'mode: ' + mode, text: text,
      kind: { message: 'message.send', task: 'task.create',
        patch: 'view.describe_patch', command: input.command.value }[mode] };
  }

  function updateRouting() {
    if (!input.routing) return;
    var r = routing();
    input.commandRow.hidden = currentMode() !== 'command';
    var target = r.kind === 'message.send'
      ? ' → run ' + (input.targetRun.value || '(none selected)') : '';
    input.routing.textContent = inert()
      ? '◐ ' + inertReason() + ' — input disabled'
      : 'will send: ' + r.kind + target + ' (' + r.via + ')';
    var blocked = inert() ||
      (input.attachments.some(function (a) { return a.secret_like; }) &&
       !(input.secretConfirm && input.secretConfirm.checked));
    input.send.disabled = blocked;
    input.text.disabled = inert();
  }

  function submitInput() {
    if (inert()) return;
    var r = routing();
    var intent = { kind: r.kind };
    if (r.kind === 'message.send') {
      intent.run_id = input.targetRun.value;
      intent.text = r.text;
      if (!intent.run_id) {
        notices.push('no target run — pick a run or use new-task mode');
        render(); return;
      }
    } else if (r.kind === 'task.create') {
      intent.text = r.text; intent.title = r.text.slice(0, 120);
    } else if (r.kind === 'view.describe_patch') {
      intent.view_id = MANIFEST.view_id;
      intent.description = r.text;
      intent.base_version = MANIFEST.version;
    } else if (r.kind === 'run.cancel' || r.kind === 'run.resume') {
      intent.run_id = r.text.split(/\s+/)[0] ||
        input.commandTarget.value || input.targetRun.value;
    } else if (r.kind === 'view.pin' || r.kind === 'view.rollback') {
      intent.view_id = MANIFEST.view_id;
      intent.version = Number(input.commandTarget.value);
    } else if (r.kind === 'grant.revoke') {
      intent.grant_id = input.commandTarget.value;
    } else if (r.kind === 'process.waive') {
      intent.process_id = input.commandTarget.value;
      var waiveProc = state.processes[String(intent.process_id)];
      intent.task_id = waiveProc ? waiveProc.task_id : null;
    }
    var check = Vocab.validateIntent(intent);
    if (!check.ok) {
      notices.push('not sent: ' + check.errors.join('; '));
      render(); return;
    }
    /* attachment metadata rides the main intent; secret-like paths
     * were carded above. content upload is a backend decision, not
     * invented view-side. */
    if (input.attachments.length) {
      intent.attachments = input.attachments.map(function (a) {
        return { name: a.name, path: a.path || null, size: a.size || null,
          kind: a.kind };
      });
    }
    sendIntent(intent);
    input.text.value = '';
    input.attachments = [];
    renderAttachments();
    updateRouting();
  }

  function refreshTargetRuns() {
    if (!input.targetRun) return;
    var previous = input.targetRun.value;
    input.targetRun.innerHTML = '';
    var rows = Fold.derivePresence(state, Date.now())
      .filter(function (r) { return r.presence !== 'terminal'; });
    rows.forEach(function (row) {
      var opt = el('option', null,
        row.icon + ' ' + row.title + ' (' + row.run_id + ')');
      opt.value = row.run_id;
      input.targetRun.appendChild(opt);
    });
    if (!rows.length) {
      var none = el('option', null, '(no live runs)');
      none.value = '';
      input.targetRun.appendChild(none);
    }
    if (previous && rows.some(function (r) { return r.run_id === previous; })) {
      input.targetRun.value = previous;
    }
    updateRouting();
  }

  /* ---- render root, preserving draft/focus/scroll ---- */
  function allSurfaces() {
    var byId = {};
    structure.surfaces.forEach(function (s) { byId[s.id] = s; });
    (viewState.localSurfaces || []).forEach(function (s) { byId[s.id] = s; });
    return byId;
  }

  function render() {
    var active = document.activeElement;
    var focusKey = active && active.getAttribute
      ? active.getAttribute('data-focus-key') : null;
    var selection = active && typeof active.selectionStart === 'number'
      ? active.selectionStart : null;
    var nearBottom = window.innerHeight + window.scrollY >=
      document.body.scrollHeight - 80;
    var scrollY = window.scrollY;

    $('chat-seq').textContent = 'seq ' + state.seq +
      (flags.static ? ' · static' : flags.preview ? ' · preview'
        : flags.readOnly ? ' · replay' : ' · live');
    $('readonly-banner').classList.toggle('show', flags.readOnly && !flags.static);
    if (flags.readOnly) {
      $('readonly-banner').textContent =
        '◐ replay at seq ' + state.seq + ' — read-only, commands disabled';
    }
    $('preview-banner').classList.toggle('show', flags.preview);
    $('demo-banner').classList.toggle('show', flags.demo);

    var surfaces = allSurfaces();
    var layout = structure.layout || {};
    var mainIds = [].concat(layout.main || 'thread');
    var railIds = [].concat(layout.rail || []);
    var placed = {};
    var thread = $('thread'), rail = $('rail');
    thread.innerHTML = ''; rail.innerHTML = '';

    mainIds.forEach(function (id) {
      if (surfaces[id]) { placed[id] = 1;
        thread.appendChild(surfaces[id].component === 'chat-thread'
          ? renderThreadEntries() : renderSurface(surfaces[id], 'main')); }
    });
    if (!mainIds.some(function (id) { return surfaces[id]; })) {
      thread.appendChild(renderThreadEntries());
    }
    /* inline surfaces: structure leftovers + operator-added + pinned
     * ones move to the rail; identity/state follow the surface id */
    Object.keys(surfaces).forEach(function (id) {
      if (placed[id] || surfaces[id].layer === 'input') return;
      var toRail = railIds.indexOf(id) !== -1 ||
        viewState.pinned.indexOf(id) !== -1;
      (toRail ? rail : thread).appendChild(renderSurface(surfaces[id],
        toRail ? 'rail' : 'thread'));
    });

    refreshTargetRuns();
    updateExpiryLabels();

    if (focusKey) {
      var next = document.querySelector(
        '[data-focus-key="' + focusKey.replace(/"/g, '') + '"]');
      if (next) {
        next.focus();
        if (selection != null && next.setSelectionRange) {
          try { next.setSelectionRange(selection, selection); } catch (e) {}
        }
      }
    } else if (nearBottom) {
      window.scrollTo(0, document.body.scrollHeight);
    } else {
      window.scrollTo(0, scrollY);
    }
  }

  function updateExpiryLabels() {
    var now = Date.now();
    document.querySelectorAll('[data-expires]').forEach(function (node) {
      var ms = Number(node.getAttribute('data-expires')) - now;
      node.textContent = ms <= 0
        ? '⏱ expired ' + fmtElapsed(-ms) + ' ago (fold will settle it)'
        : '⏱ expires in ' + fmtElapsed(ms);
    });
  }
  setInterval(updateExpiryLabels, 1000);

  /* ---- add-surface picker: generated surfaces inline (§6.8) ---- */
  function buildSurfacePicker() {
    var select = $('add-surface');
    Object.keys(Vocab.COMPONENTS).sort().forEach(function (name) {
      if (name === 'chat-thread' || name === 'message-box') return;
      var opt = el('option', null, name);
      opt.value = name;
      select.appendChild(opt);
    });
    select.addEventListener('change', function () {
      if (!select.value) return;
      var id = 'local-' + select.value + '-' +
        ((viewState.localSurfaces || []).length + 1);
      viewState.localSurfaces = viewState.localSurfaces || [];
      viewState.localSurfaces.push({ id: id, component: select.value,
        title: select.value, props: {} });
      select.value = '';
      sendViewState();
      render();
    });
  }

  /* ---- patch application (§6.2): structure/skin in place ---- */
  function applyPatch(msg) {
    var before = state;
    var patchStructure = null;
    var skinCss = null;
    if (msg.structure_lines) {
      patchStructure = Vocab.parseComponentLines(msg.structure_lines);
    } else if (msg.bundle_html) {
      var doc = new DOMParser().parseFromString(msg.bundle_html, 'text/html');
      var linesEl = doc.getElementById('harness-structure');
      if (linesEl) patchStructure = Vocab.parseComponentLines(linesEl.textContent);
      var skinEl = doc.querySelector('style[data-harness-skin]');
      if (skinEl) skinCss = skinEl.textContent;
    }
    if (!patchStructure && !skinCss) {
      post({ type: 'harness.patch_rejected', protocol: 1,
        reason: 'bundle carries no structure lines or skin to apply in place' });
      return;
    }
    if (patchStructure && patchStructure.errors.length) {
      post({ type: 'harness.patch_rejected', protocol: 1,
        reason: 'structure errors: ' + patchStructure.errors
          .map(function (e) { return e.message; }).join('; ') });
      return;
    }
    /* draft, approval selections, view state, and the fold itself
     * are untouched by construction — only structure/skin swap */
    if (patchStructure) {
      var merged = Vocab.applyStructurePatch(structure, patchStructure);
      structure = merged.structure;
      viewState.orphans = (viewState.orphans || []).concat(merged.orphans);
    }
    if (skinCss) {
      var style = document.getElementById('harness-skin') ||
        document.head.appendChild(el('style'));
      style.id = 'harness-skin';
      style.textContent = skinCss;
    }
    if (msg.version != null) MANIFEST.version = msg.version;
    render();
    var check = Fold.validatePatchContinuity(before, state);
    post({ type: 'harness.patch_applied', protocol: 1,
      version: MANIFEST.version, seq: state.seq,
      approval_ids: Fold.pendingApprovals(state)
        .map(function (a) { return a.approval_id; }),
      continuity: check });
    notices.push('patch applied in place at seq ' + state.seq +
      ' — approvals preserved: ' +
      (check.approvals_preserved.join(', ') || 'none pending'));
    render();
  }

  function post(message) {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage(message, '*');
    }
  }

  /* ---- shell messages in ---- */
  window.addEventListener('message', function (event) {
    if (window.parent === window || event.source !== window.parent) return;
    var msg = event.data || {};
    switch (msg.type) {
      case 'harness.state':
        gotState = true;
        state = Fold.applySnapshot(msg.snapshot);
        flags.readOnly = !!msg.read_only;
        flags.preview = !!msg.preview;
        flags.demo = !!msg.demo;
        if (msg.version != null) MANIFEST.version = msg.version;
        if (msg.view_state) {
          viewState = Object.assign(viewState, msg.view_state);
        }
        render();
        break;
      case 'harness.event': {
        var verdict = Fold.checkSeq(state, msg.event);
        if (verdict === 'gap') {
          post({ type: 'harness.request_state', protocol: 1 });
        } else if (verdict !== 'duplicate') {
          state = Fold.applyEvent(state, msg.event);
          render();
        }
        break;
      }
      case 'harness.patch':
        applyPatch(msg);
        break;
      case 'harness.command_result':
        notices.push((msg.ok ? '✓ ' : '✕ ') + msg.kind + ': ' +
          (typeof msg.detail === 'string' ? msg.detail
            : JSON.stringify(msg.detail).slice(0, 200)));
        render();
        break;
    }
  });

  window.addEventListener('error', function (event) {
    post({ type: 'harness.error', protocol: 1,
      message: event.message || 'unknown frame error' });
  });

  /* heartbeat for the shell watchdog (§6.5) */
  setInterval(function () {
    post({ type: 'harness.heartbeat', protocol: 1, seq: state.seq,
      approval_ids: Fold.pendingApprovals(state)
        .map(function (a) { return a.approval_id; }) });
  }, 2000);

  /* ---- boot: static export, shell, or standalone ---- */
  buildInputLayer();
  buildSurfacePicker();
  if (window.__HARNESS_STATIC__) {
    var frozen = window.__HARNESS_STATIC__;
    flags.static = true;
    flags.readOnly = true;
    gotState = true;
    state = Fold.applySnapshot(frozen.snapshot);
    var banner = $('static-banner');
    banner.textContent = '■ static export at seq ' + frozen.seq +
      ' — read-only standalone, commands disabled, no daemon (§6.5)';
    banner.classList.add('show');
    render();
  } else {
    render();
    post({ type: 'harness.ready', protocol: 1,
      view_id: MANIFEST.view_id, version: MANIFEST.version,
      components: Object.keys(registry).sort() });
  }

  /* registry shape, inspectable and patchable (§6.1/§6.3) */
  window.HarnessChat = {
    manifest: MANIFEST,
    registry: registry,
    registerComponent: registerComponent,
    getStructure: function () { return structure; },
    getState: function () { return state; },
    applyPatch: applyPatch,
    sendIntent: sendIntent
  };
})();
