/*
 * vocabulary.js — component catalog + intent vocabulary + the
 * generation format (component lines), slice 3 spec §6.3/§6.8/§6.9.
 *
 * The catalog is the trust boundary (stolen from a2ui): a generated
 * view composes these components first; a `code:<slug>` component is
 * the sandboxed escape hatch and must re-earn honesty/accessibility.
 * The generation format is compact line assignments (stolen from
 * openui) because models emit them reliably and they diff cleanly:
 *
 *   # comment
 *   view office title="2d overhead office" capabilities=read,command,approve
 *   surface floor component=office-floor title="office floor" bind=trees
 *   component budget-meter id=budget bind=trees
 *   input message-box id=compose bind=runs
 *   layout rail=budget main=floor
 *
 * Directives: view | surface | component | input | output | layout.
 * Values: bare tokens, "quoted strings", comma lists. A component
 * name is a catalog name or code:<slug>.
 *
 * This file is also the schema source the view-author brief is
 * generated from (§6.9 prompt-from-schema) — keep it declarative.
 * Loads as window.HarnessVocabulary or CommonJS. No DOM.
 */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.HarnessVocabulary = api;
})(typeof window !== 'undefined' ? window : null, function () {
  'use strict';

  var VOCABULARY_VERSION = 1;

  function comp(name, layer, sections, events, props, presence, phone, keyboard) {
    return {
      name: name, layer: layer, vocabulary_version: VOCABULARY_VERSION,
      binding: { sections: sections, event_kinds: events },
      props: props, presence: presence,
      non_color_encoding: 'shape icon + text label on every status; ' +
        'pattern (solid/striped/half/outline/dotted/hatched) repeats the claim',
      phone_behavior: phone, keyboard: keyboard
    };
  }

  var COMPONENTS = {};
  [
    comp('task-tree', 'structure', ['tasks', 'trees'], ['task.*'],
      { root_task_id: 'string?', max_depth: 'number?' },
      'node status icon+label from task.status; children nested by parent_task_id; missing tree fields render flat (degraded §4.6)',
      'stacks, indent capped, no horizontal scroll',
      'tree rows are buttons/links; expand/collapse via native details'),
    comp('run-list', 'structure', ['runs', 'tasks'], ['run.*', 'approval.*'],
      { status_filter: 'string?', tree_id: 'string?' },
      'one row per run; presence icon+label from derivePresence; provider/model alias as served',
      'single column cards at 390px',
      'rows focusable; actions are real buttons'),
    comp('run-card', 'structure', ['runs'], ['run.*'],
      { run_id: 'string' },
      'single run presence, activity, branch, elapsed (real), budget only with real fraction',
      'full width', 'actions are buttons'),
    comp('event-log', 'structure', ['events'], ['*'],
      { filter: 'string?', limit: 'number?' },
      'lines are events: seq, time, kind, summary; unknown kinds shown as unknown, never dropped silently',
      'wraps; seq column stays visible',
      'filter input labeled; list is plain text order'),
    comp('approval-card', 'structure', ['approvals'], ['approval.*'],
      { approval_id: 'string' },
      'renders iff approval row exists; exact approval_id, risk label+icon, scope, real expiry countdown; deny always, nothing pre-selected, deliberate two-step confirm',
      'full-width tap targets',
      'radio group + confirm button; no single-key decision'),
    comp('approval-queue', 'structure', ['approvals'], ['approval.*'],
      {},
      'pending approvals only, soonest expiry first; empty queue says so',
      'queue first, single column', 'cards in tab order'),
    comp('diff-viewer', 'structure', ['artifacts'], ['artifact.*'],
      { artifact_id: 'string?', diff: 'string?' },
      'per-file expand/collapse; secret-withheld and binary files named, never blank; committed vs uncommitted labeled',
      'diff lines scroll inside the component only, labeled as contained scroll',
      'file sections are native details/summary'),
    comp('artifact-viewer', 'structure', ['artifacts'], ['artifact.*'],
      { artifact_id: 'string?', text: 'string?', content_type: 'string?' },
      'text/json rendered as-is; truncation labeled with true size when known',
      'wraps or contained scroll, labeled', 'plain text, selectable'),
    comp('process-list', 'structure', ['processes'], ['process.*'],
      { run_id: 'string?' },
      'process status icon+label; required flag named; waive is an intent, not a local edit',
      'stacks', 'waive buttons labeled per process'),
    comp('budget-meter', 'structure', ['tasks', 'runs'], ['budget.*', 'task.*'],
      { tree_id: 'string?', task_id: 'string?' },
      'bar only from a real numerator/denominator; otherwise text "fraction unknown" and no bar (§8)',
      'full width bar + % text', 'read-only; value in text'),
    comp('provider-strip', 'structure', ['runs'], ['run.*'],
      {},
      'live runs counted per provider alias actually serving; unknown provider is its own labeled chip',
      'chips wrap', 'read-only text'),
    comp('office-floor', 'structure', ['trees', 'tasks', 'runs', 'approvals'],
      ['task.*', 'run.*', 'approval.*'],
      { tree_id: 'string?' },
      'cubicle per run grouped by tree; worker posture = presence; raised hand iff pending approval; empty cubicle = no live run; terminal = nameplate with outcome; movement only on spawn/message events (none faked here)',
      'floor pans inside its frame; page never sideways-scrolls; zoom buttons',
      'each cubicle is a button; approval reachable from the cubicle'),
    comp('terminal-pane', 'structure', ['events', 'runs'], ['*'],
      { run_id: 'string?', filter: 'string?' },
      'log-shaped lines for one run (or all): seq, kind, summary; the reference rendering — if a fact renders anywhere it is a line here',
      'single column, wraps', 'filter input; lines selectable'),
    comp('chat-thread', 'structure', ['messages', 'approvals', 'surfaces'],
      ['message.*', 'tool.*', 'approval.*', 'surface.*'],
      { tree_id: 'string?' },
      'messages, tool entries, approval cards and generated surfaces inline in event order',
      'single column', 'tool entries are native details; cards keyboard-operable'),
    comp('message-box', 'input', ['runs'], [],
      { run_id: 'string?' },
      'emits message.send / task.create / view.describe_patch intents by explicit mode; routing shown before send, never guessed',
      'sticky bottom bar, full width', 'textarea + mode radios + send button; ctrl+enter sends')
  ].forEach(function (c) { COMPONENTS[c.name] = c; });

  /* Typed intents (§6.8). A new intent kind is a contract bump.
   * capability: what the view manifest must declare (§5.4). */
  var INTENTS = {
    'message.send':        { capability: 'command', required: ['run_id', 'text'] },
    'task.create':         { capability: 'command', required: ['text'] },
    'run.cancel':          { capability: 'command', required: ['run_id'] },
    'run.resume':          { capability: 'command', required: ['run_id'] },
    'approval.decide':     { capability: 'approve', required: ['approval_id', 'decision'] },
    'grant.revoke':        { capability: 'approve', required: ['grant_id'] },
    'process.waive':       { capability: 'approve', required: ['process_id', 'task_id'] },
    'view.describe_patch': { capability: 'registry', required: ['view_id', 'description'] },
    'view.propose_patch':  { capability: 'registry', required: ['view_id'] },
    'view.pin':            { capability: 'registry', required: ['view_id', 'version'] },
    'view.rollback':       { capability: 'registry', required: ['view_id', 'version'] },
    'surface.promote':     { capability: 'registry', required: ['surface_id', 'view_id'] },
    'attachment.add':      { capability: 'command', required: ['name'] },
    /* local-only intents: view state, never commands (§7) */
    'surface.expand':      { capability: 'read', required: ['surface_id'], local: true },
    'surface.collapse':    { capability: 'read', required: ['surface_id'], local: true },
    'surface.pin':         { capability: 'read', required: ['surface_id'], local: true }
  };

  function validateIntent(intent) {
    var errors = [];
    if (!intent || !intent.kind) return { ok: false, errors: ['intent.kind missing'] };
    var spec = INTENTS[intent.kind];
    if (!spec) return { ok: false, errors: ['unknown intent kind: ' + intent.kind] };
    spec.required.forEach(function (field) {
      if (intent[field] == null || intent[field] === '') {
        errors.push(intent.kind + ' requires ' + field);
      }
    });
    if (intent.kind === 'approval.decide' &&
        ['approve', 'deny'].indexOf(intent.decision) === -1) {
      errors.push('approval.decide decision must be approve|deny');
    }
    /* model selector (oz 2026-12-22): task.create may carry a
     * provider family + model pin; absent = auto pool routing.
     * A model without its family is ambiguous in this intent —
     * the shell maps the pair to routing {provider, model}. */
    if (intent.kind === 'task.create') {
      ['provider', 'model'].forEach(function (field) {
        if (intent[field] != null &&
            (typeof intent[field] !== 'string' || !intent[field].trim())) {
          errors.push('task.create ' + field + ' must be a non-empty string');
        }
      });
      if (intent.model != null && intent.provider == null) {
        errors.push('task.create model requires provider (family)');
      }
    }
    return { ok: errors.length === 0, errors: errors, capability: spec.capability };
  }

  function isCodeComponent(name) { return /^code:[a-z0-9][a-z0-9-]*$/.test(name || ''); }

  function validateComponentInstance(instance) {
    var errors = [], warnings = [];
    if (!instance || !instance.component) {
      return { ok: false, errors: ['component name missing'], warnings: warnings };
    }
    if (isCodeComponent(instance.component)) {
      warnings.push(instance.component +
        ' is a code component (escape hatch): must re-earn honesty/accessibility (§6.3)');
    } else if (!COMPONENTS[instance.component]) {
      errors.push('unknown component: ' + instance.component +
        ' (catalog or code:<slug> only)');
    }
    if (!instance.id) errors.push('component instance requires an id (patch/diff unit)');
    return { ok: errors.length === 0, errors: errors, warnings: warnings };
  }

  /* ---- generation format: component lines ---- */

  function tokenize(line) {
    var tokens = [], i = 0;
    while (i < line.length) {
      while (i < line.length && /\s/.test(line[i])) i++;
      if (i >= line.length) break;
      var start = i, quoted = false;
      while (i < line.length && (quoted || !/\s/.test(line[i]))) {
        if (line[i] === '"') quoted = !quoted;
        i++;
      }
      tokens.push(line.slice(start, i));
    }
    return tokens;
  }

  function parseValue(raw) {
    if (raw == null) return true;
    if (raw.length >= 2 && raw[0] === '"' && raw[raw.length - 1] === '"') {
      return raw.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    }
    if (raw === 'true') return true;
    if (raw === 'false') return false;
    if (/^-?\d+(\.\d+)?$/.test(raw)) return Number(raw);
    if (raw.indexOf(',') !== -1) return raw.split(',').filter(Boolean);
    return raw;
  }

  /* Parse component lines into a structure:
   * { view:{...}, surfaces:[{id,component,title,bind,props}],
   *   layout:{...}, errors:[{line,message}], warnings:[...] }
   * surface/component/input/output lines all become surfaces
   * (input/output record their layer). */
  function parseComponentLines(text) {
    var out = { view: null, surfaces: [], layout: {}, errors: [], warnings: [] };
    String(text || '').split(/\r?\n/).forEach(function (rawLine, idx) {
      var line = rawLine.trim();
      if (!line || line[0] === '#') return;
      var tokens = tokenize(line);
      var directive = tokens[0];
      var positional = [], attrs = {};
      tokens.slice(1).forEach(function (tok) {
        var eq = tok.indexOf('=');
        if (eq > 0 && /^[a-z_][a-z0-9_]*$/.test(tok.slice(0, eq))) {
          attrs[tok.slice(0, eq)] = parseValue(tok.slice(eq + 1));
        } else positional.push(parseValue(tok));
      });
      if (directive === 'view') {
        out.view = Object.assign({ view_id: positional[0] || null }, attrs);
      } else if (directive === 'layout') {
        Object.assign(out.layout, attrs);
      } else if (['surface', 'component', 'input', 'output'].indexOf(directive) !== -1) {
        var component = attrs.component || positional[1] || positional[0];
        var id = attrs.id || positional[0];
        /* `component budget-meter id=budget` — positional[0] is the name */
        if (directive === 'component' && !attrs.component) {
          component = positional[0];
          id = attrs.id || component;
        }
        var instance = {
          id: id, component: component,
          title: attrs.title || null,
          bind: attrs.bind || null,
          layer: directive === 'input' ? 'input'
            : directive === 'output' ? 'output' : 'structure',
          props: attrs
        };
        delete instance.props.id; delete instance.props.component;
        delete instance.props.title; delete instance.props.bind;
        var check = validateComponentInstance(instance);
        check.errors.forEach(function (e) {
          out.errors.push({ line: idx + 1, message: e });
        });
        check.warnings.forEach(function (w) {
          out.warnings.push({ line: idx + 1, message: w });
        });
        if (check.ok) out.surfaces.push(instance);
      } else {
        out.errors.push({ line: idx + 1, message: 'unknown directive: ' + directive });
      }
    });
    var seen = {};
    out.surfaces.forEach(function (s) {
      if (seen[s.id]) out.errors.push({ line: 0, message: 'duplicate surface id: ' + s.id });
      seen[s.id] = 1;
    });
    return out;
  }

  function quote(value) {
    if (Array.isArray(value)) return value.join(',');
    if (typeof value === 'string' && /[\s"]/.test(value)) {
      return '"' + value.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
    }
    return String(value);
  }

  function serializeComponentLines(structure) {
    var lines = [];
    if (structure.view) {
      var v = structure.view;
      var vline = 'view ' + (v.view_id || 'unnamed');
      Object.keys(v).forEach(function (k) {
        if (k !== 'view_id' && v[k] != null) vline += ' ' + k + '=' + quote(v[k]);
      });
      lines.push(vline);
    }
    (structure.surfaces || []).forEach(function (s) {
      var line = (s.layer === 'input' ? 'input' : 'surface') + ' ' + s.id +
        ' component=' + s.component;
      if (s.title) line += ' title=' + quote(s.title);
      if (s.bind) line += ' bind=' + quote(s.bind);
      Object.keys(s.props || {}).forEach(function (k) {
        if (s.props[k] != null) line += ' ' + k + '=' + quote(s.props[k]);
      });
      lines.push(line);
    });
    var layoutKeys = Object.keys(structure.layout || {});
    if (layoutKeys.length) {
      lines.push('layout ' + layoutKeys.map(function (k) {
        return k + '=' + quote(structure.layout[k]);
      }).join(' '));
    }
    return lines.join('\n') + '\n';
  }

  /* Structure patch merge (§6.7): surfaces are id-addressed; a patch
   * replaces/adds by id, removes named ids, and returns orphans —
   * removed surfaces whose local state the shell keeps restorable.
   * Pure, so patch continuity is testable without a DOM. */
  function applyStructurePatch(current, patch) {
    var byId = {}, order = [];
    (current.surfaces || []).forEach(function (s) {
      byId[s.id] = s; order.push(s.id);
    });
    var removed = patch.remove || [];
    var orphans = [];
    removed.forEach(function (id) {
      if (byId[id]) { orphans.push(byId[id]); delete byId[id]; }
    });
    (patch.surfaces || []).forEach(function (s) {
      if (!byId[s.id] && order.indexOf(s.id) === -1) order.push(s.id);
      byId[s.id] = s;
    });
    return {
      structure: {
        view: patch.view || current.view || null,
        layout: Object.assign({}, current.layout || {}, patch.layout || {}),
        surfaces: order.filter(function (id) { return byId[id]; })
          .map(function (id) { return byId[id]; })
      },
      orphans: orphans
    };
  }

  /* Prompt-from-schema (§6.9): the view-author brief's vocabulary
   * section, generated from the catalog, never hand-maintained. */
  function vocabularyBrief() {
    var lines = ['component vocabulary v' + VOCABULARY_VERSION + ':'];
    Object.keys(COMPONENTS).sort().forEach(function (name) {
      var c = COMPONENTS[name];
      lines.push('- ' + name + ' [' + c.layer + '] binds ' +
        c.binding.sections.join(',') + '; props ' +
        (Object.keys(c.props).join(', ') || 'none') + '; presence: ' + c.presence);
    });
    lines.push('intents: ' + Object.keys(INTENTS).sort().join(', '));
    return lines.join('\n');
  }

  return {
    VOCABULARY_VERSION: VOCABULARY_VERSION,
    COMPONENTS: COMPONENTS,
    INTENTS: INTENTS,
    validateIntent: validateIntent,
    validateComponentInstance: validateComponentInstance,
    isCodeComponent: isCodeComponent,
    parseComponentLines: parseComponentLines,
    serializeComponentLines: serializeComponentLines,
    applyStructurePatch: applyStructurePatch,
    vocabularyBrief: vocabularyBrief
  };
});
