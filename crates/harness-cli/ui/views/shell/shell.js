/*
 * shell.js — authenticated shell for registry views (slice 3 §4.4,
 * §5, §6.2, §6.5, §7, §12). The shell is the only component that
 * ever holds tokens:
 *
 *   operator token  -> shell memory only. Never in the frame, the
 *                      bundle, a URL, or any storage. Used solely
 *                      to mint view sessions.
 *   view session    -> minted via POST /api/views/{id}/session,
 *                      shell memory only, capability-scoped,
 *                      renewed before expiry. The frame issues
 *                      typed intents by postMessage; the shell
 *                      executes them with the session token and
 *                      reports the result back. View code never
 *                      reads a token as a string (§6.5).
 *
 * The fold lives in the shell: snapshot GET /api/views/snapshot,
 * then SSE GET /api/events/stream?after_seq=N (query token, SSE
 * only, §5.3). Frames receive state + events by postMessage and
 * fold the same events with the same fold.js, so a crashed or
 * patched frame re-renders current state, never stale.
 *
 * Sandboxed frames have an opaque origin ("null"), so messages are
 * authenticated by event.source === iframe.contentWindow, not by
 * origin, and postMessage uses targetOrigin "*" with token-free
 * payloads. That is the platform shape for sandbox="allow-scripts"
 * without allow-same-origin; do not "fix" it by adding same-origin.
 *
 * Backend contract (integrated with the http lane; errors are
 * {error:{code,message}} and are surfaced, never swallowed):
 *   POST /api/views/{id}/session        -> {token, session_id,
 *        view_id, version, capabilities, operator,
 *        expires_at_ms, contract_version}  (operator-only mint)
 *   GET  /api/views/snapshot[?seq=N]    -> §5.1 snapshot;
 *        ?seq=N is the §12 replay fold to exactly N
 *   GET  /api/events/stream?after_seq=N&token=<view session>  (SSE;
 *        query token is accepted on the sse routes only)
 *   GET  /api/events?after_seq=N&until_seq=M -> {events, latest_seq}
 *        whole range (N, M], never page-truncated
 *   GET  /views/{id}/bundle[?version=N&format=html] -> entry
 *        document (self-contained); without format it is bundle
 *        json. The shell fetches it with the session token and
 *        loads a sandboxed blob — a frame navigation could not
 *        carry the credential, and tokens never ride in urls.
 *   commands (session token): POST /api/tasks,
 *        /api/runs/{id}/message|cancel|resume,
 *        /api/approvals/{id}/decision, /api/grants/{id}/revoke,
 *        /api/tasks/{task}/processes/{process}/waive
 *   registry intents (operator token; seed views do not carry
 *        the registry capability): POST
 *        /api/views/{id}/patch/describe|patch/propose|pin|rollback
 *        (surface.promote maps to pin — see intentToRequest)
 *   idempotency rides the Idempotency-Key header, never the
 *   body: command bodies are closed shapes server-side.
 */
(function () {
  'use strict';
  var Fold = window.HarnessFold;
  var Vocab = window.HarnessVocabulary;

  var params = new URLSearchParams(window.location.search);
  var DEMO = params.get('demo') === '1';
  var REPLAY_SEQ = params.get('seq') == null ? null : Number(params.get('seq'));
  var READ_ONLY = REPLAY_SEQ != null;

  var state = Fold.emptyState();
  /* ?view= wins; else /views/{view_id} path; else base chat.
   * /views, /views/shell[/...] are the shell itself. */
  var pathView = (window.location.pathname.match(/^\/views\/([^/]+)$/) || [])[1];
  var viewId = params.get('view') ||
    (pathView && pathView !== 'shell' && pathView !== 'shared'
      ? decodeURIComponent(pathView) : 'chat');
  var viewVersion = params.get('version') ? Number(params.get('version')) : null;
  var operatorToken = null;      // memory only, see header
  var session = null;            // {token, expires_at_ms, version, capabilities}
  var sessionTimer = null;
  var eventSource = null;
  var reconnectDelayMs = 1000;
  var frames = {};               // role -> {el, ready, lastHeartbeat, seq, approvalIds}
  var patchInFlight = null;
  /* Model selector sections (oz 2026-12-22): shell fetches
   * GET /api/models/grouped with the view session and passes
   * sections to the chat view in harness.state; the view never
   * fetches and never holds a token. */
  var modelSections = [];
  var modelSectionsState = 'loading'; // loading|ok|unavailable|demo
  var modelSectionsDetail = null;

  var $ = function (id) { return document.getElementById(id); };
  var liveFrame = $('live-frame'), previewFrame = $('preview-frame');
  frames.live = { el: liveFrame, ready: false, lastHeartbeat: 0, seq: null, approvalIds: [] };
  frames.preview = { el: previewFrame, ready: false, lastHeartbeat: 0, seq: null, approvalIds: [] };

  /* Notices live in the expandable panel; only blocking failures
   * surface as a banner over the conversation. */
  function notice(text) {
    var p = document.createElement('p');
    p.textContent = text;
    var box = $('notices');
    box.appendChild(p);
    while (box.children.length > 30) box.removeChild(box.firstChild);
    box.scrollTop = box.scrollHeight;
    if (/failed|refused|needs an operator token|HTTP 4|HTTP 5/i.test(text)) {
      $('alert-text').textContent = text;
      $('alert-banner').classList.add('show');
    }
  }

  function setStatus(icon, label) {
    $('conn-status').querySelector('.icon').textContent = icon;
    $('conn-label').textContent = label;
    $('seq-label').textContent = 'seq ' + state.seq +
      (READ_ONLY ? ' (replay)' : '');
  }

  function uuid() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    return 'id-' + Date.now() + '-' + Math.random().toString(16).slice(2);
  }

  /* ---- view state: shell origin, keyed by view_id (§7).
   * Layout/filters/pins only — never tokens, never kernel facts. */
  function loadViewState(id) {
    try {
      var raw = window.localStorage.getItem('harness.view_state.' + id);
      return raw ? JSON.parse(raw) : {};
    } catch (e) { return {}; }
  }
  var saveTimer = null;
  function saveViewState(id, viewState) {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(function () {
      try {
        window.localStorage.setItem(
          'harness.view_state.' + id, JSON.stringify(viewState || {}));
      } catch (e) { notice('view state not saved: ' + e.message); }
    }, 250);
  }

  /* ---- http helpers (shell-side only; frames never fetch) ---- */
  function api(path, options) {
    options = options || {};
    var headers = Object.assign({}, options.headers || {});
    var token = options.useOperator ? operatorToken
      : (session && session.token);
    if (token) headers.Authorization = 'Bearer ' + token;
    if (options.body != null) headers['Content-Type'] = 'application/json';
    return fetch(path, {
      method: options.method || 'GET',
      headers: headers,
      body: options.body == null ? undefined : JSON.stringify(options.body)
    }).then(function (res) {
      return res.text().then(function (text) {
        var body = null;
        try { body = text ? JSON.parse(text) : null; } catch (e) { body = text; }
        if (!res.ok) {
          var detail = body && body.error
            ? (body.error.code ? body.error.code + ': ' : '') +
              (body.error.message || body.error)
            : (typeof body === 'string' ? body.slice(0, 200) : '');
          var err = new Error('HTTP ' + res.status + ' ' + path +
            (detail ? ': ' + detail : ''));
          err.status = res.status; err.body = body;
          throw err;
        }
        return body;
      });
    });
  }

  function mintSession() {
    if (DEMO) return Promise.resolve(null);
    return api('/api/views/' + encodeURIComponent(viewId) + '/session', {
      method: 'POST', useOperator: true,
      body: { version: viewVersion }
    }).then(function (body) {
      body = body || {};
      session = {
        token: body.token || null,
        session_id: body.session_id || null,
        view_id: body.view_id || viewId,
        expires_at_ms: body.expires_at_ms || null,
        version: body.version == null ? viewVersion : body.version,
        capabilities: body.capabilities || null
      };
      if (session.version != null) viewVersion = session.version;
      scheduleSessionRenewal();
      return session;
    });
  }

  function scheduleSessionRenewal() {
    clearTimeout(sessionTimer);
    if (!session || !session.expires_at_ms) return;
    var delay = Math.max(5000,
      session.expires_at_ms - Date.now() - 60000);
    sessionTimer = setTimeout(function () {
      mintSession().then(function () {
        notice('view session renewed');
        connectStream(); // re-attach with the fresh session token
      }).catch(function (e) { notice('session renewal failed: ' + e.message); });
    }, delay);
  }

  /* ---- snapshot + stream fold (§5.1/§5.2) ---- */
  function fetchSnapshot() {
    var path = '/api/views/snapshot' +
      (READ_ONLY ? '?seq=' + encodeURIComponent(REPLAY_SEQ) : '');
    return api(path).then(function (snapshot) {
      state = Fold.applySnapshot(snapshot);
      refreshViewSelect();
      setStatus(READ_ONLY ? '◐' : '●',
        READ_ONLY ? 'replay' : 'snapshot loaded');
      return snapshot;
    });
  }

  function fetchEvents(afterSeq, untilSeq) {
    var path = '/api/events?after_seq=' + encodeURIComponent(afterSeq) +
      (untilSeq != null ? '&until_seq=' + encodeURIComponent(untilSeq) : '');
    return api(path).then(function (body) {
      return Array.isArray(body) ? body : (body && body.events) || [];
    });
  }

  function fetchModelSections() {
    if (DEMO) {
      modelSections = demoModelSections();
      modelSectionsState = 'demo';
      modelSectionsDetail = null;
      return Promise.resolve(modelSections);
    }
    return api('/api/models/grouped').then(function (body) {
      modelSections = (body && body.sections) || [];
      modelSectionsState = 'ok';
      modelSectionsDetail = null;
      sendState('live'); sendState('preview');
      return modelSections;
    }).catch(function (e) {
      /* Degrade in the selector with the named failure; the
       * conversation itself is unaffected. */
      modelSections = [];
      modelSectionsState = 'unavailable';
      modelSectionsDetail = e.message;
      sendState('live'); sendState('preview');
      return modelSections;
    });
  }

  function demoModelSections() {
    var model = function (id, ctx, tools, vision) {
      return { id: id, context_length: ctx, supports_tools: tools,
        supports_vision: vision,
        pricing: { input_per_1m_usd: null, output_per_1m_usd: null,
          source: 'unknown' } };
    };
    return [
      { family: 'gemini', entry_count: 9, configured_count: 9,
        available_count: 9, lanes: ['root'], capabilities: ['chat', 'embed'],
        state: 'ok', models: [model('demo-flash', 1000000, true, true),
          model('demo-pro', 1000000, true, true)] },
      { family: 'nvidia', entry_count: 2, configured_count: 2,
        available_count: 2, lanes: ['child'], capabilities: ['chat'],
        state: 'ok', models: [model('demo-qwen', 131072, true, false)] }
    ];
  }

  function applyStreamEvent(event) {
    var verdict = Fold.checkSeq(state, event);
    if (verdict === 'duplicate') return;
    if (verdict === 'gap') {
      notice('event seq gap at ' + (event.seq != null ? event.seq : '?') +
        ' after ' + state.seq + ' — re-snapshotting');
      disconnectStream();
      fetchSnapshot().then(function () {
        sendState('live'); sendState('preview'); connectStream();
      }).catch(function (e) { notice('re-snapshot failed: ' + e.message); });
      return;
    }
    var before = state;
    state = Fold.applyEvent(state, event);
    setStatus('●', 'connected');
    broadcast({ type: 'harness.event', protocol: 1, event: event, seq: state.seq });
    var ev = Fold.normalizeEvent(event);
    if (ev && ev.kind === 'view.patched' &&
        (ev.payload.view_id === viewId || !ev.payload.view_id)) {
      hotSwapPatch(ev.payload, before);
    }
  }

  function connectStream() {
    if (DEMO || READ_ONLY) return;
    disconnectStream();
    var url = '/api/events/stream?after_seq=' + encodeURIComponent(state.seq);
    if (session && session.token) {
      url += '&token=' + encodeURIComponent(session.token);
    }
    eventSource = new EventSource(url);
    var onEvent = function (msg) {
      reconnectDelayMs = 1000;
      var event;
      try { event = JSON.parse(msg.data); } catch (e) { return; }
      applyStreamEvent(event);
    };
    eventSource.onmessage = onEvent;
    /* Named SSE events, if the server sends `event: <kind>`. */
    ['task.created', 'task.updated', 'run.created', 'run.updated',
     'run.completed', 'run.failed', 'approval.requested',
     'approval.decided', 'grant.minted', 'grant.revoked',
     'process.started', 'process.exited', 'view.registered',
     'view.patched', 'view.pinned', 'view.retired', 'message.created',
     'tool.call', 'tool.result', 'surface.created', 'surface.updated'
    ].forEach(function (kind) { eventSource.addEventListener(kind, onEvent); });
    eventSource.onopen = function () { setStatus('●', 'connected'); };
    eventSource.onerror = function () {
      /* Stream close is reconnect, never state loss (§5.2). */
      setStatus('○', 'reconnecting');
      disconnectStream();
      setTimeout(function () {
        reconnectDelayMs = Math.min(30000, reconnectDelayMs * 2);
        connectStream();
      }, reconnectDelayMs);
    };
  }
  function disconnectStream() {
    if (eventSource) { eventSource.close(); eventSource = null; }
  }

  /* ---- frame messaging ---- */
  function postTo(role, message) {
    var frame = frames[role];
    if (frame && frame.el.contentWindow) {
      frame.el.contentWindow.postMessage(message, '*');
    }
  }
  function broadcast(message) { postTo('live', message); postTo('preview', message); }

  function sendState(role) {
    postTo(role, {
      type: 'harness.state', protocol: 1,
      view_id: viewId, version: viewVersion,
      seq: state.seq, snapshot: Fold.toSnapshot(state),
      presence: Fold.derivePresence(state, Date.now()),
      read_only: READ_ONLY, replay_seq: REPLAY_SEQ,
      preview: role === 'preview', demo: DEMO,
      model_sections: modelSections,
      model_sections_state: modelSectionsState,
      model_sections_detail: modelSectionsDetail,
      view_state: loadViewState(viewId)
    });
  }

  function bundleUrl(id, version) {
    return '/views/' + encodeURIComponent(id) + '/bundle?format=html' +
      (version != null ? '&version=' + encodeURIComponent(version) : '');
  }

  /* Bundle documents get the strict bundle CSP as a meta tag:
   * it intersects with the policy a blob inherits from the
   * shell and removes the network inside the frame entirely. */
  var BUNDLE_CSP_META = '<meta http-equiv="Content-Security-Policy" ' +
    'content="default-src \'none\'; script-src \'unsafe-inline\'; ' +
    'style-src \'unsafe-inline\'; img-src data: blob:; ' +
    'connect-src \'none\'; base-uri \'none\'; form-action \'none\'">';
  function withBundleCsp(html) {
    if (html.indexOf('Content-Security-Policy') !== -1) return html;
    if (/<head[^>]*>/i.test(html)) {
      return html.replace(/<head[^>]*>/i, function (m) {
        return m + BUNDLE_CSP_META;
      });
    }
    return BUNDLE_CSP_META + html;
  }
  function loadBundleDocument(role, html) {
    var frame = frames[role];
    frame.ready = false;
    frame.lastHeartbeat = Date.now();
    frame.el.removeAttribute('srcdoc');
    if (frame.blobUrl) URL.revokeObjectURL(frame.blobUrl);
    frame.blobUrl = URL.createObjectURL(
      new Blob([withBundleCsp(html)], { type: 'text/html' }));
    frame.el.src = frame.blobUrl;
  }
  function fetchBundleHtml(id, version) {
    return fetch(bundleUrl(id, version), {
      headers: session && session.token
        ? { Authorization: 'Bearer ' + session.token } : {}
    }).then(function (res) {
      if (!res.ok) throw new Error('bundle fetch HTTP ' + res.status);
      return res.text();
    });
  }

  function loadFrame(role) {
    var frame = frames[role];
    frame.ready = false;
    frame.lastHeartbeat = Date.now();
    $('live-label').textContent = '● live view — ' + viewId +
      (viewVersion != null ? ' v' + viewVersion : '') +
      (READ_ONLY ? ' (replay, read-only)' : '');
    if (DEMO && viewId === 'chat') {
      /* demo has no daemon, hence no bundle route: load the
       * chat bundle file directly (its asset refs resolve
       * under /views/... in the static demo serving) */
      frame.el.removeAttribute('srcdoc');
      frame.el.src = '/views/chat/chat.html';
      return;
    }
    fetchBundleHtml(viewId, viewVersion).then(function (html) {
      loadBundleDocument(role, html);
    }).catch(function (e) {
      notice('bundle load failed: ' + e.message);
    });
  }

  /* ---- hot patch swap (§6.2 step 5) ----
   * Fetch the new bundle, offer it to the running frame as a patch.
   * A frame that can apply structure/skin in place acks with its
   * rendered approval ids; otherwise the shell swaps the frame
   * document (srcdoc) and re-sends the retained fold. Either way:
   * seq continuity + approval identity are checked and reported. */
  function hotSwapPatch(payload, beforeState) {
    if (patchInFlight) { notice('patch already in flight; queued notice only'); return; }
    var version = payload.version == null ? null : payload.version;
    var before = beforeState || state;
    patchInFlight = { version: version, before: before, acked: false };
    notice('view.patched: ' + viewId +
      (version != null ? ' v' + version : '') + ' — fetching bundle');
    fetchBundleHtml(viewId, version).then(function (bundleHtml) {
      patchInFlight.bundleHtml = bundleHtml;
      postTo('live', {
        type: 'harness.patch', protocol: 1, view_id: viewId,
        version: version, bundle_html: bundleHtml,
        seq: state.seq,
        approval_ids: Fold.pendingApprovals(state)
          .map(function (a) { return a.approval_id; })
      });
      setTimeout(function () {
        if (patchInFlight && !patchInFlight.acked) {
          notice('frame did not ack in-place patch — swapping document, fold retained');
          swapFrameDocument(bundleHtml, version);
        }
      }, 1500);
    }).catch(function (e) {
      notice('patch bundle fetch failed: ' + e.message +
        ' — live view unchanged');
      patchInFlight = null;
    });
  }

  function swapFrameDocument(bundleHtml, version) {
    /* blob, not srcdoc: srcdoc inherits the shell policy
     * wholesale; the blob carries the bundle CSP meta */
    loadBundleDocument('live', bundleHtml);
    if (version != null) viewVersion = version;
    /* on harness.ready the shell re-sends state at the current seq */
  }

  function finishPatch(renderedApprovalIds, how) {
    if (!patchInFlight) return;
    var check = Fold.validatePatchContinuity(patchInFlight.before, state);
    var rendered = {};
    (renderedApprovalIds || []).forEach(function (id) { rendered[String(id)] = 1; });
    var missingRendered = check.approvals_preserved.filter(function (id) {
      return renderedApprovalIds && !rendered[String(id)];
    });
    notice('patch applied (' + how + '): seq ' + check.seq_before +
      ' → ' + check.seq_after + ', approvals preserved [' +
      check.approvals_preserved.join(', ') + ']' +
      (check.approvals_lost.length
        ? ', LOST [' + check.approvals_lost.join(', ') + ']' : '') +
      (missingRendered.length
        ? ', not rendered [' + missingRendered.join(', ') + ']' : ''));
    if (patchInFlight.version != null) viewVersion = patchInFlight.version;
    patchInFlight = null;
    loadFrameLabelOnly();
  }
  function loadFrameLabelOnly() {
    $('live-label').textContent = '● live view — ' + viewId +
      (viewVersion != null ? ' v' + viewVersion : '');
  }

  /* ---- intents -> commands (§6.8). The frame never calls the api.
   * Bodies are the server's closed shapes exactly (unknown
   * fields are named 400s); idempotency is a header. Registry
   * intents run with the operator token — seed views do not
   * carry the registry capability, the patch surface is the
   * shell. Everything else runs with the view session, so
   * provenance records view:{id}@{version}. */
  function intentToRequest(intent) {
    var id = encodeURIComponent;
    switch (intent.kind) {
      case 'message.send':
        return { path: '/api/runs/' + id(intent.run_id) + '/message',
          body: { message: intent.text } };
      case 'task.create': {
        var taskBody = { title: intent.title || intent.text,
          prompt: intent.text };
        /* Selector pick: family + model pin (round-robin across
         * the family's entries server-side). Absent = auto. */
        if (intent.provider || intent.model) {
          taskBody.routing = {};
          if (intent.provider) taskBody.routing.provider = intent.provider;
          if (intent.model) taskBody.routing.model = intent.model;
        }
        return { path: '/api/tasks', body: taskBody };
      }
      case 'run.cancel':
        return { path: '/api/runs/' + id(intent.run_id) + '/cancel', body: {} };
      case 'run.resume':
        return { path: '/api/runs/' + id(intent.run_id) + '/resume', body: {} };
      case 'approval.decide': {
        /* chat scope vocabulary -> contract scope vocabulary */
        var scope = { once: 'once', always_run: 'run', run: 'run',
          always_task: 'task', task: 'task',
          checkout_24h: 'checkout', checkout: 'checkout' }[intent.scope];
        return { path: '/api/approvals/' + id(intent.approval_id) + '/decision',
          body: { decision: intent.decision, scope: scope || 'once' } };
      }
      case 'grant.revoke':
        return { path: '/api/grants/' + id(intent.grant_id) + '/revoke', body: {} };
      case 'process.waive': {
        /* waive is task-scoped server-side; the shell derives
         * task_id from its fold when the intent omitted it */
        var taskId = intent.task_id;
        if (!taskId) {
          var proc = state.processes[String(intent.process_id)];
          if (proc) taskId = proc.task_id;
          if (!taskId && proc && proc.run_id &&
              state.runs[String(proc.run_id)]) {
            taskId = state.runs[String(proc.run_id)].task_id;
          }
        }
        if (!taskId) {
          return { error: 'process.waive needs task_id for process ' +
            intent.process_id + ' (not in shell fold); nothing waived' };
        }
        return { path: '/api/tasks/' + id(taskId) + '/processes/' +
            id(intent.process_id) + '/waive',
          body: intent.reason ? { reason: intent.reason } : {} };
      }
      case 'view.describe_patch':
        return { path: '/api/views/' + id(intent.view_id) + '/patch/describe',
          useOperator: true,
          body: { description: intent.description,
            layer: intent.layer || 'structure' } };
      case 'view.propose_patch': {
        var body = { description: intent.description || 'patch',
          layer: intent.layer || 'structure' };
        if (intent.bundle) body.bundle = intent.bundle;
        if (intent.generation_lines) {
          body.generation_lines = intent.generation_lines;
        }
        if (intent.manifest) body.manifest = intent.manifest;
        if (intent.base_version != null) body.base_version = intent.base_version;
        if (intent.author_task_id) body.author_task_id = intent.author_task_id;
        if (!body.bundle && !body.generation_lines) {
          return { error: 'view.propose_patch needs bundle or ' +
            'generation_lines; nothing proposed' };
        }
        return { path: '/api/views/' + id(intent.view_id) + '/patch/propose',
          useOperator: true, body: body };
      }
      case 'view.pin':
        return { path: '/api/views/' + id(intent.view_id) + '/pin',
          useOperator: true,
          body: { version: intent.version,
            confirm_capability_widening:
              !!intent.confirm_capability_widening } };
      case 'view.rollback':
        return { path: '/api/views/' + id(intent.view_id) + '/rollback',
          useOperator: true,
          body: { to_version: intent.version,
            confirm_capability_widening:
              !!intent.confirm_capability_widening } };
      case 'surface.promote':
        /* promote = pin: there is no promote route; promotion
         * pins the named view to a version through the same
         * registry gate as view.pin. A slug that was never
         * registered 404s by name — registering a new view
         * from a surface is a describe/register flow, not a
         * silent side effect of this intent. */
        return { path: '/api/views/' + id(intent.view_id) + '/pin',
          useOperator: true,
          body: { version: intent.version == null
              ? viewVersion : intent.version,
            confirm_capability_widening:
              !!intent.confirm_capability_widening } };
      case 'attachment.add':
        /* honest named refusal: contract v1 has no attachment
         * route; pretending to attach would lie about state */
        return { error: 'attachments_unsupported: contract v1 has no ' +
          'attachment route; "' + (intent.name || 'file') +
          '" was not attached' };
      default:
        return null;
    }
  }

  function handleIntent(role, intent) {
    intent = intent || {};
    var reply = function (ok, detail) {
      postTo(role, { type: 'harness.command_result', protocol: 1,
        intent_id: intent.id || null, kind: intent.kind,
        ok: ok, detail: detail, seq: state.seq });
    };
    var check = Vocab.validateIntent(intent);
    if (!check.ok) {
      notice('intent refused: ' + check.errors.join('; '));
      reply(false, check.errors.join('; '));
      return;
    }
    if (Vocab.INTENTS[intent.kind].local) { reply(true, 'local view state'); return; }
    if (role === 'preview') {
      notice('preview frame: ' + intent.kind + ' inert — decide in the live view');
      reply(false, 'preview: controls inert (§6.2)');
      return;
    }
    if (READ_ONLY) {
      notice('replay: ' + intent.kind + ' refused — commands act on the present');
      reply(false, 'replay is read-only (§12)');
      return;
    }
    if (!intent.idempotency_key) intent.idempotency_key = uuid();
    if (intent.attachments && intent.attachments.length) {
      /* attachment metadata riding an intent is not uploaded:
       * named, never silently dropped */
      notice('attachments_unsupported: ' + intent.attachments.length +
        ' attachment(s) on ' + intent.kind +
        ' were not uploaded (no attachment route in contract v1)');
    }
    if (DEMO) {
      notice('demo intent (not sent): ' + intent.kind + ' ' +
        JSON.stringify(intent).slice(0, 220));
      reply(true, 'demo: logged, not sent');
      return;
    }
    var req = intentToRequest(intent);
    if (!req) { reply(false, 'no command mapping for ' + intent.kind); return; }
    if (req.error) {
      notice(intent.kind + ' refused: ' + req.error);
      reply(false, req.error);
      return;
    }
    api(req.path, { method: 'POST', body: req.body,
      useOperator: !!req.useOperator,
      headers: { 'Idempotency-Key': intent.idempotency_key }
    }).then(function (body) {
      notice(intent.kind + ' ok' +
        (body && body.event_seq != null ? ' (event_seq ' + body.event_seq + ')' : ''));
      reply(true, body);
    }).catch(function (e) {
      notice(intent.kind + ' failed: ' + e.message);
      reply(false, e.message);
    });
  }

  /* ---- messages from frames ---- */
  window.addEventListener('message', function (event) {
    var role = null;
    if (event.source === liveFrame.contentWindow) role = 'live';
    else if (event.source === previewFrame.contentWindow) role = 'preview';
    else return; // not one of our frames
    var msg = event.data || {};
    var frame = frames[role];
    switch (msg.type) {
      case 'harness.ready':
        frame.ready = true;
        frame.lastHeartbeat = Date.now();
        sendState(role);
        if (role === 'live' && patchInFlight && !patchInFlight.acked) {
          patchInFlight.acked = true;
          /* rendered ids arrive with the first heartbeat */
          setTimeout(function () {
            finishPatch(frames.live.approvalIds, 'document swap, fold re-sent');
          }, 300);
        }
        break;
      case 'harness.heartbeat':
        frame.lastHeartbeat = Date.now();
        frame.seq = msg.seq;
        frame.approvalIds = msg.approval_ids || [];
        break;
      case 'harness.intent':
        handleIntent(role, msg.intent);
        break;
      case 'harness.view_state':
        if (role === 'live') saveViewState(viewId, msg.view_state);
        break;
      case 'harness.patch_applied':
        if (patchInFlight) {
          patchInFlight.acked = true;
          finishPatch(msg.approval_ids, 'in place, no reload');
        }
        break;
      case 'harness.patch_rejected':
        notice('frame rejected in-place patch: ' + (msg.reason || 'no reason'));
        if (patchInFlight && patchInFlight.bundleHtml) {
          patchInFlight.acked = false;
          swapFrameDocument(patchInFlight.bundleHtml, patchInFlight.version);
        }
        break;
      case 'harness.request_state':
        sendState(role);
        break;
      case 'harness.error':
        notice('view frame error: ' + (msg.message || 'unknown'));
        break;
    }
  });

  /* ---- watchdog (§6.5): silent frame -> labeled frozen + reload ---- */
  setInterval(function () {
    var frame = frames.live;
    var silent = frame.ready && Date.now() - frame.lastHeartbeat > 6000;
    $('frozen-banner').classList.toggle('show', !!silent);
    if (silent) setStatus('■', 'view frozen');
  }, 1000);

  /* ---- static export (§6.5): snapshot + bundle, standalone.
   * The bundle document is already self-contained (inlined
   * css/js); export only embeds the frozen snapshot the chat
   * reads as window.__HARNESS_STATIC__. The daemon-side
   * GET /api/views/{id}/export produces the same shape. */
  function exportStatic() {
    var snapshotScript = '<script>window.__HARNESS_STATIC__=' +
      JSON.stringify({
        view_id: viewId, version: viewVersion, seq: state.seq,
        exported_at_ms: Date.now(), read_only: true,
        model_sections: modelSections,
        model_sections_state: modelSectionsState,
        snapshot: Fold.toSnapshot(state)
      }).replace(/<\/script/g, '<\\/script') + ';</' + 'script>';
    var inject = function (html) {
      if (/<head[^>]*>/i.test(html)) {
        return html.replace(/<head[^>]*>/i, function (m) {
          return m + BUNDLE_CSP_META + snapshotScript;
        });
      }
      return BUNDLE_CSP_META + snapshotScript + html;
    };
    var download = function (html) {
      var blob = new Blob([inject(html)], { type: 'text/html' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'harness-' + viewId + '-seq' + state.seq + '.html';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 5000);
      notice('static export downloaded at seq ' + state.seq +
        ' (read-only, commands disabled, no daemon needed)');
    };
    if (DEMO) {
      /* no bundle route in demo: inline the chat assets the
       * same way the shipped bundle does */
      var fetchText = function (url) {
        return fetch(url).then(function (r) {
          if (!r.ok) throw new Error(url + ' HTTP ' + r.status);
          return r.text();
        });
      };
      Promise.all([
        fetchText('/views/chat/chat.html'),
        fetchText('/views/chat/chat.css'),
        fetchText('/views/shared/fold.js'),
        fetchText('/views/shared/vocabulary.js'),
        fetchText('/views/chat/chat.js')
      ]).then(function (parts) {
        var esc = function (js) { return js.replace(/<\/script/g, '<\\/script'); };
        var html = parts[0]
          .replace(/<link[^>]*chat\.css[^>]*>/,
            function () { return '<style>\n' + parts[1] + '\n</style>'; })
          .replace(/<script[^>]*shared\/fold\.js[^>]*><\/script>/,
            function () { return '<script>\n' + esc(parts[2]) + '\n</' + 'script>'; })
          .replace(/<script[^>]*shared\/vocabulary\.js[^>]*><\/script>/,
            function () { return '<script>\n' + esc(parts[3]) + '\n</' + 'script>'; })
          .replace(/<script[^>]*chat\/chat\.js[^>]*><\/script>/,
            function () { return '<script>\n' + esc(parts[4]) + '\n</' + 'script>'; });
        download(html);
      }).catch(function (e) { notice('static export failed: ' + e.message); });
      return;
    }
    fetchBundleHtml(viewId, viewVersion).then(download)
      .catch(function (e) { notice('static export failed: ' + e.message); });
  }

  /* ---- shell chrome wiring ---- */
  function refreshViewSelect() {
    var select = $('view-select');
    var ids = Object.keys(state.views).filter(function (id) {
      return !state.views[id].retired;
    });
    if (ids.indexOf('chat') === -1) ids.unshift('chat');
    if (ids.indexOf(viewId) === -1) ids.unshift(viewId);
    select.innerHTML = '';
    ids.sort().forEach(function (id) {
      var opt = document.createElement('option');
      opt.value = id;
      var row = state.views[id];
      opt.textContent = id + (row && row.pinned_version != null
        ? ' v' + row.pinned_version : '');
      select.appendChild(opt);
    });
    select.value = viewId;
  }

  $('view-select').addEventListener('change', function (e) {
    viewId = e.target.value;
    viewVersion = state.views[viewId]
      ? state.views[viewId].pinned_version : null;
    mintSession().catch(function (err) {
      notice('session mint failed: ' + err.message);
    }).then(function () {
      loadFrame('live');
      if (!$('preview-wrap').hidden) loadFrame('preview');
    });
  });
  $('preview-btn').addEventListener('click', function () {
    var wrap = $('preview-wrap');
    var show = wrap.hidden;
    wrap.hidden = !show;
    this.setAttribute('aria-pressed', String(show));
    if (show) { loadFrame('preview'); notice('preview frame: approvals inert, labeled'); }
  });
  $('export-btn').addEventListener('click', exportStatic);
  var reloadLive = function () {
    $('frozen-banner').classList.remove('show');
    loadFrame('live');
    notice('view reloaded to pin; fold retained at seq ' + state.seq);
  };
  $('reload-btn').addEventListener('click', reloadLive);
  $('frozen-reload-btn').addEventListener('click', reloadLive);
  $('alert-dismiss').addEventListener('click', function () {
    $('alert-banner').classList.remove('show');
  });

  var dialog = $('token-dialog');
  $('token-btn').addEventListener('click', function () {
    $('token-input').value = '';
    if (dialog.showModal) dialog.showModal();
  });
  $('token-cancel').addEventListener('click', function () { dialog.close(); });
  $('token-clear').addEventListener('click', function () {
    operatorToken = null;
    dialog.close();
    notice('operator token cleared from shell memory');
  });
  $('token-save').addEventListener('click', function () {
    operatorToken = $('token-input').value || null;
    $('token-input').value = '';
    dialog.close();
    boot();
  });

  /* ---- demo snapshot: labeled sample, only with ?demo=1 ---- */
  function demoSnapshot() {
    var now = Date.now();
    return {
      contract_version: 1, seq: 42, taken_at_ms: now,
      trees: [{ tree_id: 'tree-demo', root_task_id: 'task-parent' }],
      tasks: [
        { task_id: 'task-parent', parent_task_id: null, tree_id: 'tree-demo',
          depth: 0, title: 'demo parent task', status: 'running',
          budget: { used: 30, total: 100 } },
        { task_id: 'task-child-a', parent_task_id: 'task-parent',
          tree_id: 'tree-demo', depth: 1, title: 'demo child a',
          status: 'running', budget: { used: 12, total: 40 } },
        { task_id: 'task-child-b', parent_task_id: 'task-parent',
          tree_id: 'tree-demo', depth: 1, title: 'demo child b',
          status: 'waiting_approval', budget: null }
      ],
      runs: [
        { run_id: 'run-parent', task_id: 'task-parent', status: 'running',
          activity: 'waiting_children', provider_alias: 'demo-provider',
          model_alias: 'demo-model', branch: 'demo', started_at_ms: now - 600000 },
        { run_id: 'run-a', task_id: 'task-child-a', status: 'running',
          activity: 'tool', provider_alias: 'demo-provider',
          model_alias: 'demo-model', branch: 'demo-a', started_at_ms: now - 300000 },
        { run_id: 'run-b', task_id: 'task-child-b', status: 'running',
          activity: 'waiting_approval', provider_alias: 'demo-provider-2',
          model_alias: 'demo-model-2', branch: 'demo-b', started_at_ms: now - 240000 }
      ],
      approvals: [
        { approval_id: 'approval-demo-1', task_id: 'task-child-b',
          run_id: 'run-b', summary: 'demo: run a shell command',
          risk: 'destructive', scope: { tool: 'shell', command_hash: 'demo' },
          expires_at_ms: now + 900000 }
      ],
      grants: [], processes: [
        { process_id: 'proc-demo', run_id: 'run-a', status: 'running', required: true }
      ],
      views: [{ view_id: 'chat', pinned_version: 1 }],
      messages: [
        { id: 'demo-m1', seq: 40, kind: 'message', role: 'agent',
          text: 'demo message: children spawned, one parked on approval.',
          task_id: 'task-parent', run_id: 'run-parent' },
        { id: 'demo-m2', seq: 41, kind: 'tool', role: 'tool',
          tool_name: 'spawn', status: 'completed',
          text: 'spawned task-child-a, task-child-b',
          task_id: 'task-parent', run_id: 'run-parent' }
      ]
    };
  }

  /* ---- boot ---- */
  function boot() {
    refreshViewSelect();
    if (DEMO) {
      $('demo-banner').classList.add('show');
      state = Fold.applySnapshot(demoSnapshot());
      refreshViewSelect();
      setStatus('◐', 'demo data');
      fetchModelSections();
      loadFrame('live');
      return;
    }
    if (READ_ONLY) {
      var banner = $('replay-banner');
      banner.textContent = '◐ replay at seq ' + REPLAY_SEQ +
        ' — read-only, commands disabled; commands act on the present (§12)';
      banner.classList.add('show');
    }
    setStatus('○', 'minting view session');
    mintSession().catch(function (e) {
      if (e.status === 401 || e.status === 403) {
        notice('session mint needs an operator token — use the token button');
        if (dialog.showModal && !dialog.open) dialog.showModal();
      } else {
        notice('session mint failed: ' + e.message +
          ' (continuing; snapshot may still work on loopback)');
      }
    }).then(function () {
      fetchModelSections(); // parallel; selector degrades by name
      return fetchSnapshot();
    }).then(function (snapshot) {
      if (READ_ONLY && snapshot && (snapshot.seq || 0) > REPLAY_SEQ) {
        /* snapshot endpoint ignored ?seq= — fold from empty instead */
        state = Fold.emptyState();
        return fetchEvents(0, REPLAY_SEQ).then(function (events) {
          state = Fold.foldToSeq(null, events, REPLAY_SEQ);
        });
      }
      if (READ_ONLY && state.seq < REPLAY_SEQ) {
        return fetchEvents(state.seq, REPLAY_SEQ).then(function (events) {
          state = Fold.foldEvents(state, events, REPLAY_SEQ);
        });
      }
      return null;
    }).then(function () {
      setStatus(READ_ONLY ? '◐' : '●', READ_ONLY ? 'replay' : 'connected');
      loadFrame('live');
      connectStream();
    }).catch(function (e) {
      setStatus('■', 'snapshot failed');
      notice('snapshot failed: ' + e.message +
        ' — frame still loads and will show its waiting state');
      loadFrame('live');
    });
  }

  boot();
})();
