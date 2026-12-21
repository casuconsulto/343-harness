'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Vocab = require('../shared/vocabulary.js');

const uiRoot = path.join(__dirname, '..', '..');
const fixtures = path.join(uiRoot, 'fixtures');

test('catalog contains every required vocabulary component', () => {
  const required = ['task-tree', 'run-list', 'event-log', 'approval-queue',
    'diff-viewer', 'budget-meter', 'provider-strip', 'office-floor',
    'terminal-pane', 'chat-thread', 'message-box', 'process-list',
    'artifact-viewer'];
  required.forEach((name) => {
    assert.ok(Vocab.COMPONENTS[name], 'missing component ' + name);
    const c = Vocab.COMPONENTS[name];
    assert.ok(c.binding.sections.length, name + ' declares a binding');
    assert.ok(c.presence, name + ' declares honest presence mapping');
    assert.match(c.non_color_encoding, /label/);
    assert.ok(c.phone_behavior && c.keyboard, name + ' a11y floor declared');
  });
});

test('intent validation: exact approval binding, unknown kinds refused', () => {
  assert.equal(Vocab.validateIntent(
    { kind: 'approval.decide', approval_id: 'a1', decision: 'deny' }).ok, true);
  assert.equal(Vocab.validateIntent(
    { kind: 'approval.decide', decision: 'deny' }).ok, false);
  assert.equal(Vocab.validateIntent(
    { kind: 'approval.decide', approval_id: 'a1', decision: 'maybe' }).ok, false);
  assert.equal(Vocab.validateIntent({ kind: 'rm.rf' }).ok, false);
  assert.equal(Vocab.validateIntent(
    { kind: 'view.describe_patch', view_id: 'chat', description: 'add rail' }
  ).capability, 'registry');
  /* waive is task-scoped server-side: process alone is refused */
  assert.equal(Vocab.validateIntent(
    { kind: 'process.waive', process_id: 'p1' }).ok, false);
  assert.equal(Vocab.validateIntent(
    { kind: 'process.waive', process_id: 'p1', task_id: 't1' }).ok, true);
  assert.equal(Vocab.validateIntent(
    { kind: 'view.propose_patch', view_id: 'chat' }).capability, 'registry');
});

test('component lines parse: view, surfaces, input, layout', () => {
  const parsed = Vocab.parseComponentLines([
    '# comment',
    'view office title="2d overhead office" capabilities=read,command,approve',
    'surface floor component=office-floor title="office floor" bind=trees',
    'component budget-meter id=budget bind=trees',
    'input compose component=message-box bind=runs',
    'layout main=floor rail=budget'
  ].join('\n'));
  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.view.view_id, 'office');
  assert.deepEqual(parsed.view.capabilities, ['read', 'command', 'approve']);
  assert.equal(parsed.surfaces.length, 3);
  assert.equal(parsed.surfaces[0].component, 'office-floor');
  assert.equal(parsed.surfaces[2].layer, 'input');
  assert.equal(parsed.layout.main, 'floor');
});

test('component lines reject unknown components and directives', () => {
  const parsed = Vocab.parseComponentLines(
    'surface x component=flux-capacitor\nfrobnicate y');
  assert.equal(parsed.surfaces.length, 0);
  assert.equal(parsed.errors.length, 2);
});

test('code components are flagged escape hatch, not errors', () => {
  const parsed = Vocab.parseComponentLines(
    'surface files component=code:file-tree bind=artifacts');
  assert.deepEqual(parsed.errors, []);
  assert.match(parsed.warnings.map((w) => w.message).join(' '), /escape hatch/);
});

test('serialize -> parse round-trips structure', () => {
  const original = Vocab.parseComponentLines(
    fs.readFileSync(path.join(fixtures, 'office.lines'), 'utf8'));
  const again = Vocab.parseComponentLines(
    Vocab.serializeComponentLines(original));
  assert.deepEqual(again.errors, []);
  assert.deepEqual(
    again.surfaces.map((s) => s.id + ':' + s.component),
    original.surfaces.map((s) => s.id + ':' + s.component));
});

test('structure patch merges by id and returns orphans', () => {
  const current = Vocab.parseComponentLines([
    'surface thread component=chat-thread',
    'surface providers component=provider-strip',
    'layout main=thread rail=providers'
  ].join('\n'));
  const patch = Vocab.parseComponentLines(
    'surface budget component=budget-meter title="budget burn"');
  patch.remove = ['providers'];
  const { structure, orphans } = Vocab.applyStructurePatch(current, patch);
  assert.deepEqual(structure.surfaces.map((s) => s.id), ['thread', 'budget']);
  assert.deepEqual(orphans.map((s) => s.id), ['providers']);
  assert.equal(structure.layout.main, 'thread'); // layout carried across
});

test('proof-instance fixtures parse clean and are not shipped views', () => {
  ['terminal.lines', 'office.lines', 'editor.lines'].forEach((file) => {
    const text = fs.readFileSync(path.join(fixtures, file), 'utf8');
    assert.match(text, /GENERATED PROOF INSTANCE, not a shipped view/);
    const parsed = Vocab.parseComponentLines(text);
    assert.deepEqual(parsed.errors, [], file + ' errors');
    assert.ok(parsed.surfaces.length >= 4, file + ' composes the catalog');
    assert.ok(parsed.view.view_id, file + ' names its view');
  });
  const editor = Vocab.parseComponentLines(
    fs.readFileSync(path.join(fixtures, 'editor.lines'), 'utf8'));
  assert.match(editor.warnings.map((w) => w.message).join(' '), /code:file-tree/);
});

test('chat manifest structure lines parse and match the bundle', () => {
  const manifest = JSON.parse(fs.readFileSync(
    path.join(uiRoot, 'views', 'chat', 'manifest.json'), 'utf8'));
  assert.equal(manifest.view_id, 'chat');
  assert.equal(manifest.author, 'builtin');
  assert.deepEqual(manifest.capabilities, ['read', 'command', 'approve']);
  const parsed = Vocab.parseComponentLines(manifest.structure_lines);
  assert.deepEqual(parsed.errors, []);
  const html = fs.readFileSync(
    path.join(uiRoot, 'views', 'chat', 'chat.html'), 'utf8');
  parsed.surfaces.forEach((s) => {
    assert.ok(html.includes('component=' + s.component),
      'chat.html structure carries ' + s.component);
  });
});

test('no external anything: no google fonts, no http(s) assets in views', () => {
  const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true })
    .flatMap((e) => e.isDirectory() ? walk(path.join(dir, e.name))
      : [path.join(dir, e.name)]);
  walk(path.join(uiRoot, 'views')).forEach((file) => {
    if (file.includes(path.sep + 'tests' + path.sep)) return;
    const text = fs.readFileSync(file, 'utf8');
    assert.ok(!/fonts\.googleapis|fonts\.gstatic/.test(text), file);
    assert.ok(!/(src|href)\s*=\s*"https?:\/\//.test(text), file);
    assert.ok(!/@import|url\(\s*https?:/.test(text), file);
  });
});

test('sandbox + token discipline in shell sources', () => {
  const shellHtml = fs.readFileSync(
    path.join(uiRoot, 'views', 'shell', 'shell.html'), 'utf8');
  assert.match(shellHtml, /sandbox="allow-scripts"/);
  assert.ok(!/allow-same-origin/.test(shellHtml.replace(/no same-origin|without allow-same-origin/g, '')));
  const shellJs = fs.readFileSync(
    path.join(uiRoot, 'views', 'shell', 'shell.js'), 'utf8');
  /* localStorage only ever holds view state keyed by view_id (§7) */
  const storageUses = shellJs.match(/localStorage\.\w+\([^)]*\)/g) || [];
  assert.ok(storageUses.length >= 2);
  storageUses.forEach((use) => assert.match(use, /view_state/));
  assert.ok(!/sessionStorage/.test(shellJs));
  const chatJs = fs.readFileSync(
    path.join(uiRoot, 'views', 'chat', 'chat.js'), 'utf8');
  assert.ok(!/localStorage|sessionStorage/.test(chatJs),
    'frame never touches storage');
  assert.ok(!/\bfetch\s*\(/.test(chatJs), 'frame never fetches; shell bridges');
});

test('approval card: deny always, nothing pre-selected in markup path', () => {
  const chatJs = fs.readFileSync(
    path.join(uiRoot, 'views', 'chat', 'chat.js'), 'utf8');
  assert.match(chatJs, /value: 'deny'/);
  assert.match(chatJs, /nothing pre-selected/);
  assert.match(chatJs, /confirm decision/);
  /* radio checked state derives only from operator choice */
  assert.match(chatJs, /radio\.checked = ui\.choice === opt\.value/);
});
