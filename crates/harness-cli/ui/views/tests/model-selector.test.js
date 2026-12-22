'use strict';
/* model selector (oz 2026-12-22): auto default + one expandable
 * section per provider family (gemini one section, entry count
 * shown), search, lane labels, selection in the routing line,
 * task.create carries provider+model, shell maps it to
 * routing:{provider,model}. The view never fetches. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Vocab = require('../shared/vocabulary.js');

const views = path.join(__dirname, '..');
const chatJs = fs.readFileSync(path.join(views, 'chat', 'chat.js'), 'utf8');
const chatCss = fs.readFileSync(path.join(views, 'chat', 'chat.css'), 'utf8');
const shellJs = fs.readFileSync(path.join(views, 'shell', 'shell.js'), 'utf8');

test('vocabulary: task.create provider/model pair validation', () => {
  assert.equal(Vocab.validateIntent(
    { kind: 'task.create', text: 'hi' }).ok, true, 'auto stays valid');
  assert.equal(Vocab.validateIntent(
    { kind: 'task.create', text: 'hi', provider: 'gemini',
      model: 'flash-x' }).ok, true);
  assert.equal(Vocab.validateIntent(
    { kind: 'task.create', text: 'hi', provider: 'gemini' }).ok, true,
    'family pin alone is valid');
  assert.equal(Vocab.validateIntent(
    { kind: 'task.create', text: 'hi', model: 'flash-x' }).ok, false,
    'model without family refused');
  assert.equal(Vocab.validateIntent(
    { kind: 'task.create', text: 'hi', provider: '  ' }).ok, false);
  assert.equal(Vocab.validateIntent(
    { kind: 'task.create', text: 'hi', provider: 9 }).ok, false);
});

test('shell fetches grouped sections, passes them in state, maps routing', () => {
  assert.ok(shellJs.includes("api('/api/models/grouped')"),
    'shell fetches grouped models');
  assert.ok(shellJs.includes('model_sections: modelSections'),
    'sections ride harness.state');
  assert.ok(shellJs.includes('model_sections_state: modelSectionsState'));
  assert.ok(shellJs.includes('taskBody.routing.provider = intent.provider'));
  assert.ok(shellJs.includes('taskBody.routing.model = intent.model'));
  assert.ok(shellJs.includes("modelSectionsState = 'unavailable'"),
    'fetch failure degrades by name, never fabricates sections');
});

test('chat selector: auto, sections, search, lanes, entry count', () => {
  assert.ok(chatJs.includes("'auto (pool routing)'"), 'auto is an option');
  assert.ok(chatJs.includes('modelSelection = null'),
    'auto is the default selection');
  assert.ok(chatJs.includes("el('details', 'model-section')"),
    'one expandable section per provider family');
  assert.ok(chatJs.includes('section.entry_count'),
    'entry count shown per section (gemini one section, 9 entries)');
  assert.ok(chatJs.includes("'lane: ' + lanes"), 'lane label per section');
  assert.ok(chatJs.includes("'search models…'"), 'search/filter input');
  assert.ok(chatJs.includes('section.family.toLowerCase().indexOf(query)'),
    'search matches family and model id');
  assert.ok(chatJs.includes("'any model in ' + section.family"),
    'family-only pin offered');
  assert.ok(chatJs.includes('price unknown'),
    'unknown pricing labeled, never invented');
  assert.ok(!chatJs.includes('fetch('), 'view never fetches');
  assert.ok(!chatJs.includes('localStorage'), 'view holds no storage');
});

test('selection is visible before send and rides the intent', () => {
  assert.ok(chatJs.includes("' · model: ' + modelSelectionLabel()"),
    'routing line shows the selection');
  assert.ok(chatJs.includes('(applies to new tasks)'),
    'non-task modes say the selection does not ride along');
  assert.ok(chatJs.includes('intent.provider = modelSelection.provider'));
  assert.ok(chatJs.includes('intent.model = modelSelection.model'));
  assert.ok(chatJs.includes('viewState.model_selection = selection'),
    'selection persists through the shell view-state path');
});

test('selector css: full-width targets, no sideways scroll', () => {
  assert.ok(chatCss.includes('.model-option {'));
  assert.ok(chatCss.includes('width: 100%; min-width: 0; text-align: left;'));
  assert.ok(chatCss.includes('min-height: 2.75rem'),
    'tap targets at least 44px');
  assert.ok(chatCss.includes('.model-list {'));
  assert.ok(chatCss.includes('overflow-x: hidden'));
  assert.ok(chatCss.includes('.model-option.selected'),
    'selected state is border + weight + check icon, not color alone');
});
