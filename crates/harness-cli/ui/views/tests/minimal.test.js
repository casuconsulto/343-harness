'use strict';
/* minimal genesis surface (oz 2026-12-20): plain conversation by
 * default, plumbing behind one expandable, mobile-first 390px.
 * Static layout contract — no browser in this harness, so these
 * assert the shapes that caused the busy/overflow screenshots. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const chat = path.join(__dirname, '..', 'chat');
const html = fs.readFileSync(path.join(chat, 'chat.html'), 'utf8');
const js = fs.readFileSync(path.join(chat, 'chat.js'), 'utf8');
const css = fs.readFileSync(path.join(chat, 'chat.css'), 'utf8');

test('no header, no seq/live bar, no pinned providers surface', () => {
  assert.ok(!html.includes('<header'), 'chat header shipped');
  assert.ok(!html.includes('chat-seq'), 'seq header shipped');
  assert.ok(!html.includes('surface providers'),
    'providers surface pinned by default');
  assert.ok(!html.includes('rail=providers'));
  assert.ok(html.includes('layout main=thread'));
});

test('default input is one textarea + send + discreet expandable', () => {
  assert.ok(js.includes("input.panel.hidden = true"),
    'plumbing panel must start hidden');
  assert.ok(js.includes("'more input options'"));
  assert.ok(js.includes('input.panel.appendChild(modeRow)'),
    'mode pills belong in the panel, not the default surface');
  assert.ok(js.includes('input.panel.appendChild(tools)'),
    'dictate/attach belong in the panel');
  assert.ok(js.includes('input.panel.appendChild(mentionRow)'));
  assert.ok(!js.includes('add-surface') && !js.includes('addSurface'),
    'no user-facing component picker anywhere (oz 2026-12-20): ' +
    'component lifecycle is AI patch territory');
  assert.ok(!js.includes('promote to view'),
    'no user-facing promote control');
  assert.ok(js.includes('input.panel.appendChild(input.routing)'),
    'will-send line belongs in the panel');
  const composeAt = js.indexOf("var compose = el('div', 'compose-row')");
  const panelAt = js.indexOf("input.panel = el('div', 'input-panel')");
  assert.ok(composeAt !== -1 && panelAt > composeAt,
    'compose row renders before the hidden panel');
});

test('overflow guards: nothing widens the page', () => {
  assert.ok(css.includes('overflow-x: hidden'));
  assert.ok(css.includes('main.layout { max-width: 100%; min-width: 0; }'));
  assert.ok(css.includes('button, select, input, textarea, label'));
  assert.ok(css.includes('max-width: 100%; min-width: 0;'));
  assert.ok(css.includes('.compose-row textarea { min-width: 0; }'));
});

test('mobile-first 390px: tap targets, input reachable, no zoom', () => {
  const mobile = css.slice(css.lastIndexOf('@media (max-width: 640px)'));
  assert.ok(mobile.includes('min-height: 2.75rem'),
    'tap targets >= 44px');
  assert.ok(mobile.includes('font-size: 16px'),
    'input text 16px prevents ios focus zoom');
  assert.ok(css.includes('position: sticky; bottom: 0'),
    'input layer sticky at bottom, reachable');
  assert.ok(css.includes('.compose-row { flex-wrap: nowrap; }'),
    'textarea + send + toggle stay on one row at 390px');
});
