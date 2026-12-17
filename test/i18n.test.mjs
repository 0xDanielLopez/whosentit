import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { WS } from './load.mjs';

const M = WS.i18n.MESSAGES;

const LANGS = ['en', 'es', 'fr', 'de', 'it', 'pt'];

test('all six languages have the same keys', () => {
  assert.deepEqual(Object.keys(M).sort(), [...LANGS].sort());
  for (const l of LANGS) assert.deepEqual(Object.keys(M[l]).sort(), Object.keys(M.en).sort(), l);
});

test('the browser language picks the table by its primary subtag', () => {
  assert.equal(WS.i18n.detect('pt'), 'pt');
  assert.equal(WS.i18n.detect('auto') in M, true);
  const nav = globalThis.navigator;
  for (const [ui, want] of [['pt-BR', 'pt'], ['fr-CA', 'fr'], ['de_AT', 'de'], ['ja', 'en']]) {
    Object.defineProperty(globalThis, 'navigator', { value: { language: ui }, configurable: true });
    assert.equal(WS.i18n.detect('auto'), want, ui);
  }
  Object.defineProperty(globalThis, 'navigator', { value: nav, configurable: true });
});

test('a strict policy reads as a verb in every language', () => {
  for (const l of LANGS) {
    WS.i18n.setLang(l);
    const s = WS.i18n.t('f_dmarc_fail_policy', { domain: 'example.org', policy: 'REJECT' });
    assert.ok(!/REJECT|\{policy\}/.test(s), l + ': ' + s);
  }
  WS.i18n.setLang('en');
});

test('every finding has a title and a detail in both languages', () => {
  const src = readFileSync(new URL('../src/core/analyze.js', import.meta.url), 'utf8');
  const ids = [...new Set([...src.matchAll(/add\(\s*'([a-z_]+)'/g)].map(m => m[1]))];
  const ternary = [...src.matchAll(/add\(\s*\w+ \? '([a-z_]+)' : '([a-z_]+)'/g)].flatMap(m => [m[1], m[2]]);
  for (const id of [...ids, ...ternary]) {
    for (const lang of LANGS) {
      assert.ok(('f_' + id) in M[lang], `${lang}: f_${id}`);
      assert.ok(('f_' + id + '_d') in M[lang], `${lang}: f_${id}_d`);
    }
  }
  assert.ok(ids.length > 20);
});

test('placeholders are the same in both languages', () => {
  const ph = s => [...String(s).matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',');
  for (const l of LANGS) for (const k of Object.keys(M.en)) assert.equal(ph(M[l][k]), ph(M.en[k]), l + ' ' + k);
});

test('every key used by the pages exists', () => {
  for (const f of ['src/popup/popup.html', 'src/analyzer/analyzer.html']) {
    const html = readFileSync(new URL('../' + f, import.meta.url), 'utf8');
    for (const m of html.matchAll(/data-t="([a-z_]+)"/g)) assert.ok(m[1] in M.en, f + ': ' + m[1]);
  }
});
