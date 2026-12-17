import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { WS } from './load.mjs';

const M = WS.i18n.MESSAGES;

test('English and Spanish have the same keys', () => {
  assert.deepEqual(Object.keys(M.es).sort(), Object.keys(M.en).sort());
});

test('every finding has a title and a detail in both languages', () => {
  const src = readFileSync(new URL('../src/core/analyze.js', import.meta.url), 'utf8');
  const ids = [...new Set([...src.matchAll(/add\(\s*'([a-z_]+)'/g)].map(m => m[1]))];
  const ternary = [...src.matchAll(/add\(\s*\w+ \? '([a-z_]+)' : '([a-z_]+)'/g)].flatMap(m => [m[1], m[2]]);
  for (const id of [...ids, ...ternary]) {
    for (const lang of ['en', 'es']) {
      assert.ok(('f_' + id) in M[lang], `${lang}: f_${id}`);
      assert.ok(('f_' + id + '_d') in M[lang], `${lang}: f_${id}_d`);
    }
  }
  assert.ok(ids.length > 20);
});

test('placeholders are the same in both languages', () => {
  const ph = s => [...String(s).matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',');
  for (const k of Object.keys(M.en)) assert.equal(ph(M.es[k]), ph(M.en[k]), k);
});

test('every key used by the pages exists', () => {
  for (const f of ['src/popup/popup.html', 'src/analyzer/analyzer.html']) {
    const html = readFileSync(new URL('../' + f, import.meta.url), 'utf8');
    for (const m of html.matchAll(/data-t="([a-z_]+)"/g)) assert.ok(m[1] in M.en, f + ': ' + m[1]);
  }
});
