// Loads the plain extension scripts into this Node process, in manifest order.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const FILES = ['psl-data.js', 'parse.js', 'domains.js', 'brands.js', 'analyze.js', 'i18n.js'];
for (const f of FILES) {
  const url = new URL(`../src/core/${f}`, import.meta.url);
  try { vm.runInThisContext(readFileSync(url, 'utf8'), { filename: url.pathname }); } catch (e) { if (e.code !== 'ENOENT') throw e; }
}
export const WS = globalThis.WhoSentIt;
export const fixture = name => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
