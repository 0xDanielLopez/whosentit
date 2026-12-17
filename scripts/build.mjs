// Builds dist/chrome and dist/firefox from src/, and a zip for each store.
import { cpSync, rmSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

const root = new URL('..', import.meta.url).pathname;
const src = root + 'src';
const manifest = JSON.parse(readFileSync(src + '/manifest.json', 'utf8'));
const pkg = JSON.parse(readFileSync(root + 'package.json', 'utf8'));
if (manifest.version !== pkg.version) throw new Error(`manifest ${manifest.version} != package.json ${pkg.version}`);

const targets = {
  chrome: m => m,
  firefox: m => {
    const f = structuredClone(m);
    delete f.minimum_chrome_version;
    f.browser_specific_settings = {
      gecko: {
        id: 'whosentit@daniel.tools',
        strict_min_version: '128.0',
        data_collection_permissions: { required: ['none'] },
      },
    };
    return f;
  },
};

rmSync(root + 'dist', { recursive: true, force: true });
for (const [name, transform] of Object.entries(targets)) {
  const out = `${root}dist/${name}`;
  mkdirSync(out, { recursive: true });
  cpSync(src, out, { recursive: true });
  writeFileSync(out + '/manifest.json', JSON.stringify(transform(manifest), null, 2) + '\n');
  const zip = `${root}dist/whosentit-${manifest.version}-${name}.zip`;
  execFileSync('zip', ['-qr', '-X', zip, '.'], { cwd: out });
  console.log('built', zip.replace(root, ''));
}
