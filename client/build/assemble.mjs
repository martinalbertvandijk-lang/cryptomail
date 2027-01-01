// Reproducible assembly of the single-file message.html template.
// Usage: node build/assemble.mjs  -> writes dist/message.html and prints SHA-256.
// The output is deterministic: same inputs -> same bytes -> same hash (brief section 13).
import { readFileSync, readdirSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

export function loadI18n() {
  const dir = join(root, 'i18n');
  const dicts = {};
  for (const file of readdirSync(dir).filter(f => f.endsWith('.json')).sort()) {
    dicts[file.replace('.json', '')] = JSON.parse(readFileSync(join(dir, file), 'utf8'));
  }
  return dicts;
}

export function loadClientJs() {
  const dir = join(root, 'src', 'js');
  if (!existsSync(dir)) return '';
  return readdirSync(dir).filter(f => f.endsWith('.js')).sort()
    .map(f => `// ---- ${f} ----\n` + readFileSync(join(dir, f), 'utf8')).join('\n');
}

export function assemble() {
  const template = readFileSync(join(root, 'src', 'template.html'), 'utf8');
  const i18n = JSON.stringify(loadI18n());
  const js = loadClientJs();
  const html = template
    .replace('// INJECT_I18N', `const CRYPTOMAIL_I18N = ${i18n};`)
    .replace('// INJECT_CLIENT_JS', js);
  return html;
}

export function sha256(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const html = assemble();
  mkdirSync(join(root, 'dist'), { recursive: true });
  writeFileSync(join(root, 'dist', 'message.html'), html, 'utf8');
  console.log(sha256(html));
}
