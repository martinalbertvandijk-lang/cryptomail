import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assemble, sha256, loadI18n } from '../build/assemble.mjs';

test('assembly is reproducible (same input -> same SHA-256)', () => {
  assert.equal(sha256(assemble()), sha256(assemble()));
});

test('assembled file embeds every language dictionary', () => {
  const html = assemble();
  const dicts = loadI18n();
  for (const lang of Object.keys(dicts)) {
    assert.ok(html.includes(`"${lang}"`), `language ${lang} missing from output`);
  }
  assert.ok(html.includes('decrypt.title'));
});

test('assembled file keeps the strict CSP for a local file', () => {
  const html = assemble();
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes('no-referrer'));
});

test('sha256 helper returns 64 hex chars', () => {
  assert.match(sha256('cryptomail'), /^[0-9a-f]{64}$/);
});
