import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadI18n } from '../build/assemble.mjs';

const LANGUAGES = ['en', 'fr', 'de', 'nl', 'es'];

test('all five languages exist', () => {
  const dicts = loadI18n();
  for (const lang of LANGUAGES) assert.ok(dicts[lang], `missing ${lang}.json`);
});

test('all languages have identical key sets', () => {
  const dicts = loadI18n();
  const reference = Object.keys(dicts.en).sort();
  assert.ok(reference.length >= 20, 'expected a meaningful dictionary');
  for (const lang of LANGUAGES) {
    assert.deepEqual(Object.keys(dicts[lang]).sort(), reference, `key mismatch in ${lang}`);
  }
});

test('no empty translations', () => {
  const dicts = loadI18n();
  for (const lang of LANGUAGES) {
    for (const [key, value] of Object.entries(dicts[lang])) {
      assert.ok(typeof value === 'string' && value.trim().length > 0, `${lang}:${key} empty`);
    }
  }
});

test('translations actually differ between languages', () => {
  const dicts = loadI18n();
  assert.notEqual(dicts.en['decrypt.title'], dicts.nl['decrypt.title']);
  assert.notEqual(dicts.en['decrypt.title'], dicts.de['decrypt.title']);
  assert.notEqual(dicts.fr['decrypt.title'], dicts.es['decrypt.title']);
});
