import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createEnvelope, decryptEnvelope, normalizeRecipient } from '../src/js/envelope.js';
import { EFF_LARGE_WORDLIST } from '../src/js/wordlist.js';
import { toB64, fromB64 } from '../src/js/util.js';

const RECIPIENT = 'recipient@example.com';
const message = {
  recipientEmail: RECIPIENT,
  messageText: 'Hello secret world',
  attachments: [{
    name: 'note.txt',
    type: 'text/plain',
    data: toB64(new TextEncoder().encode('attachment-body')),
  }],
};

test('round trip without code C (body + attachment)', async () => {
  const { envelope, serverPayload, codeC } = await createEnvelope(message);
  assert.equal(codeC, null);
  assert.equal(envelope.kdf.hasCode, false);
  assert.ok(envelope.a, 'key part A is inside the envelope file');
  assert.ok(serverPayload.b, 'key part B goes to the server');

  const result = await decryptEnvelope(envelope, { email: RECIPIENT, b: serverPayload.b });
  assert.equal(result.body, message.messageText);
  assert.equal(result.attachments.length, 1);
  assert.equal(new TextDecoder().decode(fromB64(result.attachments[0].data)), 'attachment-body');
});

test('round trip with code C (maximum privacy)', async () => {
  const { envelope, serverPayload, codeC } = await createEnvelope({ ...message, useCodeC: true });
  assert.equal(codeC.length, 5);
  assert.ok(codeC.every((w) => EFF_LARGE_WORDLIST.includes(w)), 'code C words come from the EFF list');
  assert.ok(envelope.kdf.iterations >= 600_000);

  const result = await decryptEnvelope(envelope, { email: RECIPIENT, b: serverPayload.b, codeC });
  assert.equal(result.body, message.messageText);
});

test('wrong recipient email fails (GCM authentication)', async () => {
  const { envelope, serverPayload } = await createEnvelope(message);
  await assert.rejects(decryptEnvelope(envelope, { email: 'other@example.com', b: serverPayload.b }));
});

test('wrong key part B fails', async () => {
  const { envelope } = await createEnvelope(message);
  const otherB = toB64(crypto.getRandomValues(new Uint8Array(32)));
  await assert.rejects(decryptEnvelope(envelope, { email: RECIPIENT, b: otherB }));
});

test('tampered ciphertext fails', async () => {
  const { envelope, serverPayload } = await createEnvelope(message);
  const raw = fromB64(envelope.body.ciphertext);
  raw[0] ^= 1;
  envelope.body.ciphertext = toB64(raw);
  await assert.rejects(decryptEnvelope(envelope, { email: RECIPIENT, b: serverPayload.b }));
});

test('wrong code C fails; correct code C still works', async () => {
  const { envelope, serverPayload, codeC } = await createEnvelope({ ...message, useCodeC: true });
  await assert.rejects(decryptEnvelope(envelope, {
    email: RECIPIENT, b: serverPayload.b, codeC: ['apple', 'banana', 'cherry', 'date', 'elderberry'],
  }));
  const result = await decryptEnvelope(envelope, { email: RECIPIENT, b: serverPayload.b, codeC });
  assert.equal(result.body, message.messageText);
});

test('missing code C is requested explicitly', async () => {
  const { envelope, serverPayload } = await createEnvelope({ ...message, useCodeC: true });
  await assert.rejects(
    decryptEnvelope(envelope, { email: RECIPIENT, b: serverPayload.b }), /code C/);
});

test('unknown envelope version is refused with a clear message', async () => {
  const { envelope, serverPayload } = await createEnvelope(message);
  envelope.version = 'cryptomail/v99';
  await assert.rejects(
    decryptEnvelope(envelope, { email: RECIPIENT, b: serverPayload.b }), /Unsupported envelope version/);
});

test('recipient normalization is trim + lowercase + NFKC', () => {
  assert.equal(normalizeRecipient('  User@Example.COM '), 'user@example.com');
  assert.equal(normalizeRecipient('user@example.com'), normalizeRecipient('USER@example.com'));
});
