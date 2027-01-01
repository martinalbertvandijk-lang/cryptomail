// Envelope format v1 (brief section 4). Sender side produces {envelope, serverPayload, codeC};
// recipient side decrypts with email + key part B (+ code C when hasCode).
import { utf8, fromUtf8, concat, randomBytes, toB64, fromB64 } from './util.js';
import {
  VERSION, ALGORITHMS, PBKDF2_ITERATIONS, hkdf, pbkdf2CodeC, aadFor, encryptItem, decryptItem,
} from './crypto.js';
import { EFF_LARGE_WORDLIST } from './wordlist.js';

export function normalizeRecipient(email) {
  return email.trim().toLowerCase().normalize('NFKC');
}

export function generateCodeC(wordlist = EFF_LARGE_WORDLIST) {
  const words = [];
  for (let i = 0; i < 5; i++) {
    words.push(wordlist[crypto.getRandomValues(new Uint32Array(1))[0] % wordlist.length]);
  }
  return words;
}

async function deriveMessageKey({ A, B, Cprime, messageId, recipient }) {
  const parts = [A, B];
  if (Cprime) parts.push(Cprime);
  // K = HKDF-SHA256(ikm = A || B || C', salt = messageId, info = "cryptomail/v1" || 0x00 || R)
  return hkdf(concat(...parts), utf8(messageId), utf8('cryptomail/v1\u0000' + recipient));
}

async function itemKey(K, messageId, label) {
  return hkdf(K, utf8(messageId), utf8('cryptomail/v1/item/' + label));
}

export async function createEnvelope({
  recipientEmail, messageText, attachments = [], useCodeC = false, language = 'en', wordlist,
}) {
  const messageId = crypto.randomUUID();
  const A = randomBytes(32);
  const B = randomBytes(32);
  const R = normalizeRecipient(recipientEmail);

  let codeC = null;
  let kdf = { hasCode: false };
  let Cprime = null;
  if (useCodeC) {
    codeC = generateCodeC(wordlist);
    const salt = randomBytes(16);
    Cprime = await pbkdf2CodeC(codeC, salt, PBKDF2_ITERATIONS);
    kdf = { hasCode: true, salt: toB64(salt), iterations: PBKDF2_ITERATIONS };
  }

  const K = await deriveMessageKey({ A, B, Cprime, messageId, recipient: R });
  const aad = aadFor({ version: VERSION, algorithms: ALGORITHMS, messageId, recipient: R });

  const body = await encryptItem(await itemKey(K, messageId, 'body'), utf8(messageText), aad);
  const encryptedAttachments = [];
  for (let i = 0; i < attachments.length; i++) {
    const file = attachments[i];
    const encrypted = await encryptItem(
      await itemKey(K, messageId, `attachment/${i}`), fromB64(file.data), aad);
    encryptedAttachments.push({ name: file.name, type: file.type, ...encrypted });
  }

  const envelope = {
    version: VERSION,
    algorithms: ALGORITHMS,
    messageId,
    language,
    kdf,
    a: toB64(A), // key part A lives only inside message.html
    body,
    attachments: encryptedAttachments,
  };
  const serverPayload = {
    messageId,
    b: toB64(B), // key part B goes to the server (stored encrypted there)
    recipient: R, // transient: server computes HMAC then discards
    hasCode: useCodeC,
    kind: 'recipient',
  };
  return { envelope, serverPayload, codeC }; // codeC is shown once to the sender, stored nowhere
}

export async function decryptEnvelope(envelope, { email, b, codeC }) {
  if (envelope.version !== VERSION) {
    throw new Error(`Unsupported envelope version: ${envelope.version}`);
  }
  const R = normalizeRecipient(email);
  const A = fromB64(envelope.a);
  const B = fromB64(b);

  let Cprime = null;
  if (envelope.kdf.hasCode) {
    if (!codeC || codeC.length === 0) {
      throw new Error('This message requires code C');
    }
    const words = typeof codeC === 'string' ? codeC.trim().split(/\s+/) : codeC;
    Cprime = await pbkdf2CodeC(words, fromB64(envelope.kdf.salt), envelope.kdf.iterations);
  }

  const K = await deriveMessageKey({ A, B, Cprime, messageId: envelope.messageId, recipient: R });
  const aad = aadFor({
    version: envelope.version, algorithms: envelope.algorithms,
    messageId: envelope.messageId, recipient: R,
  });

  const body = fromUtf8(await decryptItem(await itemKey(K, envelope.messageId, 'body'), envelope.body, aad));
  const decryptedAttachments = [];
  for (let i = 0; i < envelope.attachments.length; i++) {
    const item = envelope.attachments[i];
    const data = await decryptItem(
      await itemKey(K, envelope.messageId, `attachment/${i}`), item, aad);
    decryptedAttachments.push({ name: item.name, type: item.type, data: toB64(data) });
  }
  return { body, attachments: decryptedAttachments };
}
