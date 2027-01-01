// Classical primitives from WebCrypto only (brief section 3): AES-256-GCM, HKDF-SHA256,
// PBKDF2-SHA256, SHA-256. No custom constructions.
import { utf8, randomBytes, toB64, fromB64 } from './util.js';

const subtle = crypto.subtle;

export const VERSION = 'cryptomail/v1';
export const ALGORITHMS = Object.freeze({
  encryption: 'AES-256-GCM',
  kdf: 'HKDF-SHA256',
  codeKdf: 'PBKDF2-SHA256',
  kem: 'ML-KEM-768+X25519', // used from phase 5 (vendored noble libraries)
  signature: 'ML-DSA-65',
});
export const PBKDF2_ITERATIONS = 600_000;

export async function hkdf(ikm, salt, info, length = 32) {
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8);
  return new Uint8Array(bits);
}

export async function pbkdf2CodeC(codeWords, salt, iterations) {
  const material = await subtle.importKey('raw', utf8(codeWords.join(' ')), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, material, 256);
  return new Uint8Array(bits);
}

export async function sha256(data) {
  return new Uint8Array(await subtle.digest('SHA-256', data));
}

/** AAD binds version, algorithm ids, messageId and recipient (brief section 4 step 5). */
export function aadFor({ version, algorithms, messageId, recipient }) {
  return utf8([version, JSON.stringify(algorithms), messageId, recipient].join('\u0000'));
}

export async function encryptItem(itemKey, plaintext, aad) {
  const key = await subtle.importKey('raw', itemKey, 'AES-GCM', false, ['encrypt']);
  const nonce = randomBytes(12); // unique 96-bit nonce per item
  const ciphertext = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, key, plaintext));
  return { nonce: toB64(nonce), ciphertext: toB64(ciphertext) };
}

/** Throws (OperationError) on wrong key, wrong AAD or tampered ciphertext (GCM failure). */
export async function decryptItem(itemKey, item, aad) {
  const key = await subtle.importKey('raw', itemKey, 'AES-GCM', false, ['decrypt']);
  const plaintext = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(item.nonce), additionalData: aad, tagLength: 128 },
    key, fromB64(item.ciphertext));
  return new Uint8Array(plaintext);
}
