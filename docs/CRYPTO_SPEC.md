# Crypto specification — envelope format v1

Normative summary of brief section 4. Implementation: `client/src/js/` (phase 3),
server verification in phase 5. Every envelope carries `version` and `algorithm`
identifiers for crypto-agility; unknown versions are refused with a clear message.

## Per-message values
1. `A`, `B`: random 256-bit, `crypto.getRandomValues`.
2. Optional code `C`: 5 words from the vendored EFF large wordlist (7776 words).
   `C' = PBKDF2-SHA256(C, salt = random 16 B (stored in envelope), iterations >= 600000, 256 bit)`.
   Iteration count stored in the envelope so it can be raised later.
3. Recipient normalization: trim, lowercase, NFKC -> `R`.
4. `K = HKDF-SHA256(ikm = A || B || C' (if used), salt = messageId, info = "cryptomail/v1" || 0x00 || R)`.
5. Body and each attachment encrypted with AES-256-GCM, unique 96-bit nonce per item;
   item key = HKDF(K, item-specific info label). AAD = version || algorithm ids || messageId || R.
6. Server receives: B, messageId (UUIDv4), R (transient; server computes HMAC then discards),
   expiry, flags (hasCode, kind), total size, SHA-256 of ciphertext bundle. Server replies
   with an ML-DSA signature over the bundle hash.
7. `message.html` contains: decrypt UI + unmodified client JS + ciphertext + nonces + A +
   KDF params + version/algorithm ids + recipient language + signing key id + signature.
   A is inside the file; B is on the server; C is stored nowhere.

## Recipient access (brief section 5)
- Ephemeral hybrid keypair per opening attempt: ML-KEM-768 + X25519.
- Login token: 256-bit random, valid 15 min, single use, stored as SHA-256 hash only;
  GET on the email link must NOT consume it (mail scanners); consumed only by POST with
  the correct number-matching code.
- After confirmation the server wraps B to the ephemeral public key
  (hybrid KEM encapsulation + AES-GCM) and returns it to the polling tab; release counter
  increments; audit event written.
- Every opening repeats the full verification. No "remember this device".

## Server-side primitives (brief section 2)
- Recipient addresses: HMAC-SHA256 with server pepper (Secret Manager).
- Tokens: SHA-256 hashes, 256-bit random, constant-time comparison.
- Passwords: Argon2id, per-user salt + server pepper.
- SMTP passwords, TOTP secrets, key part B: envelope encryption (AES-256-GCM data key
  wrapped by Cloud KMS in prod).
- ML-DSA service key signs hashes of ciphertext bundles and client releases; it is a
  SERVICE key, never a user key. Public keys + fingerprints published at
  `/.well-known/cryptomail-keys.json`.

## Failure modes to handle (brief section 12)
SMTP auth/connection failure, PQ outage (fail closed), oversize attachments,
expired/revoked messages, wrong code C, GCM tamper failure, clock skew.
