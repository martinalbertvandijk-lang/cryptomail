# Architecture

Cryptomail — end-to-end encrypted email delivery with split-key release.

## Components

```
Browser (sender)                         Server (Cloud Run)                  Mail
+-------------------+    TLS     +----------------------------+    SMTP   +----------+
| compose + encrypt |----------->| Spring Boot (one jar)      |----------> | sender's |
| AES-256-GCM       |  B only    | - accounts / plans / SMTP  |            | SMTP     |
| message.html      |            | - relay (memory only)      |            | server   |
+-------------------+            | - access requests / PQ     |            +----------+
         |                       +-------------+--------------+
         | message.html (file)                          |  system SMTP (verification/login mail)
         v                                              v
+-------------------+    TLS     +----------------------------+    email link   +----------+
| Recipient browser |----------->| release of key part B      |---------------->| recipient|
| unwraps B, derives|  wrapped B | after mailbox verification |                 | mailbox  |
| K, decrypts       |            | (number matching)          |                 +----------+
+-------------------+            +----------------------------+
```

## Key split
- **A** — 256-bit random, lives only inside `message.html` (recipient/sender side).
- **B** — 256-bit random, stored server-side, envelope-encrypted via KMS. Release = delete B.
- **C** — optional 5-word code, derived via PBKDF2-SHA256 (>=600k iterations); stored nowhere.
- `K = HKDF-SHA256(A || B || C', salt=messageId, info="cryptomail/v1" || 0x00 || R)`
- Server can never decrypt: it never sees A (relay mode sees the file transiently but does not
  persist it; manual mode never sees the file) and never sees C.

## Request flows
1. **Send (standard/maximum privacy):** browser POSTs B + metadata to `/api/messages`; server
   returns a PQ signature; browser assembles `message.html`; server relays the file through the
   sender's SMTP (memory only, streamed, discarded — invariant 2).
2. **Manual:** browser downloads `message.html`; server only ever sees B.
3. **Receive:** recipient opens file, enters address -> `POST /api/access-requests` (identical
   response whether or not the message exists — invariant 9) -> email link (GET does not consume
   token) -> POST with match code -> server wraps B to the tab's ephemeral hybrid KEM key ->
   polling tab unwraps B and decrypts locally.

## Data stores
- PostgreSQL (Cloud SQL in prod): schema in `server/src/main/resources/db/migration/V1__baseline.sql`,
  documented in `docs/SCHEMA.md`.
- No in-memory state between requests (Cloud Run multi-instance).
- Rate-limit counters and coordination live in PostgreSQL (`rate_limit_counters`).

## Ops
- `docker-compose.yml`: PostgreSQL + Mailpit for local dev.
- `Dockerfile`: single jar on Cloud Run (europe-west4), config via env/Secret Manager.
- Scheduled cleanup (section 11): expiry/revoke B deletion, ip_log purge (7 days),
  access-request purge, daily stats rollup.

## Repository layout
- `server/` Spring Boot (closed source), `client/` vanilla JS (publishable separately),
  `docs/` architecture/threat model/crypto spec/runbook/decisions, `BRIEF.md`, `PROGRESS.md`.
