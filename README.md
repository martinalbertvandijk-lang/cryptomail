# Cryptomail

End-to-end encrypted email delivery with split-key release. The sender's browser encrypts
a message into a single self-contained `message.html`; part of the key (B) is held by the
server and released only after the recipient proves mailbox control via a one-time email
link + number matching. The server never stores message content and cannot decrypt it.

- Domain: `cryptomail.pqsign.nl`
- Languages: EN (default), FR, DE, NL, ES
- Status: **work in progress** — see [PROGRESS.md](PROGRESS.md) for phase status and open placeholders.
- Full specification: [BRIEF.md](BRIEF.md). Decisions: [docs/DECISIONS.md](docs/DECISIONS.md).

## Repository layout
- `server/` — Spring Boot 4.2 / Java 25 (closed source)
- `client/` — vanilla JS ES modules, no build step (publishable separately; license TBD)
- `docs/` — architecture, threat model, crypto spec, schema notes, runbook, decisions
- `docker-compose.yml` — local PostgreSQL + Mailpit
- `Dockerfile` — single-jar production image (Cloud Run)

## Quick start (local dev)
```bash
docker compose up -d          # PostgreSQL + Mailpit (SMTP :1025, UI :8025)
cp .env.example .env          # fill dev-only values (never commit real secrets)
cd server && mvn spring-boot:run
```
Tests: `cd server && mvn test` (Testcontainers PostgreSQL) and `cd client && node --test`.

## Configuration
All secrets come from environment variables / Secret Manager — see `.env.example` and
`server/src/main/resources/application.yml`. Nothing secret is hardcoded or logged.

## Security
Security headers are enforced and tested (strict CSP, `Referrer-Policy: no-referrer`, HSTS,
`X-Content-Type-Options: nosniff`, frame denial). Recipient addresses are stored HMAC-only,
tokens as SHA-256 hashes, passwords Argon2id, secrets envelope-encrypted. See
[docs/CRYPTO_SPEC.md](docs/CRYPTO_SPEC.md) and [docs/SCHEMA.md](docs/SCHEMA.md).
