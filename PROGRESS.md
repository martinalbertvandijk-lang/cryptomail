# Progress

Resume rule (brief section 0): if interrupted, read BRIEF.md, PROGRESS.md and
docs/DECISIONS.md first; resume at the first phase not marked done.

## Environment (session)
- Java 25.0.5.1 + Maven 3.9.16 under /workspace/.tools (not committed)
- Docker daemon started locally (Testcontainers works)
- Node 22.24 for client tests
- Branch: main = phase 0 baseline; vibe/cryptomail-build-7e75f4 = remaining phases

## Phases
- [x] Phase 0 — Project skeleton, Docker Compose, Flyway baseline, git, CI, security headers, i18n — **done**
  - Built: repo layout, docker-compose (PG+Mailpit), Dockerfile, CI workflow, V1 baseline schema
    (14 tables + plan seeds), security headers config, i18n bundles EN/FR/DE/NL/ES (server + client),
    client assembly script + template, docs skeleton (architecture, crypto spec, schema, decisions).
  - Tests: server `mvn test` — 6/6 PASS (SecurityHeadersTest, SchemaBaselineTest x3, I18nTest x2,
    Testcontainers PostgreSQL 16 + Flyway migration verified); client `node --test` — 8/8 PASS.
  - Fixes along the way: spring-boot-flyway module required in Boot 4.2; spring-boot-webmvc-test
    module required for MockMvc; HSTS only on secure requests; mail health indicator disabled in tests.
  - Known issues: none.
- [ ] Phase 1 — Accounts: registration, email verification, login, Google/Facebook, TOTP, password reset, Argon2id
- [ ] Phase 2 — Plans, limits, usage counters, SMTP profiles (encrypted), test mail
- [ ] Phase 3 — Client crypto module + message.html assembly + round-trip tests (code C, attachments, tamper, wrong recipient)
- [ ] Phase 4 — Server message API, relay via sender SMTP, recipient access flow (number matching, polling), revoke/expiry jobs
- [ ] Phase 5 — PQ integration: PqKeyService (local + http stub), hybrid KEM wrapping, ML-DSA signatures, well-known keys, crypto-agility
- [ ] Phase 6 — Statistics pages and admin area, abuse reports
- [ ] Phase 7 — Hardening: rate limits in PostgreSQL, enumeration tests, log-scrubbing test, CSP review, threat-model document
- [ ] Phase 8 — Google Cloud deployment files + runbook (no real cloud calls)
- [ ] Phase 9 — Final review vs section 2 invariants, full suite, README/docs/PROGRESS update, placeholder list

## Known issues
(none yet — first full server test run in progress)

## Open placeholders (brief section 15)
- PQ API endpoints and payload model (HttpPqKeyService) — waiting for external spec
- Payment provider (Mollie/Stripe) — PaymentProvider interface + admin override planned
- Client license text (client/LICENSE is a placeholder)
- Real OAuth credentials (Google/Facebook)
- System SMTP credentials
- DKIM/SPF/DMARC setup for cryptomail.pqsign.nl
- Vendored noble-post-quantum / noble-curves / EFF wordlist with hashes (client/VENDOR.md, phase 3)
