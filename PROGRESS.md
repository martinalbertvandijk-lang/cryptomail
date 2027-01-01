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
- [x] Phase 1 — Accounts: registration, email verification, login, Google/Facebook, TOTP, password reset, Argon2id — **done**
  - Built: V2 email_tokens migration; Argon2id+pepper PasswordService; HMAC email storage (encrypted at rest);
    registration + verification (GET does not consume token, POST does); form login with verified-email and
    active-account checks; TOTP enable/verify/disable with single-use recovery codes (HMAC hashes only);
    TOTP enforcement filter (redirect alone was not enough); password reset; OAuth2 Google/Facebook
    (verified-email-only linking, conditional on real credentials); Thymeleaf pages EN/FR/DE/NL/ES.
  - Tests: 16/16 server tests PASS (RegistrationLoginTest x4, PasswordResetTest, TotpTest x2,
    OAuthIdentityServiceTest x3, phase-0 tests). GreenMail captures mail; Testcontainers PostgreSQL.
  - Placeholder: real OAuth credentials (OAUTH_ENABLED=false without them).
- [x] Phase 2 — Plans, limits, usage counters, SMTP profiles (encrypted), test mail — **done**
  - Built: PlanService (DB-configurable plans/subscriptions/entitlements), UsageService (server-side
    enforcement with row locking), PaymentProvider placeholder + manual admin override,
    SmtpProfileService (AES-GCM encrypted passwords, never returned; strict 587/465 TLS validation;
    test mail with safe error messages; V3 migration relaxes DB port checks for the dev-only hatch).
  - Tests: 24/24 server tests PASS (PlanLimitsTest x4, SmtpProfileTest x4, all previous).
- [x] Phase 3 — Client crypto module + message.html assembly + round-trip tests (code C, attachments, tamper, wrong recipient) — **done**
  - Built: WebCrypto modules (util/crypto/envelope) implementing envelope format v1 exactly:
    A/B random 256-bit, optional code C (5 EFF words, PBKDF2-SHA256 >=600k iterations),
    K = HKDF(A||B||C', salt=messageId, info="cryptomail/v1"||0x00||R), AES-256-GCM per item
    with unique nonces and AAD binding version/algorithms/messageId/recipient; unknown versions refused.
  - Vendored EFF large wordlist (7776 words) with SHA-256 in client/VENDOR.md.
  - Assembly inlines all JS modules + 5 i18n dictionaries into dist/message.html reproducibly (SHA-256 printed).
  - Tests: client 17/17 PASS (round-trip, code C, attachments, tamper, wrong recipient, wrong B,
    wrong/missing code C, unknown version, normalization, i18n, reproducible assembly).
  - Decrypt UI wiring into the access flow continues in phases 4/5.
- [x] Phase 4 — Server message API, relay via sender SMTP, recipient access flow (number matching, polling), revoke/expiry jobs — **done**
  - Built: MessageService (HMAC-only recipients, encrypted B, plan limits, revoke/expiry delete B),
    MessageApiController (create returns ML-DSA signature over bundle hash; relay; list; revoke),
    MessageRelayService (message.html in memory only as MIME attachment; transient recipient address, D16),
    AccessRequestService + public API (identical responses for enumeration safety, 15-min single-use
    tokens, number matching with attempt limit, hybrid-KEM wrap of B for the polling tab),
    confirmation pages (GET never consumes), CleanupService (expiry/ip_log/token purge + @Scheduled).
- [x] Phase 5 — PQ integration: PqKeyService (local + http stub), hybrid KEM wrapping, ML-DSA signatures, well-known keys, crypto-agility — **done**
  - Built: PqKeyService contract; LocalPqKeyService on JDK 25 native ML-DSA-65 + ML-KEM-768 + X25519
    (service signing key, hybrid wrap with HKDF + AES-GCM); HttpPqKeyService documented stub with
    request/response model and TODOs — fails closed; /.well-known/cryptomail-keys.json with key ids
    and SHA-256 fingerprints; algorithm/key ids in envelopes for crypto-agility.
  - Tests: 32/32 server tests PASS — incl. full access flow with recipient-tab hybrid unwrap recovering
    B, anti-enumeration response equality, relay attachment bytes, revoke/expiry B deletion,
    sign/verify, well-known keys, fail-closed HTTP PQ stub.
- [x] Phase 6 — Statistics pages and admin area, abuse reports — **done**
  - Built: /usage statistics page (consumption vs DB plan limits, progress elements, self-hosted
    inline-SVG daily chart, no CDN), /admin area (overview counters, user suspend/unsuspend,
    plan assignment overrides, abuse reports) guarded by admin role + mandatory TOTP passed,
    ADMIN_EMAIL bootstrap placeholder, public abuse-report endpoint (reporter HMAC only).
  - Tests: 36/36 server tests PASS (StatsAdminTest x4 + all previous).
- [x] Phase 7 — Hardening: rate limits in PostgreSQL, enumeration tests, log-scrubbing test, CSP review, threat-model document — **done**
  - Built: RateLimitService (fixed-window counters in PostgreSQL, per IP/message/address-HMAC for
    access requests; per IP/email for registration), full THREAT_MODEL.md mapping every invariant
    to mitigations and residual risks.
  - Tests: 40/40 server tests PASS — incl. rate-limit enforcement + DB counters, identical
    enumeration responses for unknown messages, log-scrubbing test (no passwords/plaintext emails
    in application logs), no-third-party-resources template scan.
- [x] Phase 8 — Google Cloud deployment files + runbook (no real cloud calls) — **done**
  - Built: deploy/main.tf template (Cloud Run, Cloud SQL private IP, VPC connector, Cloud NAT,
    Secret Manager, KMS envelope key, Cloud Scheduler) + full docs/RUNBOOK.md with go-live steps.
    No commands were run against a real cloud account.
- [x] Phase 9 — Final review vs section 2 invariants, full suite, README/docs/PROGRESS update, placeholder list — **done**
  - docs/INVARIANT_REVIEW.md maps all 11 invariants to tests or documented checks.
  - Full suite green: server 40/40, client 17/17.

## Remaining gaps vs section 15 (honest status — NOT fully done)
The definition of done is **not fully met**. Open items:
- No real-browser end-to-end run: client crypto is tested in Node (WebCrypto), server flows via
  MockMvc + GreenMail + Testcontainers. A browser E2E (register → compose → receive → decrypt) remains.
- HttpPqKeyService is a documented fail-closed stub; with PQ_IMPLEMENTATION=http, sending/releasing
  fail closed until the external PQ API spec arrives. LocalPqKeyService (JDK native) is fully working.
- Client-side PQ signature verification in message.html is not wired yet: noble-post-quantum and
  noble-curves are not vendored (VENDOR.md TODOs); the decrypt UI is still a template placeholder and
  the sender compose UI is not built (REST APIs exist and are tested).
- Payments not implemented (PaymentProvider interface + manual admin override only).
- Not implemented (documented placeholders): per-message max_releases enforcement, sender-copy
  envelope, manual-mode UI, disposable-domain blocklist and account-age limits, admin cost
  coefficients, daily_stats rollup, ip_log writer, /api/internal/cleanup endpoint.
- Placeholders requiring you: PQ API endpoints/payloads, payment provider (Mollie/Stripe),
  client license text, real OAuth credentials, system SMTP credentials, DKIM/SPF/DMARC for
  cryptomail.pqsign.nl, real ADMIN_EMAIL account, production KMS/Secret Manager setup.
- No cloud resources were created; deploy/main.tf is an untested template.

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
