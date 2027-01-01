# Decisions log

Every ambiguity resolved during the build is recorded here: decision, alternatives, reason.

## D1 — Platform versions (phase 0)
- **Decision:** Java 25 (Temurin 25.0.5.1), Spring Boot 4.2.1 (latest stable), Maven 3.9.16,
  Testcontainers 2.0.5, Bouncy Castle 1.87.
- **Alternatives:** Spring Boot 3.5.x (older generation, less JDK 25 alignment).
- **Reason:** Brief requires Java 25 LTS and latest stable Spring Boot.

## D2 — Persistence approach (phase 0)
- **Decision:** Spring JDBC (`JdbcTemplate`) + Flyway, no JPA/Hibernate.
- **Alternatives:** Spring Data JPA.
- **Reason:** The brief fixes an exact schema (section 10); plain SQL mappings keep the schema,
  the privacy rules (HMAC-only recipients, hashed tokens) and the cleanup jobs explicit and auditable.

## D3 — Account email storage (phase 0)
- **Decision:** `users.email_hmac` (unique lookup key) + `users.email_enc` (envelope-encrypted plaintext,
  needed transiently to send verification/reset mail). Message *recipients* are HMAC-only (invariant 3).
- **Alternatives:** plaintext account emails; HMAC-only account emails (breaks sending mail later).
- **Reason:** Account email must be recoverable to send mail; encryption at rest keeps it off disks in cleartext.

## D4 — Envelope encryption in dev vs prod (phase 0)
- **Decision:** `EnvelopeEncryptionService` interface. Dev: DEK from `ENVELOPE_DEK_BASE64` env var,
  AES-256-GCM. Prod: DEK wrapped by Cloud KMS (`KMS_KEY_ID`), key version recorded per row.
- **Alternatives:** KMS only (not testable locally without a cloud account — brief phase 8 forbids real cloud calls).
- **Reason:** Testable locally, same construction in both worlds; KMS key names never hardcoded (invariant 10).

## D5 — PQ provider default (phase 0/5)
- **Decision:** `LocalPqKeyService` on JDK 25 native ML-KEM-768 / ML-DSA-65 is the default;
  `HttpPqKeyService` is a documented stub until the external API spec arrives.
- **Reason:** Brief section 6 names local JDK native as default for dev/tests.

## D6 — TOTP library (phase 1, planned)
- **Decision:** use a reviewed TOTP library (RFC 6238) rather than hand-rolling; candidate
  `com.warrenstrange:googleauth`. Recovery codes stored only as HMAC-SHA256 hashes.
- **Reason:** Brief forbids inventing cryptographic constructions.

## D7 — Git delivery (phase 0)
- **Decision:** repository was empty on arrival; first commit (phase 0 skeleton) goes to `main`
  to establish the default branch; subsequent phases on `vibe/cryptomail-build-7e75f4` + draft PR.
- **Reason:** pushing the first commit of a `vibe/` branch to an empty repo would make it the default branch.

## D8 — Security configuration during phase 0 (placeholder)
- **Decision:** all non-actuator endpoints `permitAll()` until phase 1 implements accounts;
  security headers (CSP, no-referrer, HSTS, nosniff, DENY framing) are active and tested now.
- **Alternatives:** lock everything down immediately (would make phase 0 untestable end-to-end).
- **Reason:** documented placeholder per brief section 0; locked down in phase 1.

## D9 — Build toolchain in the sandbox (phase 0)
- **Decision:** JDK 25 + Maven installed under `/workspace/.tools` (outside the repo);
  Docker daemon started for Testcontainers. Nothing toolchain-specific is committed.
- **Reason:** sandbox had no Java/Maven and no running Docker daemon.

## D10 — Node test invocation (phase 0)
- **Decision:** `node --test` (auto-discovery) instead of `node --test test/`.
- **Reason:** Node 22.24 treats a directory argument as a module entry point; auto-discovery works.

## D11 — CSRF scope (phase 1)
- **Decision:** CSRF stays enabled for browser forms; `/api/**` is exempt because recipient endpoints
  are called from a local `message.html` (origin `null`) where no CSRF token can exist. Those endpoints
  are protected by unguessable 256-bit tokens instead.
- **Reason:** Brief section 5 requires decryption from a local file.

## D12 — Password policy (phase 1)
- **Decision:** minimum 12 characters, enforced server-side.
- **Reason:** Simple baseline; configurable later if needed.

## D13 — Test container lifecycle (phase 1)
- **Decision:** PostgreSQL Testcontainer and GreenMail are started in a static block and live for the
  whole test JVM (no extension start/stop per class).
- **Reason:** Spring's test context cache keeps JDBC URLs of previously created contexts; stopping the
  container between classes broke those contexts.

## D14 — SMTP plaintext escape hatch for tests only (phase 2)
- **Decision:** `app.smtp.allow-plaintext-dev` (default false) allows port 25 / no TLS **only** when
  explicitly enabled; tests enable it against GreenMail. Production validation always requires
  587 STARTTLS or 465 implicit TLS with certificate validation (brief section 3).
- **Reason:** GreenMail/Mailpit do not present a publicly trusted certificate; production stays strict.

## D15 — Small JSON arrays without Jackson (phase 1)
- **Decision:** recovery-code hash lists use a hand-rolled JSON array (hex values only) instead of adding
  a Jackson dependency; Spring Boot 4 ships Jackson 3 (`tools.jackson`), not `com.fasterxml`.
- **Reason:** Avoids a second Jackson generation for a trivial structure; parser tolerates jsonb spacing.
