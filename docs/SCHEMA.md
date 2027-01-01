# Schema notes

Authoritative DDL: `server/src/main/resources/db/migration/V1__baseline.sql` (Flyway baseline).
This document explains the privacy-relevant choices; the SQL is the source of truth.

## Privacy mapping (brief section 2)
| Data | Column | Protection |
|---|---|---|
| Message recipient address | `messages.recipient_hmac` | HMAC-SHA256, server pepper; no plaintext column exists (tested) |
| Account email | `users.email_hmac` + `users.email_enc` | lookup by HMAC; plaintext envelope-encrypted (needed to send mail) |
| Login / poll tokens | `access_requests.token_hash`, `poll_token_hash` | SHA-256 of 256-bit random values |
| Match code | `access_requests.match_code_hash` | HMAC-SHA256 |
| Account password | `users.password_hash` | Argon2id encoded, per-user salt + server pepper |
| TOTP secret | `totp_secrets.secret_enc` | envelope encryption |
| TOTP recovery codes | `totp_secrets.recovery_code_hashes` | HMAC-SHA256 hashes only |
| SMTP password | `smtp_profiles.password_enc` | envelope encryption, recoverable for SMTP login |
| Key part B | `messages.b_encrypted` | envelope encryption; revoke/expiry = DELETE |
| Audit metadata | `audit_log.metadata` | JSONB, no content/keys/plaintext addresses (enforced by convention + phase 7 test) |
| IP addresses | `ip_log.ip` | retained max 7 days, purged by scheduled job |

## Plans (brief section 8, configurable in DB, never hardcoded)
Seeded rows: FREE (5 msg/month, 1 MiB, 3 days), PRO (500 msg/month, 15 MiB, 365 days),
TEAM (custom: NULL limits, per-subscription overrides). Payments not implemented:
`PaymentProvider` interface + manual admin override (`subscriptions.is_override`).

## Indexes for cleanup
`messages(expires_at)`, `access_requests(expires_at)`, `ip_log(created_at)`,
`audit_log(created_at)`, `daily_stats(day)`.
