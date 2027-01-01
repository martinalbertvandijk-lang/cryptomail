# Vendored dependencies

Policy: vanilla JS ES modules, no bundler, no build step. Post-quantum
primitives come from version-pinned, vendored copies of
`noble-post-quantum` and `noble-curves`; classical primitives come from
WebCrypto (AES-256-GCM, HKDF-SHA256, PBKDF2-SHA256, SHA-256).

| Library | Version | SHA-256 of vendored file(s) | Status |
|---|---|---|---|
| noble-post-quantum | TBD | TBD | TODO phase 3 |
| noble-curves | TBD | TBD | TODO phase 3 |
| eff-large-wordlist (7776 words) | EFF public list | TBD | TODO phase 3 (code C) |

Hashes are recorded here at vendoring time; CI verifies them (phase 3).
