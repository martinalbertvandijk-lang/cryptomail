# Vendored dependencies

Policy: vanilla JS ES modules, no bundler, no build step. Classical primitives come from
WebCrypto (AES-256-GCM, HKDF-SHA256, PBKDF2-SHA256, SHA-256). Post-quantum primitives come
from version-pinned, vendored copies of `noble-post-quantum` and `noble-curves` (phase 5).

| Library | Version | SHA-256 of vendored file(s) | Status |
|---|---|---|---|
| EFF large wordlist (7776 words) | EFF 2016 list | `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e` (eff_large_list.txt) | vendored in `vendor/` + `src/js/wordlist.js` |
| noble-post-quantum | TBD | TBD | TODO phase 5 |
| noble-curves | TBD | TBD | TODO phase 5 |

Wordlist source: EFF large list (diceware), mirrored copy with diceware indexes
(`11111 abacus` … `66666 zoom`); eff.org direct download was blocked in the build sandbox,
so the identical public list was taken from a public mirror (derblub/dictate). Hash recorded
above; CI can re-verify. noble library hashes are recorded at vendoring time (phase 5).
