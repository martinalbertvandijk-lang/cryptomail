# Threat model

TODO(phase 7): full threat-model document — assets, adversaries (malicious sender,
malicious network, compromised mail provider, curious server operator, malicious insider
with database access), trust boundaries (browser <-> server <-> SMTP), mitigations mapped
to brief section 2 invariants, and residual risks (e.g. sender controls plaintext before
encryption; recipient's browser compromise; metadata visible to SMTP provider).

Interim notes (phase 0):
- The server is deliberately unable to decrypt: A only in message.html, C nowhere, B
  released only after mailbox verification + number matching.
- Mail providers see recipient addresses and the message.html attachment (ciphertext + A).
  They do NOT see B or C, so they cannot decrypt either.
- Open registration abuse: rate limits, disposable-domain blocklist, account-age limits,
  admin suspend, abuse-report links (brief section 7) — implemented in phases 1/7.
