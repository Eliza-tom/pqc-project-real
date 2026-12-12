# Devlog

Short weekly entries: what was built, what broke, what was learned. Newest first.

## 12 Dec 2026: design v2

- Wrote the design: per-reading eFuse-keyed seal, verify-before-every-signature ML-DSA-44 batching, slot-based crash-safe log, clock-honesty rules, gateway policy.
- Reviewed it adversarially. Main changes from v1:
  - Dropped two extra batch types (FLUSH, RECOVERY). Repeated USB commands or power cycling could use them to fill the log.
  - Made the clock-drift check cumulative per boot. The per-reading tolerance let an attacker slew a hidden 30 minutes back in about 14 h.
  - Torn slots in the middle of the log are now treated as tampering, not as ordinary power-cut damage.
  - Signing must include the FIPS 204 domain-separation prefix, or liboqs rejects the signatures.
- Next: ESP-IDF v5.5 toolchain, and the first interop test (ESP32-S3 signs → liboqs verifies).
