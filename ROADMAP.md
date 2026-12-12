# Roadmap

Each item gets a checkbox when its exit check passes, and a link to the commit or result.

## M-1 · Design (Dec 2026)
- [x] Problem, threat model and design written
- [x] Design review: 36 issues found and fixed (v2)
- [x] ML-DSA-44 signing tested on the ESP32-S3 (early experiment)
- [x] DS18B20 reading working in ESP-IDF
- [ ] Formats frozen (tag `formats-v1`, 18 Dec)

## Week 1 (14–20 Dec): toolchain and interop
- [ ] ESP-IDF v5.5 + mldsa-native component
- [ ] Interop vector: signature made on the ESP32-S3 verifies in liboqs
- [ ] `record.c` and `seal.c` with host tests
- [ ] RAM model of NOR flash for host tests

## Week 2 (21–27 Dec): crash-safe log + hardware key
- [ ] `logstore.c`: slots, sector classifier, scanner (host-tested)
- [ ] Sealed records survive reboot on the board
- [ ] Root key burned to eFuse; read-protection confirmed
- [ ] **T1:** ML-DSA-44 timing (p50/p99/p99.9, stack)

## Week 3 (28 Dec–3 Jan) · M0: signed batches
- [ ] Verify-before-sign batching across boots
- [ ] Boot-time tail verification
- [ ] DS3231 + clock-honesty rules
- [ ] **T2:** exhaustive torn-write fuzz

## Week 4 (4–10 Jan) · M1: end to end
- [ ] USB `HELLO` / `DUMP`
- [ ] Gateway verifier + policy (Integrity + Green/Amber/Red)

## Week 5 (11–17 Jan) · M2: the attack demo
- [ ] **T4:** B3 signs the forged reading; B4 catches it (video)
- [ ] **T6 / T6b:** clock attacks
- [ ] Power-cut rig built and characterised on an oscilloscope

## Week 6 (18–27 Jan) · M3: measurements
- [ ] **T3:** ≥ 100 instrumented power cuts
- [ ] **T7:** storage cost table
- [ ] **T8:** overnight field run (stretch)

## M4 (by 5 Feb 2027)
- [ ] Report, results and demo video published here
