# PQ Cold-Chain Logger

**A tamper-evident vaccine temperature logger on a ₹1,200 microcontroller, signed with post-quantum ML-DSA (FIPS 204), that stays honest through power cuts.**

> **Status:** 🚧 design reviewed, formats freeze 18 Dec 2026, implementation in progress. See [ROADMAP.md](ROADMAP.md) and the [devlog](docs/devlog.md).
> Results are added only after they are measured.

---

## The problem

Vaccine shipments carry temperature loggers, and their records decide whether a shipment is used or destroyed. Anyone handling the box has a reason to make a temperature excursion disappear.

Signing every reading with a post-quantum signature is too expensive: an ML-DSA-44 signature is 2,420 bytes. So loggers **batch**: they sign 64 readings at once, which brings the cost to about 88 bytes per reading.

Batching leaves a gap. **The newest readings sit unsigned on the device's own flash.** Cut the power, edit them with a flash programmer, power back on, and a batch-only design signs the forgery as genuine.

## The approach

```
 reading ──► seal (16-B chained HMAC, key from eFuse) ──► crash-safe commit to flash
                                                                  │
                         every 64 readings: read back ◄───────────┘
                         verify every seal ──► ML-DSA-44 sign ──► signed batch
                         (refuse to sign anything that fails)
```

- **Per-reading seal:** a 16-byte HMAC chain keyed from a root key in a read-protected eFuse, usable only by the ESP32-S3's HMAC peripheral. Editing a reading breaks the chain.
- **Verify before every signature:** the device re-reads each batch from flash and checks every seal before signing, so it never signs data it hasn't verified.
- **Power-fail-safe log:** fixed 64-byte slots with a CRC and a separately written commit byte. A torn write is detected and ignored, never trusted.
- **Clock honesty:** a cumulative drift check against the crystal timer, plus a gateway clock check, bounds how much time an attacker can hide by playing with the RTC: *hidden time ≤ visible gap + 120 s + 2 s per boot (+100 ppm)*.
- **Python gateway:** pulls the raw log over USB and verifies signatures, seals, sequence continuity, gaps and the clock. It reports `INTEGRITY: VERIFIED/BROKEN` and **Green / Amber / Red**.

## The experiment this repo is built around

The same board runs two builds:

| Build | What it does | After a power cut + flash edit |
|---|---|---|
| **B3** (batch signatures only) | Signs whatever is on flash | Edit is **signed and accepted** (fooled) |
| **B4** (batch + verified seal) | Verifies seals before signing | Edit **detected → Red** |

Measured with instrumented power cuts timed against flash writes (oscilloscope-characterised), an exhaustive host-side torn-write fuzz, and scripted tamper and clock attacks.

## Numbers (from the design; [`tools/format_math.py`](tools/format_math.py))

| | Value |
|---|---|
| Signature (ML-DSA-44) | 2,420 B |
| Cost per reading, signing each | 2,576 B |
| Cost per reading, batches of 64 | **87.5 B** |
| Log capacity (12 MB) | 98,304 readings ≈ 68 days at 1/min |
| Root key | eFuse, read-protected, never leaves the chip |

## Threat model (short)

The attacker controls the box for hours: they can cut power, read and rewrite the flash data partition, set the RTC over I²C and talk on the USB link. They **cannot** run their own code on the chip (in production: Secure Boot, flash encryption, download mode and JTAG disabled). Full model: [docs/design.md §3](docs/design.md).

**Out of scope (stated, not hidden):**
- physically moving the probe;
- side channels;
- confidentiality;
- gaps of up to 30 min (shown as Amber, never Green);
- the gateway can forge seals (third parties rely on the signatures).

## Hardware

ESP32-S3-DevKitC-1 (N16R8) · 2 × DS18B20 (product probe in a glycol vial, air probe) · DS3231 RTC · Arduino Nano + AO3401 power-cut rig · laptop gateway.

## Stack

ESP-IDF v5.5 · [mldsa-native](https://github.com/pq-code-package/mldsa-native) (ML-DSA-44) · mbedTLS · Python 3 · [liboqs](https://github.com/open-quantum-safe/liboqs) 0.16.0 for verification.

## Repository layout

| Path | Contents | Status |
|---|---|---|
| `docs/design.md` | Full design: keys, formats, firmware, gateway, evaluation | ✅ v2 |
| `tools/format_math.py` | Checks every size and bound in the design | ✅ |
| `firmware/` | ESP-IDF project (`partitions.csv` now; code from week 1) | 🚧 |
| `host_tests/`, `gateway/`, `vectors/`, `rig/`, `attacks/`, `results/` | Added as each part is built | ⏳ |

## Related work

Closest is **AMORT-V1** (arXiv 2611.07476), which pairs per-report HMAC tags with ML-DSA checkpoints on Raspberry Pi with a TPM and checks the tags when reports arrive at a controller. This project protects readings that **stay on a microcontroller's own flash through power loss, without a TPM**. Full list: [docs/design.md §10](docs/design.md).

## Author

**Eliza Tom Thevary**: Design, firmware, gateway, test rig and evaluation.

Final-year ECE project, Amal Jyothi College of Engineering, 2026–27.

## License

MIT (see [LICENSE](LICENSE)). Third-party code keeps its own license (e.g. mldsa-native under `firmware/components/mldsa_native/`).
