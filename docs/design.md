# Design document — Post-Quantum Tamper-Evident Cold-Chain Logger (ESP32-S3)

*Design v2 · formats freeze 18 Dec 2026 · implementation in progress — see [ROADMAP](../ROADMAP.md).*

Scheduling, budget and course-specific sections of the internal plan are omitted, so numbering skips §2.

---

## 1. What the project is

Vaccine and pharma shipments carry temperature loggers. Their records decide whether a shipment is used or destroyed, so anyone handling the box has a reason to make a temperature excursion disappear from the record.

This logger makes such edits detectable:

- It reads a product probe and an air probe on a fixed period (60 s in FIELD mode, 2 s in DEMO mode).
- Every reading is **sealed** with a 16-byte chained HMAC tag and **committed crash-safely** to flash before the next reading is taken.
- Readings are **signed in batches of 64** with **ML-DSA-44 (FIPS 204)**. Before every signature, the device reads the covered records back from flash and **checks their seals**; it never signs data it has not verified.
- A Python **gateway** on a laptop pulls the log over USB, verifies everything and shows **Green / Amber / Red**, with a separate **Integrity: VERIFIED / BROKEN** line.

**Why batch?** An ML-DSA-44 signature is 2,420 B. Signing every reading costs 2,576 B per reading (3.71 MB a day at 60 s). Batching 64 brings the signed-format cost down to 87.5 B per reading.

**The problem batching creates:** the newest readings (up to 63) are always unsigned and stored on the device's own flash. If power is cut, an attacker with flash access can edit them before they are signed. A batch-only design then signs the edited data, and it verifies as genuine.

**How the seal closes it:** each reading carries an HMAC tag keyed from a root key that lives only in a read-protected eFuse, usable only through the chip's HMAC peripheral. Any edit breaks the tag. The device checks the tags at boot and before every signature, and refuses to sign anything that fails.

**Why both a seal and a signature?** The HMAC seal is cheap and quantum-resistant, but symmetric: anyone who can verify it can also forge it. The ML-DSA signature can be checked by anyone with the public key (receiver, auditor, regulator), and the public key cannot forge signatures.

**Why post-quantum now?** Cold-chain records are kept for years as regulatory evidence (21 CFR Part 11, EU GDP), and loggers stay in service for years.
- **NIST IR 8547** (final, October 2026) deprecates quantum-vulnerable signatures (RSA, ECDSA, EdDSA) after 2030 and disallows them after 2035.
- **India's DST roadmap** *Quantum-Safe Ecosystem in India* (final, May 2026) targets migration of critical information infrastructure by 2029 and enterprises by 2033.
- **NSA's CNSA 2.0** shows the same direction: new US national-security acquisitions must support PQC from 1 January 2027. CNSA 2.0 itself requires ML-DSA-87; this project uses ML-DSA-44 for storage reasons, and the `alg_id` field allows ML-DSA-87.

A record signed with ECDSA today could be forged once a large quantum computer exists; an ML-DSA signature is designed to stay unforgeable.

```
  PROBES & CLOCK              ESP32-S3 LOGGER                          LAPTOP GATEWAY
 -----------------     ----------------------------------       --------------------------
 Product probe --->    1. Read temps + clock (each period)       Verify batch signatures
 (glycol vial)         2. Clock-honesty checks                   Verify every seal + seq
 Air probe     --->    3. Build 24 B record, seal, commit        Check boot_id / baseline
 DS3231 clock  --->    4. Every 64: read back, verify seals,  -> Check gaps (2x period)
                          ML-DSA sign                            Check clock + temp profile
                       5. On DUMP: stream raw sectors            INTEGRITY + GREEN/AMBER/RED
 TEST RIG: Arduino Nano cuts power during flash writes (timing logged per cut);
           it can also set the DS3231 clock over I2C.
```

---

---

## 3. Threat model

**Attacker:** someone in the supply chain (transporter, warehouse) who has the box for hours and wants an excursion removed from the record.

| The attacker **can** | The attacker **cannot** (assumption) |
|---|---|
| Cut and restore power at any moment | Run their own code on the ESP32 (no reflashing, no JTAG) |
| Open the box; move, heat or cool the probes | Read the eFuse root key |
| Read, erase and rewrite **any data partition** (log, NVS) by direct flash access | Break SHA-256, HMAC or ML-DSA |
| Set the DS3231 clock over I²C, while running or while powered off | — |
| Send any command over the USB link, or impersonate the gateway | — |

**How production enforces the assumption:** Secure Boot V2, flash encryption for bootloader, partition table and app, download mode disabled and JTAG disabled through eFuses (see the ESP32-S3 security guide for the exact eFuse names).

The `evlog` partition is deliberately **not** encrypted. Its integrity comes from seals and signatures; confidentiality of readings is out of scope. This also keeps the 1-byte commit write possible: encrypted flash is written in 16-byte aligned blocks.

**Prototype:** only the HMAC root key is burned (read-protected). Download mode stays on, so `esptool.py read_flash` / `write_flash` stands in for direct flash access (an SPI clip on the flash chip). In production that path is physical, not USB. Because download mode is on, a prototype attacker *could* flash their own code; T4 explicitly assumes they use only flash read/write, as the threat model states.

**If the assumption fails** (attacker runs code on the chip): they can ask the HMAC peripheral for any derived key and forge records. The report states this limit.

**Out of scope:** side-channel and fault resistance, confidentiality, battery life, tamper-proof enclosure, product integrity (a valid signature proves the device measured a value, not that the vaccine was cold).

---

---

## 4. Keys

One root key per device, never stored outside the chip after burning. Every other key is derived from it.

```
eFuse BLOCK_KEY0  (purpose HMAC_UP, read-protected, unique per device)
   └── root

seal_key = HMAC-SHA256(root, "seal")       -> given to the gateway once, at provisioning
seed     = HMAC-SHA256(root, "mldsa44")    -> 32-byte ML-DSA-44 keygen seed; public key given to the gateway
k_boot   = HMAC-SHA256(seal_key, "boot" ‖ boot_id ‖ nonce)  -> new on every power-on
```

- `root` is used only through the HMAC peripheral: `esp_hmac_calculate(HMAC_KEY0, msg, len, out)` on **ESP-IDF v5.5.x**. ESP-IDF v6 replaced this API with PSA (`psa_mac_compute`), so the IDF version is pinned.
- **One function hides the key source:** `root_hmac(msg) -> 32 B`. On the board it calls the peripheral. In host tests it uses a fixed public test key. There is no NVS key path.
- **Burning (week 2, on the only board):**
  1. `python -c "import os;open('root.bin','wb').write(os.urandom(32))"`
  2. `espefuse burn-key BLOCK_KEY0 root.bin HMAC_UP` (older esptool: `espefuse.py burn_key …`)
  3. `espefuse summary`: BLOCK_KEY0 must show as read-protected. If not: `espefuse read-protect-efuse BLOCK_KEY0`.
  4. `shred -u root.bin`.

  Booting and reflashing are unaffected; KEY1–KEY5 stay free. **The burn cannot be undone.**
- The device can always re-derive any boot's `k_boot` from `root`, so the seal's protection rests on the root key being usable only inside the chip.
- The gateway holds `seal_key` and the public key. It verifies seals and signatures but **cannot derive the signing seed**.
- **Signing:** at each batch the device derives `seed` → `keypair_internal(pk, sk, seed)` (FIPS 204 `ML-DSA.KeyGen_internal`) → `signature_internal(sig, header, 99, pre, prelen, rnd = 32 zero bytes, sk, 0)`. Here `pre` is the FIPS 204 pure-ML-DSA prefix for an empty context, built with `prepare_domain_separation_prefix()`. Without it, liboqs rejects the signature. The device then wipes `seed`, `sk` and stack buffers with `mbedtls_platform_zeroize`. No private key is held between batches.
- `nonce` = 8 random bytes from `esp_fill_random()`, taken between `bootloader_random_enable()` and `bootloader_random_disable()` (RF is off; this enables the SAR-ADC entropy source). Stored in the boot record.
- **Provisioning** is a separate build (`CONFIG_PROVISION=y`): it erases `evlog`, prints `device_id`, `seal_key` and the public key once. It also **binds the probes**: with only the product probe connected it reads that ROM ID, then with both connected it finds the air probe. It stores both IDs in NVS and prints them and the expected `aux` for the gateway. NVS is attacker-writable, but rewriting the binding changes `aux`, which the gateway flags as "probe ID changed" (Red). The normal build has no command that exports keys or erases the log.

---

---

## 5. Data formats

All multi-byte fields are little-endian and serialized field by field. No C struct is hashed or written directly.

**Flag bits (16-bit `flags`):** b0 BOOT · b1 reserved (was DOOR) · b2 SENSOR_FAULT · b3 TIME_BACK · b4 TIME_JUMP · b5 LOG_FULL · b6 TAMPER_AT_BOOT · b7 CLOCK_OSF · b8–b15 = 0.

**`device_id` (8 B):** 6-byte base MAC from eFuse ‖ 2 zero bytes.

**Tamper rule (single source of truth):** when the device finds a verification failure (at boot or before a batch), it sets TAMPER_AT_BOOT on the **next record it writes** (the boot record at boot; the next reading while running). The pending window restarts **at that record**, so the record carrying the flag is itself covered by the next signature. The failed range, from the end of the last batch up to the record just **before** the flagged one, is never signed. The gateway accepts exactly one kind of seq skip between batches: `seq_first` of a batch may jump forward only to a record whose flags include TAMPER_AT_BOOT, and the skipped range is reported (Red).

**Sensor fault:** if a probe read fails (no presence pulse, scratchpad CRC error, or the power-on value 85.0 °C = `0x0550`), its temperature field is written as **`0x8000`** (INT16_MIN, never a real reading) and SENSOR_FAULT is set. The record is still sealed and committed, so the fault itself is evidence.

### 5.1 Reading record (24 B)

| Field | B | Notes |
|---|---|---|
| seq | 4 | Monotonic across the whole log; contiguous over VALID records |
| boot_id | 2 | Boot this record belongs to |
| flags | 2 | See flag bits |
| rtc_time | 4 | Unix seconds from the DS3231 |
| T_product | 2 | int16, 1/16 °C (DS18B20 native) |
| T_air | 2 | int16, 1/16 °C |
| aux | 8 | First 8 B of SHA-256(**bound** product ROM ID ‖ **bound** air ROM ID). Always the bound IDs, even when a probe is missing, so `aux` changes only if the binding itself is changed |

### 5.2 Boot record (24 B, flag BOOT set)

Written once per power-on as the first record of the boot. The parser tells it apart from a reading record by the BOOT flag.

| Field | B | Notes |
|---|---|---|
| seq | 4 | Last VALID seq + 1 |
| boot_id | 2 | Previous boot_id + 1 (first boot = 1) |
| flags | 2 | BOOT, plus CLOCK_OSF, TIME_BACK, TAMPER_AT_BOOT as applicable |
| rtc_time | 4 | DS3231 time at boot |
| period_s | 2 | Sampling period of this boot (2 or 60) |
| reset_reason | 1 | `esp_reset_reason()` |
| torn_count | 1 | Torn slots/frames found in the whole log by the boot scan (saturates at 255) |
| nonce | 8 | Per-boot random nonce used in `k_boot` |

`boot_id` comes from the log (last boot record + 1), not from NVS, so rewriting NVS cannot roll it back.

### 5.3 Seal

- `tag_i = first 16 B of HMAC-SHA256(k_boot(record_i), record_i ‖ tag_{i-1})`, where `i` runs over VALID records in seq order.
- A boot record chains from the tag of the last VALID record in the log (16 zero bytes on the first boot).
- In the B3 build the tag field is 16 zero bytes and no seal is checked anywhere.

### 5.4 Reading slot (64 B)

| Offset | B | Content |
|---|---|---|
| 0 | 2 | magic `0x5252` ("RR") |
| 2 | 1 | length = 24 |
| 3 | 24 | record |
| 27 | 16 | tag |
| 43 | 4 | CRC32 over bytes 0–42 |
| 47 | 1 | commit byte: `0xFF` erased → `0x00` written **last, in a separate flash write** |
| 48 | 16 | padding, never written (stays `0xFF`) |

Each 256-byte flash page holds 4 slots, so it gets up to 8 program operations (data + commit per slot). Standard SPI NOR allows this. **If the flash datasheet limits partial-page programs** (some ECC-equipped NOR does), the fallback is one slot per 256-byte page, padded with `0xFF`: 2 programs per page, same format, 16 slots per R sector, a quarter of the capacity (≈ 17 days FIELD). Decide this from `esptool flash-id` before 18 Dec.

Slot states:
- **EMPTY:** all 64 bytes `0xFF`.
- **VALID:** magic, length and CRC correct, commit byte exactly `0x00`.
- **TORN:** anything else. Never used, counted, never written again.

### 5.5 Batch frame (2,528 B)

`magic 0x4242 (2) · length (2) · header (99) · ML-DSA-44 signature (2,420) · CRC32 (4) · commit (1)`

Same commit rule as a reading slot: bytes 0–2,526 first, then the commit byte in a separate write.

| Header field | B | Notes |
|---|---|---|
| version | 1 | Format version = 1 |
| alg_id | 1 | 1 = ML-DSA-44; reserved for ML-DSA-65/87 or hybrid later |
| reason | 1 | 1 = FULL (n = 64), 2 = FINAL (n = 1–64, written once at LOG_FULL) |
| device_id | 8 | See §5 |
| boot_id | 2 | Boot during which the batch was **signed** |
| seq_first | 4 | First seq covered |
| n | 2 | Records covered, contiguous in seq; may include boot records and span several boots |
| batch_hash | 32 | SHA-256 over the stored `record ‖ tag` bytes of the n records, **read back from flash** |
| prev_batch_hash | 32 | SHA-256(previous batch header ‖ signature); zeros for the first batch |
| seal_tip | 16 | Tag of the last covered record |

The signature covers the 99-byte header (with the FIPS 204 empty-context prefix, §4). Each covered record is verified with its own boot's `k_boot`, rebuilt from that boot's boot record. Signing is **deterministic** (`rnd` = 32 zero bytes) so test vectors are reproducible.

### 5.6 Log layout (sector-based)

`evlog` is a sequence of 4 KB sectors, erased once at provisioning and never erased by the normal firmware. Nothing crosses a sector boundary. Sectors are taken in increasing order, so non-empty sectors form a prefix.

**Sector types** are decided by **one shared classifier**, implemented in `logstore.c` and `sectors.py` and tied together by golden vectors:
- **EMPTY sector:** all 4,096 bytes `0xFF`.
- **B sector:** bytes 0–1 equal the batch magic. Holds exactly one batch frame (VALID or TORN) at offset 0. Nothing else in it is read or written.
- **R sector:** any other non-empty sector. 64 reading slots, each EMPTY / VALID / TORN. (A frame torn before its magic was fully written is classified as an R sector. This is safe because both sides use the same classifier, and T2 covers the case.)

**Writer rules:**
1. Before every write, check the target slot or sector is EMPTY; if not, skip it.
2. The **current R sector** is the R sector holding the highest-seq VALID record. A reading goes into the slot after its last non-EMPTY slot. When it is full, the next reading goes into the first EMPTY sector.
3. A batch frame always goes into the first EMPTY sector. Readings then **continue in the current R sector** (its free slots are not abandoned).
4. A TORN slot or frame is skipped and never rewritten.
5. If a flash write returns an error, the device restarts (so any torn write is followed by a boot record).
6. **Log full:** when fewer than 3 EMPTY sectors remain, write a LOG_FULL record, sign a FINAL batch over the unsigned records and stop writing. The device never erases data on any command.

**Integrity rules (device at boot, and gateway):**
- VALID records must have **contiguous seq** and an **unbroken seal chain** (B4).
- Torn writes ≤ number of boot records. An honest power cut tears at most one write, and a boot always follows it. **A run of consecutive TORN slots in one sector counts as one torn write**, because one torn frame program can leave several torn slots in a sector the classifier reads as R. (Tearing VALID records is still caught by the contiguous-seq rule.)
- Any seq gap, chain break, missing boot record for a boot_id, or excess torn write is **tampering**.

**Scanner:** walk sectors from 0, classify, end of log = first EMPTY sector. The gateway also reports any non-empty sector after the end of log as "foreign data".

The boot scan reads one 4 KB sector at a time; a full 12 MB scan takes well under a second.

### 5.7 Partitions and storage (16 MB flash, N16R8)

```
# Name,    Type, SubType,  Offset,   Size
nvs,       data, nvs,      0x9000,   0x6000
phy_init,  data, phy,      0xF000,   0x1000
factory,   app,  factory,  0x10000,  0x200000
evlog,     data, 0x40,     0x210000, 0xC00000
coredump,  data, coredump, 0xE10000, 0x10000
```

Storage per 64 records:
- **Signed-format cost:** 48 B per reading + 2,528 B per batch = **87.5 B per reading** at N = 64; 2,576 B at N = 1.
- **On flash:** one R sector + one B sector = 8 KB per 64 records = 128 B per reading.
- 12 MB = 3,072 sectors = 1,536 R+B pairs = 98,304 records → **68.3 days at 60 s**, **54.6 h at 2 s**. Each boot costs one slot. The board is re-provisioned between test campaigns.

---

---

## 6. Firmware

- **ESP-IDF v5.5.x** (exact tag recorded in the README).
- **mldsa-native**, pinned commit, vendored as an ESP-IDF component with `MLD_CONFIG_PARAMETER_SET=44`.
- mbedTLS (bundled with v5.5) for SHA-256 / HMAC-SHA256 / zeroize.
- 1-Wire on RMT (existing DS18B20 code); DS3231 over I²C.
- One main task, stack 64 KB via `CONFIG_ESP_MAIN_TASK_STACK_SIZE`. mldsa-native allocates ~44 KB to sign ML-DSA-44; the T1 high-water mark confirms the margin. Fallback: `MLD_CONFIG_REDUCE_RAM`.
- The device stays awake in both modes.

**Coding notes (write them this way the first time):**
- `logstore.c` uses one `static` 4 KB sector buffer for scans and read-back, never a stack array (the 64 KB stack is mostly needed for signing).
- `ds18b20_rmt.c` issues one Skip ROM + Convert T for both probes, waits 750 ms once, then reads each scratchpad with **Match ROM using the bound ID**. It never assigns roles by search order. A missing or replaced probe means its bound ID doesn't answer → that field = `0x8000` + SENSOR_FAULT. Two sequential conversions would take 1.5 s.
- `ds3231.c`: every I²C transaction has a 50 ms timeout. On timeout or arbitration loss it resets the bus (ESP-IDF master bus reset) and retries once. It reads the time registers twice and accepts only matching reads (guards against a mid-write or seconds rollover). If the clock still can't be read, that period is skipped (no record), which shows as a gap. The logger must never block on I²C.
- `batch.c` restarts the pending window **at** the record carrying TAMPER_AT_BOOT (tamper rule, §5).

The core modules (`record`, `seal`, `logstore`, `batch`) are portable C behind a flash interface (`read / program / erase_sector`), so they compile on the laptop against a RAM model of NOR flash. In the model, program only clears bits (1 → 0) and erase sets a sector to `0xFF`. A cut program clears a random subset of the intended bits.

### 6.1 Boot (power-on)

1. Generate the nonce; derive `seal_key`.
2. Scan the log: classify sectors; collect VALID records and frames; count torn writes; find the last VALID batch, the end of log and the current R sector.
3. **Verify the unsigned tail** (every VALID record after the last batch's range): contiguous seq; each boot record present; seal chain correct, using each boot's `k_boot`; torn writes ≤ boot records.
   - All good → the tail stays pending for the next FULL batch.
   - Any failure → set TAMPER_AT_BOOT in this boot's boot record. The failed records are never signed; the pending window restarts **at** the boot record (tamper rule, §5).
4. Read the DS3231 (OSF → CLOCK_OSF; `rtc_time < last_time` → TIME_BACK). `boot_id` = previous + 1; derive `k_boot`; write the **boot record**, chained from the last VALID tag.
5. If ≥ 64 verified records are pending, sign FULL batches now (§6.2 step 4).
6. Keep `{k_boot, last_tag, seq, last_time, rtc_boot, timer_boot, pending_count}` in RAM.

### 6.2 Every period (scheduled by `esp_timer`)

1. Start a conversion on both DS18B20s (12-bit, 750 ms); then read both probes and the DS3231.
2. Clock-honesty checks (§6.4); set flags.
3. Build the record, seal it, write slot bytes 0–46, then the commit byte. The **WIP pin** is high around every flash program call.
4. When 64 records are pending: read them back from flash, **verify their seals** (each with its own boot's `k_boot`), compute `batch_hash`, derive `seed`, keygen, sign, wipe, write the frame (**FULL**). If verification fails: do not sign; set TAMPER_AT_BOOT in the next reading and restart the pending window **at** that reading (tamper rule, §5).
5. Handle any gateway command on USB.

If a period overruns (a long signature), the next reading takes the next free slot. The gateway tolerates up to one missed slot (§7).

### 6.3 Upload protocol (USB Serial/JTAG port)

- `HELLO` → device_id, firmware hash, boot_id, current seq, DS3231 time, index of the last used sector, pending count.
- `DUMP FROM <sector>` → stream sectors `<sector>` … end of log as raw 4 KB chunks, each prefixed with its sector index and followed by a CRC32. DUMP is read-only and signs nothing.
- No other commands in the normal build: no erase, no time setting, no key export, no sign-now. Debug logs go to the UART port.

The gateway, the attack scripts and `esptool.py read_flash` images all use the same raw sector format and parser.

### 6.4 Clock-honesty rules

- **TIME_BACK:** `rtc_time < last_time` (`last_time` = time of the last VALID record, from the log at boot or from RAM while running).
- **TIME_JUMP (cumulative per boot):** set when `|(rtc_now − rtc_boot) − (timer_now − timer_boot)| > 2 s + 100 ppm × (timer_now − timer_boot)`. `esp_timer` runs from the crystal. The honest divergence of a 2 ppm DS3231 and a ~10 ppm crystal is about 0.5 s over 12 h, well inside the allowance (2.4 s after 1 h, 6.3 s after 12 h).
- **Offset at upload:** the gateway requires the device clock within **120 s** of its own clock.

**What the rules guarantee (the clock bound):**

> hidden time ≤ total visible gap + 120 s + Σ over boots (2 s + 100 ppm × boot length)

Why:
- **Within a boot**, the cumulative check limits how far the clock can be slewed.
- **While powered off**, an attacker can set the clock back by up to the off time. That hides the off period, but leaves the device clock **lagging** real time by the hidden amount.
- **The lag can only be removed** by jumping the clock forward during a later off period, which appears as a visible gap, or by in-boot slew, which is bounded. At upload, any remaining lag must be ≤ 120 s.

So the **total** gap is trustworthy; the **location** of a gap is not, because it can be moved to a harmless time. Deleting readings from the end of the log, signed or not, is covered by the same bound.

### 6.5 Builds and modes

| Build | Meaning |
|---|---|
| B4 (default) | Batch signatures + per-reading seal; seals verified at boot and before every signature |
| B3 (`CONFIG_LOGGER_SEAL=n`) | Batch signatures only; tag field zero; signs whatever is on flash |
| B2 | Sign every reading (N = 1); cost calculated, not built |

A jumper read at boot selects the mode. It changes only the period, which is recorded in each boot record.

| Mode | Period | N | Used for |
|---|---|---|---|
| DEMO | 2 s | 64 (a batch every 128 s) | Live demo, power cuts, tamper tests |
| FIELD | 60 s | 64 | Overnight run, storage numbers |

### 6.6 Pins (ESP32-S3-DevKitC-1 N16R8 clone: check the silkscreen first)

| Signal | GPIO |
|---|---|
| 1-Wire (both DS18B20) | 4 |
| I²C SDA / SCL (DS3231) | 8 / 9 |
| Mode jumper | 6 (internal pull-up) |
| WIP to cut rig | 7 |

Avoid strapping pins 0/3/45/46, GPIO 35–37 (octal PSRAM), 19/20 (USB) and 43/44 (UART0).

---

---

## 7. Gateway

- Python 3, Linux, `pyserial`, `liboqs-python` built against **liboqs 0.16.0**, whose default ML-DSA implementation is mldsa-native, the same code as the firmware. Check with `oqs.oqs_version()`.
- Per device it stores: `seal_key`, the public key, `max_boot_id_seen`, `last_verified_seq`, the tag at `last_verified_seq` (B4), the hash of the last verified batch, and every raw dump.
- Output: a CLI report plus a JSON file next to the raw dump.

**Checks on every upload:**

1. Sector and frame format with the shared classifier: magic, length, CRC, commit. Torn writes are counted and never used. Non-empty sectors after the end of log are reported.
2. **Integrity (B4):**
   - VALID records have contiguous seq.
   - Every seal tag verifies (with `k_boot` rebuilt per boot), chained across boots.
   - Every boot_id has a boot record.
   - Torn writes ≤ boot records.
3. Every batch:
   - known `alg_id` and a valid ML-DSA-44 signature;
   - `batch_hash` recomputed from the stored records;
   - `seal_tip` matches;
   - the `prev_batch_hash` chain is unbroken;
   - seq ranges are contiguous, except the one skip the tamper rule allows: a batch's `seq_first` may jump forward only to a record with TAMPER_AT_BOOT set; the skipped range before it is reported and makes the upload Red.
4. **Baseline** (if a previous upload exists):
   - `boot_id` never below `max_boot_id_seen`;
   - the record at `last_verified_seq` is still present with the same tag (B4) and the last verified batch is unchanged.
   - Without a previous upload this check is impossible → "no baseline".
5. **Gaps:** within a boot, gap = Σ max(0, Δt − 2 × period_s) over consecutive readings. Across a boot, the off time counts as gap. Total = **visible gap**.
6. Device clock within 120 s of the gateway clock.
7. T_product within the active profile, and the probe-ID hash constant. A reading with `T_product = 0x8000` (SENSOR_FAULT) is **not** a temperature: its period counts as **gap time**. A fault on the air probe only is reported, not coloured.
8. Pending records: a seal-verified tail of < 64 records is normal (reported as "n readings sealed, awaiting next batch"). In B3 the tail cannot be checked → "unsealed tail".

**Profiles:** FIELD = 2–8 °C. DEMO = 10–35 °C (the demo room is ~30 °C; an excursion is made by putting the vial in warm water). The profile is printed on every report.

**Output, line 1:** `INTEGRITY: VERIFIED` or `INTEGRITY: BROKEN (<reason>)`. Line 2: the colour.

| State | Any of these |
|---|---|
| **Red** | Integrity broken (signature, seal, seq gap, chain break, missing boot record, excess torn writes) · boot_id rollback or baseline data changed/missing · TIME_BACK / TIME_JUMP / TAMPER_AT_BOOT · clock offset > 120 s · T_product out of profile · probe ID changed · **total gap > 30 min** |
| **Amber** | Gap > 0 and ≤ 30 min · boot record after the last verified upload · no baseline (first upload) · CLOCK_OSF · LOG_FULL · torn writes found (within the rule) · unsealed tail (B3) · > 64 pending records |
| **Green** | Everything above passes, a baseline exists, no new boot, no gap |

**Amber means hold for review, never automatic release.** A gap of up to 30 minutes can hide up to 30 minutes (plus the §6.4 slack); the report says so.

**Trust note:** the gateway holds `seal_key`, so seals protect against field attackers only. Signed batches can be verified by anyone with the public key, including parties who do not trust the gateway. The newest < 64 readings become third-party verifiable only once their batch is signed.

---

---

## 8. Evaluation

Same board, ESP-IDF version and CPU clock for every build.

**Security metric:** undetected alteration of a reading after a power cut. B3: up to 63 readings (the open batch). B4: target 0.

| ID | Tier | Test | Output / expected |
|---|---|---|---|
| T1 | MUST | ML-DSA-44: interop vector + 10,000 signatures over random 99-byte headers with a fixed key, 240 MHz, `-O2` | p50 / p99 / p99.9 sign time, keygen time, verify time, stack high-water mark. Compared with arXiv 2603.19340 (RP2040) and published Cortex-M4 cycle counts, method per ePrint 2026/1333 |
| T2 | MUST | Host torn-write fuzz: RAM NOR model; cut at every byte of every write (slot data, commit, every frame chunk); a cut program clears a random subset of the intended bits; then scanner + boot logic + gateway parser | 0 corrupt records accepted; 0 committed records lost; torn ≤ boots always holds |
| T3 | MUST (100) / SHOULD (300) | Instrumented power cuts, DEMO mode, delay uniform in [0, W] | k = cuts classified in-write by timing; committed records lost (target 0); corrupt accepted (target 0); torn writes found; report "0 of k, 95 % bound ≈ 3/k" |
| T4 | MUST | Tamper demo (attacker uses flash read/write only, §3): make an excursion, cut power before its batch closes, `read_flash` the log, rewrite the excursion temperatures (recomputing CRC), `write_flash`, reboot, let the next batch close, upload | **B3:** `INTEGRITY: VERIFIED`, no excursion listed, Amber (new boot) — the edit was signed and accepted. **B4:** `INTEGRITY: BROKEN (seal)`, TAMPER_AT_BOOT, **Red**. Notes: cut within 60 s of the excursion so it is still pending (`HELLO` shows the pending count). Over USB, the firmware boots once before esptool enters download mode; that extra boot is harmless (an SPI-clip attacker would skip it) |
| T5 | SHOULD | Attack scripts on dumped images: edit a signed reading · edit an unsealed/unsigned reading · tear tail records by clearing CRC bits · delete the tail · replay an older image / roll back boot_id | Red · Red · Red (seq gap) · Amber/Red by gap · Red with baseline, Amber ("no baseline") without |
| T6 | MUST | Clock set back 1 h by the Nano **while running** | Red (TIME_BACK) |
| T6b | MUST | **While powered off:** set the DS3231 to `last_time + period`, then try to slew back while running | No gap at first; TIME_JUMP fires once the slew exceeds 2 s + 100 ppm, or the 120 s offset fails at upload → Red; measured hidden time vs bound |
| T7 | MUST | Bytes per reading for N = 1, 8, 32, 64, 128 | 2,576 / 364 / 127 / 87.5 / 67.8 B (calculated; N = 64 measured from a dump; N = 128 calculated only) |
| T8 | SHOULD | Overnight FIELD run (≥ 12 h, 60 s), with a baseline upload at the start | Green at the end; zero false TIME_JUMP; DS3231 vs gateway offset |

Every result is saved with its raw CSV, the firmware commit hash and the board ID.

---

---

## 9. Hardware

| Part | Connection / notes |
|---|---|
| ESP32-S3-DevKitC-1 N16R8 (clone, on hand) | Receives the burned eFuse key in week 2. Check pinout and flash part (`esptool flash-id`) first |
| ESP32-S3-DevKitC-1 N16R8 (spare, bought) | Insurance against a fried board before the demo. Stays unburned until needed; if the main board dies, burn its own key and re-provision (gateway gets the new `seal_key` and public key) |
| 2 × DS18B20 (+ 1 spare) | One 1-Wire bus, 4.7 kΩ pull-up to 3V3. Product probe in a sealed glycol vial; air probe hangs free. Calibrate both in ice water (0 °C). Accuracy ±0.5 °C |
| DS3231 (ZS-042) + CR2032 | I²C at 3.3 V (the module has its own 4.7 kΩ pull-ups). Remove the ~200 Ω charging resistor when using a non-rechargeable CR2032 |
| Mode jumper | GPIO6 to GND = FIELD |
| WIP pin | GPIO7 to the rig |

### Power-cut rig

- **Supply:** 3.3 V from a bench supply, or an AMS1117-3.3 module fed by a USB charger, into the devkit's 3V3 pin through a high-side **AO3401** P-MOSFET. 3V3-pin power and USB are mutually exclusive, so the ESP's USB is unplugged during cut runs and reconnected (with the 3.3 V supply removed) for the upload.
- **Wiring safety rules:**
  - Every sensor supply and pull-up (DS18B20 VDD and the 4.7 kΩ 1-Wire pull-up, DS3231 VCC) goes to the **devkit's 3V3 pin**, the switched side of the MOSFET, never to the bench-supply side. Otherwise the sensors back-power the ESP through its I/O pins, the chip never fully browns out, and every cut result is invalid.
  - The 5 V Nano **never drives an ESP net**. WIP goes ESP → Nano only, through 1 kΩ. The Nano's I²C pins stay open-drain with internal pull-ups off. The ₹30 BSS138 level-shifter module goes on the WIP and I²C lines. Its **LV pin goes to the devkit's 3V3 pin (switched side)** and its HV pin to the Nano's 5 V. LV on the bench side would back-power the ESP through the module's pull-ups.
  - Check with a multimeter, before connecting the ESP, that no Nano pin on an ESP net reads above 3.3 V.
- **Switch:** 10 kΩ gate-to-source pull-up (off by default). BC547 pulls the gate low; base through 1 kΩ from Nano D2. Nano HIGH = power on.
- **Bleeder:** 220 Ω across 3V3–GND (15 mA, 49 mW).
- **Sensing:** Nano D3 ← WIP (1 kΩ series) to timestamp the WIP rise; Nano A0 ← 3V3 rail to time the collapse. Common ground. The WIP level is not trusted once the rail falls: a 5 V Nano needs ≥ 3.0 V for HIGH.
- **Characterisation first:** with the lab oscilloscope (CH1 WIP, CH2 3V3), measure on 10 cuts the data-write WIP width W_data, the commit-write width W_commit, and the time from cut to 3V3 < 2.8 V (t_collapse).
- **Cut loop:** on a WIP rising edge, wait a random delay uniform in [0, W_data], cut, sample the rail until < 2.8 V, log `cut#, delay, t_collapse`, restore power after 2 s, skip the next 3 s. A cut counts as **in-write** if delay + t_collapse < W (as measured). Report k, the number of in-write cuts, separately from the total, and the torn writes actually found by the next boot scan. These differ because the brownout reset stops the CPU while the flash chip may finish its current program.
- **Clock attacks:** the Nano writes the DS3231 over I²C with `Wire` internal pull-ups **disabled**. T6: while the ESP runs (the ESP retries a failed clock read next period). T6b: with the ESP powered off, the DS3231 module is moved from the ESP header to the Nano, set, and moved back. The Nano is disconnected from I²C during T3.
- **Fallback:** if the rig is not ready by 20 Jan, run 50 manual power cuts (unplug/replug) and report losses and acceptances without k. T2 still gives full cut coverage.

---

---

## 10. Contribution and related work

**Novelty statement:**
> Batching ML-DSA signatures leaves the newest readings unsigned on the device's own flash. Related designs either move records off the device before they are authenticated (AMORT-V1, on Raspberry Pi with a TPM) or protect the unsigned tail only with a hash chain or not at all. On a commodity ESP32-S3 without a TPM or TEE, we show that a batch-only logger signs an edited reading after a power cut, and that an eFuse-rooted 16-byte per-reading seal, verified before every signature, makes the edit detectable. We support this with k instrumented in-write power cuts, an exhaustive host torn-write fuzz, and a stated bound on clock manipulation (hidden time ≤ visible gap + 120 s + 2 s per boot + 100 ppm).

The contribution is a measured system, a characterised failure mode and a clock bound, not a new cryptographic scheme. The words "first" and "novel scheme" are not used.

| Work | Relation |
|---|---|
| Schneier & Kelsey (1998/99); Bellare & Yee | Chained, forward-secure MAC logs (the seal's basis) |
| FssAgg, LogFAS | Aggregate / forward-secure logging |
| EmLog (arXiv 1712.03943) | TEE-based tamper-resistant logging for constrained devices; names power-loss resilience, public verifiability and truncation resistance as goals. We meet these goals without a TEE, using an eFuse key |
| OSLO, Nouma & Yavuz (IoTDI 2023) | Compact signatures for IoT logs and archival ("cold") storage |
| HASES, Nouma & Yavuz (ICC 2023) | Post-quantum forward-secure signatures for low-end IoT |
| arXiv 2611.08108 (device-signed Merkle roots) | Batches PQ signatures for IoT data on Ethereum; notes delayed authentication and lost buffered records; signatures only, no per-record MACs; no IoT hardware measured |
| arXiv 2612.16739 (QEdgeChainDB) | ML-DSA-65 signed batching for IoT edge ledgers; evaluated on a 16-CPU host (abstract read; body to be read in week 1) |
| arXiv 2611.07476 (AMORT-V1) | **Closest mechanism:** 16-B truncated HMAC per report + ML-DSA-65 checkpoints + restart tests, on Raspberry Pi 5 with a TPM; tags checked by the controller on arrival. Difference: we protect data that stays on an MCU's flash across power loss, without a TPM, and refuse to sign unverified data |
| tamperlog (GitHub) | Lists the hash-chain-only unsigned tail as a known gap |
| Espressif esp-pqc (Oct 2026) | ML-DSA-65 / hybrid TLS and PQ boot verification on Espressif chips (not ESP32-S3 specific) |
| ePrint 2026/2384; mldsa-esp32 | PQC on ESP32-S3 / ESP32 |
| ePrint 2026/1333; arXiv 2603.19340 | ML-DSA benchmarking methodology (variance, percentiles) |

If QEdgeChainDB's body shows that it already protects a device-resident tail under power loss, the novelty statement narrows to the MCU/no-TPM setting and the measurements.

**Why ML-DSA-44:**
- It is the final FIPS 204 standard.
- It comes from a maintained library: mldsa-native, the liboqs default, with CBMC proofs of memory safety for its C code.
- It is stateless, so a power cut cannot cause key reuse (unlike stateful LMS/XMSS).
- It is simpler on an MCU than Falcon's floating-point signing.
- It has the smallest ML-DSA signature, which matters for storage.

CNSA 2.0 and esp-pqc use larger parameter sets (ML-DSA-87, ML-DSA-65); `alg_id` allows them without changing the log format.

---

---

## 11. Attack → defence summary

| Attack | Caught by | Gateway state |
|---|---|---|
| Unplug the product probe during an excursion | SENSOR_FAULT readings count as gap time | Amber (≤ 30 min) / Red |
| Edit a signed reading | Batch signature + seal | Red |
| Edit an unsigned reading after a power cut | Seal chain (key usable only inside the chip) | Red |
| Get the device to sign edited records | Verify-before-every-sign → TAMPER_AT_BOOT | Red |
| Turn excursion records into torn slots | Contiguous-seq + chain rule; torn ≤ boots | Red |
| Delete or tear a boot record | That boot's records can't be verified | Red |
| Delete the most recent readings | Missing time (clock bound, §6.4); baseline record must still be present | Amber (≤ 30 min) / Red |
| Set the clock back or forward while running | TIME_BACK / cumulative TIME_JUMP | Red |
| Set the clock back while powered off, then slew | Cumulative TIME_JUMP + 120 s offset; hidden time bounded by the visible gap | Red, or Amber/Red by gap |
| Roll back boot_id / replay an older log | boot_id from the log; baseline at the gateway | Red with baseline; Amber ("no baseline") on a first upload |
| Reorder or drop batches | seq + `prev_batch_hash` | Red |
| Swap a probe | Probe-ID hash in every record | Red (a cloned ROM ID defeats it; limitation) |
| Fake gateway on the USB link | DUMP is read-only; no erase, time, key or sign commands | No effect |
| Power-cycle to exhaust the log | Each boot costs one 64-B slot | Visible as many new boots (Amber) |
| Torn write from a power cut | Commit byte + CRC + fixed slots | Ignored and counted (Amber) |
| Probe moved into ice | Not detected (physical attack on the sensor) | Limitation |
| Reflash firmware / JTAG | Out of scope; prevented in production by eFuses | — |

---

---

## References

All checked on 12 Dec 2026 unless marked.

- FIPS 204, ML-DSA: https://csrc.nist.gov/pubs/fips/204/final *(standard; not re-fetched)*
- NIST IR 8547 (final, Oct 2026): https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- India DST, Quantum-Safe Ecosystem in India (May 2026): https://dst.gov.in/quantum-safe-ecosystem-in-india
- CNSA 2.0 (Jan 2027 acquisition gate, ML-DSA-87) — secondary summary: https://postquantum.com/cnsa-2-0/2027-procurement-gate/ *(cite NSA's CNSA 2.0 FAQ in the report; not fetched here)*
- mldsa-native: https://github.com/pq-code-package/mldsa-native (API: `mldsa/mldsa_native.h`)
- mldsa-esp32: https://github.com/NeuraiProject/mldsa-esp32
- liboqs 0.16.0 release notes: https://raw.githubusercontent.com/open-quantum-safe/liboqs/0.16.0/RELEASE.md
- ESP-IDF HMAC (switch the docs version to v5.5): https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/peripherals/hmac.html
- ESP-IDF v6.0 security migration (why v5.5 is pinned): https://docs.espressif.com/projects/esp-idf/en/v6.0.1/esp32s3/migration-guides/release-6.x/6.0/security.html
- espefuse burn-key (ESP32-S3): https://docs.espressif.com/projects/esptool/en/latest/esp32s3/espefuse/burn-key-cmd.html
- ESP-IDF flash encryption (ESP32-S3): https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/security/flash-encryption.html
- ESP-IDF random number generation (ESP32-S3): https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/random.html
- ESP32-S3-DevKitC-1 user guide: https://docs.espressif.com/projects/esp-dev-kits/en/latest/esp32s3/esp32-s3-devkitc-1/user_guide.html
- Espressif esp-pqc (Oct 2026): https://developer.espressif.com/blog/2026/10/esp32-post-quantum-cryptography/
- ePrint 2026/2384 — PQC benchmarking framework on ESP32-S3: https://eprint.iacr.org/2026/2384
- ePrint 2026/1333 — Pitfalls in ML-DSA benchmarking: https://eprint.iacr.org/2026/1333
- arXiv 2603.19340 — ML-KEM / ML-DSA on RP2040: https://arxiv.org/abs/2603.19340
- arXiv 2611.08108 — PQ authentication of IoT data, device-signed Merkle roots: https://arxiv.org/pdf/2611.08108
- arXiv 2612.16739 — QEdgeChainDB: https://arxiv.org/abs/2612.16739 *(abstract only)*
- arXiv 2611.07476 — AMORT-V1: https://arxiv.org/pdf/2611.07476
- EmLog: https://arxiv.org/pdf/1712.03943
- tamperlog: https://github.com/Aolost/tamperlog
- OSLO (Nouma & Yavuz, IoTDI 2023): https://par.nsf.gov/biblio/10486661
- HASES (Nouma & Yavuz, ICC 2023): https://cse.usf.edu/~attilaayavuz/article/23/HASES_ICC2023NoumaYavuz.pdf
- AO3401 datasheet: https://www.aosmd.com/pdfs/datasheet/AO3401.pdf
- Accountability of Things (LogFAS survey): https://arxiv.org/pdf/2308.05557 *(not re-fetched)*
