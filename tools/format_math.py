"""Design arithmetic for the PQ cold-chain logger: record/slot/frame sizes,
storage cost per reading, log capacity, and the clock-rule allowance.
Run: python3 tools/format_math.py
"""
SIG = 2420  # FIPS 204 ML-DSA-44 signature bytes

reading = dict(seq=4, boot_id=2, flags=2, rtc_time=4, T_product=2, T_air=2, aux=8)
boot = dict(seq=4, boot_id=2, flags=2, rtc_time=4, period_s=2, reset_reason=1, torn_count=1, nonce=8)
assert sum(reading.values()) == sum(boot.values()) == 24

slot = dict(magic=2, length=1, record=24, tag=16, crc=4, commit=1)
slot_used = sum(slot.values())
assert slot_used == 48  # + 16 B padding = 64 B slot

hdr = dict(version=1, alg_id=1, reason=1, device_id=8, boot_id=2, seq_first=4, n=2,
           batch_hash=32, prev_batch_hash=32, seal_tip=16)
H = sum(hdr.values())
frame = 2 + 2 + H + SIG + 4 + 1
assert H == 99 and frame == 2528 and frame <= 4096
print(f"record 24 B | slot {slot_used}+16 B | header {H} B | frame {frame} B")

print("\nSigned-format bytes per reading (batch size N):")
for N in (1, 8, 32, 64, 128):
    print(f"  N={N:3d}: {slot_used + frame / N:8.1f} B")
print(f"  N=1 at 60 s: {1440 * (slot_used + frame) / 1e6:.2f} MB/day")

sectors = 0xC00000 // 4096
records = sectors // 2 * 64
print(f"\nevlog: {sectors} sectors, {records} records")
print(f"  FIELD (60 s): {records * 60 / 86400:.1f} days   DEMO (2 s): {records * 2 / 3600:.1f} h")

print("\nCumulative TIME_JUMP allowance (2 s + 100 ppm of time since boot):")
for h in (1, 12, 120):
    print(f"  after {h:3d} h: {2 + 100e-6 * h * 3600:5.1f} s")
print(f"  honest DS3231 vs crystal divergence over 12 h at 12 ppm: {12e-6 * 12 * 3600:.2f} s")

print("\nZero failures in N cuts -> 95% upper bound on failure rate:")
for N in (50, 100, 300):
    print(f"  N={N}: {100 * (1 - 0.05 ** (1 / N)):.2f}%")
