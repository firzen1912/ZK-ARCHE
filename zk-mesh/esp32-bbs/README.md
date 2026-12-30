# ESP32-S3 re-proof benchmark

Run `./check.sh` here with the same ESP Rust toolchain, ESP-IDF and espflash
as the EAD3 benchmark. It sources `~/export-esp.sh`, runs
`nice -n 19 cargo build --release -j 1`, saves the application image without
flashing, reports bytes excluding bootloader and partition table, and runs
the stable Rust host test on the exact fixture from the target build.
The host issues a disposable credential. Its secrets are embedded in plaintext.

The firmware prints two CSV blocks. Each skips three warm-ups and prints
100 rows of `round,present_us,nym_us`. The first discloses only the network
in the BBS proof. This experimental variant still uses period in the context
but does not prove that the signed period matches it. The second calls
the checkout's `presentation::prove`, which discloses network and period.
Only the second matches `verify_at`. Both use the same fixed context and
a SHA-256 session header prepared from the round number outside the timer.
The independent pseudonym must match each proof's pseudonym.

On the XIAO ESP32S3 Plus check PSRAM initialization, 240 MHz, heap before
and after, and the minimum remaining main stack in bytes (cumulative across
blocks, 131072 bytes configured). Check both blocks finish with no resets
and a final `# DONE`. CPU0 idle watchdog monitoring is disabled for long
proofs. Radio stays off. Use these inputs and RNG settings only for benchmarking.

## Build status

The Xtensa build is blocked by radium 0.7.0 assuming 64-bit atomics.
Even with the direct BLS dependency set to alloc-only, zkryptium 0.9.0
enables bls12_381_plus defaults (bits → ff → bitvec → radium).
Inspect with `cargo tree -e normal,features -i radium`. To exercise the
host path independently with a fresh fixture, run
`cargo +stable test --lib --target x86_64-unknown-linux-gnu -j 1 -- --nocapture`.

## Build status (2026-12-28, updated)

The Xtensa build works with `patches/radium` (radium 0.7.0 with "xtensa" added to its list of targets without
64-bit atomics; nothing else changed). Measured on a XIAO ESP32S3 Plus at 240 MHz (results/esp32/bbs_20261228_101* in
the paper data): one presentation as `presentation::prove` takes ~250 s and the pseudonym alone ~14.5 s. The cause is
base-field (Fp) arithmetic in bls12_381_plus on this 32-bit core: one Fp multiplication takes ~1.8 ms, against ~20 us
for a scalar-field multiplication. `opt-level = "s"` for bls12_381_plus made group operations ~22% faster; the stack is
in internal RAM. A Pi 5 proves the same presentation in ~44 ms (examples/present_bench.rs).
