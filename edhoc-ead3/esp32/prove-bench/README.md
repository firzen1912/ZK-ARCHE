# Two-role proof benchmark

Source the toolchain once per shell with `source ~/export-esp.sh`. From
`esp32/prove-bench`, enter one of `s3-lora`, `c6-thread` or `c6-zigbee`
and build from that crate's directory so Cargo picks up its target and toolchain.

```sh
cargo build --release
```

For the S3 with a 32 KiB instruction cache, run this from `s3-lora`.

```sh
ESP_IDF_SDKCONFIG_DEFAULTS="$PWD/sdkconfig.defaults;$PWD/sdkconfig.icache32" CARGO_TARGET_DIR=target-icache32 cargo build --release
```

The patched esp-idf-sys 0.39 parses the defaults as a semicolon-separated
list. The separate target directory keeps the generated SDK configurations
independent. Both S3 builds use 32-byte instruction cache lines. The default
uses 16 KiB of instruction cache and 32 KiB of data cache. The variant uses
32 KiB of instruction cache and 64 KiB of
data cache. Timing differences may reflect either cache change.

The C6 build scripts use the login firmware's network settings from
`~/.config/zkarche/thread.env` or `~/.config/zkarche/zigbee.env`. Keep the
build outputs private because they contain network credentials. No campaign
directory is required. The Zigbee partition filename in `sdkconfig.defaults`
is absolute. Update it if the checkout moves.

## Reading the CSV

Each boot enrolls role 2 once. Both phases reuse that secret, the first two
roles as policy, a session ID of 32 repeated 0x5a bytes and a 120-byte zero
credential. After three unreported warm-ups, the firmware prints
`side,phase,i,prove_us,heap_free_bytes` and 30 rows numbered 1 through 30
for each phase. Only the prove call is timed. Heap is sampled after dropping
the proof.

The radio starts between phases. The S3 enters continuous receive. The C6
joins Thread or Zigbee with no application traffic. After a two-second
pause the second phase runs even if startup failed. Check for
`# FAILED radio:` before interpreting `radio_up` rows. The firmware prints
`# DONE` and sleeps indefinitely.
