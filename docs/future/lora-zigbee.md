# Future: ZK-ARCHE over LoRa and Zigbee (parked, 2026-12-28)

Parked idea, no code yet: the author does not have the hardware. Neither radio is built into the ESP32-S3
(it has 2.4 GHz Wi-Fi and Bluetooth LE 5 only).

## LoRa (Reticulum-style long-range mesh)

- Hardware: an SX1262 LoRa transceiver, e.g. Seeed Wio-SX1262 for XIAO with a XIAO ESP32-S3.
- Fit: in the US 915 MHz band a LoRa frame carries up to ~222 bytes at fast settings. A 2-role ZK-ARCHE login
  is 37 + 195 + 151 + 9 bytes (from `paper/generated/sizes_table.tex`), so each message fits one frame; 4 roles
  needs message_3 split. Expect roughly 1-2 s per login from airtime alone (to be measured, not assumed).
- Inspiration: Reticulum (https://reticulum.network/), a cryptography-based stack for interconnectable,
  autonomous networks at very high latency and extremely low bandwidth. Two directions:
  1. ZK-ARCHE's EDHOC messages as payloads on Reticulum links (identity and transport from Reticulum, role or
     anonymous-membership proof from ZK-ARCHE);
  2. ZK-ARCHE Mesh verifiers bridging LoRa nodes into the same trust mesh as Wi-Fi / BLE / HaLow nodes.
- Regulatory: US 902-928 MHz dwell-time and duty limits shape how often devices may re-prove.

## Zigbee / Thread (IEEE 802.15.4)

- Hardware: an ESP32-C6 or ESP32-H2 (has an 802.15.4 radio), as the device or as a radio co-processor next to an
  ESP32-S3 (Espressif Zigbee SDK).
- Fit: 127-byte frames, so every login message except message_1 and message_4 needs fragmentation (6LoWPAN
  fragmentation over Thread, or application-level fragments over Zigbee). The BLE fragmentation layer planned for
  the radio comparison is the starting point.

## Where it belongs

The follow-on ZK-ARCHE Mesh paper (branch `explore/zk-mesh`), alongside OpenMANET on Wi-Fi HaLow: one trust mesh
across BLE, Wi-Fi, HaLow, LoRa and 802.15.4 nodes, checked from any verifier.

## Decisions (2026-12-28)

Hardware on order: 5x Wio-SX1262 for XIAO, 5x XIAO ESP32-C6. Code is to be ready before the hardware arrives,
after the paper's HaLow firmware and radio-table hook are done. Every transport is a byte pipe for the same
login, bridged to the unchanged checker by a board on the laptop's USB (the pattern of the BLE transport).

- **LoRa:** XIAO ESP32-S3 + SX1262 device; a second one on USB as gateway; short fragments with acknowledgements and
  retransmission (LoRa loses packets).
- **ESP32-C6, three variants (author's decision: all three):**
  1. raw IEEE 802.15.4 frames from the Rust firmware (127-byte frames; results labelled "802.15.4", not "Zigbee");
  2. Thread (OpenThread, 6LoWPAN/IPv6) so TCP logins run unchanged, with one C6 + the laptop as border router;
  3. full Zigbee (Espressif Zigbee SDK, C) with coordinator and end devices, ZK-ARCHE bridged from Rust into C.
- Order of work: LoRa and raw 802.15.4 first, then Thread, then full Zigbee.

## Wio-SX1262 for XIAO wiring (from Seeed's schematic, 2026-12-28; verify on first power-up)

Headers J1/J2 map to the XIAO: DIO1 = D0 (GPIO1), BUSY = D1 (GPIO2), RESET = D2 (GPIO3), NSS = D3 (GPIO4),
RF switch = D4 (GPIO5), SCK = D8 (GPIO7), MISO = D9 (GPIO8), MOSI = D10 (GPIO9). TCXO powered from DIO3; its
voltage is not stated (firmware tries 1.8 V and reports the chip's error flags).

## Status

- `radios/lora-link`: reliable in-order message pipe (fragments, stop-and-wait ACK, duplicate suppression, reply
  counts as ACK, linger after a session). Host tests pass, incl. EDHOC-style exchanges at 25-30 % frame loss.

## Radio recovery and deadlines

Reflash both ends together when upgrading the link format. Each DATA and ACK now has a seven-byte
header (kind, fragment sequence, flags, little-endian 32-bit message ID). The LoRa and raw 802.15.4
boards seed the counter with `esp_random()` on boot and reserve an ID before every send, including
failed sends. A first fragment with a different ID discards unfinished reassembly. ACKs echo both
ID and sequence. This assumes a single peer and no delayed reordering across messages. A lost final
ACK can still make delivery uncertain.

The USB bridge sends `C` on checker connection or framing failure and accepts the next `O`. LoRa and
raw gateways wait up to 10 s for the host's `A` and 30 s for a DATA reply.

For raw 802.15.4, ESP-IDF v5.5.5 `components/ieee802154/include/esp_ieee802154.h` specifies
asynchronous completion via transmit_done or transmit_failed. The implementation in
`driver/esp_ieee802154_dev.c` saves the caller's pointer in `s_tx_frame` and passes it back
to the callback. The firmware keeps each submitted allocation alive until that callback, even
after a 100 ms timeout. It matches the pointer to a pending generation. IDF's `tx_init` replaces its single
frame pointer before stopping the old operation, so further sends return WouldBlock until
the outstanding callback arrives. A permanently missing callback requires a board reset.

## Thread on two XIAO ESP32-C6 boards

In `radios/esp32c6-thread`, source `~/export-esp.sh` and build both boards with the same
`~/.config/zkarche/thread.env` (one assignment per line, unquoted hex, no `0x`).
Use `THREAD_NETWORK_KEY` (32 hex digits) and `THREAD_EXT_PANID` (16 hex digits). A missing file
produces an insecure all-zero build with a warning. Protect the file, build outputs and firmware.

1. Build and flash the gateway first with `cargo run --release --no-default-features --features gateway`.
   Release the serial monitor and run `radios/scripts/lora_bridge.py` against its USB port and the
   campaign's `zkead serve` endpoint. The board is an application relay for one session at a time.
2. Set `ZKLOGIN_DEVICE_DIR` to the campaign's device folder and use `cargo run --release` on the other
   board. On channel 15, PAN 0x5A4B, the sole router forms the network as leader. The always-awake
   child connects to the leader's additional unicast address `[fd5a:4b00:15::1]:5691` (fixed mesh-local
   prefix `fd5a:4b00:15::/64`, host ID 1). TCP carries two-byte big-endian length-prefixed messages.

The role wait and gateway bind share a 120 s startup deadline. On expiry the board prints
`# FAILED Thread startup ...` and idles until reset.

`connect_us` measures the Thread TCP handshake. The host open occurs after accept. The serial open
uses `O 0 0` and the four radio CSV fields are empty because per-login link statistics are unavailable.

## Zigbee 3.0 on two XIAO ESP32-C6 boards

In `radios/esp32c6-zigbee`, source `~/export-esp.sh`. Build both roles with the same
`~/.config/zkarche/zigbee.env` containing `ZIGBEE_NETWORK_KEY=<32 hex digits>` (unquoted).
A missing file gives an insecure zero placeholder and a warning. Protect the file and build outputs.
The coordinator sets the network key on formation. Both boards check the active key before login.
This uses standard steering without install codes. Use an isolated bench network. Clear Zigbee storage
on both boards when changing keys or roles, and flash the supplied partition table.

1. Build with `cargo build --release --no-default-features --features gateway`, flash the coordinator,
   and attach `radios/scripts/lora_bridge.py` to its USB serial port and the campaign's `zkead serve`.
   The coordinator opens joining for 180 seconds on startup. APS provides LQI only, so expect `O 0 0`.
2. Set `ZKLOGIN_DEVICE_DIR` to the campaign device folder, build with `cargo build --release` and flash
   the always-awake end device. Restart both boards together to reset link sequences between campaigns.

Channel 15, one direct child, raw APS unicast to 0x0000 and back to the first sender, endpoint 10,
profile 0x0104, cluster 0xfc01. The 64-byte limit leaves 63 of 127 bytes for MAC, secured NWK and
APS overhead. Each fragment carries 57 bytes after the link header. APS ACKs and fragmentation are
off. `lora-link` handles fragmentation, ACKs and up to 12 retries at 200 ms. Hardware validation pending.
