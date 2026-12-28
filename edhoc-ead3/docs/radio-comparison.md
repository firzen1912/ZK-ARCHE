# E3r: ZK-ARCHE logins over Bluetooth LE, Wi-Fi and Wi-Fi HaLow (design, 2026-12-28)

For the SMARTCOMP 2027 paper (deadline 2027-01-24). Approved direction (author): measure the **paper's
ZK-ARCHE login** (EDHOC + owner-signed policy in EAD_2 + role proof in EAD_3, crate `zk-ead3`) over three
radios on the new Seeed XIAO ESP32-S3 boards; keep the anonymous mesh for a follow-on paper.

## Why

The paper's title says "heterogeneous IoT", but logins are measured only over Wi-Fi (Pi 5, and ESP32-S3 once
its Wi-Fi works). Showing the same unmodified protocol over BLE (short range, small packets), Wi-Fi and HaLow
(sub-GHz, long range) is direct evidence for that claim.

## Goals

1. The same ESP32-S3 firmware logic (zk-ead3 initiator, 0/2/4 roles) over three transports:
   - **Wi-Fi**: existing `esp32/rust-login` firmware (TCP to `zkead serve`), as in E3.
   - **BLE**: a GATT transport on the device; a Raspberry Pi 5 acts as BLE central and bridges each frame to
     `zkead serve` running on the same Pi (gateway code unchanged).
   - **Wi-Fi HaLow**: XIAO + Wio-WM6108 HaLow module as a station; a Raspberry Pi with Seeed's HaLow mini-PCIe
     module is the access point and runs `zkead serve`. The device uses ordinary TCP over the HaLow link.
2. Per radio, measured with the existing campaign harness (`scripts/run_login_campaign.py`), raw CSV + metadata:
   - login time (median, p95) and bytes for 0, 2 and 4 roles, at 1 m;
   - success rate and login time at a few distances / walls (e.g. 1 m, 10 m, through one wall, and for HaLow a
     long outdoor distance if practical);
   - throughput: logins per second one verifier sustains with all available boards logging in at once.
3. The paper gains one compact table and a short paragraph, filled from raw files by `make_numbers.py`, behind a
   switch (`\ifhaveradio`): if the data is not ready by **2027-01-10**, the paper stays as it is.

## Non-goals

- The anonymous mesh (BBS) on these radios: follow-on paper.
- BLE Mesh or HaLow mesh routing; one hop only.
- Changing EDHOC, zk-ead3's wire format or the gateway logic.

## Constraints

- Everything measured follows the paper's rules: numbers only from raw files through scripts; quiet gateway
  (load < 3.0); ping/RSSI recorded per run; throttled or loaded runs refused.
- HaLow: US region (902-928 MHz, country code "US"), as Seeed requires.
- Page budget: the paper is at 8 pages; about 1/3 page must be freed (Claude's call where, author to approve).
- Wi-Fi credentials stay in `~/.config/zkarche/wifi.env`, never read or logged; same for any HaLow passphrase
  (`~/.config/zkarche/halow.env`).

## Claude's calls (author may change)

- **BLE transport:** one GATT service with a write characteristic (device to Pi) and a notify characteristic
  (Pi to device); each EDHOC message is sent as length-prefixed fragments sized to the negotiated MTU. Device side
  in Rust with the `esp32-nimble` crate; Pi side a small Python BlueZ (`bleak`) bridge to TCP localhost.
- **HaLow firmware:** first try adding Morse Micro's mm-iot-esp32 driver component to the existing Rust firmware's
  ESP-IDF build so the standard socket API runs over HaLow unchanged; if the SDK only works on ESP-IDF v5.1.1,
  build the firmware against v5.1.1 instead.
- **Gateways:** Wi-Fi gateway stays the laptop (as in E3, comparable); BLE and HaLow gateways are Pis, so the
  table states each gateway.
- **Runs:** 300 logins per configuration over BLE and HaLow (slower links), 1000 over Wi-Fi as in E3.

## Author decisions (2026-12-28)

- **Boards:** more Seeed XIAO ESP32-S3 **Plus** boards with antennas, arriving by **2027-01-05** (same 16 MB / octal
  PSRAM build as now).
- **HaLow access point:** the author's **Raspberry Pi 4 with the Seeed HaLow kit**, running **OpenMANET**
  (open-source Pi-based MANET radios on Wi-Fi HaLow, 915 MHz, Morse Micro) or similar. HaLow stays in **but may be
  dropped** if it does not work out in time.
- **Energy:** dropped from this paper.
- **LoRa / Reticulum:** not measured here; the paper cites Reticulum as an inspiration for heterogeneity and
  interoperability (done). ZK-ARCHE over LoRa / Reticulum belongs to the follow-on mesh paper.

## Calls after the reviewer's check (Claude's; author may change)

- **Gateways:** the **laptop** is the gateway for both Wi-Fi and BLE (it has an Intel Bluetooth controller, BlueZ), so
  those two rows differ only in the radio. HaLow's gateway is the Pi 4 (stated in the table). Its `zkead serve` is a
  cross-compiled static aarch64 binary if OpenMANET's OS cannot build Rust; the Pi-side throttling checks are
  recorded where the OS offers them, else marked unavailable.
- **BLE build:** NimBLE (`esp32-nimble` 0.14, which requires esp-idf-svc 0.54), with the ESP32 Wi-Fi **disabled** in
  that build to avoid coexistence effects. PHY, ATT MTU, data length and connection interval are fixed where the
  stack allows and recorded per run (bleak cannot request an MTU; the negotiated one is logged). message_3 (~540 bytes
  at 4 roles) always needs fragmentation.
- **HaLow build:** the Morse driver brings up its own lwIP netif (no esp_netif / EspWifi in that build); TCP sockets
  then work unchanged. Link bring-up and RSSI use mmwlan calls over FFI. Because the ESP32's own radio is off, the
  build enables `bootloader_random_enable()` for a true RNG and records that in metadata. The module needs both
  3.3 V and 5 V for full TX power; the run metadata records how it is powered. First attempt: Morse component on
  the existing ESP-IDF 5.5.5 build; fallback: ESP-IDF 5.1.1 (rows would state the IDF version).
- **Per-transport firmware config:** `build.rs` requires `wifi.env` only for Wi-Fi builds; BLE needs none; HaLow reads
  `~/.config/zkarche/halow.env` (never printed or logged).
- **Distances:** must-have = 1 m for every radio and 0/2/4 roles; then 10 m and through one wall; HaLow long-range
  outdoor point is optional.
- **Runs:** 300 per configuration for BLE and HaLow, 1000 for Wi-Fi.

## Risks

- Hardware arrival and setup time (HaLow AP on the Pi, antennas, power meter) — the 2027-01-10 cutoff protects
  the paper.
- Morse SDK / ESP-IDF version mismatch with the Rust firmware.
- BLE throughput on large message_3 (up to ~540 bytes at 4 roles) needs fragmentation; measured, not assumed.

## Week plan (code now, measurements when hardware is ready)

1. BLE transport (device + Pi bridge), tested with the current XIAO and the Pi 5.
2. HaLow build path (compile-only until the module arrives).
3. Campaign harness support for `--transport ble|wifi|halow` and distance labels; energy logging hook.
4. `make_numbers.py` table + paper paragraph behind `\ifhaveradio`; candidate cuts for 1/3 page.
5. Measurement days once hardware works; cutoff 2027-01-10.
