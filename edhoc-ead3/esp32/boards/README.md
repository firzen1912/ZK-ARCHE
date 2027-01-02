# Test boards

## One-time setup (needs sudo, once per machine)

```
sudo cp esp32/boards/99-zkarche-esp.rules /etc/udev/rules.d/ && sudo udevadm control --reload && sudo udevadm trigger
```

After this, every Espressif (USB-JTAG), Adafruit, Seeed, CP210x or CH34x board can be opened without `sudo chmod`,
and also appears as `/dev/zk-<serial>`.

## Adding a board

1. Plug it in directly (not through an unpowered hub) with a **data** cable.
2. If it does not appear, hold **BOOT**, plug in (or tap RESET), release BOOT.
3. Run `python3 -I esp32/boards/boards.py`. New boards are listed as `unnamed-xxxx`; give them a name in
   `names.json` (key: the MAC it prints) and run the tool again.
4. Scripts can find a board by name: `PORT=$(python3 -I esp32/boards/boards.py --port xiao-s3-b)`.

Boards running Adafruit/Arduino firmware with native USB (e.g. the Feather) ignore the automatic reset the first
time: use step 2 once; after our firmware is flashed they reset normally.

## Boards (see names.json)

| Name | Board | Use |
|---|---|---|
| xiao-s3-a | Seeed XIAO ESP32S3 Plus | the paper's ESP32-S3 (admission benchmarks, BLE campaigns) |
| xiao-s3-b | Seeed XIAO ESP32S3 Plus | second unit; Wi-Fi campaigns (-77 dBm) |
| feather-tft | Adafruit ESP32-S3 Reverse TFT Feather | unplugged 2026-12-31; live status display demo with rust-login-tft (screen confirmed working by the author, 2026-12-30); timing runs use rust-login-feather, which has no screen code |
| esp32-classic-a | Generic ESP32 devkit from Amazon (CP2102, ESP32-D0WD-V3) | older LX6 core, Bluetooth 4.2; may need `--no-stub` to answer espflash |
| esp32-classic-b | Generic ESP32 devkit from Amazon (CP2102, ESP32-D0WD-V3) | second unit; first flash failed, retry worked |
| esp32-classic-c | Generic ESP32 devkit from Amazon (CP2102, ESP32-D0WD-V3) | third unit |
| xiao-c6-a | Seeed XIAO ESP32C6 | 802.15.4 (Thread/Zigbee); Wio-SX1262 LoRa module stacked |
| xiao-c6-b | Seeed XIAO ESP32C6 | second C6; Wio-SX1262 LoRa module stacked |
| xiao-c6-c | Seeed XIAO ESP32C6 | third C6 (added 2026-12-31); no LoRa module |
| xiao-c6-d | Seeed XIAO ESP32C6 | fourth C6 (added 2026-12-31); no LoRa module |

## Hardware note: antennas on the ESP32-S3 boards (author, 2026-12-31)

Each ESP32-S3 board has a different antenna length (the antennas are not matched; the author describes the lengths
as random). The lengths were not measured, and the note does not say which antenna (2.4 GHz or, on xiao-s3-a/b,
the stacked Wio-SX1262 LoRa module's) differs, so assume either may. Treat it as a factor for RSSI, link margin and
retries/lost packets when comparing S3 boards or runs, not for CPU-bound times (prove/verify), which do not use the
radio. See results/interop/timing_notes.md.
