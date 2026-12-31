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
| feather-tft | Adafruit ESP32-S3 Reverse TFT Feather | live status display demo with rust-login-tft (screen confirmed working by the author, 2026-12-30); timing runs use rust-login-feather, which has no screen code |
| esp32-classic-a | ESP32-D0WD-V3 devkit (CP2102) | older LX6 core, Bluetooth 4.2 |
