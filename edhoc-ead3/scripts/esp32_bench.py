#!/usr/bin/env python3
"""Flash the ESP32-S3 benchmark and save its serial output as a raw result file.

Usage (from zk-ead3/):  . ~/export-esp.sh && python3 -I scripts/esp32_bench.py rust|c [/dev/ttyACM0]
Writes results/esp32/<rust|c>_<timestamp>/bench.csv (CSV rows), metadata.txt ('#' lines + host details) and SHA256SUMS.
"""
import datetime, hashlib, os, subprocess, sys, time
import serial  # pyserial

IMPL = sys.argv[1] if len(sys.argv) > 1 else "rust"
PORT = sys.argv[2] if len(sys.argv) > 2 else "/dev/ttyACM0"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ELF = {
    "rust": os.path.join(ROOT, "esp32/rust/target/xtensa-esp32s3-espidf/release/zk-ead3-esp32"),
    "c": os.path.join(ROOT, "esp32/c/idf_bench/build/role_bench.elf"),
}[IMPL]
OUT = os.path.join(ROOT, "results/esp32", f"{IMPL}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))

subprocess.run(["espflash", "flash", "--port", PORT, ELF], check=True)
os.makedirs(OUT)
meta = [f"# impl={IMPL}", "# timer=esp_timer (microsecond resolution)", f"# host_date={datetime.datetime.now().isoformat()}", f"# elf_sha256={hashlib.sha256(open(ELF,'rb').read()).hexdigest()}"]
rows, started = [], False
deadline = time.time() + 1800
with serial.Serial(PORT, 115200, timeout=5) as s:
    # The board resets after flashing; read until the program reports DONE.
    while time.time() < deadline:
        line = s.readline().decode("utf-8", "replace").strip()
        if not line:
            continue
        if line.startswith("#"):
            meta.append(line)
            print(line)
            if line == "# DONE":
                break
        elif line.startswith("round,"):
            started = True
            rows.append(line)
        elif started and line[0].isdigit():
            rows.append(line)
if not meta or meta[-1] != "# DONE":
    sys.exit(f"incomplete run: {len(rows)} rows saved so far in {OUT}")
open(os.path.join(OUT, "bench.csv"), "w").write("\n".join(rows) + "\n")
open(os.path.join(OUT, "metadata.txt"), "w").write("\n".join(meta) + "\n")
with open(os.path.join(OUT, "SHA256SUMS"), "w") as f:
    for name in ("bench.csv", "metadata.txt"):
        f.write(f"{hashlib.sha256(open(os.path.join(OUT, name),'rb').read()).hexdigest()}  {name}\n")
print(f"saved {len(rows) - 1} rows to {OUT}")
