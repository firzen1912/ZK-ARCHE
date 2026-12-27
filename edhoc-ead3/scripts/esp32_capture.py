#!/usr/bin/env python3
"""Flash any ESP32-S3 ELF and save its raw serial output until '# DONE'.
Usage (from zk-ead3/): . ~/export-esp.sh && python3 -I scripts/esp32_capture.py <label> <elf> [/dev/ttyACM0]
Writes results/esp32/<label>_<timestamp>/{serial.txt,metadata.txt,SHA256SUMS}."""
import datetime, hashlib, os, subprocess, sys, time
import serial
LABEL, ELF = sys.argv[1], sys.argv[2]
PORT = sys.argv[3] if len(sys.argv) > 3 else "/dev/ttyACM0"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "results/esp32", f"{LABEL}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
subprocess.run(["espflash", "flash", "--port", PORT, ELF], check=True)
os.makedirs(OUT)
lines, done, deadline = [], False, time.time() + 1800
with serial.Serial(PORT, 115200, timeout=5) as s:
    while time.time() < deadline:
        line = s.readline().decode("utf-8", "replace").rstrip()
        if line:
            lines.append(line)
            if line.strip() == "# DONE":
                done = True
                break
open(os.path.join(OUT, "serial.txt"), "w").write("\n".join(lines) + "\n")
meta = [f"label={LABEL}", f"elf={os.path.relpath(ELF, ROOT)}", f"elf_sha256={hashlib.sha256(open(ELF,'rb').read()).hexdigest()}",
        f"host_date={datetime.datetime.now().isoformat()}", f"complete={'yes' if done else 'NO'}"]
open(os.path.join(OUT, "metadata.txt"), "w").write("\n".join(meta) + "\n")
with open(os.path.join(OUT, "SHA256SUMS"), "w") as f:
    for n in ("serial.txt", "metadata.txt"):
        f.write(f"{hashlib.sha256(open(os.path.join(OUT, n),'rb').read()).hexdigest()}  {n}\n")
print(OUT, "complete" if done else "INCOMPLETE")
sys.exit(0 if done else 1)
