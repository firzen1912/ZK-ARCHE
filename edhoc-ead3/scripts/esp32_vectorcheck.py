#!/usr/bin/env python3
"""Flash the ESP32-S3 known-answer check and save its serial output as a raw result file.

Usage (from zk-ead3/):  . ~/export-esp.sh && python3 -I scripts/esp32_vectorcheck.py rust|c [/dev/ttyACM0]
Build first: esp32/vectorcheck-rust (cargo build --release) or esp32/vectorcheck-c (idf.py build).
Writes results/crossplatform/esp32_<rust|c>_<timestamp>/{serial.txt, metadata.txt, SHA256SUMS} and
prints every line (scripts/crossplatform_check.sh with ESP32_FLASH=rust|c calls this).
Exit status 0 only if the board printed '# VECTORS PASS' and '# DONE'.
"""
import datetime, hashlib, os, subprocess, sys, time
import serial  # pyserial

IMPL = sys.argv[1] if len(sys.argv) > 1 else "rust"
PORT = sys.argv[2] if len(sys.argv) > 2 else "/dev/ttyACM0"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ELF = {
    "rust": os.path.join(ROOT, "esp32/vectorcheck-rust/target/xtensa-esp32s3-espidf/release/zk-ead3-vectorcheck"),
    "c": os.path.join(ROOT, "esp32/vectorcheck-c/build/role_vectorcheck.elf"),
}[IMPL]
OUT = os.path.join(ROOT, "results/crossplatform", f"esp32_{IMPL}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))

subprocess.run(["espflash", "flash", "--port", PORT, ELF], check=True)
os.makedirs(OUT)
meta = [
    f"# impl={IMPL}",
    f"# host_date={datetime.datetime.now().isoformat()}",
    f"# elf={os.path.relpath(ELF, ROOT)}",
    f"# elf_sha256={hashlib.sha256(open(ELF, 'rb').read()).hexdigest()}",
    f"# vectors_sha256={hashlib.sha256(open(os.path.join(ROOT, 'vectors/role_proof.json'), 'rb').read()).hexdigest()}",
]
lines, started, result = [], False, None
deadline = time.time() + 600
with serial.Serial(PORT, 115200, timeout=5) as s:
    # The board resets after flashing; keep everything from our first '# vectorcheck' line to '# DONE'.
    while time.time() < deadline:
        line = s.readline().decode("utf-8", "replace").rstrip("\r\n")
        if line.startswith("# vectorcheck"):
            started, lines = True, []
        if not started or not line:
            continue
        lines.append(line)
        print(line, flush=True)
        if line.startswith("# VECTORS "):
            result = line
        if line == "# DONE":
            break
open(os.path.join(OUT, "serial.txt"), "w").write("\n".join(lines) + "\n")
open(os.path.join(OUT, "metadata.txt"), "w").write("\n".join(meta) + "\n")
with open(os.path.join(OUT, "SHA256SUMS"), "w") as f:
    for name in ("serial.txt", "metadata.txt"):
        f.write(f"{hashlib.sha256(open(os.path.join(OUT, name), 'rb').read()).hexdigest()}  {name}\n")
print(f"saved {len(lines)} lines to {OUT}")
if not lines or lines[-1] != "# DONE":
    sys.exit("incomplete run: no '# DONE' line")
if not (result or "").startswith("# VECTORS PASS"):
    sys.exit(f"vector check did not pass: {result}")
