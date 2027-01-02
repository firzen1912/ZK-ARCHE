#!/usr/bin/env python3
"""Cross-board known-answer check: the same vectors/role_proof.json on every board and host we have.

Usage (from zk-ead3/):  python3 -I scripts/interop_vectors.py [--skip-hosts] [board ...]
  boards (default): xiao-s3-a esp32-classic-b xiao-c6-a  (names from esp32/boards/names.json)

Per board it flashes esp32/vectorcheck-rust and esp32/vectorcheck-c builds for that chip and saves the serial
output from '# vectorcheck' to '# DONE'. The firmware must already be built:
  Rust  esp32s3: (cd esp32/vectorcheck-rust && cargo build --release)
        esp32:   MCU=esp32 ESP_IDF_SDKCONFIG_DEFAULTS=sdkconfig.defaults.esp32-classic cargo build --release --target xtensa-esp32-espidf
        esp32c6: MCU=esp32c6 ESP_IDF_SDKCONFIG_DEFAULTS=sdkconfig.defaults.esp32c6-xiao cargo build --release --target riscv32imac-esp-espidf
  C     esp32s3: idf.py build ; esp32 / esp32c6: idf.py -B build-<cfg> -DIDF_TARGET=<chip> -DSDKCONFIG=build-<cfg>/sdkconfig
        -DSDKCONFIG_DEFAULTS=sdkconfig.defaults.<cfg> build   (cfg = esp32-classic / esp32c6-xiao)
Hosts (x86_64 NUC, aarch64 Pi 5): runs scripts/crossplatform_check.sh and copies its folder into hosts/.
Writes results/interop/vectors/<timestamp>/{<board>_<impl>.txt, metadata.txt, summary.txt, SHA256SUMS}.
Raw output only; summary.txt holds the '# VECTORS' line of each run. Exit 0 only if every run passed.
"""
import datetime, glob, hashlib, os, shutil, subprocess, sys, time
import serial  # pyserial

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VR, VC = os.path.join(ROOT, "esp32/vectorcheck-rust"), os.path.join(ROOT, "esp32/vectorcheck-c")
CHIP = {"xiao-s3-a": "esp32s3", "xiao-s3-b": "esp32s3", "feather-tft": "esp32s3", "xiao-c6-a": "esp32c6",
        "esp32-classic-a": "esp32", "esp32-classic-b": "esp32", "esp32-classic-c": "esp32"}
ELF = {
    ("esp32s3", "rust"): f"{VR}/target/xtensa-esp32s3-espidf/release/zk-ead3-vectorcheck",
    ("esp32", "rust"): f"{VR}/target/xtensa-esp32-espidf/release/zk-ead3-vectorcheck",
    ("esp32c6", "rust"): f"{VR}/target/riscv32imac-esp-espidf/release/zk-ead3-vectorcheck",
    ("esp32s3", "c"): f"{VC}/build/role_vectorcheck.elf",
    ("esp32", "c"): f"{VC}/build-esp32-classic/role_vectorcheck.elf",
    ("esp32c6", "c"): f"{VC}/build-esp32c6-xiao/role_vectorcheck.elf",
}
args = sys.argv[1:]
skip_hosts = "--skip-hosts" in args
boards = [a for a in args if not a.startswith("--")] or ["xiao-s3-a", "esp32-classic-b", "xiao-c6-a"]
OUT = os.path.join(ROOT, "results/interop/vectors", datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
os.makedirs(OUT)
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
meta = [f"# host_date={datetime.datetime.now().isoformat()}", f"# vectors_sha256={sha(os.path.join(ROOT, 'vectors/role_proof.json'))}",
        f"# made_by=python3 -I scripts/interop_vectors.py {' '.join(args)}"]
summary, failed = [], False


def port_of(name):
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "esp32/boards/boards.py"), "--port", name],
                       text=True, capture_output=True)
    return r.stdout.strip()


def run_board(name, impl):
    chip, port = CHIP[name], port_of(name)
    if not port:
        return f"{name} {impl}: board not connected"
    elf = ELF[(chip, impl)]
    meta.append(f"# run board={name} chip={chip} impl={impl} port={port} elf={os.path.relpath(elf, ROOT)} elf_sha256={sha(elf)}")
    extra = ["--no-stub"] if name == "esp32-classic-a" else []
    for attempt in range(3):  # classic boards sometimes miss the first connect
        r = subprocess.run(["espflash", "flash", "--port", port, *extra, elf], capture_output=True, text=True)
        if r.returncode == 0:
            break
        time.sleep(2)
    else:
        return f"{name} {impl}: flash failed: {r.stderr.strip()[-300:]}"
    lines, started, result = [], False, None
    s = serial.Serial()
    s.port, s.baudrate, s.timeout = port, 115200, 5
    s.dtr = s.rts = False  # CP210x devkits: keep EN/IO0 released
    s.open()
    if chip == "esp32":  # UART console: output printed before we opened is lost, so reset now (RTS -> EN)
        s.rts = True
        time.sleep(0.1)
        s.rts = False
    deadline = time.time() + 600
    while time.time() < deadline:
        line = s.readline().decode("utf-8", "replace").rstrip("\r\n")
        if line.startswith("# vectorcheck"):
            started, lines = True, []
        if not started or not line:
            continue
        lines.append(line)
        if line.startswith("# VECTORS "):
            result = line
        if line == "# DONE":
            break
    s.close()
    open(os.path.join(OUT, f"{name}_{impl}.txt"), "w").write("\n".join(lines) + "\n")
    if not lines or lines[-1] != "# DONE":
        return f"{name} {impl}: incomplete (no '# DONE')"
    return f"{name} {impl}: {lines[0]} | {result}"


for b in boards:
    for impl in ("rust", "c"):
        line = run_board(b, impl)
        print(line, flush=True)
        summary.append(line)
        failed |= "# VECTORS PASS" not in line

if not skip_hosts:
    before = set(glob.glob(os.path.join(ROOT, "results/crossplatform/2*")))
    r = subprocess.run(["bash", os.path.join(ROOT, "scripts/crossplatform_check.sh")], text=True, capture_output=True)
    new = sorted(set(glob.glob(os.path.join(ROOT, "results/crossplatform/2*"))) - before)
    meta.append(f"# hosts: scripts/crossplatform_check.sh exit={r.returncode} folder={[os.path.relpath(n, ROOT) for n in new]}")
    if new:
        shutil.copytree(new[-1], os.path.join(OUT, "hosts"))
        for l in open(os.path.join(new[-1], "summary.txt")):
            if l.startswith("["):
                summary.append("host " + l.rstrip())
    failed |= r.returncode != 0 or not new

open(os.path.join(OUT, "metadata.txt"), "w").write("\n".join(meta) + "\n")
open(os.path.join(OUT, "summary.txt"), "w").write("\n".join(summary) + "\n")
with open(os.path.join(OUT, "SHA256SUMS"), "w") as f:
    for p in sorted(glob.glob(os.path.join(OUT, "**/*"), recursive=True)):
        if os.path.isfile(p) and not p.endswith("SHA256SUMS"):
            f.write(f"{sha(p)}  {os.path.relpath(p, OUT)}\n")
print("\n".join(summary))
print(f"saved to {OUT}")
sys.exit(1 if failed else 0)
