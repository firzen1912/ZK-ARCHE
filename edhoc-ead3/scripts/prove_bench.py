#!/usr/bin/env python3
"""Prove-only microbenchmark runs (esp32/prove-bench, results/timing_check/): flash one bench ELF, save its serial.

Usage (from zk-ead3/): . ~/export-esp.sh && python3 -I scripts/prove_bench.py BOARD VARIANT --session NAME
  BOARD   a name from esp32/boards/names.json (e.g. xiao-s3-b, xiao-c6-a)
  VARIANT s3-lora | s3-lora-icache32 | c6-thread | c6-zigbee
The bench enrolls role 2 at boot, then times role_proof::prove over roles {1,2} 30 times before the radio is brought
up (phase before_radio) and 30 times with the radio stack up and idle (phase radio_up); 3 unreported warm-ups.
c6-thread needs the Thread leader (xiao-c6-b, esp32/rust-thread-node) and c6-zigbee the coordinator (xiao-c6-d,
esp32/rust-zigbee-node) powered; otherwise the radio_up phase runs with the stack searching (see '# FAILED radio').
Writes results/timing_check/<session>/<variant>_<board>_<time>/: bench.csv, metadata.txt ('#' lines, '# DONE'),
SHA256SUMS.
"""
import argparse, datetime, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_login_campaign as rlc  # noqa: E402
from run_154_campaign import port_of  # noqa: E402

ROOT = rlc.ROOT
B = os.path.join(ROOT, "esp32/prove-bench")
ELF = {
    "s3-lora": f"{B}/s3-lora/target/xtensa-esp32s3-espidf/release/prove-bench-s3-lora",
    "s3-lora-icache32": f"{B}/s3-lora/target-icache32/xtensa-esp32s3-espidf/release/prove-bench-s3-lora",
    "c6-thread": f"{B}/c6-thread/target/riscv32imac-esp-espidf/release/prove-bench-c6-thread",
    "c6-zigbee": f"{B}/c6-zigbee/target/riscv32imac-esp-espidf/release/prove-bench-c6-zigbee",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("board")
    ap.add_argument("variant", choices=sorted(ELF))
    ap.add_argument("--session", required=True)
    a = ap.parse_args()
    port = port_of(a.board)
    if not port:
        sys.exit(f"board not found: {a.board}")
    elf = ELF[a.variant]
    out = os.path.join(ROOT, "results/timing_check", a.session,
                       f"{a.variant}_{a.board}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(out)
    meta = [f"made_by=python3 -I scripts/prove_bench.py {' '.join(sys.argv[1:])}", f"board={a.board} port={port}",
            f"variant={a.variant}", f"elf={os.path.relpath(elf, ROOT)}", f"elf_sha256={rlc.sha256(elf)}",
            "uptime_nuc_before=" + rlc.sh(["uptime"]).strip(), f"date_start={datetime.datetime.now().isoformat()}"]
    extra = ["--partition-table", f"{B}/c6-zigbee/partitions.csv"] if a.variant == "c6-zigbee" else []
    for _ in range(3):
        r = subprocess.run(["espflash", "flash", "--port", port, "--after", "no-reset", *extra, elf],
                           text=True, capture_output=True)
        if r.returncode == 0:
            break
        time.sleep(2)
    else:
        sys.exit(f"flash failed:\n{r.stderr[-2000:]}")
    meta += [f"flashed {l.strip()}" for l in (r.stdout + r.stderr).splitlines() if "MAC address" in l]
    import serial
    subprocess.run(["espflash", "reset", "--port", port], capture_output=True, timeout=60)
    s = None
    for _ in range(50):
        try:
            s = serial.Serial(port, 115200, timeout=5)
            break
        except serial.SerialException:
            time.sleep(0.1)
    rows, dmeta = [], []
    deadline = time.time() + 400
    with s:
        while time.time() < deadline:
            line = s.readline().decode("utf-8", "replace").strip()
            if not line:
                continue
            if line.startswith("#"):
                dmeta.append(line)
                if line == "# DONE":
                    break
            elif line.startswith("side,"):
                rows = [line]
            elif rows and line.startswith("bench,"):
                rows.append(line)
    open(os.path.join(out, "bench.csv"), "w").write("\n".join(rows) + "\n")
    meta += ["device_serial:"] + [l for l in dmeta if l != "# DONE"]
    meta += [f"date_end={datetime.datetime.now().isoformat()}"]
    meta.append("# DONE" if dmeta[-1:] == ["# DONE"] else f"INCOMPLETE: {max(len(rows) - 1, 0)} rows")
    open(os.path.join(out, "metadata.txt"), "w").write("\n".join(meta) + "\n")
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for n in ("bench.csv", "metadata.txt"):
            f.write(f"{rlc.sha256(os.path.join(out, n))}  {n}\n")
    print(out)
    sys.exit(0 if dmeta[-1:] == ["# DONE"] else 1)


if __name__ == "__main__":
    main()
