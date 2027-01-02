#!/usr/bin/env python3
"""Flash a timing-leakage firmware (esp32/rust-leakage or esp32/c/idf_leak) on ONE named board and save its raw serial
output line by line (flushed as it arrives, so a crash or disconnect loses nothing already received).

Usage (from zk-ead3/): . ~/export-esp.sh && python3 -I scripts/leakage_capture.py IMPL ELF OUTDIR [--board xiao-s3-b]
    [--no-flash] [--max-hours H]
  IMPL    rust | c (label only)
  ELF     firmware ELF to flash (espflash)
  OUTDIR  new directory, e.g. results/timing_leakage/20270101_rust_s3b/
Writes OUTDIR/serial.txt (every line the board printed, prefixed by nothing; host notes start with '## host'),
OUTDIR/metadata.txt and, at the end, OUTDIR/SHA256SUMS. Stops at '# DONE' or after --max-hours.
A board reboot mid-run shows up as a second '# leak boot_id=' line; the analysis keeps boots apart.
"""
import argparse, datetime, hashlib, os, subprocess, sys, time

import serial

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def sha256(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def port_of(board):
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "esp32/boards/boards.py"), "--port", board],
                       capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def open_port(port, tries=100):
    for _ in range(tries):
        try:
            return serial.Serial(port, 115200, timeout=2)
        except (serial.SerialException, OSError):
            time.sleep(0.2)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("impl", choices=["rust", "c"])
    ap.add_argument("elf")
    ap.add_argument("outdir")
    ap.add_argument("--board", default="xiao-s3-b")
    ap.add_argument("--no-flash", action="store_true")
    ap.add_argument("--max-hours", type=float, default=6.0)
    a = ap.parse_args()
    if a.board != "xiao-s3-b":
        sys.exit("this campaign may only use xiao-s3-b")
    port = port_of(a.board)
    if not port:
        sys.exit(f"board not found: {a.board}")
    os.makedirs(a.outdir)
    elf = os.path.abspath(a.elf)
    meta = [f"made_by=python3 -I scripts/leakage_capture.py {' '.join(sys.argv[1:])}",
            f"impl={a.impl}", f"board={a.board} port={port}", f"elf={os.path.relpath(elf, ROOT)}",
            f"elf_sha256={sha256(elf)}", f"host={os.uname().nodename}",
            "uptime_host_before=" + subprocess.run(["uptime"], capture_output=True, text=True).stdout.strip(),
            f"date_start={datetime.datetime.now().isoformat()}"]
    mpath = os.path.join(a.outdir, "metadata.txt")
    open(mpath, "w").write("\n".join(meta) + "\n")
    if not a.no_flash:
        for _ in range(3):
            r = subprocess.run(["espflash", "flash", "--port", port, "--after", "no-reset", elf],
                               text=True, capture_output=True)
            if r.returncode == 0:
                break
            time.sleep(2)
        else:
            sys.exit(f"flash failed:\n{r.stderr[-2000:]}")
        with open(mpath, "a") as f:
            f.writelines(f"flashed {l.strip()}\n" for l in (r.stdout + r.stderr).splitlines()
                         if "MAC address" in l or "App/part. size" in l)
    # Open the port first, then reset the chip through RTS, so the header lines are not missed.
    s = open_port(port)
    if s is None:
        sys.exit("cannot open port")
    s.dtr = False
    s.rts = True
    time.sleep(0.1)
    s.rts = False
    out = open(os.path.join(a.outdir, "serial.txt"), "a", buffering=1)
    out.write(f"## host reset_at={datetime.datetime.now().isoformat()}\n")
    deadline = time.time() + a.max_hours * 3600
    done, n_rows, last_sync = False, 0, time.time()
    while time.time() < deadline:
        try:
            raw = s.readline()
        except (serial.SerialException, OSError) as e:
            out.write(f"## host serial_error={e!r} at={datetime.datetime.now().isoformat()}\n")
            try:
                s.close()
            except Exception:
                pass
            time.sleep(1)
            s = open_port(port)
            if s is None:
                out.write("## host port_lost\n")
                break
            out.write(f"## host reopened at={datetime.datetime.now().isoformat()}\n")
            continue
        if not raw:
            continue
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        out.write(line + "\n")
        if line.startswith("S,"):
            n_rows += 1
        if time.time() - last_sync > 30:
            out.flush()
            os.fsync(out.fileno())
            last_sync = time.time()
        if line.strip() == "# DONE":
            done = True
            break
    out.flush()
    os.fsync(out.fileno())
    out.close()
    s.close()
    with open(mpath, "a") as f:
        f.write(f"date_end={datetime.datetime.now().isoformat()}\nsample_rows={n_rows}\n"
                f"complete={'yes' if done else 'NO'}\n")
        f.write("uptime_host_after=" + subprocess.run(["uptime"], capture_output=True, text=True).stdout.strip() + "\n")
    with open(os.path.join(a.outdir, "SHA256SUMS"), "w") as f:
        for n in ("serial.txt", "metadata.txt"):
            f.write(f"{sha256(os.path.join(a.outdir, n))}  {n}\n")
    print(a.outdir, "complete" if done else "INCOMPLETE", n_rows)
    sys.exit(0 if done else 1)


if __name__ == "__main__":
    main()
