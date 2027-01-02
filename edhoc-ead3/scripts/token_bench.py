#!/usr/bin/env python3
"""Non-private role-token baseline: microbenchmarks next to the role proof, same session, same device.

Usage (from zk-ead3/):
  python3 -I scripts/token_bench.py prepare                  # freeze sources, build zkead + zktoken here
  python3 -I scripts/token_bench.py pi5 --out DIR [--runs 1000] [--warmup 50]
  . ~/export-esp.sh && python3 -I scripts/token_bench.py s3 --out DIR --port /dev/ttyACMx

prepare: copies the live sources to results/token_baseline/_snapshot/src (like run_login_campaign.py's
  snapshot, but its own, so other campaigns' snapshot is untouched) and builds zkead and zktoken there.
pi5: syncs that snapshot to the Pi 5 (~/zk-ead3-token, its own checkout), builds it there, then runs back to
  back `zktoken bench --roles 2,4` (token ops) and `zkead bench --roles 2,4` (the existing role-proof
  benchmark), then the token bench once more, so drift would show. Saves DIR/pi5/{token_bench_1.csv,
  role_bench.csv, token_bench_2.csv, metadata.txt, SHA256SUMS}.
s3: builds esp32/rust-login-token's bench binary (zk-ead3-esp32-token-bench: token ops and the role proof's
  prove/verify for 2 and 4 roles in one boot), checks the board's MAC is xiao-s3-a, flashes it and saves the
  serial output: DIR/s3/{bench.csv, metadata.txt, firmware_size.txt, SHA256SUMS}.
Raw rows only; scripts/token_stats.py computes medians and percentiles.
"""
import argparse, datetime, hashlib, os, re, subprocess, sys, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SNAP = os.path.join(ROOT, "results/token_baseline/_snapshot")
SRC = os.path.join(SNAP, "src")
PI = "khang@10.0.4.102"
PI_DIR = "zk-ead3-token"
KEY = os.path.expanduser("~/.ssh/id_ed25519_zkpi")
SSH = ["ssh", "-i", KEY, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
FW = os.path.join(ROOT, "esp32/rust-login-token")
BENCH_ELF = os.path.join(FW, "target/xtensa-esp32s3-espidf/release/zk-ead3-esp32-token-bench")
XIAO_S3_A_MAC = "10:b4:1d:e8:87:b8"


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw).stdout


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def sources_sha(root):
    h = hashlib.sha256()
    files = ["Cargo.toml", "Cargo.lock", "lakers-0.8.0-zk-ead3.patch"]
    files += sorted(f"src/{f}" for f in os.listdir(os.path.join(root, "src")) if f.endswith(".rs"))
    files += sorted(f"src/bin/{f}" for f in os.listdir(os.path.join(root, "src/bin")) if f.endswith(".rs"))
    for p in files:
        h.update(open(os.path.join(root, p), "rb").read())
    return h.hexdigest()


def sums(d, files):
    with open(os.path.join(d, "SHA256SUMS"), "w") as f:
        for n in files:
            f.write(f"{sha256(os.path.join(d, n))}  {n}\n")


def prepare():
    rs = ["rsync", "-a", "--delete", "--exclude", "/target", "--exclude", "/results", "--exclude", "/esp32",
          "--exclude", "/fuzz", "--exclude", "/formal", "--exclude", "/work"]
    os.makedirs(SRC, exist_ok=True)
    subprocess.run(rs + [ROOT + "/", SRC + "/"], check=True)
    subprocess.run(["cargo", "build", "--release", "--bin", "zkead", "--bin", "zktoken"], cwd=SRC, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=os.path.join(SNAP, "target")))
    info = (f"date={datetime.datetime.now().isoformat()}\nsources_sha256={sources_sha(SRC)}\n"
            f"gateway_zkead_sha256={sha256(os.path.join(SNAP, 'target/release/zkead'))}\n"
            f"gateway_zktoken_sha256={sha256(os.path.join(SNAP, 'target/release/zktoken'))}\n")
    open(os.path.join(SNAP, "SNAPSHOT_INFO"), "w").write(info)
    print(info)


def pi5(a):
    out = os.path.join(a.out, "pi5")
    os.makedirs(out)
    e = " ".join(SSH)
    subprocess.run(["rsync", "-a", "--delete", "--exclude", "/target", "-e", e, SRC + "/", f"{PI}:{PI_DIR}/"], check=True)
    subprocess.run(SSH + [PI, f"bash -lc '. ~/.cargo/env 2>/dev/null; cd {PI_DIR} && cargo build --release --bin zkead --bin zktoken'"],
                   check=True)
    meta = [f"date_start={datetime.datetime.now().isoformat()}", f"pi={PI} dir={PI_DIR}",
            "snapshot_info=" + open(os.path.join(SNAP, "SNAPSHOT_INFO")).read().strip().replace("\n", " "),
            f"runs={a.runs} warmup={a.warmup} roles=2,4"]
    probe = ("echo host=$(hostname) model=$(tr -d \"\\0\" < /proc/device-tree/model) kernel=$(uname -r) "
             "rustc=$(. ~/.cargo/env; rustc --version | tr \" \" _);"
             "echo governors=$(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor | sort | uniq -c | xargs);"
             "echo throttled=$(vcgencmd get_throttled) temp=$(vcgencmd measure_temp); echo uptime=$(uptime);"
             f"echo zkead_sha256=$(sha256sum {PI_DIR}/target/release/zkead | cut -c1-64) "
             f"zktoken_sha256=$(sha256sum {PI_DIR}/target/release/zktoken | cut -c1-64)")
    meta.append("pi_before: " + sh(SSH + [PI, f"bash -lc '{probe}'"]).strip().replace("\n", " | "))
    steps = [("token_bench_1.csv", "zktoken"), ("role_bench.csv", "zkead"), ("token_bench_2.csv", "zktoken")]
    for name, binary in steps:
        cmd = f"./{PI_DIR}/target/release/{binary} bench --roles 2,4 --runs {a.runs} --warmup {a.warmup}"
        t0 = datetime.datetime.now().isoformat()
        r = subprocess.run(SSH + [PI, cmd], text=True, capture_output=True)
        open(os.path.join(out, name), "w").write(r.stdout)
        meta.append(f"step={name} cmd=\"{cmd}\" start={t0} end={datetime.datetime.now().isoformat()} exit={r.returncode}"
                    + (f" stderr={r.stderr.strip()[-300:]}" if r.returncode else ""))
    meta.append("pi_after: " + sh(SSH + [PI, f"bash -lc '{probe}'"]).strip().replace("\n", " | "))
    meta.append(f"gateway_uptime={sh(['uptime']).strip()}")
    meta.append(f"date_end={datetime.datetime.now().isoformat()}")
    open(os.path.join(out, "metadata.txt"), "w").write("\n".join(meta) + "\n")
    sums(out, [n for n, _ in steps] + ["metadata.txt"])
    print(out)


def board_mac(port):
    info = subprocess.run(["espflash", "board-info", "--port", port], text=True, capture_output=True).stdout
    m = re.search(r"MAC address:\s*([0-9a-f:]{17})", info)
    return m.group(1) if m else "unknown"


def s3(a):
    import serial  # pyserial
    out = os.path.join(a.out, "s3")
    env = dict(os.environ)
    env.pop("ZKLOGIN_DEVICE_DIR", None)
    env.pop("ZKLOGIN_WIFI_ENV", None)
    b = subprocess.run(["cargo", "build", "--release", "--bin", "zk-ead3-esp32-token-bench"], cwd=FW, env=env,
                       text=True, capture_output=True)
    if b.returncode:
        sys.exit("firmware build failed:\n" + b.stderr[-3000:])
    mac = board_mac(a.port)
    if mac != XIAO_S3_A_MAC:
        sys.exit(f"{a.port} is {mac}, not xiao-s3-a ({XIAO_S3_A_MAC}); refusing to flash")
    os.makedirs(out)
    fw = [f"elf_sha256={sha256(BENCH_ELF)}", sh(["xtensa-esp32s3-elf-size", "-A", BENCH_ELF])]
    open(os.path.join(out, "firmware_size.txt"), "w").write("\n".join(fw) + "\n")
    meta = [f"date_start={datetime.datetime.now().isoformat()}", f"port={a.port} mac={mac} (xiao-s3-a)",
            f"elf={os.path.relpath(BENCH_ELF, ROOT)} elf_sha256={sha256(BENCH_ELF)}",
            f"firmware_built_from=live zk-ead3 tree, sources_sha256={sources_sha(ROOT)}",
            f"gateway_uptime_before={sh(['uptime']).strip()}"]
    subprocess.run(["espflash", "flash", "--port", a.port, BENCH_ELF], check=True, capture_output=True)
    rows, dmeta, started = [], [], False
    deadline = time.time() + 3600
    with serial.Serial(a.port, 115200, timeout=5) as s:
        while time.time() < deadline:
            line = s.readline().decode("utf-8", "replace").strip()
            if not line:
                continue
            if line.startswith("#"):
                dmeta.append(line)
                print(line, flush=True)
                if line == "# DONE":
                    break
            elif line.startswith("round,"):
                started = True
                rows.append(line)
            elif started and line[:1].isdigit():
                rows.append(line)
    open(os.path.join(out, "bench.csv"), "w").write("\n".join(rows) + "\n")
    meta += ["device_serial:"] + dmeta
    if not dmeta or dmeta[-1] != "# DONE":
        meta.append(f"INCOMPLETE: {max(len(rows) - 1, 0)} rows before timeout")
    meta.append(f"gateway_uptime_after={sh(['uptime']).strip()}")
    meta.append(f"date_end={datetime.datetime.now().isoformat()}")
    open(os.path.join(out, "metadata.txt"), "w").write("\n".join(meta) + "\n")
    sums(out, ["bench.csv", "metadata.txt", "firmware_size.txt"])
    print(out)
    sys.exit(0 if dmeta and dmeta[-1] == "# DONE" else 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["prepare", "pi5", "s3"])
    ap.add_argument("--out")
    ap.add_argument("--runs", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument("--port")
    a = ap.parse_args()
    if a.what == "prepare":
        return prepare()
    if not a.out:
        sys.exit("--out DIR required")
    a.out = os.path.abspath(a.out)
    if a.what == "pi5":
        return pi5(a)
    if not a.port:
        sys.exit("--port required (python3 -I esp32/boards/boards.py --port xiao-s3-a)")
    return s3(a)


if __name__ == "__main__":
    main()
