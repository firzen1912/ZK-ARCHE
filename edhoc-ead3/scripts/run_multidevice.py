#!/usr/bin/env python3
"""Enroll independent devices and run concurrent login loops against one gateway."""
import argparse
import csv
import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import socket
import statistics
import subprocess as sp
import sys
import time
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from threading import Barrier

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "results/multi"
BUILD = BASE / "_build"
BIN = BUILD / "release/zkead"
BOARDS = ROOT / "esp32/boards"
SSH = ["ssh", "-i", os.path.expanduser("~/.ssh/id_ed25519_zkpi"),
       "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
CARGO = ["nice", "-n", "19", "cargo", "build", "--release"]
FIRMWARE = {"esp32-wifi": "", "esp32-tft": "-tft", "esp32-ble": "-ble", "esp32c-wifi": "-esp32", "esp32-lora": "-lora"}
# esp32-lora: XIAO ESP32-S3 + Wio-SX1262 (esp32/rust-login-lora) through a LoRa bridge board ("bridge": board name,
# esp32/rust-lora-bridge) and scripts/lora_bridge.py to the gateway on 127.0.0.1 (as scripts/run_login_campaign.py
# --transport lora). One LoRa device per run (the bridge relays one login at a time).
LORA_BRIDGE_ELF = ROOT / "esp32/rust-lora-bridge/target/xtensa-esp32s3-espidf/release/zk-ead3-lora-bridge"
# IEEE 802.15.4 devices (XIAO ESP32-C6) through a gateway-side node board ("bridge": board name) and
# scripts/radio154_bridge.py to the gateway on 127.0.0.1 (as scripts/run_154_campaign.py). One device per kind per run.
RADIO154 = {
    "esp32c6-thread": dict(fw="rust-login-thread", elf="zk-ead3-esp32-login-thread", node="rust-thread-node",
                           node_elf="zk-ead3-thread-node", max_packet=1024, link="thread"),
    "esp32c6-zigbee": dict(fw="rust-login-zigbee", elf="zk-ead3-esp32-login-zigbee", node="rust-zigbee-node",
                           node_elf="zk-ead3-zigbee-node", max_packet=64, link="zigbee", partitions=True),
}
for _k in RADIO154:
    FIRMWARE[_k] = None
C6_TARGET = "target/riscv32imac-esp-espidf/release"
# Classic ESP32 (ESP32-D0WD-V3) over Wi-Fi: esp32/rust-login-esp32, same code as rust-login, other target.
CLASSIC = {"esp32c-wifi"}
DEFAULT = [
    dict(name="pi5", kind="pi", host="khang@10.0.4.102", role=1),
    dict(name="pi3", kind="pi", host="khang@10.0.4.101", role=2),
    dict(name="xiao-s3-b", kind="esp32-wifi", board="xiao-s3-b", role=3),
    dict(name="feather-tft", kind="esp32-tft", board="feather-tft", role=4),
    dict(name="xiao-s3-a", kind="esp32-ble", board="xiao-s3-a", role=1),
]


def sh(*cmd, **kw):
    return sp.run(cmd, text=True, capture_output=True, check=True, **kw).stdout.strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def options():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--devices", type=Path, help="JSON array of {name, kind, host or board, role}. "
                   "Kinds: pi, esp32-wifi, esp32-tft, esp32-ble (one BLE board), esp32c-wifi (classic ESP32), "
                   "esp32-lora (one LoRa board; also needs \"bridge\": the bridge board's name).")
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--runs", type=int, default=100)
    p.add_argument("--warmup", type=int, default=3)
    p.add_argument("--gateway", type=ipaddress.IPv4Address, default="10.0.4.91")
    p.add_argument("--dry-run", action="store_true", help="local build and enrollment only")
    p.add_argument("--wait-load", type=float, help="after builds and flashing, wait (up to 30 min) until the "
                   "gateway's 1-min load average is below this before the logins start")
    p.add_argument("--out-dir", type=Path, help="parent folder of this run's results folder (default results/multi)")
    a = p.parse_args()
    if a.workers < 1:
        p.error("--workers must be positive")
    devices = json.loads(a.devices.read_text()) if a.devices else list(DEFAULT)
    if not isinstance(devices, list) or not 1 <= len(devices) <= 255 or a.runs < 1 or a.warmup < 0:
        p.error("expected 1..255 devices, positive runs and nonnegative warmup")
    names, targets = set(), set()
    for index, d in enumerate(devices):
        if not isinstance(d, dict) or d.get("kind") not in ["pi", *FIRMWARE]:
            p.error("invalid device kind")
        name = d.get("name")
        target = d.get("host" if d["kind"] == "pi" else "board")
        label = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
        pattern = f"({label}@)?{label}" if d["kind"] == "pi" else label
        if not isinstance(name, str) or not re.fullmatch(label, name):
            p.error("invalid device name")
        if not isinstance(target, str) or not re.fullmatch(pattern, target):
            p.error("invalid host or board")
        field = "host" if d["kind"] == "pi" else "board"
        devices[index] = {"name": name, "kind": d["kind"], "role": d.get("role"), field: target}
        if d["kind"] == "esp32-lora" or d["kind"] in RADIO154:
            if not isinstance(d.get("bridge"), str) or not re.fullmatch(label, d["bridge"]) or d["bridge"] in targets:
                p.error("esp32-lora needs a distinct \"bridge\" board name")
            devices[index]["bridge"] = d["bridge"]
            targets.add(d["bridge"])
        if name in names or target in targets or type(d.get("role")) is not int or not 0 <= d["role"] < 2**64:
            p.error("expected unique devices and unsigned 64-bit roles")
        names.add(name)
        targets.add(target)
    if sum(d["kind"] == "esp32-ble" for d in devices) > 1:
        p.error("bridge selects a single fixed BLE advertisement name")
    if sum(d["kind"] == "esp32-lora" for d in devices) > 1:
        p.error("the LoRa bridge relays one device")
    for k in RADIO154:
        if sum(d["kind"] == k for d in devices) > 1:
            p.error(f"one {k} device per run (its node relays one device)")
    return a, devices


def enroll(out, devices, a, port, meta, source):
    owner, gw = out / "owner", out / "gateway"
    for folder in (owner, gw, out / "devices"):
        folder.mkdir()
    key = owner / "owner.key"
    sh(BIN, "owner", "--key", key, "--pub", owner / "owner.pub")
    shutil.copy(owner / "owner.pub", gw)
    roles = {d["role"] for d in devices}
    if len(roles) == 1:
        roles.add(2 if 1 in roles else 1)
    role_list = ",".join(map(str, sorted(roles)))
    meta.write(f"policy_roles={role_list}\n")
    responder = re.search(r'const CRED_R: &str = "([\da-fA-F]+)"',
                          (source / "src/testkeys.rs").read_text())[1]
    for kid, d in enumerate(devices, 1):
        name, kind = d["name"], d["kind"]
        meta.write(f"device={json.dumps(d)} kid={kid:02x}\n")
        dev = d["dir"] = out / "devices" / name
        dev.mkdir()
        d["record"] = gw / (name + ".record")
        sh(BIN, "keygen", "--cred", dev / "cred_i.bin", "--key", dev / "i.key", "--kid", f"{kid:02x}")
        sh(BIN, "enroll", "--cred-i", dev / "cred_i.bin", "--owner-key", key,
           "--record", d["record"], "--role", str(d["role"]), "--secret", dev / "dev.secret")
        shutil.copy(owner / "owner.pub", dev)
        (dev / "cred_r.bin").write_bytes(bytes.fromhex(responder))
        ip = "127.0.0.1" if kind in ("esp32-ble", "esp32-lora", *RADIO154) else a.gateway
        (dev / "config.txt").write_text(f"gateway={ip}:{port}\nruns={a.runs}\nwarmup={a.warmup}\n"
                                        f"campaign={out.name}-{name}\n")
        d["link"] = {"esp32-ble": "ble", "esp32-lora": "lora", **{k: v["link"] for k, v in RADIO154.items()}}.get(kind, "wifi")
    sh(BIN, "policy", "--owner-key", key, "--role-list", role_list, "--out", gw / "gw.policy")


def prepare_pi(d, a, meta, source):
    host, dev = d["host"], d["dir"]
    remote = d["remote"] = f"zkmulti/{dev.parents[1].name}"
    sh(*SSH, host, f"umask 077 && mkdir -p {remote}/device")
    rsync = ["rsync", "-a", "-e", shlex.join(SSH)]
    sh(*rsync, str(source) + "/", f"{host}:{remote}/")
    sh(*rsync, str(dev) + "/", f"{host}:{remote}/device/")
    sh(*SSH, host, f"bash -lc '. ~/.cargo/env && cd {remote} && "
       "nice -n 19 cargo build --release --locked --bin zkead --target-dir target'")
    sha = sh(*SSH, host, f"sha256sum {remote}/target/release/zkead").split()[0]
    iface = sh(*SSH, host, f"ip route get {a.gateway}").split(" dev ")[1].split()[0]
    mac = sh(*SSH, host, f"cat /sys/class/net/{shlex.quote(iface)}/address")
    d["link"] = "wifi" if iface.startswith("wl") else iface
    meta.write(f"{d['name']} iface={iface} mac={mac} zkead_sha256={sha}\n")


def resolve_board(d, meta):
    inventory = json.loads((BOARDS / "inventory.json").read_text())
    if d["kind"] in RADIO154 and not any(row["name"] == d["board"] for row in inventory.values()):
        # C6 boards added after the last inventory scan: USB serial from names.json, path by-id.
        names = json.loads((BOARDS / "names.json").read_text())
        mac = next(m for m, v in names.items() if v["name"] == d["board"])
        b = mac.split(":")
        serial = ":".join(b[:3] + b[5:]).upper()
        d["by_id"] = f"/dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_{serial}-if00"
        port = d["port"] = os.path.realpath(d["by_id"])
        if not os.path.exists(port):
            raise RuntimeError(f"{d['board']} not connected")
        meta.write(f"{d['name']} port={port} mac={mac} (by USB serial)\n")
        return
    port = d["port"] = sh(sys.executable, "-I", BOARDS / "boards.py", "--port", d["board"])
    mac = next(m for m, row in inventory.items() if row["name"] == d["board"]
               and os.path.realpath(row["by_id"]) == port)
    d["by_id"] = inventory[mac]["by_id"]
    meta.write(f"{d['name']} port={port} mac={mac}\n")


def prepare_board(d, meta):
    suffix = FIRMWARE[d["kind"]]
    r154 = RADIO154.get(d["kind"])
    fw = ROOT / "esp32" / (r154["fw"] if r154 else "rust-login" + suffix)
    if r154:
        elf = fw / C6_TARGET / r154["elf"]
    elif d["kind"] in CLASSIC:
        elf = fw / "target/xtensa-esp32-espidf/release/zk-ead3-esp32-login"
    else:
        elf = fw / "target/xtensa-esp32s3-espidf/release" / ("zk-ead3-esp32-login" + suffix)
    env = dict(os.environ, ZKLOGIN_DEVICE_DIR=str(d["dir"]))
    env.pop("ZKLOGIN_WIFI_ENV", None)
    env.pop("CARGO_TARGET_DIR", None)
    sh(*CARGO, cwd=fw, env=env)
    port = d["port"]
    if os.path.realpath(d["by_id"]) != port:
        raise RuntimeError(f"board moved before flash: {d['board']}")
    meta.write(f"{d['name']} elf_sha256={digest(elf)}\n")
    # Flash before another board of this kind can overwrite the ELF. Stay in bootloader.
    extra = ["--partition-table", fw / "partitions.csv"] if suffix == "-tft" or (r154 and r154.get("partitions")) else []
    # Classic ESP32 devkits (CP210x auto-reset) sometimes miss the first connect: retry those (README in esp32/boards).
    for attempt in range(3 if d["kind"] in CLASSIC else 1):
        try:
            sh("espflash", "flash", "--port", port, "--after", "no-reset", *extra, elf)
            break
        except sp.CalledProcessError as e:
            meta.write(f"{d['name']} flash_attempt={attempt + 1} failed: {e.stderr.strip()[-200:]}\n")
            if attempt == (2 if d["kind"] in CLASSIC else 0):
                raise
            time.sleep(2)


def load(devices, when, meta):
    meta.write(f"gateway_{when}={sh('uptime')}\n")
    for d in devices:
        if d["kind"] == "pi":
            meta.write(f"{d['name']}_{when}={sh(*SSH, d['host'], 'uptime')}\n")


def collect(d, a, port, barrier):
    dev = d["dir"]
    timeout = 600 + 5 * (a.runs + a.warmup)
    barrier.wait(timeout=15)
    if d["kind"] == "pi":
        cmd = (f"cd {d['remote']} && target/release/zkead connect {a.gateway}:{port} "
               "--cred-i device/cred_i.bin --key device/i.key --secret device/dev.secret "
               f"--owner-pub device/owner.pub --runs {a.warmup + a.runs}")
        with (dev / "raw.csv").open("w") as raw, (dev / "connect.log").open("w") as log:
            result = sp.run([*SSH, d["host"], cmd], stdout=raw, stderr=log, timeout=timeout)
        rows = (dev / "raw.csv").read_text().splitlines(keepends=True)
        (dev / "warmup_client.csv").write_text("".join(rows[:1+a.warmup]))
        (dev / "client.csv").write_text("".join(rows[:1] + rows[1+a.warmup:]))
        result.check_returncode()
        return ["# DONE (zkead connect exit 0)"]

    import serial
    sh("espflash", "reset", "--port", os.path.realpath(d["by_id"]), timeout=60)
    deadline = time.monotonic() + timeout
    rssi = []
    # USB may briefly disappear or re-enumerate on a different tty after reset.
    for attempt in range(50):
        try:
            uart = serial.Serial(d["by_id"], 115200, timeout=2)
            break
        except serial.SerialException:
            if attempt == 49:
                raise
            time.sleep(.1)
    with uart, (dev / "client.csv").open("w") as f:
        started = False
        while time.monotonic() < deadline:
            line = uart.readline().decode(errors="replace").strip()
            if line.startswith("#") and "rssi_dbm=" in line:
                rssi.append(line)
            if line == "# DONE":
                return rssi + [line]  # completion marker goes to metadata.txt as "<name> # DONE"
            if line.startswith("side,"):
                started = True
            if started and line.startswith(("side,", "client,")):
                print(line, file=f, flush=True)
    raise TimeoutError("serial completion missing")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def campaign(out, devices, a, port, meta):
    gw = out / "gateway"
    count = len(devices) * (a.runs + a.warmup)
    args = [BIN, "serve", f"0.0.0.0:{port}", "--count", str(count), "--workers", str(a.workers),
            "--policy", gw / "gw.policy", "--owner-pub", gw / "owner.pub",
            "--record", ",".join(str(d["record"]) for d in devices),
            "--timing-csv", gw / "timing.csv"]
    complete = True
    with ExitStack() as stack:
        server_csv = stack.enter_context((out / "server.csv").open("w"))
        log = stack.enter_context((gw / "serve.log").open("w"))
        server = sp.Popen(args, stdout=server_csv, stderr=log)
        stack.callback(stop, server)
        deadline = time.monotonic() + 15
        while "serving on" not in (gw / "serve.log").read_text():
            if server.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("gateway startup failed, see gateway/serve.log")
            time.sleep(.02)
        for d in devices:
            if d["kind"] != "esp32-lora":
                continue
            blog = gw / "lora_bridge.log"
            err = stack.enter_context((gw / "lora_bridge.err").open("w"))
            lb = sp.Popen([sys.executable, "-I", ROOT / "scripts/lora_bridge.py", "--port", d["bridge_port"],
                           "--gateway", f"127.0.0.1:{port}", "--log", blog], stdout=sp.DEVNULL, stderr=err)
            stack.callback(stop, lb)
            deadline = time.monotonic() + 20
            while not (blog.exists() and " ready" in blog.read_text()):
                if lb.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("LoRa bridge not ready, see gateway/lora_bridge.log")
                time.sleep(.2)
        for d in devices:
            r154 = RADIO154.get(d["kind"])
            if not r154:
                continue
            blog = gw / f"{r154['link']}_bridge.log"
            err = stack.enter_context((gw / f"{r154['link']}_bridge.err").open("w"))
            rb = sp.Popen([sys.executable, "-I", ROOT / "scripts/radio154_bridge.py", "--port", d["bridge_port"],
                           "--gateway", f"127.0.0.1:{port}", "--max-packet", str(r154["max_packet"]), "--log", blog],
                          stdout=sp.DEVNULL, stderr=err)
            stack.callback(stop, rb)
            deadline = time.monotonic() + 90
            while not (blog.exists() and " ready" in blog.read_text()):
                if rb.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"{r154['link']} node not ready, see gateway/{blog.name}")
                time.sleep(.2)
        if any(d["kind"] == "esp32-ble" for d in devices):
            err = stack.enter_context((gw / "bridge.err").open("w"))
            bridge = sp.Popen([ROOT / ".venv-ble/bin/python", ROOT / "scripts/ble_bridge.py",
                               "--gateway", f"127.0.0.1:{port}", "--log", gw / "bridge.log"],
                              stdout=sp.DEVNULL, stderr=err)
            stack.callback(stop, bridge)
        barrier = Barrier(len(devices))
        with ThreadPoolExecutor(max_workers=len(devices)) as pool:
            jobs = [(d, pool.submit(collect, d, a, port, barrier)) for d in devices]
            for d, job in jobs:
                try:
                    for line in job.result():
                        meta.write(f"{d['name']} {line}\n")
                except Exception as exc:
                    meta.write(f"{d['name']} incomplete={type(exc).__name__}\n")
                    complete = False
        try:
            complete &= server.wait(timeout=60) == 0
        except sp.TimeoutExpired:
            meta.write("gateway_timeout=yes\n")
            complete = False
    return complete


def read_rows(path):
    if not path.exists():
        return []
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def gateway_stats(rows):
    # Concurrent sessions can finish out of order. Track the latest end seen.
    # Count each connection once if its [accept,finish) intersects any other.
    overlap = set()
    waits = []
    latest, latest_end = 0, -1
    for i, row in enumerate(sorted(rows, key=lambda r: int(r["accepted_us"]))):
        if int(row["accepted_us"]) < latest_end:
            overlap.update((latest, i))
        if int(row["end_us"]) > latest_end:
            latest_end = int(row["end_us"])
            latest = i
        waits.append(int(row["queue_us"]))
    return len(overlap), statistics.median(waits) if waits else ""


def summary(out, devices, a, meta):
    timings = read_rows(out / "gateway/timing.csv")
    server = read_rows(out / "server.csv")
    stats = gateway_stats(timings)
    meta.write(f"server_rows={len(server)} timing_rows={len(timings)}\n"
               "gateway_stats=all connections including warmups, queue from accept to service, "
               "excluding kernel backlog. Client ms use successful measured total_us.\n")
    complete = (len(server) == len(timings) == len(devices)*(a.runs+a.warmup)
                and all(r.get("ok") == "1" for r in server))
    with (out / "summary.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["device", "kind", "link", "role", "ok", "failed", "median_ms", "p95_ms",
                         "gateway_overlapping_logins", "gateway_median_queue_us", "workers"])
        for d in devices:
            rows = read_rows(d["dir"] / "client.csv")
            times = sorted(int(r["total_us"]) for r in rows
                           if r.get("ok") == "1" and (r.get("total_us") or "").isdigit())
            ok = len(times)
            complete &= ok == len(rows) == a.runs
            writer.writerow([d["name"], d["kind"], d["link"], d["role"], ok,
                             max(a.runs, len(rows)) - ok, statistics.median(times) / 1000 if ok else "",
                             times[math.ceil(.95 * ok)-1] / 1000 if ok else "", *stats, a.workers])
    return complete


def main():
    a, devices = options()
    os.umask(0o077)
    BASE.mkdir(parents=True, exist_ok=True)
    out = (a.out_dir.resolve() if a.out_dir else BASE) / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.mkdir()
    print(out, flush=True)
    with (out / "metadata.txt").open("w", buffering=1) as meta, ExitStack() as prep:
        # Freeze just the Rust build inputs for the gateway and both remote builds.
        source = ROOT
        if not a.dry_run:
            source = Path(prep.enter_context(TemporaryDirectory(dir=BASE)))
            for name in ("Cargo.toml", "Cargo.lock"):
                shutil.copy2(ROOT / name, source)
            for name in ("src", "vendor"):
                shutil.copytree(ROOT / name, source / name, ignore=shutil.ignore_patterns("*.env", "target"))
        sp.run([*CARGO, "--locked", "--bin", "zkead", "--target-dir", BUILD], cwd=source, check=True)
        port = 5691  # Dry runs never open sockets.
        if not a.dry_run:
            # Reserve the port for the duration of the remote and firmware builds.
            sock = prep.enter_context(socket.socket())
            sock.bind(("0.0.0.0", 0))
            port = sock.getsockname()[1]
        meta.write(f"gateway={a.gateway}:{port} host={socket.gethostname()} zkead_sha256={digest(BIN)}\n"
                   f"runs={a.runs} warmup={a.warmup} workers={a.workers} dry_run={a.dry_run}\n")
        enroll(out, devices, a, port, meta, source)
        if a.dry_run:
            return
        boards = [d for d in devices if d["kind"] != "pi"]
        if boards:
            import serial  # Fail before flashing if pyserial is unavailable.
            if not hasattr(serial, "Serial"):
                sys.exit("pyserial required")
        for d in boards:
            resolve_board(d, meta)
            if d["kind"] in RADIO154:
                # Node port by USB serial (C6 boards may be missing from inventory.json): run_154_campaign.port_of.
                sys.path.insert(0, str(ROOT / "scripts"))
                from run_154_campaign import port_of
                r154 = RADIO154[d["kind"]]
                d["bridge_port"] = port_of(d["bridge"])
                d["node_elf"] = ROOT / "esp32" / r154["node"] / C6_TARGET / r154["node_elf"]
                meta.write(f"{d['name']} node={d['bridge']} node_port={d['bridge_port']} node_elf_sha256={digest(d['node_elf'])} "
                           f"radio154_bridge_py_sha256={digest(ROOT / 'scripts/radio154_bridge.py')}\n")
            if d["kind"] == "esp32-lora":
                d["bridge_port"] = sh(sys.executable, "-I", BOARDS / "boards.py", "--port", d["bridge"])
                meta.write(f"{d['name']} bridge={d['bridge']} bridge_port={d['bridge_port']} "
                           f"bridge_elf_sha256={digest(LORA_BRIDGE_ELF)} "
                           f"lora_bridge_py_sha256={digest(ROOT / 'scripts/lora_bridge.py')}\n")
        if len({d["port"] for d in boards} | {d["bridge_port"] for d in boards if "bridge_port" in d}) != \
                len(boards) + sum("bridge_port" in d for d in boards):
            sys.exit("multiple boards resolve to the same serial port")
        for d in devices:
            if d["kind"] == "pi":
                prepare_pi(d, a, meta, source)
        for d in boards:
            prepare_board(d, meta)
            if d["kind"] == "esp32-lora":  # bridge firmware; runs at once, ready before the device resets
                sh("espflash", "flash", "--port", d["bridge_port"], LORA_BRIDGE_ELF)
            if d["kind"] in RADIO154:  # node firmware (forms the Thread/Zigbee network before the device resets)
                pt = (["--partition-table", ROOT / "esp32" / RADIO154[d["kind"]]["node"] / "partitions.csv"]
                      if RADIO154[d["kind"]].get("partitions") else [])
                sh("espflash", "flash", "--port", d["bridge_port"], *pt, d["node_elf"])
        if a.wait_load:
            t0 = time.monotonic()
            while os.getloadavg()[0] >= a.wait_load:
                if time.monotonic() - t0 > 1800:
                    sys.exit(f"gateway load stayed >= {a.wait_load} for 30 min; not starting")
                time.sleep(15)
            meta.write(f"gateway_load1_at_start={os.getloadavg()[0]:.2f} (waited for < {a.wait_load})\n")
        load(devices, "before", meta)
        prep.close()
        complete = campaign(out, devices, a, port, meta)
        complete &= summary(out, devices, a, meta)
        load(devices, "after", meta)
        if not complete:
            sys.exit("incomplete or failed logins, see metadata.txt and CSV files")


if __name__ == "__main__":
    main()
