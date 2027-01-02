#!/usr/bin/env python3
"""Direct Thread <-> LoRa device-to-device mutual authentication (one EDHOC session, both role proofs).

Usage (from zk-ead3/): . ~/export-esp.sh && python3 -I scripts/run_d2d_thread_lora.py [--runs 100] [--warmup 3]
    [--roles 2] [--session NAME] [--negative none|device-wrong-secret|responder-wrong-secret|responder-role-swap]
    [--snapshot results/interop/_snapshot_d2d2]

Path: initiator xiao-c6-a (Thread, esp32/rust-d2d-thread, unchanged) -> Thread -> xiao-c6-b (esp32/rust-thread-node)
-> USB -> scripts/radio154_bridge.py -> TCP 127.0.0.1 -> scripts/d2d_relay.py -> USB -> xiao-s3-a
(esp32/rust-lora-bridge) -> LoRa -> responder xiao-s3-b (esp32/rust-d2d-lora-responder: zk_ead3::flow::
run_peer_responder on the device; owner-signed policy in EAD_2, verifies the initiator's EAD_3 proof against its
owner-signed record, proves its own role in EAD_4 bound to its own fresh CRED_R). The NUC and both bridge boards only
forward bytes. One owner enrolls both: initiator role 2, responder role 1 (role 3 for responder-role-swap), policy
roles 1..N (N=2). Fresh keys per campaign (zkead keygen; *.key/*.secret are excluded from release archives).
Negatives: device-wrong-secret (initiator proves with an unenrolled role-2 secret: responder must reject),
responder-wrong-secret (responder proves with an unenrolled role-1 secret: initiator must reject),
responder-role-swap (responder, role 3, proves over {1,3}: policy length, initiator must reject with Invalid).
Writes results/interop/d2d/<session>/thread-lora_<negative>_<time>/: client.csv (initiator), responder.csv
(responder rows incl. warm-ups, seq column = login_seq), metadata.txt ('# DONE' last when complete),
gateway/relay.log, gateway/thread_bridge.log, responder/serial.log, owner/ device/ responder/ inputs, SHA256SUMS.
"""
import argparse
import datetime
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time

import serial

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_login_campaign as rlc
from run_154_campaign import port_of, wait_quiet

ROOT = Path(rlc.ROOT)
LISTEN = "127.0.0.1:5795"
BOARDS = {"thread_node": "xiao-c6-b", "lora_bridge": "xiao-s3-a",
          "responder": "xiao-s3-b", "device": "xiao-c6-a"}
C6 = "target/riscv32imac-esp-espidf/release"
S3 = "target/xtensa-esp32s3-espidf/release"
FILES = ("client.csv", "responder.csv", "metadata.txt", "gateway/relay.log",
         "gateway/thread_bridge.log", "responder/serial.log")


def provision(a, out, z, meta):
    owner, device, responder = (out / d for d in ("owner", "device", "responder"))
    key = owner / "owner.key"
    swap = a.negative == "responder-role-swap"
    role = "3" if swap else "1"
    meta.append(f"n_roles={a.roles} device_role=2 responder_role={role} warmup={a.warmup} runs={a.runs}")

    def record(label, *args):
        output = rlc.sh([z, *args])
        meta.append(label + "=" + " ".join(output.splitlines()))

    record("zkead_owner", "owner", "--key", key, "--pub", owner / "owner.pub")
    record("responder_keygen", "keygen", "--cred", responder / "cred_r.bin", "--key", responder / "r.key", "--kid", "02")
    record("device_keygen", "keygen", "--cred", device / "cred_i.bin", "--key", device / "i.key", "--kid", "01")
    record("zkead_policy", "policy", "--owner-key", key, "--roles", str(a.roles), "--version", "1",
           "--gateway-cred", responder / "cred_r.bin", "--out", responder / "gw.policy")
    for side, cred, number, signed, dest in (
        ("device", device / "cred_i.bin", "2", responder / "dev.record", device / "dev.secret"),
        ("responder", responder / "cred_r.bin", role, device / "peer.record", responder / "peer.secret"),
    ):
        secret = owner / f"{side}.secret"
        record(f"{side}_enroll_commitment", "enroll", "--cred-i", cred, "--role", number,
               "--secret", secret, "--owner-key", key, "--record", signed)
        if a.negative == side + "-wrong-secret":
            secret = owner / f"{side}_unenrolled.secret"
            record(f"forged_{side}_commitment", "enroll", "--role", number, "--secret", secret)
        shutil.copy(secret, dest)
        shutil.copy(owner / "owner.pub", dest.parent)
    shutil.copy(responder / "cred_r.bin", device)
    config = f"runs={a.runs}\nwarmup={a.warmup}\ncampaign={out.name}\n"
    (device / "config.txt").write_text("gateway=thread-lora-relay\n" + config)
    (responder / "config.txt").write_text(config + f"forge={'role-swap' if swap else 'none'}\n")


def prepare(out, ports, meta):
    elfs = {"thread_node": ROOT / "esp32/rust-thread-node" / C6 / "zk-ead3-thread-node",
            "lora_bridge": Path(rlc.ELF_LORA_BRIDGE)}
    for side, name, target in (("device", "d2d-thread", C6), ("responder", "d2d-lora-responder", S3)):
        fw = ROOT / "esp32" / ("rust-" + name)
        env = os.environ.copy()
        env[f"ZKLOGIN_{side.upper()}_DIR"] = str(out / side)
        b = subprocess.run(["cargo", "build", "--release"], cwd=fw, env=env, capture_output=True, text=True)
        if b.returncode:
            raise RuntimeError(f"{fw.name} build failed:\n" + b.stderr[-3000:])
        elfs[side] = fw / target / ("zk-ead3-esp32-" + name)
    for side, elf in elfs.items():
        meta.append(f"{side}_elf_sha256={rlc.sha256(elf)}")
    for side, board in BOARDS.items():
        port = ports[side]
        extra = ["--after", "no-reset"] if side in ("device", "responder") else []
        for attempt in range(3):
            result = subprocess.run(["espflash", "flash", "--port", port, *extra, elfs[side]],
                                    text=True, capture_output=True)
            if result.returncode == 0:
                break
            time.sleep(2)
        else:
            raise RuntimeError(f"flash failed on {board}: {result.stderr[-2000:]}")
        mac = next((line.strip() for line in (result.stdout + result.stderr).splitlines()
                    if "MAC address" in line), "MAC address unavailable")
        meta.append(f"{side}_board={board} port={port} {mac}")


class Capture:
    def __init__(self, prefix):
        self.prefix = prefix
        self.comments = []
        self.rows = []
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.error = None

    def read(self, port, timeout, raw=None):
        try:
            subprocess.run(["espflash", "reset", "--port", port], capture_output=True, timeout=60, check=True)
            for attempt in range(50):
                try:
                    stream = serial.Serial(port, 115200, timeout=0.5)
                    break
                except serial.SerialException:
                    if attempt == 49:
                        raise
                    time.sleep(0.1)
            deadline = time.monotonic() + timeout
            pending = b""
            with stream:
                while not self.stop.is_set() and time.monotonic() < deadline:
                    chunk = stream.readline()
                    if raw is not None:
                        raw.write(chunk)
                    pending += chunk
                    if not pending.endswith(b"\n"):
                        continue
                    line = pending.decode("utf-8", "replace").strip()
                    pending = b""
                    if line.startswith("#"):
                        self.comments.append(line)
                        if raw is None and not line.startswith("# thread run="):
                            print(line, flush=True)
                        if line == "# DONE":
                            return
                    elif line.startswith("side,"):
                        self.rows = [line]
                        self.ready.set()
                    elif self.rows and line.startswith(self.prefix):
                        self.rows.append(line)
        except Exception as exc:
            self.error = str(exc)
        finally:
            self.ready.set()

    def complete(self, count):
        return not self.error and self.comments[-1:] == ["# DONE"] and len(self.rows) == count + 1


def start_bridge(children, gateway, name, script, port, *args):
    log = gateway / (name + ".log")
    with (gateway / (name + ".err")).open("w") as err:
        process = subprocess.Popen([sys.executable, "-I", ROOT / "scripts" / script, "--port", port,
                                    *args, "--log", log], stdout=subprocess.DEVNULL, stderr=err)
    children.append(process)
    deadline = time.monotonic() + 90
    while process.poll() is None and time.monotonic() < deadline:
        if log.exists() and any(line.endswith(" ready") for line in log.read_text().splitlines()):
            return
        time.sleep(0.2)
    raise RuntimeError(f"{name} not ready")


def measure(a, out, ports, meta):
    total = a.warmup + a.runs
    device, responder = Capture("client,"), Capture("lora-responder,")
    children = []
    failure = None
    meta.extend([f"gateway_load1_before={wait_quiet():.2f}", "uptime_nuc_before=" + rlc.sh(["uptime"]).strip(),
                 "date_start=" + datetime.datetime.now().isoformat()])
    with (out / "responder/serial.log").open("wb") as raw:
        reader = threading.Thread(target=responder.read, args=(ports["responder"], 650 + 25 * total, raw))
        reader.start()
        try:
            if not responder.ready.wait(90) or not responder.rows:
                raise RuntimeError(responder.error or "responder not ready")
            start_bridge(children, out / "gateway", "relay", "d2d_relay.py", ports["lora_bridge"], "--listen", LISTEN)
            start_bridge(children, out / "gateway", "thread_bridge", "radio154_bridge.py", ports["thread_node"],
                         "--gateway", LISTEN, "--max-packet", "1024")
            device.read(ports["device"], 300 + 25 * total)
            reader.join(30)
            if any(p.poll() is not None for p in children):
                failure = "bridge exited early"
        except (OSError, RuntimeError) as exc:
            failure = str(exc)
        finally:
            responder.stop.set()
            for p in reversed(children):
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            reader.join()

    for side, capture, path in (("device", device, "client.csv"), ("responder", responder, "responder.csv")):
        (out / path).write_text("".join(row + "\n" for row in capture.rows))
        meta.append(side + "_serial:")
        meta.extend(line for line in capture.comments if line != "# DONE")
        meta.append(f"{side}_done={int('# DONE' in capture.comments)}")
        if capture.error:
            meta.append(f"{side}_error={capture.error}")
    meta.extend(["uptime_nuc_after=" + rlc.sh(["uptime"]).strip(), "date_end=" + datetime.datetime.now().isoformat()])
    ok = failure is None and device.complete(a.runs) and responder.complete(total)
    if ok:
        meta.append("# DONE")
    else:
        meta.append(f"INCOMPLETE: device rows={max(0,len(device.rows)-1)}/{a.runs} "
                    f"responder rows={max(0,len(responder.rows)-1)}/{total} {failure or 'check serial completion'}")
    (out / "metadata.txt").write_text("\n".join(meta) + "\n")
    with (out / "SHA256SUMS").open("w") as sums:
        for name in FILES:
            if (out / name).exists():
                print(f"{rlc.sha256(out / name)}  {name}", file=sums)
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--roles", type=int, default=2)
    ap.add_argument("--session", default=datetime.datetime.now().strftime("%Y%m%d_%H%M"))
    ap.add_argument("--negative", default="none", choices=["none", "device-wrong-secret",
                                                           "responder-wrong-secret", "responder-role-swap"])
    ap.add_argument("--snapshot", default="results/interop/_snapshot_d2d2")
    a = ap.parse_args()
    if a.runs < 1 or a.warmup < 0 or not 2 <= a.roles <= 16:
        ap.error("need runs >= 1, warmup >= 0 and 2..16 roles")
    if a.negative == "responder-role-swap" and a.roles != 2:
        ap.error("role-swap needs --roles 2 to keep role 3 outside the signed policy")
    if not a.session or ".." in Path(a.session).parts or Path(a.session).is_absolute():
        ap.error("session must be a relative path without '..' (e.g. 20261231_d2d_tl or 20261231_d2d_tl/smoke)")
    ports = {side: port_of(board) for side, board in BOARDS.items()}
    if not all(ports.values()) or len(set(ports.values())) != 4:
        sys.exit(f"need four distinct boards: {ports}")
    snap = ROOT / a.snapshot
    z = snap / "target/release/zkead"
    name = f"thread-lora_{a.negative}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = ROOT / "results/interop/d2d" / a.session / name
    out.mkdir(mode=0o700, parents=True)
    for folder in ("owner", "device", "responder", "gateway"):
        (out / folder).mkdir()
    meta = [f"campaign={name}", "pair=thread-lora", f"negative={a.negative}",
            f"made_by=python3 -I scripts/run_d2d_thread_lora.py {' '.join(sys.argv[1:])}",
            "snapshot_info=" + " ".join((snap / "SNAPSHOT_INFO").read_text().splitlines()),
            f"nuc_zkead_sha256={rlc.sha256(z)}",
            "relay_note=the NUC runs only radio154_bridge.py and d2d_relay.py: it forwards bytes; "
            "no zkead process, keys, records or policy on the NUC during the run",
            "relay_scope=relay processes only. Provisioning files and firmware remain on the NUC disk."]
    provision(a, out, z, meta)
    prepare(out, ports, meta)
    ok = measure(a, out, ports, meta)
    print(out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
