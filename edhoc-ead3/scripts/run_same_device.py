#!/usr/bin/env python3
"""Same device, any network: one XIAO ESP32-S3 + Wio-SX1262 (esp32/rust-login-dual), ONE enrollment, logins over
Wi-Fi AND LoRa against ONE `zkead serve` (one owner policy, one record).

Usage (from zk-ead3/):  . ~/export-esp.sh && python3 -I scripts/run_same_device.py [--roles 2] [--runs 100]
        [--warmup 3] [--schedule alternate|block] [--session NAME] [--device xiao-s3-b] [--bridge xiao-s3-a]
--runs / --warmup are per transport. LoRa goes through the bridge board (esp32/rust-lora-bridge) and
scripts/lora_bridge.py to 127.0.0.1:<port>; Wi-Fi goes straight to <GATEWAY_IP>:<port> (same process).

Owner, offline: one owner key; the device gets its own EDHOC key (zkead keygen, kid 01), one role secret and
one owner-signed record (zkead enroll --cred-i); one policy for the first --roles roles. Gateway: zkead serve
--record <that one record> --timing-csv gateway/timing.csv (peer address per connection: 127.0.0.1 = LoRa
bridge, the device's Wi-Fi address = Wi-Fi). With --policy the gateway accepts only enrolled records, and only
one record is loaded, so every accepted login is that device.

Writes results/interop/same_device/<session>/dual_roles<N>_<time>/: client.csv (device rows, with a transport
column), server.csv, gateway/{timing.csv, serve.log, bridge.log, ...}, metadata.txt (incl. the device's '#'
lines and '# DONE'), SHA256SUMS. Wi-Fi credentials are read by the firmware build only (never copied here).

--snapshot DIR: gateway build to use (default results/login/_snapshot; results/interop/_snapshot is made by
scripts/interop_snapshot.py and has the server.csv/timing.csv `kid` column). --other-record: also keygen + enroll
a second, unrelated device (kid 02, role 1, its own secret; never flashed anywhere) and load BOTH records into
zkead serve, so the kid column shows which record each login matched.
"""
import argparse, datetime, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_login_campaign as rlc  # noqa: E402  (constants and helpers only; its main() does not run)

ROOT = rlc.ROOT
FW_DIR = os.path.join(ROOT, "esp32/rust-login-dual")
ELF = os.path.join(FW_DIR, "target/xtensa-esp32s3-espidf/release/zk-ead3-esp32-login-dual")


def port_of(name):
    return subprocess.run([sys.executable, "-I", os.path.join(ROOT, "esp32/boards/boards.py"), "--port", name],
                          text=True, capture_output=True).stdout.strip()


def wait_quiet(limit_s=1800):
    t = time.time()
    while os.getloadavg()[0] >= 1.5:
        if time.time() - t > limit_s:
            sys.exit(f"gateway 1-min load {os.getloadavg()[0]:.2f} >= 1.5 for {limit_s} s; not starting")
        time.sleep(15)
    return os.getloadavg()[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--roles", type=int, default=2)
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--schedule", choices=["alternate", "block"], default="alternate")
    ap.add_argument("--session", default=datetime.datetime.now().strftime("%Y%m%d_%H%M"))
    ap.add_argument("--device", default="xiao-s3-b")
    ap.add_argument("--bridge", default="xiao-s3-a")
    ap.add_argument("--snapshot", default=rlc.SNAP)
    ap.add_argument("--other-record", action="store_true")
    a = ap.parse_args()
    if a.roles < 1:
        sys.exit("--roles must be >= 1 (the point is one enrolled record on both networks)")
    dport, bport = port_of(a.device), port_of(a.bridge)
    if not dport or not bport:
        sys.exit(f"board not found: {a.device}={dport!r} {a.bridge}={bport!r}")
    snap = os.path.abspath(a.snapshot)
    Z = os.path.join(snap, "target/release/zkead")
    name = f"dual_roles{a.roles}_{a.schedule}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.join(ROOT, "results/interop/same_device", a.session, name)
    for d in ("owner", "gateway", "device"):
        os.makedirs(os.path.join(out, d))
    o = lambda f: os.path.join(out, "owner", f)
    g = lambda f: os.path.join(out, "gateway", f)
    dv = lambda f: os.path.join(out, "device", f)
    meta = [f"campaign={name}", "experiment=same device, any network (Wi-Fi + LoRa, one firmware, one enrollment)",
            f"made_by=python3 -I scripts/run_same_device.py {' '.join(sys.argv[1:])}",
            f"device_board={a.device} port={dport}", f"bridge_board={a.bridge} port={bport}",
            f"n_roles={a.roles} enrolled_role={rlc.ROLE} runs_per_transport={a.runs} warmup_per_transport={a.warmup} schedule={a.schedule}",
            f"gateway={rlc.GATEWAY_IP} host={os.uname().nodename} zkead={os.path.relpath(Z, ROOT)} zkead_sha256={rlc.sha256(Z)}",
            "snapshot_info=" + open(os.path.join(snap, "SNAPSHOT_INFO")).read().strip().replace("\n", " "),
            f"lora_radio={rlc.LORA_RADIO}",
            f"lora_bridge_py_sha256={rlc.sha256(os.path.join(ROOT, 'scripts/lora_bridge.py'))} "
            f"lora_frag_rs_sha256={rlc.sha256(os.path.join(ROOT, 'esp32/lora-common/frag.rs'))}",
            ("identity_note=device: keygen kid 01, one enroll, one record; plus an unrelated record (kid 02, role 1, "
             "never on any board); serve loads BOTH" if a.other_record else
             "identity_note=one keygen (kid 01), one enroll, one record; serve loads only this record")]
    meta.append("zkead_owner=" + rlc.sh([Z, "owner", "--key", o("owner.key"), "--pub", o("owner.pub")]).split()[-1])
    meta.append("zkead_keygen=" + rlc.sh([Z, "keygen", "--cred", dv("cred_i.bin"), "--key", dv("i.key"), "--kid", "01"]).strip().replace("\n", " "))
    meta.append("zkead_enroll_commitment=" + rlc.sh([Z, "enroll", "--cred-i", dv("cred_i.bin"), "--role", str(rlc.ROLE), "--secret",
                                                       dv("dev.secret"), "--owner-key", o("owner.key"), "--record", g("dev.record")]).strip())
    meta.append("zkead_policy=" + rlc.sh([Z, "policy", "--owner-key", o("owner.key"), "--roles", str(a.roles),
                                          "--version", "1", "--out", g("gw.policy")]).split()[-1])
    records = g("dev.record")
    if a.other_record:
        ox = lambda f: os.path.join(out, "owner", "other_" + f)
        meta.append("zkead_keygen_other=" + rlc.sh([Z, "keygen", "--cred", ox("cred_i.bin"), "--key", ox("i.key"), "--kid", "02"]).strip().replace("\n", " "))
        meta.append("zkead_enroll_other_commitment=" + rlc.sh([Z, "enroll", "--cred-i", ox("cred_i.bin"), "--role", "1", "--secret",
                                                                 ox("dev.secret"), "--owner-key", o("owner.key"), "--record", g("other.record")]).strip())
        records += "," + g("other.record")
    for dst in (g("owner.pub"), dv("owner.pub")):
        open(dst, "wb").write(open(o("owner.pub"), "rb").read())
    open(dv("cred_r.bin"), "wb").write(rlc.testkey("CRED_R"))
    meta.append(f"cred_i_hex={open(dv('cred_i.bin'), 'rb').read().hex()} (public credential)")
    port = rlc.free_port()
    total = 2 * (a.warmup + a.runs)
    open(dv("config.txt"), "w").write(f"gateway={rlc.GATEWAY_IP}:{port}\nruns={a.runs}\nwarmup={a.warmup}\n"
                                      f"campaign={name}\nschedule={a.schedule}\n")

    # Build and flash before the gateway starts (build time never counts against a login).
    env = dict(os.environ, ZKLOGIN_DEVICE_DIR=os.path.join(out, "device"))
    env.pop("ZKLOGIN_WIFI_ENV", None)
    b = subprocess.run(["cargo", "build", "--release"], cwd=FW_DIR, env=env, text=True, capture_output=True)
    if b.returncode:
        sys.exit("firmware build failed:\n" + b.stderr[-3000:])
    meta.append(f"device_elf_sha256={rlc.sha256(ELF)} bridge_elf_sha256={rlc.sha256(rlc.ELF_LORA_BRIDGE)}")
    subprocess.run(["espflash", "flash", "--port", bport, rlc.ELF_LORA_BRIDGE], check=True, capture_output=True)
    subprocess.run(["espflash", "flash", "--port", dport, "--after", "no-reset", ELF], check=True, capture_output=True)

    load1 = wait_quiet()
    meta += [f"gateway_load1_before={load1:.2f}", "uptime_gateway_before=" + rlc.sh(["uptime"]).strip()]
    server_csv = open(os.path.join(out, "server.csv"), "w")
    serve = subprocess.Popen([Z, "serve", f"0.0.0.0:{port}", "--count", str(total), "--owner-pub", g("owner.pub"),
                              "--policy", g("gw.policy"), "--record", records, "--timing-csv", g("timing.csv")],
                             stdout=server_csv, stderr=open(g("serve.log"), "w"))
    time.sleep(1)
    if serve.poll() is not None:
        sys.exit("zkead serve exited at start; see gateway/serve.log")
    blog = g("bridge.log")
    bridge = subprocess.Popen([sys.executable, "-I", os.path.join(ROOT, "scripts/lora_bridge.py"), "--port", bport,
                               "--gateway", f"127.0.0.1:{port}", "--log", blog],
                              stdout=subprocess.DEVNULL, stderr=open(g("bridge.err"), "w"))
    t_ready = time.time()
    while not (os.path.exists(blog) and " ready" in open(blog).read()):
        if time.time() - t_ready > 20 or bridge.poll() is not None:
            serve.terminate()
            bridge.kill()
            sys.exit("LoRa bridge not ready; see gateway/bridge.log and bridge.err")
        time.sleep(0.2)
    meta.append(f"serve_port={port} date_start={datetime.datetime.now().isoformat()}")

    import serial  # pyserial
    subprocess.run(["espflash", "reset", "--port", dport], capture_output=True, timeout=60)
    dmeta, rows, started, ok = [], [], False, True
    deadline = time.time() + 600 + 10 * total
    s = None
    for _ in range(50):  # the USB device may re-enumerate after the reset
        try:
            s = serial.Serial(dport, 115200, timeout=5)
            break
        except serial.SerialException:
            time.sleep(0.1)
    with s:
        while time.time() < deadline:
            line = s.readline().decode("utf-8", "replace").strip()
            if not line:
                continue
            if line.startswith("#"):
                dmeta.append(line)
                if not line.startswith("# lora run="):
                    print(line, flush=True)
                if line == "# DONE":
                    break
            elif line.startswith("side,"):
                started = True
                rows = [line]
            elif started and line.startswith("client,"):
                rows.append(line)
    open(os.path.join(out, "client.csv"), "w").write("\n".join(rows) + "\n")
    meta += ["device_serial:"] + dmeta
    if not dmeta or dmeta[-1] != "# DONE":
        ok = False
        meta.append(f"INCOMPLETE: {max(len(rows) - 1, 0)} device rows before timeout")
    bridge.terminate()
    try:
        bridge.wait(timeout=10)
    except subprocess.TimeoutExpired:
        bridge.kill()
    try:
        serve.wait(timeout=60)
    except subprocess.TimeoutExpired:
        serve.terminate()
        meta.append("serve_terminated=yes (did not receive all logins)")
        ok = False
    server_csv.close()
    meta += ["uptime_gateway_after=" + rlc.sh(["uptime"]).strip(), f"date_end={datetime.datetime.now().isoformat()}"]
    open(os.path.join(out, "metadata.txt"), "w").write("\n".join(meta) + "\n")
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for n in ("server.csv", "client.csv", "metadata.txt", "gateway/timing.csv", "gateway/bridge.log", "gateway/dev.record", "gateway/other.record", "gateway/gw.policy"):
            if os.path.exists(os.path.join(out, n)):
                f.write(f"{rlc.sha256(os.path.join(out, n))}  {n}\n")
    print(out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
