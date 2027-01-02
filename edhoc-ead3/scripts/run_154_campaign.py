#!/usr/bin/env python3
"""ZK-ARCHE logins over Thread or Zigbee (IEEE 802.15.4, XIAO ESP32-C6 pair) against `zkead serve` on this host.

Usage (from zk-ead3/):  . ~/export-esp.sh && python3 -I scripts/run_154_campaign.py thread|zigbee --roles 0|2|4
        [--runs 100] [--warmup 3] [--session NAME] [--device NAME] [--node NAME] [--snapshot DIR] [--pq] [--udev-only]
--pq (thread only, needs --roles): experimental ML-KEM-768 login (src/pq.rs), device esp32/rust-login-thread-pq,
gateway zkead serve --pq 1; campaign name threadpq_rolesN_<time>.
--udev-only: find board ports by udev ID_SERIAL_SHORT only (no boards.py call).
Thread: device esp32/rust-login-thread (default xiao-c6-a), node esp32/rust-thread-node (default xiao-c6-b).
Zigbee: device esp32/rust-login-zigbee (default xiao-c6-c), node esp32/rust-zigbee-node (default xiao-c6-d).
Node <-> USB serial <-> scripts/radio154_bridge.py <-> TCP 127.0.0.1:<port> `zkead serve` (gateway code unchanged).

Same campaign structure as run_login_campaign.py esp32 (RFC 9529 test keys; --roles 0 = plain EDHOC; else one owner,
one role-2 enrollment, one policy for the first N roles). Gateway build: results/interop/_snapshot (default; has the
server.csv kid column). Writes results/<transport>_login/<session>/<transport>_<plain|rolesN>_<time>/: client.csv,
server.csv, metadata.txt (device '#' lines incl. '# DONE'), gateway/{timing.csv, bridge.log, serve.log},
SHA256SUMS. Board ports are resolved by MAC (boards.py, else udev ID_SERIAL_SHORT) before any flash.
"""
import argparse, datetime, glob, json, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_login_campaign as rlc  # noqa: E402

ROOT = rlc.ROOT
CFG = {
    "thread": dict(fw="esp32/rust-login-thread", elf="zk-ead3-esp32-login-thread", node_fw="esp32/rust-thread-node",
                   node_elf="zk-ead3-thread-node", device="xiao-c6-a", node="xiao-c6-b", max_packet=1024),
    "zigbee": dict(fw="esp32/rust-login-zigbee", elf="zk-ead3-esp32-login-zigbee", node_fw="esp32/rust-zigbee-node",
                   node_elf="zk-ead3-zigbee-node", device="xiao-c6-c", node="xiao-c6-d", max_packet=64),
}
TARGET = "target/riscv32imac-esp-espidf/release"


def port_of(name, udev_only=False):
    p = "" if udev_only else subprocess.run([sys.executable, "-I", os.path.join(ROOT, "esp32/boards/boards.py"), "--port", name],
                       text=True, capture_output=True).stdout.strip()
    if p.startswith("/dev/"):
        return p
    names = json.load(open(os.path.join(ROOT, "esp32/boards/names.json")))
    mac = next((m for m, v in names.items() if v["name"] == name), None)
    if not mac:
        return ""
    b = mac.split(":")
    serial = ":".join(b[:3] + b[5:] if len(b) == 8 else b).upper()
    for dev in sorted(glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*")):
        props = subprocess.run(["udevadm", "info", "-q", "property", "-n", dev], text=True, capture_output=True).stdout
        if f"ID_SERIAL_SHORT={serial}" in props:
            return dev
    return ""


def wait_quiet(limit_s=1800, max_load=1.5):
    t = time.time()
    while os.getloadavg()[0] >= max_load:
        if time.time() - t > limit_s:
            sys.exit(f"gateway 1-min load {os.getloadavg()[0]:.2f} >= {max_load} for {limit_s} s; not starting")
        time.sleep(15)
    return os.getloadavg()[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("transport", choices=sorted(CFG))
    ap.add_argument("--roles", type=int, default=2)
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--session", default=datetime.datetime.now().strftime("%Y%m%d_%H%M"))
    ap.add_argument("--device")
    ap.add_argument("--node")
    ap.add_argument("--snapshot", default=os.path.join(ROOT, "results/interop/_snapshot"))
    ap.add_argument("--pq", action="store_true", help="thread only: experimental ML-KEM-768 login (esp32/rust-login-thread-pq)")
    ap.add_argument("--max-load", type=float, default=1.5, help="wait until the gateway 1-min load is below this (raise only for smoke tests)")
    ap.add_argument("--udev-only", action="store_true", help="resolve ports by udev ID_SERIAL_SHORT only")
    ap.add_argument("--no-node-flash", action="store_true", help="node already runs the right firmware")
    a = ap.parse_args()
    c = dict(CFG[a.transport])
    if a.pq:
        if a.transport != "thread" or not a.roles:
            sys.exit("--pq needs thread and --roles")
        c.update(fw="esp32/rust-login-thread-pq", elf="zk-ead3-esp32-login-thread-pq")
    a.device, a.node = a.device or c["device"], a.node or c["node"]
    dport, nport = port_of(a.device, a.udev_only), port_of(a.node, a.udev_only)
    if not dport or not nport:
        sys.exit(f"board not found: {a.device}={dport!r} {a.node}={nport!r}")
    Z = os.path.join(os.path.abspath(a.snapshot), "target/release/zkead")
    kind = f"roles{a.roles}" if a.roles else "plain"
    name = f"{a.transport}{'pq' if a.pq else ''}_{kind}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.join(ROOT, f"results/{a.transport}_login", a.session, name)
    for d in ("owner", "gateway", "device"):
        os.makedirs(os.path.join(out, d))
    o = lambda f: os.path.join(out, "owner", f)
    g = lambda f: os.path.join(out, "gateway", f)
    dv = lambda f: os.path.join(out, "device", f)
    fw_dir, node_dir = os.path.join(ROOT, c["fw"]), os.path.join(ROOT, c["node_fw"])
    elf, node_elf = os.path.join(fw_dir, TARGET, c["elf"]), os.path.join(node_dir, TARGET, c["node_elf"])
    meta = [f"campaign={name}", f"transport={a.transport}", f"made_by=python3 -I scripts/run_154_campaign.py {' '.join(sys.argv[1:])}",
            f"mode={'edhoc+policy+role+mlkem768' if a.pq else 'edhoc+policy+role' if a.roles else 'edhoc'} n_roles={a.roles} enrolled_role={rlc.ROLE if a.roles else ''}",
            f"warmup={a.warmup} runs={a.runs}", f"device_board={a.device} port={dport}", f"node_board={a.node} port={nport}",
            f"gateway={rlc.GATEWAY_IP} host={os.uname().nodename} zkead={os.path.relpath(Z, ROOT)} zkead_sha256={rlc.sha256(Z)}",
            "snapshot_info=" + open(os.path.join(a.snapshot, "SNAPSHOT_INFO")).read().strip().replace("\n", " "),
            f"gateway_link={a.transport} via node {a.node} (USB serial, {c['node_fw']}) + scripts/radio154_bridge.py --max-packet {c['max_packet']} to zkead serve on 127.0.0.1",
            f"radio154_bridge_py_sha256={rlc.sha256(os.path.join(ROOT, 'scripts/radio154_bridge.py'))} frag_rs_sha256={rlc.sha256(os.path.join(ROOT, 'esp32/radio154-common/frag.rs'))}",
            "credentials=RFC 9529 test keys (public; measurement only)",
            "server_rows_note=server.csv run 0..warmup-1 are the warm-up logins"]
    if a.pq:
        meta.append(f"pq=ml-kem-768 experimental login (src/pq.rs; gateway zkead serve --pq 1), firmware {c['fw']}")
    srv_extra = []
    if a.roles:
        meta.append("zkead_owner=" + rlc.sh([Z, "owner", "--key", o("owner.key"), "--pub", o("owner.pub")]).split()[-1])
        meta.append("zkead_enroll_commitment=" + rlc.sh([Z, "enroll", "--role", str(rlc.ROLE), "--secret", dv("dev.secret"),
                                                           "--owner-key", o("owner.key"), "--record", g("dev.record")]).strip())
        meta.append("zkead_policy=" + rlc.sh([Z, "policy", "--owner-key", o("owner.key"), "--roles", str(a.roles),
                                              "--version", "1", "--out", g("gw.policy")]).split()[-1])
        for dst in (g("owner.pub"), dv("owner.pub")):
            open(dst, "wb").write(open(o("owner.pub"), "rb").read())
        srv_extra = ["--owner-pub", g("owner.pub"), "--policy", g("gw.policy"), "--record", g("dev.record")]
        if a.pq:
            srv_extra += ["--pq", "1"]
    open(dv("cred_i.bin"), "wb").write(rlc.testkey("CRED_I"))
    open(dv("i.key"), "wb").write(rlc.testkey("I"))
    open(dv("cred_r.bin"), "wb").write(rlc.testkey("CRED_R"))
    port = rlc.free_port()
    total = a.warmup + a.runs
    open(dv("config.txt"), "w").write(f"gateway=127.0.0.1:{port}\nruns={a.runs}\nwarmup={a.warmup}\ncampaign={name}\n")

    env = dict(os.environ, ZKLOGIN_DEVICE_DIR=dv(""))
    b = subprocess.run(["cargo", "build", "--release"], cwd=fw_dir, env=env, text=True, capture_output=True)
    if b.returncode:
        sys.exit("firmware build failed:\n" + b.stderr[-3000:])
    if not a.no_node_flash:
        b = subprocess.run(["cargo", "build", "--release"], cwd=node_dir, text=True, capture_output=True)
        if b.returncode:
            sys.exit("node build failed:\n" + b.stderr[-3000:])
    meta.append(f"device_elf_sha256={rlc.sha256(elf)} node_elf_sha256={rlc.sha256(node_elf)}")
    meta.append(f"firmware_built_from=live zk-ead3 tree, sources_sha256={rlc.sources_sha(ROOT)}")
    # Zigbee needs its own partition table (zb_storage, zb_fct); espflash otherwise writes its default one.
    pt = lambda dd: ["--partition-table", os.path.join(dd, "partitions.csv")] if a.transport == "zigbee" else []
    for p, e, extra in ((nport, node_elf, pt(node_dir)), (dport, elf, ["--after", "no-reset", *pt(fw_dir)])):
        if p == nport and a.no_node_flash:
            continue
        for attempt in range(3):
            r = subprocess.run(["espflash", "flash", "--port", p, *extra, e], text=True, capture_output=True)
            if r.returncode == 0:
                break
            time.sleep(2)
        else:
            sys.exit(f"flash failed on {p}:\n{r.stderr[-2000:]}")
        m = [l for l in r.stdout.splitlines() + r.stderr.splitlines() if "MAC address" in l]
        meta.append(f"flashed port={p} {m[0].strip() if m else ''}")

    load1 = wait_quiet(max_load=a.max_load)
    meta += [f"gateway_load1_before={load1:.2f}", "uptime_gateway_before=" + rlc.sh(["uptime"]).strip()]
    server_csv = open(os.path.join(out, "server.csv"), "w")
    serve = subprocess.Popen([Z, "serve", f"0.0.0.0:{port}", "--count", str(total), *srv_extra, "--timing-csv", g("timing.csv")],
                             stdout=server_csv, stderr=open(g("serve.log"), "w"))
    time.sleep(1)
    if serve.poll() is not None:
        sys.exit("zkead serve exited at start; see gateway/serve.log")
    blog = g("bridge.log")
    bridge = subprocess.Popen([sys.executable, "-I", os.path.join(ROOT, "scripts/radio154_bridge.py"), "--port", nport,
                               "--gateway", f"127.0.0.1:{port}", "--max-packet", str(c["max_packet"]), "--log", blog],
                              stdout=subprocess.DEVNULL, stderr=open(g("bridge.err"), "w"))
    t_ready = time.time()
    while not (os.path.exists(blog) and " ready" in open(blog).read()):
        if time.time() - t_ready > 90 or bridge.poll() is not None:
            serve.terminate()
            bridge.kill()
            open(os.path.join(out, "metadata.txt"), "w").write("\n".join(meta + ["INCOMPLETE: node not ready"]) + "\n")
            sys.exit("node not ready; see gateway/bridge.log and bridge.err")
        time.sleep(0.2)
    meta.append(f"serve_port={port} date_start={datetime.datetime.now().isoformat()}")

    import serial  # pyserial
    subprocess.run(["espflash", "reset", "--port", dport], capture_output=True, timeout=60)
    dmeta, rows, started, ok = [], [], False, True
    deadline = time.time() + 300 + 15 * total
    s = None
    for _ in range(50):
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
                if not line.startswith(f"# {a.transport} run="):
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
        for n in ("server.csv", "client.csv", "metadata.txt", "gateway/timing.csv", "gateway/bridge.log"):
            if os.path.exists(os.path.join(out, n)):
                f.write(f"{rlc.sha256(os.path.join(out, n))}  {n}\n")
    print(out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
