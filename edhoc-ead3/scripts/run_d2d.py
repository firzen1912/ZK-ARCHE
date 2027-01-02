#!/usr/bin/env python3
"""Task C: cross-radio device-to-device mutual authentication through a relay that only forwards bytes.

Usage (from zk-ead3/):  . ~/export-esp.sh && python3 -I scripts/run_d2d.py lora-pi|thread-pi [--runs 100] [--warmup 3]
        [--session NAME] [--negative none|device-wrong-secret|peer-wrong-secret|peer-role-outside|peer-role-swap]
        [--snapshot results/interop/_snapshot_d2d --pi-dir zk-ead3-d2d]

Pairs:
  lora-pi:   initiator xiao-s3-b (LoRa, esp32/rust-d2d-lora) -> LoRa -> xiao-s3-a (esp32/rust-lora-bridge) -> USB ->
             scripts/lora_bridge.py on the NUC -> TCP over Wi-Fi/LAN -> Pi 5 (wlan0) `zkead peer-serve`
  thread-pi: initiator xiao-c6-a (Thread, esp32/rust-d2d-thread) -> Thread -> xiao-c6-b (esp32/rust-thread-node) ->
             USB -> scripts/radio154_bridge.py on the NUC -> TCP -> Pi 5 `zkead peer-serve`
The NUC and the bridge boards hold no keys, records or policy and verify nothing: they forward packets/frames.

One EDHOC session per mutual authentication (src/flow.rs run_peer_initiator / run_peer_responder): the Pi (responder,
RFC 9529 R key as its EDHOC identity) sends the owner-signed policy (--roles 2 -> roles 1,2) in EAD_2 and its own
role proof in EAD_4 (label 24); the device proves its role in EAD_3 and verifies the Pi's proof against the Pi's
owner-signed record (enrolled with CRED_R). Both peers are enrolled by ONE owner: device role 2, Pi role 1.
Mutual success = device row ok=1 AND Pi row ok=1 for the same login.

--negative:
  device-wrong-secret  the device proves with a role-2 secret whose commitment is not in its record -> Pi must reject
  peer-wrong-secret    the Pi proves with a role-1 secret whose commitment is not in its record -> device must reject
  peer-role-outside    the Pi is enrolled with role 3 (not in the policy) and proves membership in {1,2,3} -> device
                       must reject (n+1 branches: verifiers stop at the proof length, BadLength)
  peer-role-swap       the Pi is enrolled with role 3 and proves membership in the policy list with its last role
                       replaced by 3 ({1,3}): exactly the policy's proof length, so the device must reject it on the
                       challenge equation (Invalid), not on length (zkead peer-serve --forge role-swap; needs a
                       snapshot built after 2026-12-31 15:40, e.g. --snapshot results/interop/_snapshot_d2d2)

Writes results/interop/d2d/<session>/<pair>_<negative>_<time>/: client.csv (device), peer.csv (Pi peer-serve rows),
metadata.txt (incl. device '#' lines and '# DONE'), gateway/bridge.log (relay), owner/ device/ peer/ inputs, SHA256SUMS.
"""
import argparse, datetime, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_login_campaign as rlc  # noqa: E402
from run_154_campaign import port_of, wait_quiet  # noqa: E402

ROOT = rlc.ROOT
SNAP = os.path.join(ROOT, "results/interop/_snapshot_d2d")
Z = os.path.join(SNAP, "target/release/zkead")
PI_HOST = rlc.PI
PI_IP = PI_HOST.split("@")[1]
PI_DIR = "zk-ead3-d2d"
T = "target"
PAIRS = {
    "lora-pi": dict(fw="esp32/rust-d2d-lora", elf="target/xtensa-esp32s3-espidf/release/zk-ead3-esp32-d2d-lora",
                    relay_elf=rlc.ELF_LORA_BRIDGE, device="xiao-s3-b", relay="xiao-s3-a"),
    "thread-pi": dict(fw="esp32/rust-d2d-thread", elf="target/riscv32imac-esp-espidf/release/zk-ead3-esp32-d2d-thread",
                      relay_elf=os.path.join(ROOT, "esp32/rust-thread-node/target/riscv32imac-esp-espidf/release/zk-ead3-thread-node"),
                      device="xiao-c6-a", relay="xiao-c6-b"),
}


def main():
    global SNAP, Z, PI_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("pair", choices=sorted(PAIRS))
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--roles", type=int, default=2)
    ap.add_argument("--session", default=datetime.datetime.now().strftime("%Y%m%d_%H%M"))
    ap.add_argument("--negative", default="none",
                    choices=["none", "device-wrong-secret", "peer-wrong-secret", "peer-role-outside", "peer-role-swap"])
    ap.add_argument("--snapshot", default="results/interop/_snapshot_d2d", help="frozen zkead build (NUC side)")
    ap.add_argument("--pi-dir", default=PI_DIR, help="zkead checkout on the Pi, built from the same snapshot")
    a = ap.parse_args()
    SNAP = os.path.join(ROOT, a.snapshot)
    Z = os.path.join(SNAP, "target/release/zkead")
    PI_DIR = a.pi_dir
    c = PAIRS[a.pair]
    dport, rport = port_of(c["device"]), port_of(c["relay"])
    if not dport or not rport:
        sys.exit(f"board not found: {c['device']}={dport!r} {c['relay']}={rport!r}")
    name = f"{a.pair}_{a.negative}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.join(ROOT, "results/interop/d2d", a.session, name)
    for d in ("owner", "gateway", "device", "peer"):
        os.makedirs(os.path.join(out, d))
    o, dv, pe = (lambda sub: (lambda f: os.path.join(out, sub, f)))("owner"), \
        (lambda f: os.path.join(out, "device", f)), (lambda f: os.path.join(out, "peer", f))
    sh = rlc.sh
    meta = [f"campaign={name}", f"pair={a.pair}", f"negative={a.negative}",
            f"made_by=python3 -I scripts/run_d2d.py {' '.join(sys.argv[1:])}",
            f"device_board={c['device']} port={dport} firmware={c['fw']}", f"relay_board={c['relay']} port={rport}",
            f"peer=Pi 5 {PI_HOST} (wlan0) zkead peer-serve, ~/{PI_DIR} built from {os.path.relpath(SNAP, ROOT)}/src",
            "relay_note=the NUC runs only the bridge script (forwards bytes to the Pi's TCP port); no zkead process on the NUC",
            f"n_roles={a.roles} device_role=2 peer_role={3 if a.negative in ('peer-role-outside', 'peer-role-swap') else 1} warmup={a.warmup} runs={a.runs}",
            "snapshot_info=" + open(os.path.join(SNAP, "SNAPSHOT_INFO")).read().strip().replace("\n", " "),
            f"nuc_zkead_sha256={rlc.sha256(Z)} (used only for owner/keygen/enroll/policy)"]
    meta.append("zkead_owner=" + sh([Z, "owner", "--key", o("owner.key"), "--pub", o("owner.pub")]).split()[-1])
    meta.append("zkead_policy=" + sh([Z, "policy", "--owner-key", o("owner.key"), "--roles", str(a.roles), "--version", "1",
                                      "--out", pe("gw.policy")]).split()[-1])
    meta.append("device_keygen=" + sh([Z, "keygen", "--cred", dv("cred_i.bin"), "--key", dv("i.key"), "--kid", "01"]).strip().replace("\n", " "))
    meta.append("device_enroll_commitment=" + sh([Z, "enroll", "--cred-i", dv("cred_i.bin"), "--role", "2", "--secret", o("device.secret"),
                                                   "--owner-key", o("owner.key"), "--record", pe("dev.record")]).strip())
    open(dv("cred_r.bin"), "wb").write(rlc.testkey("CRED_R"))
    open(o("peer_cred_r.bin"), "wb").write(rlc.testkey("CRED_R"))
    peer_role = 3 if a.negative in ("peer-role-outside", "peer-role-swap") else 1
    meta.append("peer_enroll_commitment=" + sh([Z, "enroll", "--cred-i", o("peer_cred_r.bin"), "--role", str(peer_role), "--secret",
                                                 o("peer.secret"), "--owner-key", o("owner.key"), "--record", dv("peer.record")]).strip())
    dev_secret, peer_secret = o("device.secret"), o("peer.secret")
    if a.negative == "device-wrong-secret":
        meta.append("forged_device_commitment=" + sh([Z, "enroll", "--role", "2", "--secret", o("device_unenrolled.secret")]).strip())
        dev_secret = o("device_unenrolled.secret")
    if a.negative == "peer-wrong-secret":
        meta.append("forged_peer_commitment=" + sh([Z, "enroll", "--role", "1", "--secret", o("peer_unenrolled.secret")]).strip())
        peer_secret = o("peer_unenrolled.secret")
    for src, dst in ((dev_secret, dv("dev.secret")), (peer_secret, pe("peer.secret")), (o("owner.pub"), dv("owner.pub")),
                     (o("owner.pub"), pe("owner.pub"))):
        open(dst, "wb").write(open(src, "rb").read())
    forge = {"peer-wrong-secret": "wrong-secret", "peer-role-outside": "role-outside", "peer-role-swap": "role-swap"}.get(a.negative, "none")
    port = 5791
    total = a.warmup + a.runs
    open(dv("config.txt"), "w").write(f"gateway={PI_IP}:{port}\nruns={a.runs}\nwarmup={a.warmup}\ncampaign={name}\n")

    fw = os.path.join(ROOT, c["fw"])
    b = subprocess.run(["cargo", "build", "--release"], cwd=fw, env=dict(os.environ, ZKLOGIN_DEVICE_DIR=dv("")),
                       text=True, capture_output=True)
    if b.returncode:
        sys.exit("firmware build failed:\n" + b.stderr[-3000:])
    elf = os.path.join(fw, c["elf"])
    meta.append(f"device_elf_sha256={rlc.sha256(elf)} relay_elf_sha256={rlc.sha256(c['relay_elf'])}")
    for p, e, extra in ((rport, c["relay_elf"], []), (dport, elf, ["--after", "no-reset"])):
        for _ in range(3):
            r = subprocess.run(["espflash", "flash", "--port", p, *extra, e], text=True, capture_output=True)
            if r.returncode == 0:
                break
            time.sleep(2)
        else:
            sys.exit(f"flash failed on {p}:\n{r.stderr[-2000:]}")
        m = [l for l in (r.stdout + r.stderr).splitlines() if "MAC address" in l]
        meta.append(f"flashed port={p} {m[0].strip() if m else ''}")

    rdir = f"zkd2d/{name}"
    sh(rlc.SSH + [PI_HOST, f"mkdir -p {rdir}"])
    sh(rlc.SCP + [pe(f) for f in os.listdir(os.path.join(out, "peer"))] + [f"{PI_HOST}:{rdir}/"])
    meta.append("pi_zkead_sha256=" + sh(rlc.SSH + [PI_HOST, f"sha256sum {PI_DIR}/target/release/zkead"]).split()[0])
    meta.append("ping_nuc_to_pi=" + sh(["ping", "-c", "5", "-q", PI_IP]).strip().splitlines()[-1])
    meta.append("pi_uptime_before=" + sh(rlc.SSH + [PI_HOST, "uptime"]).strip())
    load1 = wait_quiet()
    meta += [f"gateway_load1_before={load1:.2f}", "uptime_nuc_before=" + sh(["uptime"]).strip()]
    peer_cmd = (f"cd {rdir} && exec ~/{PI_DIR}/target/release/zkead peer-serve 0.0.0.0:{port} --owner-pub owner.pub "
                f"--policy gw.policy --record dev.record --secret peer.secret --count {total} --forge {forge} > peer.csv 2> peer.log")
    pi = subprocess.Popen(rlc.SSH + [PI_HOST, peer_cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    blog = os.path.join(out, "gateway", "bridge.log")
    if a.pair == "lora-pi":
        bcmd = [sys.executable, "-I", os.path.join(ROOT, "scripts/lora_bridge.py"), "--port", rport, "--gateway", f"{PI_IP}:{port}", "--log", blog]
    else:
        bcmd = [sys.executable, "-I", os.path.join(ROOT, "scripts/radio154_bridge.py"), "--port", rport, "--gateway", f"{PI_IP}:{port}",
                "--max-packet", "1024", "--log", blog]
    meta.append("relay_cmd=" + " ".join(os.path.relpath(x, ROOT) if x.startswith(ROOT) else x for x in bcmd[1:]))
    bridge = subprocess.Popen(bcmd, stdout=subprocess.DEVNULL, stderr=open(os.path.join(out, "gateway", "bridge.err"), "w"))
    t0 = time.time()
    while not (os.path.exists(blog) and " ready" in open(blog).read()):
        if time.time() - t0 > 90 or bridge.poll() is not None:
            bridge.kill()
            pi.terminate()
            open(os.path.join(out, "metadata.txt"), "w").write("\n".join(meta + ["INCOMPLETE: relay not ready"]) + "\n")
            sys.exit("relay not ready")
        time.sleep(0.2)
    meta.append(f"peer_port={port} date_start={datetime.datetime.now().isoformat()}")

    import serial
    subprocess.run(["espflash", "reset", "--port", dport], capture_output=True, timeout=60)
    dmeta, rows, started, ok = [], [], False, True
    deadline = time.time() + 300 + 25 * total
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
                if not line.startswith(("# lora run=", "# thread run=")):
                    print(line, flush=True)
                if line == "# DONE":
                    break
            elif line.startswith("side,"):
                started, rows = True, [line]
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
        pi.wait(timeout=30)
    except subprocess.TimeoutExpired:
        pi.terminate()
        subprocess.run(rlc.SSH + [PI_HOST, f"pkill -f 'peer-serve 0.0.0.0:{port}'"], capture_output=True)
        meta.append("peer_terminated=yes (did not receive all logins)")
        if a.negative == "none":
            ok = False
    subprocess.run(rlc.SCP + [f"{PI_HOST}:{rdir}/peer.csv", f"{PI_HOST}:{rdir}/peer.log", out + "/"], capture_output=True)
    meta += ["pi_uptime_after=" + sh(rlc.SSH + [PI_HOST, "uptime"]).strip(), "uptime_nuc_after=" + sh(["uptime"]).strip(),
             f"date_end={datetime.datetime.now().isoformat()}"]
    open(os.path.join(out, "metadata.txt"), "w").write("\n".join(meta) + "\n")
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for n in ("client.csv", "peer.csv", "metadata.txt", "gateway/bridge.log"):
            if os.path.exists(os.path.join(out, n)):
                f.write(f"{rlc.sha256(os.path.join(out, n))}  {n}\n")
    print(out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
