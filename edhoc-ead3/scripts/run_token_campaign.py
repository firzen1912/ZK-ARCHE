#!/usr/bin/env python3
"""Wi-Fi login campaigns on the XIAO ESP32-S3 (xiao-s3-a): the non-private role-token baseline and ZK-ARCHE,
from the same firmware source (esp32/rust-login-token) against gateways on this computer.

Usage (from zk-ead3/; once: python3 -I scripts/token_bench.py prepare):
  . ~/export-esp.sh && python3 -I scripts/run_token_campaign.py token  --port /dev/ttyACMx [--roles 2] [--runs 100]
  . ~/export-esp.sh && python3 -I scripts/run_token_campaign.py zkarche --port /dev/ttyACMx [--roles 2] [--runs 100]

Adapted from scripts/run_login_campaign.py (esp32, Wi-Fi, XIAO path only; same files and columns):
  token:   fresh owner key; `zktoken issue --role 2` (owner-signed token for the test CRED_I) baked into the
           firmware as dev.token; gateway `zktoken serve --roles N` (admits role in the first N roles).
           EAD_2 empty, the 130-byte token in EAD_3.
  zkarche: fresh owner key, `zkead enroll --role 2`, `zkead policy --roles N`; gateway `zkead serve`
           (exactly as run_login_campaign.py does). The firmware runs rust-login's code path unchanged.
Gateway binaries come from results/token_baseline/_snapshot (token_bench.py prepare), not from the
results/login snapshot, which other campaigns use. Saves results/token_baseline/<session>/<campaign>/:
  server.csv, client.csv, metadata.txt (with gateway load before/after), firmware_size.txt, SHA256SUMS,
  owner/, gateway/, device/ (inputs; the owner key is a throwaway for this campaign).
Wi-Fi credentials are read at build time by the firmware's build.rs from ~/.config/zkarche/wifi.env and are
never written here.
"""
import argparse, datetime, hashlib, os, re, socket, subprocess, sys, tempfile, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SNAP = os.path.join(ROOT, "results/token_baseline/_snapshot")
SRC = os.path.join(SNAP, "src")
ZKEAD = os.path.join(SNAP, "target/release/zkead")
ZKTOKEN = os.path.join(SNAP, "target/release/zktoken")
GATEWAY_IP = "10.0.4.91"
FW_DIR = os.path.join(ROOT, "esp32/rust-login-token")
ELF = os.path.join(FW_DIR, "target/xtensa-esp32s3-espidf/release/zk-ead3-esp32-login-token")
XIAO_S3_A_MAC = "10:b4:1d:e8:87:b8"
ROLE = 2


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


def testkey(name):
    s = open(os.path.join(SRC, "src/testkeys.rs")).read()
    return bytes.fromhex(re.search(r'pub const %s: &str = "([0-9A-Fa-f]+)"' % name, s).group(1))


def free_port():
    for p in range(5691, 5720):
        with socket.socket() as s:
            try:
                s.bind(("0.0.0.0", p))
                return p
            except OSError:
                pass
    sys.exit("no free port in 5691-5719")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["token", "zkarche"])
    ap.add_argument("--roles", type=int, default=2)
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--port", required=True)
    ap.add_argument("--session", default=datetime.datetime.now().strftime("%Y%m%d") + "_wifi_login")
    ap.add_argument("--max-load", type=float, default=2.0, help="refuse to start at or above this 1-min load")
    a = ap.parse_args()
    load1 = os.getloadavg()[0]
    if load1 >= a.max_load:
        sys.exit(f"gateway 1-min load {load1:.2f} >= {a.max_load}; wait until the host is quiet")
    info = subprocess.run(["espflash", "board-info", "--port", a.port], text=True, capture_output=True).stdout
    m = re.search(r"MAC address:\s*([0-9a-f:]{17})", info)
    mac = m.group(1) if m else "unknown"
    if mac != XIAO_S3_A_MAC:
        sys.exit(f"{a.port} is {mac}, not xiao-s3-a ({XIAO_S3_A_MAC}); refusing to flash")

    token = a.mode == "token"
    kind = f"token{a.roles}" if token else f"roles{a.roles}"
    name = f"esp32_{kind}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.join(ROOT, "results/token_baseline", a.session, name)
    for d in ("owner", "gateway", "device"):
        os.makedirs(os.path.join(out, d))
    o = lambda f: os.path.join(out, "owner", f)
    g = lambda f: os.path.join(out, "gateway", f)
    dev = os.path.join(out, "device")
    runs = a.runs
    meta = [f"campaign={name}", "device=esp32 (XIAO ESP32-S3 Plus, xiao-s3-a)",
            f"mode={'edhoc+token' if token else 'edhoc+policy+role'}", f"n_roles={a.roles}", f"enrolled_role={ROLE}",
            f"warmup={a.warmup}", f"runs={runs}", f"device_port={a.port} device_mac={mac}",
            f"gateway={GATEWAY_IP} host={socket.gethostname()} "
            f"{'zktoken_sha256=' + sha256(ZKTOKEN) if token else 'zkead_sha256=' + sha256(ZKEAD)}",
            "snapshot_info=" + open(os.path.join(SNAP, "SNAPSHOT_INFO")).read().strip().replace("\n", " "),
            "gateway_link=wifi (wlp3s0)",
            "server_rows_note=server.csv run 0..warmup-1 are the warm-up logins",
            "credentials=RFC 9529 test keys (public; measurement only)",
            "host_shared=yes (see load averages and top_cpu_before)",
            f"gateway_load1_before={load1:.2f}"]
    meta.append("zkead_owner=" + sh([ZKEAD, "owner", "--key", o("owner.key"), "--pub", o("owner.pub")]).split()[-1])
    if token:
        meta.append("zktoken_issue=" + sh([ZKTOKEN, "issue", "--owner-key", o("owner.key"), "--role", str(ROLE),
                                           "--out", os.path.join(dev, "dev.token")]).split()[-1])
        sh(["cp", o("owner.pub"), g("owner.pub")])
        meta.append("token_note=owner-signed RoleToken (SHA-256(CRED_I), role, not-after, version), sent verbatim in "
                    "EAD_3 (label 19, critical); no EAD_2; gateway checks signature, credential, expiry, role in first N roles")
    else:
        meta.append("zkead_enroll_commitment=" + sh([ZKEAD, "enroll", "--role", str(ROLE), "--secret",
                    os.path.join(dev, "dev.secret"), "--owner-key", o("owner.key"), "--record", g("dev.record")]).strip())
        meta.append("zkead_policy=" + sh([ZKEAD, "policy", "--owner-key", o("owner.key"), "--roles", str(a.roles),
                                          "--version", "1", "--out", g("gw.policy")]).split()[-1])
        sh(["cp", o("owner.pub"), g("owner.pub")])
        sh(["cp", o("owner.pub"), os.path.join(dev, "owner.pub")])
    open(os.path.join(dev, "cred_i.bin"), "wb").write(testkey("CRED_I"))
    open(os.path.join(dev, "i.key"), "wb").write(testkey("I"))
    open(os.path.join(dev, "cred_r.bin"), "wb").write(testkey("CRED_R"))

    port = free_port()
    total = a.warmup + runs
    open(os.path.join(dev, "config.txt"), "w").write(
        f"gateway={GATEWAY_IP}:{port}\nruns={runs}\nwarmup={a.warmup}\ncampaign={name}\n")

    # Build first (the gateway isn't running yet), so build time never counts against a login.
    env = dict(os.environ, ZKLOGIN_DEVICE_DIR=dev)
    env.pop("ZKLOGIN_WIFI_ENV", None)
    b = subprocess.run(["cargo", "build", "--release", "--bin", "zk-ead3-esp32-login-token"], cwd=FW_DIR, env=env,
                       text=True, capture_output=True)
    if b.returncode:
        sys.exit("firmware build failed:\n" + b.stderr[-3000:])
    # The image embeds the Wi-Fi credentials: made in a private temporary folder, only size and hash kept.
    with tempfile.TemporaryDirectory() as tmp:
        img = os.path.join(tmp, "app.bin")
        fw = [sh(["espflash", "save-image", "--chip", "esp32s3", ELF, img]), f"app_image_bytes={os.path.getsize(img)}",
              f"app_image_sha256={sha256(img)}", f"elf_sha256={sha256(ELF)}", sh(["xtensa-esp32s3-elf-size", "-A", ELF])]
    open(os.path.join(out, "firmware_size.txt"), "w").write("\n".join(fw) + "\n")
    meta.append(f"elf_sha256={sha256(ELF)}")
    meta.append(f"firmware=esp32/rust-login-token bin zk-ead3-esp32-login-token, built from live zk-ead3 tree, "
                f"sources_sha256={sources_sha(ROOT)}")

    meta.append("uptime_gateway_before=" + sh(["uptime"]).strip())
    meta.append("top_cpu_before=" + " | ".join(l.strip() for l in sh(["ps", "-eo", "pcpu,comm", "--sort=-pcpu"]).splitlines()[1:6]))
    server_csv = open(os.path.join(out, "server.csv"), "w")
    if token:
        srv = [ZKTOKEN, "serve", f"0.0.0.0:{port}", "--owner-pub", g("owner.pub"), "--roles", str(a.roles),
               "--count", str(total)]
    else:
        srv = [ZKEAD, "serve", f"0.0.0.0:{port}", "--count", str(total), "--owner-pub", g("owner.pub"),
               "--policy", g("gw.policy"), "--record", g("dev.record")]
    serve = subprocess.Popen(srv, stdout=server_csv, stderr=open(g("serve.log"), "w"))
    time.sleep(1)
    if serve.poll() is not None:
        sys.exit("gateway exited at start; see gateway/serve.log")
    meta.append(f"serve_port={port} serve_cmd={os.path.basename(srv[0])} {' '.join(srv[1:2])} "
                f"date_start={datetime.datetime.now().isoformat()}")

    import serial  # pyserial
    ok = True
    subprocess.run(["espflash", "flash", "--port", a.port, ELF], check=True, capture_output=True)
    dmeta, rows, started = [], [], False
    deadline = time.time() + 600 + 5 * total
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
            elif line.startswith("side,"):
                started = True
                rows.append(line)
            elif started and line.startswith("client,"):
                rows.append(line)
    open(os.path.join(out, "client.csv"), "w").write("\n".join(rows) + "\n")
    meta += ["device_serial:"] + dmeta
    if not dmeta or dmeta[-1] != "# DONE":
        ok = False
        meta.append(f"INCOMPLETE: {max(len(rows) - 1, 0)} device rows before timeout")
    try:
        serve.wait(timeout=60)
    except subprocess.TimeoutExpired:
        serve.terminate()
        meta.append("serve_terminated=yes (did not receive all logins)")
        ok = False
    server_csv.close()
    meta.append("uptime_gateway_after=" + sh(["uptime"]).strip())
    meta.append("top_cpu_after=" + " | ".join(l.strip() for l in sh(["ps", "-eo", "pcpu,comm", "--sort=-pcpu"]).splitlines()[1:6]))
    meta.append(f"serve_exit={serve.returncode}")
    n_client = sum(1 for r in rows if r.startswith("client,"))
    if n_client != runs:
        ok = False
        meta.append(f"ROW_COUNT_MISMATCH: {n_client} client rows, expected {runs}")
    meta.append(f"gateway_load1_after={os.getloadavg()[0]:.2f}")
    meta.append(f"date_end={datetime.datetime.now().isoformat()}")
    open(os.path.join(out, "metadata.txt"), "w").write("\n".join(meta) + "\n")
    files = [f for f in ("server.csv", "client.csv", "metadata.txt", "firmware_size.txt")
             if os.path.exists(os.path.join(out, f))]
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for n in files:
            f.write(f"{sha256(os.path.join(out, n))}  {n}\n")
    print(out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
