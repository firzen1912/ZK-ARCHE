#!/usr/bin/env python3
"""E3 (docs/design.md): complete ZK-ARCHE logins over the network against `zkead serve` on this computer.

Usage (from zk-ead3/):
  python3 -I scripts/run_login_campaign.py pi5   --roles 2|4|0 [--runs 1000] [--warmup 3]
  . ~/export-esp.sh && python3 -I scripts/run_login_campaign.py esp32 --roles 2|4|0 [--runs 100] [--warmup 3]
--roles 0 is the plain-EDHOC baseline (no policy, no proof) through the same code.

One campaign = one fresh owner key, one enrollment (role 2), one owner-signed policy for the first N
roles, and one `zkead serve` with --count warmup+runs. Saves results/login/<campaign>/:
  server.csv        every gateway row (the first <warmup> rows are the warm-ups)
  client.csv        device rows of the measured logins only (raw, nothing averaged)
  warmup_client.csv (pi5) device rows of the warm-ups
  metadata.txt      gateway/device details, ping, uptime load before/after, sizes, hashes
  firmware_size.txt (esp32) espflash image size and esp_idf_size output for the full image
  SHA256SUMS        of the files above
  owner/, gateway/, device/  build and run inputs (owner key, role secret): results/ is not in git.
The ESP32 reads Wi-Fi credentials at build time from ~/.config/zkarche/wifi.env (never copied here).
"""
import argparse, datetime, hashlib, os, re, shutil, socket, subprocess, sys, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# Other work rebuilds zk-ead3 while campaigns run, so gateway and Pi use one frozen copy of the
# sources (`prepare` makes it): results/login/_snapshot/src (built there), synced to the Pi.
SNAP = os.path.join(ROOT, "results/login/_snapshot")
SRC = os.path.join(SNAP, "src")
ZKEAD = os.path.join(SNAP, "target/release/zkead")
GATEWAY_IP = "10.0.4.91"
PI = "khang@10.0.4.102"
# Raspberry Pi 3B+ (degraded-power experiment: its supply under-volts; every run records the throttle flags).
PI3 = "khang@10.0.4.101"
PI_DIR = "zk-ead3-login"  # separate checkout on the Pi, so other experiments' copy is untouched
SSH = ["ssh", "-i", os.path.expanduser("~/.ssh/id_ed25519_zkpi"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
SCP = ["scp", "-q", "-i", os.path.expanduser("~/.ssh/id_ed25519_zkpi"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
FW_DIR = os.path.join(ROOT, "esp32/rust-login")
ELF = os.path.join(FW_DIR, "target/xtensa-esp32s3-espidf/release/zk-ead3-esp32-login")
MAP = os.path.join(FW_DIR, "target/zk-ead3-esp32-login.map")
# E3r: Bluetooth LE firmware and the host bridge (docs/radio-comparison.md).
FW_DIR_BLE = os.path.join(ROOT, "esp32/rust-login-ble")
ELF_BLE = os.path.join(FW_DIR_BLE, "target/xtensa-esp32s3-espidf/release/zk-ead3-esp32-login-ble")
MAP_BLE = os.path.join(FW_DIR_BLE, "target/zk-ead3-esp32-login-ble.map")
# Classic ESP32 (ESP32-D0WD-V3, no PSRAM) Bluetooth LE firmware: same code, own build, advertises zkarche-ble-c.
FW_DIR_BLE_C = os.path.join(ROOT, "esp32/rust-login-ble-esp32")
ELF_BLE_C = os.path.join(FW_DIR_BLE_C, "target/xtensa-esp32-espidf/release/zk-ead3-esp32-login-ble")
MAP_BLE_C = os.path.join(FW_DIR_BLE_C, "target/zk-ead3-esp32-login-ble.map")
# Wi-Fi login on the classic ESP32 (no PSRAM, 96 KiB stack) and on the Adafruit ESP32-S3 Feather (quad PSRAM, 4 MB):
# copies of esp32/rust-login that differ only in target, sdkconfig and the board line they print.
FW_DIR_C = os.path.join(ROOT, "esp32/rust-login-esp32")
ELF_C = os.path.join(FW_DIR_C, "target/xtensa-esp32-espidf/release/zk-ead3-esp32-login")
MAP_C = os.path.join(FW_DIR_C, "target/zk-ead3-esp32-login.map")
FW_DIR_PQ = os.path.join(ROOT, "esp32/rust-login-pq")
ELF_PQ = os.path.join(FW_DIR_PQ, "target/xtensa-esp32s3-espidf/release/zk-ead3-esp32-login")
MAP_PQ = os.path.join(FW_DIR_PQ, "target/zk-ead3-esp32-login.map")
FW_DIR_F = os.path.join(ROOT, "esp32/rust-login-feather")
ELF_F = os.path.join(FW_DIR_F, "target/xtensa-esp32s3-espidf/release/zk-ead3-esp32-login")
MAP_F = os.path.join(FW_DIR_F, "target/zk-ead3-esp32-login.map")
BRIDGE_PY = os.path.join(ROOT, ".venv-ble/bin/python")
ROLE = 2


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw).stdout


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def sources_sha(root=None):
    ROOT = root or SRC
    h = hashlib.sha256()
    for p in ["Cargo.toml", "Cargo.lock", "lakers-0.8.0-zk-ead3.patch"] + sorted(
            f"src/{f}" for f in os.listdir(os.path.join(ROOT, "src")) if f.endswith(".rs")) + sorted(
            f"src/bin/{f}" for f in os.listdir(os.path.join(ROOT, "src/bin")) if f.endswith(".rs")):
        h.update(open(os.path.join(ROOT, p), "rb").read())
    return h.hexdigest()


def testkey(name):
    s = open(os.path.join(SRC, "src/testkeys.rs")).read()
    return bytes.fromhex(re.search(r'pub const %s: &str = "([0-9A-Fa-f]+)"' % name, s).group(1))


def prepare_pi3():
    """Build zkead on the Pi 3B+ from the same frozen snapshot the gateway and Pi 5 use."""
    rs = ["rsync", "-a", "--delete", "--exclude", "/target", "-e", " ".join(SSH)]
    subprocess.run(rs + [SRC + "/", f"{PI3}:{PI_DIR}/"], check=True)
    subprocess.run(SSH + [PI3, f"bash -lc '. ~/.cargo/env 2>/dev/null; cd {PI_DIR} && cargo build --release --bin zkead'"], check=True)
    sha = sh(SSH + [PI3, f"sha256sum {PI_DIR}/target/release/zkead"]).split()[0]
    with open(os.path.join(SNAP, "SNAPSHOT_INFO"), "a") as f:
        f.write(f"pi3_zkead_sha256={sha}\n")
    print(f"pi3 zkead {sha}")


def prepare():
    """Freeze the current sources, build zkead from them here and on the Pi 5."""
    rs = ["rsync", "-a", "--delete", "--exclude", "/target", "--exclude", "/results", "--exclude", "/esp32",
          "--exclude", "/fuzz", "--exclude", "/formal", "--exclude", "/work"]
    os.makedirs(SRC, exist_ok=True)
    subprocess.run(rs + [ROOT + "/", SRC + "/"], check=True)
    subprocess.run(["cargo", "build", "--release", "--bin", "zkead"], cwd=SRC, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=os.path.join(SNAP, "target")))
    e = " ".join(SSH)
    subprocess.run(rs + ["-e", e, SRC + "/", f"{PI}:{PI_DIR}/"], check=True)
    subprocess.run(SSH + [PI, f"bash -lc '. ~/.cargo/env 2>/dev/null; cd {PI_DIR} && cargo build --release --bin zkead'"], check=True)
    pi_sha = sh(SSH + [PI, f"sha256sum {PI_DIR}/target/release/zkead"]).split()[0]
    info = (f"date={datetime.datetime.now().isoformat()}\nsources_sha256={sources_sha()}\n"
            f"gateway_zkead_sha256={sha256(ZKEAD)}\npi5_zkead_sha256={pi_sha}\n")
    open(os.path.join(SNAP, "SNAPSHOT_INFO"), "w").write(info)
    print(info)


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
    ap.add_argument("device", choices=["esp32", "esp32-ble", "pi5", "pi3", "prepare", "prepare-pi3"])
    ap.add_argument("--roles", type=int, default=0, help="2, 4, ... or 0 for plain EDHOC")
    ap.add_argument("--runs", type=int)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--port", default="/dev/ttyACM0")
    ap.add_argument("--chip", choices=["esp32s3", "esp32"], default="esp32s3",
                    help="esp32 / esp32-ble: esp32 = classic ESP32 firmware (rust-login-esp32 / rust-login-ble-esp32)")
    ap.add_argument("--board", choices=["xiao", "feather"], default="xiao",
                    help="esp32 with --chip esp32s3 only: feather = Adafruit ESP32-S3 Feather firmware (rust-login-feather)")
    ap.add_argument("--pq", action="store_true",
                    help="experimental ML-KEM-768 login (src/pq.rs): esp32 (XIAO, rust-login-pq), pi5 or pi3; needs --roles")
    a = ap.parse_args()
    classic = a.chip == "esp32"
    feather = a.board == "feather"
    if classic and a.device not in ("esp32", "esp32-ble"):
        sys.exit("--chip esp32 is only supported with esp32 and esp32-ble")
    if feather and (a.device != "esp32" or classic):
        sys.exit("--board feather is only supported with esp32 --chip esp32s3")
    if a.pq and (not a.roles or classic or feather or a.device not in ("esp32", "pi5", "pi3")):
        sys.exit("--pq needs --roles and is only supported with esp32 (XIAO ESP32-S3), pi5 and pi3")
    global PI
    if a.device == "prepare":
        return prepare()
    if a.device == "prepare-pi3":
        return prepare_pi3()
    if a.device == "pi3":
        PI = PI3
    ble = a.device == "esp32-ble"
    fw_dir, elf, mapf = (FW_DIR_BLE, ELF_BLE, MAP_BLE) if ble else (FW_DIR, ELF, MAP)
    if classic:
        fw_dir, elf, mapf = (FW_DIR_BLE_C, ELF_BLE_C, MAP_BLE_C) if ble else (FW_DIR_C, ELF_C, MAP_C)
    if feather:
        fw_dir, elf, mapf = FW_DIR_F, ELF_F, MAP_F
    if a.pq and a.device == "esp32":
        fw_dir, elf, mapf = FW_DIR_PQ, ELF_PQ, MAP_PQ
    runs = a.runs or (300 if ble else 100 if a.device == "esp32" else 1000)
    kind = f"roles{a.roles}" if a.roles else "plain"
    name = f"{a.device.replace('-', '')}{'classic' if classic else ''}{'feather' if feather else ''}{'pq' if a.pq else ''}_{kind}_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.join(ROOT, "results/login", name)
    for d in ("owner", "gateway", "device"):
        os.makedirs(os.path.join(out, d))
    meta = [f"campaign={name}", f"device={a.device}", f"mode={'edhoc+policy+role+mlkem768' if a.pq else 'edhoc+policy+role' if a.roles else 'edhoc'}",
            f"n_roles={a.roles}", f"enrolled_role={ROLE if a.roles else ''}", f"warmup={a.warmup}", f"runs={runs}",
            f"gateway={GATEWAY_IP} host={socket.gethostname()} zkead_sha256={sha256(ZKEAD)}",
            f"sources_sha256={sources_sha()} (frozen snapshot used by the gateway and the Pi 5)",
            "snapshot_info=" + open(os.path.join(SNAP, "SNAPSHOT_INFO")).read().strip().replace("\n", " "),
            "gateway_link=" + ("ble via laptop bridge (hci0, scripts/ble_bridge.py) to zkead serve on 127.0.0.1" if ble else "wifi (wlp3s0)"),
            "server_rows_note=server.csv run 0..warmup-1 are the warm-up logins",
            "credentials=RFC 9529 test keys (public; measurement only)",
            "host_shared=yes (other heavy jobs running; see load averages)"]
    if classic and ble:
        meta.append("chip=esp32 (classic ESP32-D0WD-V3, no PSRAM; firmware esp32/rust-login-ble-esp32, BLE name zkarche-ble-c)")
    elif classic:
        meta.append("chip=esp32 (classic ESP32-D0WD-V3, no PSRAM; firmware esp32/rust-login-esp32, Wi-Fi)")
    if a.pq:
        meta.append("pq=ml-kem-768 experimental login (src/pq.rs; gateway zkead serve --pq 1)"
                    + (", firmware esp32/rust-login-pq" if a.device == "esp32" else ", client zkead connect --pq 1"))
    if feather:
        meta.append("board=feather (Adafruit ESP32-S3 Reverse TFT Feather, ESP32-S3FN4R2, 2 MB quad PSRAM; firmware esp32/rust-login-feather, Wi-Fi, screen unused)")

    # Owner, offline: key, one enrollment, one policy (all files from the zkead CLI).
    dev = os.path.join(out, "device")
    if a.roles:
        o = lambda f: os.path.join(out, "owner", f)
        g = lambda f: os.path.join(out, "gateway", f)
        meta.append("zkead_owner=" + sh([ZKEAD, "owner", "--key", o("owner.key"), "--pub", o("owner.pub")]).split()[-1])
        meta.append("zkead_enroll_commitment=" + sh([ZKEAD, "enroll", "--role", str(ROLE), "--secret",
                    os.path.join(dev, "dev.secret"), "--owner-key", o("owner.key"), "--record", g("dev.record")]).strip())
        meta.append("zkead_policy=" + sh([ZKEAD, "policy", "--owner-key", o("owner.key"), "--roles", str(a.roles),
                                          "--version", "1", "--out", g("gw.policy")]).split()[-1])
        shutil.copy(o("owner.pub"), g("owner.pub"))
        shutil.copy(o("owner.pub"), os.path.join(dev, "owner.pub"))
    open(os.path.join(dev, "cred_i.bin"), "wb").write(testkey("CRED_I"))
    open(os.path.join(dev, "i.key"), "wb").write(testkey("I"))
    open(os.path.join(dev, "cred_r.bin"), "wb").write(testkey("CRED_R"))

    port = free_port()
    total = a.warmup + runs
    gw_ip = "127.0.0.1" if ble else GATEWAY_IP
    open(os.path.join(dev, "config.txt"), "w").write(
        f"gateway={gw_ip}:{port}\nruns={runs}\nwarmup={a.warmup}\ncampaign={name}\n")

    fw = []
    if a.device in ("esp32", "esp32-ble"):
        # Build first (the gateway isn't running yet), so build time never counts against a login.
        env = dict(os.environ, ZKLOGIN_DEVICE_DIR=dev)
        env.pop("ZKLOGIN_WIFI_ENV", None)
        b = subprocess.run(["cargo", "build", "--release"], cwd=fw_dir, env=env, text=True, capture_output=True)
        if b.returncode:
            sys.exit("firmware build failed:\n" + b.stderr[-3000:])
        img = os.path.join(out, "device", "app.bin")
        fw.append(sh(["espflash", "save-image", "--chip", a.chip, elf, img]))
        fw.append(f"app_image_bytes={os.path.getsize(img)}")
        fw.append(f"elf_sha256={sha256(elf)}")
        fw.append(sh([f"xtensa-{a.chip}-elf-size", "-A", elf]))
        py = os.path.expanduser("~/.espressif/python_env/idf5.5_py3.12_env/bin/python")
        for extra in ([], ["--archives"]):
            r = subprocess.run([py, "-m", "esp_idf_size", "--target", a.chip, *extra, mapf], text=True, capture_output=True)
            fw.append(r.stdout + r.stderr)
        open(os.path.join(out, "firmware_size.txt"), "w").write("\n".join(fw) + "\n")
        meta.append(f"elf_sha256={sha256(elf)}")
        meta.append(f"firmware_built_from=live zk-ead3 tree, sources_sha256={sources_sha(ROOT)}")
    else:
        sh(SSH + [PI, f"rm -rf ~/zklogin/{name} && mkdir -p ~/zklogin/{name}"])
        sh(SCP + [os.path.join(dev, f) for f in os.listdir(dev)] + [f"{PI}:zklogin/{name}/"])
        meta.append("ping_gateway_to_device=" + sh(["ping", "-c", "10", "-q", PI.split("@")[1]]).strip().splitlines()[-1])
        meta.append("device_before: " + sh(SSH + [PI, "bash -lc '"
            "echo host=$(hostname) model=$(tr -d \"\\0\" < /proc/device-tree/model) kernel=$(uname -r) rustc=$(. ~/.cargo/env; rustc --version | tr \" \" _);"
            "echo governors=$(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor | sort | uniq -c | xargs);"
            "echo throttled_before=$(vcgencmd get_throttled) temp_before=$(vcgencmd measure_temp);"
            "echo link=$(ip -4 route get " + GATEWAY_IP + " | head -1);"
            "echo uptime_before=$(uptime);"
            f"echo zkead_sha256=$(sha256sum {PI_DIR}/target/release/zkead | cut -c1-64)'"]).replace("\n", " | ").strip())

    meta.append("uptime_gateway_before=" + sh(["uptime"]).strip())
    server_csv = open(os.path.join(out, "server.csv"), "w")
    srv_args = [ZKEAD, "serve", f"0.0.0.0:{port}", "--count", str(total)]
    if a.roles:
        g = lambda f: os.path.join(out, "gateway", f)
        srv_args += ["--owner-pub", g("owner.pub"), "--policy", g("gw.policy"), "--record", g("dev.record")]
    if a.pq:
        srv_args += ["--pq", "1"]
    serve = subprocess.Popen(srv_args, stdout=server_csv, stderr=open(os.path.join(out, "gateway", "serve.log"), "w"))
    time.sleep(1)
    if serve.poll() is not None:
        sys.exit("zkead serve exited at start; see gateway/serve.log")
    bridge = None
    meta.append(f"serve_port={port} date_start={datetime.datetime.now().isoformat()}")

    ok = True
    if a.device in ("pi5", "pi3"):
        cl = [f"./{PI_DIR}/target/release/zkead", "connect", f"{GATEWAY_IP}:{port}"]
        if a.roles:
            cl += ["--owner-pub", f"zklogin/{name}/owner.pub", "--secret", f"zklogin/{name}/dev.secret"]
        if a.pq:
            cl += ["--pq", "1"]
        for tag, n in (("warmup_client.csv", a.warmup), ("client.csv", runs)):
            if n == 0:
                continue
            r = subprocess.run(SSH + [PI, " ".join(cl + ["--runs", str(n)])], text=True, capture_output=True)
            open(os.path.join(out, tag), "w").write(r.stdout)
            if r.returncode:
                ok = False
                meta.append(f"connect_error({tag})={r.stderr.strip()[-500:]}")
        meta.append("device_after: " + sh(SSH + [PI, "bash -lc 'echo throttled_after=$(vcgencmd get_throttled) "
            "temp_after=$(vcgencmd measure_temp) uptime_after=$(uptime)'"]).strip())
    else:
        import serial  # pyserial
        subprocess.run(["espflash", "flash", "--port", a.port, elf], check=True, capture_output=True)
        if ble:
            # After flashing, so the bridge never connects to the previous firmware (a flash reset drops it).
            bridge = subprocess.Popen([BRIDGE_PY, os.path.join(ROOT, "scripts/ble_bridge.py"), "--gateway", f"127.0.0.1:{port}",
                                       *(["--name", "zkarche-ble-c"] if classic else []),
                                       "--log", os.path.join(out, "gateway", "bridge.log")],
                                      stdout=subprocess.DEVNULL, stderr=open(os.path.join(out, "gateway", "bridge.err"), "w"))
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

    if bridge:
        bridge.terminate()
        try:
            bridge.wait(timeout=10)
        except subprocess.TimeoutExpired:
            bridge.kill()
        try:
            meta.append("bridge_log_head=" + " | ".join(open(os.path.join(out, "gateway", "bridge.log")).read().splitlines()[:3]))
        except OSError:
            meta.append("bridge_log_head=missing")
    try:
        serve.wait(timeout=60)
    except subprocess.TimeoutExpired:
        serve.terminate()
        meta.append("serve_terminated=yes (did not receive all logins)")
        ok = False
    server_csv.close()
    meta.append("uptime_gateway_after=" + sh(["uptime"]).strip())
    meta.append(f"date_end={datetime.datetime.now().isoformat()}")
    open(os.path.join(out, "metadata.txt"), "w").write("\n".join(meta) + "\n")
    files = [f for f in ("server.csv", "client.csv", "warmup_client.csv", "metadata.txt", "firmware_size.txt")
             if os.path.exists(os.path.join(out, f))]
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for n in files:
            f.write(f"{sha256(os.path.join(out, n))}  {n}\n")
    print(out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
