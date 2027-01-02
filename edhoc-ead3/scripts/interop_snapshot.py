#!/usr/bin/env python3
"""Frozen gateway build for the interop/Thread/Zigbee/d2d campaigns, made the way run_login_campaign.py `prepare`
does it (rsync of the sources without target/results/esp32/fuzz/formal/work, cargo build --release --bin zkead),
but into results/interop/_snapshot/ so results/login/ (Table II) and its snapshot stay untouched. Gateway only (no
Pi sync). Writes results/interop/_snapshot/SNAPSHOT_INFO.

Usage (from zk-ead3/): python3 -I scripts/interop_snapshot.py [--out results/interop/_snapshot_d2d]
(default results/interop/_snapshot; task C's peer-serve/peer-connect build is results/interop/_snapshot_d2d).
"""
import datetime, os, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_login_campaign as rlc  # noqa: E402

SNAP = os.path.join(rlc.ROOT, "results/interop/_snapshot")


def main():
    global SNAP
    if "--out" in sys.argv:
        SNAP = os.path.abspath(sys.argv[sys.argv.index("--out") + 1])
    SRC = os.path.join(SNAP, "src")
    ZKEAD = os.path.join(SNAP, "target/release/zkead")
    rs = ["rsync", "-a", "--delete", "--exclude", "/target", "--exclude", "/results", "--exclude", "/esp32",
          "--exclude", "/fuzz", "--exclude", "/formal", "--exclude", "/work"]
    os.makedirs(SRC, exist_ok=True)
    subprocess.run(rs + [rlc.ROOT + "/", SRC + "/"], check=True)
    subprocess.run(["cargo", "build", "--release", "--bin", "zkead"], cwd=SRC, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=os.path.join(SNAP, "target")))
    info = (f"date={datetime.datetime.now().isoformat()}\nsources_sha256={rlc.sources_sha(SRC)}\n"
            f"gateway_zkead_sha256={rlc.sha256(ZKEAD)}\nnote=interop snapshot (server.csv/timing.csv kid column{'; peer-serve/peer-connect (EAD_4 label 24)' if 'd2d' in SNAP else ''})\n")
    open(os.path.join(SNAP, "SNAPSHOT_INFO"), "w").write(info)
    print(info)


if __name__ == "__main__":
    main()
