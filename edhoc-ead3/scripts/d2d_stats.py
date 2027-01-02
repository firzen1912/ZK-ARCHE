#!/usr/bin/env python3
"""Counts and medians for the device-to-device runs (scripts/run_d2d.py), from saved files only.

  python3 -I scripts/d2d_stats.py DIR...     results/interop/d2d/<session>/<run>/

Device side (client.csv, measured logins): ok/rows, message sizes, median total_us / e2e_us / prove_us /
peer_verify_us (ms), error strings. Peer side (peer.csv, the Pi's `zkead peer-serve`, rows incl. warm-ups): ok/rows,
median verify_us (initiator's proof) / prove4_us (own EAD_4 proof) / total_us, matched kid, forwarding peer address,
error strings. mutual_ok = measured logins with device ok=1 AND the peer row of the same connection ok=1 (rows are in
the same order: one TCP connection per login, warm-ups first).

thread-lora runs (scripts/run_d2d_thread_lora.py): the responder is the LoRa device (responder.csv, rows incl.
warm-ups, same peer columns plus seq/rssi_dbm/snr_db, no peer address). mutual_ok there matches each measured
initiator login r to the responder row with seq == (r + warmup) mod 256 (the initiator's login_seq), so a lost
message_1 cannot shift the pairing.
"""
import csv, os, statistics as st, sys
from collections import Counter


def med(xs, scale=1e3):
    return f"{st.median(xs) / scale:.1f}" if xs else "na"


for d in sys.argv[1:]:
    d = os.path.normpath(d)
    meta = dict(l.split("=", 1) for l in open(os.path.join(d, "metadata.txt")).read().splitlines() if "=" in l and not l.startswith("#"))
    warm = int(meta["n_roles"].split("warmup=")[1].split()[0])
    cl = [r for r in csv.DictReader(open(os.path.join(d, "client.csv"))) if r.get("side") == "client"]
    pfile = "responder.csv" if meta.get("pair") == "thread-lora" else "peer.csv"
    pr = list(csv.DictReader(open(os.path.join(d, pfile)))) if os.path.exists(os.path.join(d, pfile)) else []
    ok = [r for r in cl if r["ok"] == "1"]
    ints = lambda rs, k: [int(r[k]) for r in rs if (r.get(k) or "").isdigit()]
    pmeas = pr[warm:]
    if pfile == "responder.csv":
        by_seq = {r["seq"]: r for r in pr if r["seq"]}
        mutual = sum(1 for c in cl if c["ok"] == "1" and by_seq.get(str((int(c["run"]) + warm) % 256), {}).get("ok") == "1")
    else:
        mutual = sum(1 for c, p in zip(cl, pmeas) if c["ok"] == "1" and p["ok"] == "1")
    pok = [r for r in pr if r["ok"] == "1"]
    print(f"== {d}  pair={meta.get('pair')} negative={meta.get('negative')}")
    print(f"device: ok={len(ok)}/{len(cl)} sizes={','.join(sorted({r['m1'] + '/' + r['m2'] + '/' + r['m3'] + '/' + r['m4'] for r in ok}))} "
          f"median_total_ms={med(ints(ok, 'total_us'))} median_e2e_ms={med(ints(ok, 'e2e_us'))} median_prove_ms={med(ints(ok, 'prove_us'))} "
          f"median_peer_verify_ms={med(ints(ok, 'peer_verify_us'))} errors={dict(Counter(r['error'] for r in cl if r['ok'] != '1'))}")
    print(f"peer: ok={len(pok)}/{len(pr)} (incl. {warm} warm-ups) median_verify_ms={med(ints(pok, 'verify_us'))} "
          f"median_prove4_ms={med(ints(pok, 'prove4_us'))} median_total_ms={med(ints(pok, 'total_us'))} "
          f"kids={dict(Counter(r['kid'] or 'none' for r in pr))} "
          + (f"from={dict(Counter(r['peer'].rsplit(':', 1)[0] for r in pr))} " if pfile == "peer.csv" else
             f"median_rssi_dbm={med([float(r['rssi_dbm']) for r in pok if r['rssi_dbm']], 1)} ") +
          f"errors={dict(Counter(r['error'] for r in pr if r['ok'] != '1'))}")
    print(f"mutual_ok={mutual}/{len(cl)}")
