#!/usr/bin/env python3
"""Counts and medians for the interoperability runs, from the saved CSVs only.

  python3 -I scripts/interop_stats.py same DIR...   results/interop/same_device/<session>/<campaign>/
      per transport (client.csv 'transport' column): ok/rows, median total_us, e2e_us, prove_us, connect_us
      (Wi-Fi), lora_tx_us (LoRa); gateway: server.csv ok rows, and timing.csv peers (127.0.0.1 = LoRa bridge,
      other = Wi-Fi) with the record the gateway loaded (sha256 of gateway/dev.record); with a kid column (interop
      snapshot) also peer x matched kid from timing.csv and the kid counts in server.csv.
  python3 -I scripts/interop_stats.py mixed DIR...  results/interop/mixed/<session>/<run>/ (scripts/run_multidevice.py)
      per device (devices/<name>/client.csv): ok/rows, median and p95 total_us, median e2e_us when present;
      gateway: server.csv ok rows, timing.csv rows, peers.
Medians are statistics.median over successful measured rows. Nothing else is derived.
"""
import csv, hashlib, math, os, statistics as st, sys
from collections import Counter


def rows(p):
    return list(csv.DictReader(open(p))) if os.path.exists(p) else []


def med(xs):
    return f"{st.median(xs) / 1e3:.1f}" if xs else "na"


def ints(rs, k):
    return [int(r[k]) for r in rs if (r.get(k) or "").isdigit()]


mode, dirs = sys.argv[1], sys.argv[2:]
for d in dirs:
    d = os.path.normpath(d)
    srv = rows(os.path.join(d, "server.csv"))
    tim = rows(os.path.join(d, "gateway", "timing.csv"))
    peers = Counter(r["peer"].rsplit(":", 1)[0] for r in tim)
    print(f"== {d}")
    if mode == "same":
        cl = [r for r in rows(os.path.join(d, "client.csv")) if r.get("side") == "client"]
        for t in ("wifi", "lora"):
            rs = [r for r in cl if r["transport"] == t]
            ok = [r for r in rs if r["ok"] == "1"]
            extra = f"median_connect_ms={med(ints(ok, 'connect_us'))}" if t == "wifi" else f"median_lora_tx_ms={med(ints(ok, 'lora_tx_us'))}"
            print(f"{t}: ok={len(ok)}/{len(rs)} sizes={','.join(sorted({r['m1'] + '/' + r['m2'] + '/' + r['m3'] + '/' + r['m4'] for r in ok}))} "
                  f"median_total_ms={med(ints(ok, 'total_us'))} median_e2e_ms={med(ints(ok, 'e2e_us'))} "
                  f"median_prove_ms={med(ints(ok, 'prove_us'))} {extra}")
        rec = os.path.join(d, "gateway", "dev.record")
        other = os.path.exists(os.path.join(d, "gateway", "other.record"))
        print(f"gateway: server_ok={sum(r['ok'] == '1' for r in srv)}/{len(srv)} (incl. warm-ups) "
              f"timing_peers={dict(peers)} record_sha256={hashlib.sha256(open(rec, 'rb').read()).hexdigest()[:16]} "
              + ("(plus gateway/other.record, kid 02)" if other else "(only record loaded)"))
        if tim and "kid" in tim[0]:
            # peer x matched kid, from timing.csv (kid column: empty = login rejected)
            pk = Counter((r["peer"].rsplit(":", 1)[0], r["kid"] or "none") for r in tim)
            print("gateway_kid_by_peer: " + " ".join(f"{p}:kid={k}:{n}" for (p, k), n in sorted(pk.items()))
                  + f" server_csv_kids={dict(Counter(r['kid'] or 'none' for r in srv))}")
    else:
        base = os.path.join(d, "devices")
        for name in sorted(os.listdir(base)):
            rs = [r for r in rows(os.path.join(base, name, "client.csv")) if r.get("side") == "client"]
            ok = sorted(ints([r for r in rs if r["ok"] == "1"], "total_us"))
            e2e = ints([r for r in rs if r["ok"] == "1"], "e2e_us")
            p95 = f"{ok[math.ceil(.95 * len(ok)) - 1] / 1e3:.1f}" if ok else "na"
            print(f"{name}: ok={len(ok)}/{len(rs)} median_total_ms={med(ok)} p95_total_ms={p95} median_e2e_ms={med(e2e)}")
        print(f"gateway: server_ok={sum(r['ok'] == '1' for r in srv)}/{len(srv)} (incl. warm-ups) timing_rows={len(tim)} peers={dict(peers)}")
