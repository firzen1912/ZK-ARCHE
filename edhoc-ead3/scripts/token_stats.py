#!/usr/bin/env python3
"""Medians and 95th percentiles for the role-token baseline, computed from the raw files only.

Usage (from zk-ead3/):
  python3 -I scripts/token_stats.py results/token_baseline/<date>_microbench [results/token_baseline/<session> ...]

For each argument it reads whatever is there:
  pi5/token_bench_*.csv  (zktoken bench: round,n_roles,op,ns,bytes)          -> per file, n_roles, op
  pi5/role_bench.csv     (zkead bench: round,n_roles,role,prove_ns,verify_ns,proof_bytes,policy_check_ns,policy_bytes)
  s3/bench.csv           (token-bench firmware: round,n_roles,op,role,ns,bytes)
  <campaign>/client.csv and server.csv of Wi-Fi login campaigns (run_token_campaign.py); server rows with
  run < warmup (metadata.txt) are warm-ups and are left out.
Median: statistics.median. p95: nearest rank, sorted[ceil(0.95 n) - 1] (as scripts/interop_stats.py).
Times are printed in microseconds. Nothing is written; redirect stdout to keep a copy.
"""
import csv, glob, math, os, statistics, sys
from collections import defaultdict


def p95(v):
    s = sorted(v)
    return s[math.ceil(0.95 * len(s)) - 1]


def line(label, v, scale):
    v = [x / scale for x in v]
    return (f"  {label:<42} n={len(v):<5} median={statistics.median(v):10.3f}  p95={p95(v):10.3f}  "
            f"min={min(v):10.3f}  max={max(v):10.3f}")


def rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def token_bench(path):
    g, size = defaultdict(list), {}
    for r in rows(path):
        k = (int(r["n_roles"]), r["op"])
        g[k].append(int(r["ns"]))
        size[k] = r["bytes"]
    print(f"{path}  (us)")
    for k in sorted(g):
        print(line(f"n_roles={k[0]} {k[1]} bytes={size[k]}", g[k], 1e3))


def role_bench(path):
    g = defaultdict(lambda: defaultdict(list))
    size = {}
    for r in rows(path):
        n = int(r["n_roles"])
        for c in ("prove_ns", "verify_ns", "policy_check_ns"):
            if r[c]:
                g[n][c].append(int(r[c]))
        g[n][f"prove_ns role={r['role']}"].append(int(r["prove_ns"]))
        size[n] = (r["proof_bytes"], r["policy_bytes"])
    print(f"{path}  (us)")
    for n in sorted(g):
        print(f"  n_roles={n} proof_bytes={size[n][0]} policy_bytes={size[n][1]}")
        for c in sorted(g[n]):
            print(line(c, g[n][c], 1e3))


def s3_bench(path):
    g, size = defaultdict(list), {}
    for r in rows(path):
        n, op = int(r["n_roles"]), r["op"]
        g[(n, op, "all")].append(int(r["ns"]))
        if op in ("prove", "verify"):
            g[(n, op, f"role={r['role']}")].append(int(r["ns"]))
        size[(n, op)] = r["bytes"]
    print(f"{path}  (us)")
    for k in sorted(g):
        print(line(f"n_roles={k[0]} {k[1]} {k[2]} bytes={size[(k[0], k[1])]}", g[k], 1e3))


def campaign(d):
    meta = dict(l.rstrip("\n").split("=", 1) for l in open(os.path.join(d, "metadata.txt")) if "=" in l and not l.startswith("#"))
    warm = int(meta.get("warmup", "0"))
    cl = [r for r in rows(os.path.join(d, "client.csv")) if r.get("side") == "client"]
    sv = [r for r in rows(os.path.join(d, "server.csv")) if r.get("side") == "server" and int(r["run"]) >= warm]
    ok_c = [r for r in cl if r["ok"] == "1"]
    ok_s = [r for r in sv if r["ok"] == "1"]
    print(f"{d}\n  mode={meta.get('mode')} n_roles={meta.get('n_roles')} runs={meta.get('runs')} "
          f"client_rows={len(cl)} client_ok={len(ok_c)} server_rows={len(sv)} server_ok={len(ok_s)} "
          f"load1_before={meta.get('gateway_load1_before')} load1_after={meta.get('gateway_load1_after')}")
    if ok_c:
        sizes = sorted({tuple(r[c] for c in ("m1", "m2", "m3", "m4", "ead2", "ead3")) for r in ok_c})
        print(f"  sizes m1,m2,m3,m4,ead2,ead3 (distinct): {sizes}")
    fails = defaultdict(int)
    for r in cl + sv:
        if r["ok"] != "1":
            fails[(r["side"], r["error"])] += 1
    for k, v in sorted(fails.items()):
        print(f"  failed {k[0]}: {v} x {k[1]}")
    for c in ("e2e_us", "total_us", "connect_us", "prove_us", "policy_us", "rssi_dbm"):
        v = [int(r[c]) for r in ok_c if r.get(c, "") not in ("", None)]
        if v:
            print(line(f"client {c}", v, 1) if c != "rssi_dbm" else
                  f"  client rssi_dbm n={len(v)} median={statistics.median(v)} min={min(v)} max={max(v)}")
    for c in ("verify_us", "total_us"):
        v = [int(r[c]) for r in ok_s if r.get(c, "")]
        if v:
            print(line(f"server {c}", v, 1))


def main():
    for arg in sys.argv[1:] or sys.exit(__doc__):
        for p in sorted(glob.glob(os.path.join(arg, "pi5", "token_bench_*.csv"))):
            token_bench(p)
        p = os.path.join(arg, "pi5", "role_bench.csv")
        if os.path.exists(p):
            role_bench(p)
        p = os.path.join(arg, "s3", "bench.csv")
        if os.path.exists(p):
            s3_bench(p)
        for c in sorted(glob.glob(os.path.join(arg, "*", "client.csv"))) + sorted(glob.glob(os.path.join(arg, "client.csv"))):
            campaign(os.path.dirname(c))


if __name__ == "__main__":
    main()
