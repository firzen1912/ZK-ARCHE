#!/usr/bin/env python3
"""Summarise a zk-mesh evaluation directory (results/eval_*): python3 -I scripts/summarize.py results/eval_YYYYMMDD
Prints a Markdown table; every value is read from the runs' raw files (summary.txt, logins.csv, metadata.txt)."""
import csv, os, statistics as st, sys

d = sys.argv[1]
print(f"Source: `{d}` (raw files per run: summary.txt, logins.csv, events.csv, metadata.txt)\n")
print("| Run | Devices | Network status at the end | Coverage | Genuine logins ok / failed | Attacker accepted | "
      "Detected (ms) | Network-wide quarantine (ms) | Rate-limited | Prove median (ms) | Login median (ms) | Verify mean (ms) | Load before |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for run in sorted(os.listdir(d)):
    p = os.path.join(d, run)
    if not os.path.isfile(os.path.join(p, "summary.txt")):
        continue
    kv = dict(l.strip().split("=", 1) for l in open(os.path.join(p, "summary.txt")) if "=" in l)
    meta = dict(l.strip().split("=", 1) for l in open(os.path.join(p, "metadata.txt")) if "=" in l)
    rows = [r for r in csv.DictReader(open(os.path.join(p, "logins.csv"))) if r["role"] == "genuine" and r["ok"] == "1"]
    prove = st.median(int(r["prove_us"]) for r in rows) / 1e3 if rows else float("nan")
    login = st.median(int(r["total_us"]) for r in rows) / 1e3 if rows else float("nan")
    print(f"| {run} | {kv['devices']} | {kv['status']} | {kv['coverage']} | {kv['genuine_ok']} / {kv['genuine_failed']} | "
          f"{kv['attacker_accepted']} | {kv['detected_ms']} | {kv['network_quarantined_ms']} | {kv['rate_limited']} | "
          f"{prove:.1f} | {login:.1f} | {float(kv['verify_us_mean']) / 1e3:.1f} | {meta.get('load_before', '?')} |")
