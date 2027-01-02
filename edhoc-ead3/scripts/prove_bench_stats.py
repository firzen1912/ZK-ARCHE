#!/usr/bin/env python3
"""Medians/min/max of prove_us per phase for scripts/prove_bench.py runs, from saved bench.csv files only.

  python3 -I scripts/prove_bench_stats.py results/timing_check/<session>/*/
"""
import csv, os, statistics as st, sys

for d in sys.argv[1:]:
    d = os.path.normpath(d)
    meta = open(os.path.join(d, "metadata.txt")).read()
    done = "# DONE" in meta.splitlines()
    failed = [l for l in meta.splitlines() if l.startswith("# FAILED")]
    rows = list(csv.DictReader(open(os.path.join(d, "bench.csv"))))
    for ph in ("before_radio", "radio_up"):
        p = [int(r["prove_us"]) for r in rows if r["phase"] == ph]
        if p:
            print(f"{os.path.basename(d)}\t{ph}\tn={len(p)}\tmedian_ms={st.median(p)/1e3:.1f}\tmin_ms={min(p)/1e3:.1f}"
                  f"\tmax_ms={max(p)/1e3:.1f}\tdone={int(done)}{' ' + ';'.join(failed) if failed else ''}")
