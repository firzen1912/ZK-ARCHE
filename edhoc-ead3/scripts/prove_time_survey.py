#!/usr/bin/env python3
"""Survey of device prove_us (ok rows) per saved client.csv: n, n_roles, board, cpu_mhz, median/min/max ms.

  python3 -I scripts/prove_time_survey.py 'results/lora_login/**/client.csv'   (quote the glob)
Used for results/interop/timing_notes.md. Reads saved files only.
"""
import csv, glob, os, re, statistics as st, sys
for f in sorted(glob.glob(sys.argv[1], recursive=True)):
    d = os.path.dirname(f)
    try:
        rows = [r for r in csv.DictReader(open(f)) if r.get("ok") == "1" and (r.get("prove_us") or "").isdigit()]
    except Exception:
        continue
    if not rows: continue
    meta = open(os.path.join(d, "metadata.txt")).read() if os.path.exists(os.path.join(d, "metadata.txt")) else ""
    board = (re.findall(r"(?m)^device_board=(\S+)", meta) or re.findall(r"(?m)^# board=(\S+)", meta))[:1]
    mhz = re.findall(r"cpu_mhz=(\d+)", meta)[:1]
    nr = sorted({r.get("n_roles") for r in rows})
    p = [int(r["prove_us"]) for r in rows]
    print(f"{os.path.relpath(f)}\tn={len(p)}\troles={','.join(nr)}\tboard={board}\tmhz={mhz}\tprove_med_ms={st.median(p)/1e3:.1f}\tmin={min(p)/1e3:.1f}\tmax={max(p)/1e3:.1f}")
