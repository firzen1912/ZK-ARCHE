#!/usr/bin/env python3
"""Dudect-style timing-leakage analysis of a raw capture from scripts/leakage_capture.py (esp32/rust-leakage or
esp32/c/idf_leak). Reads only the saved serial.txt; every number it prints comes from those rows.

  python3 -I scripts/leakage_ttest.py results/timing_leakage/<run>/ [--out] [--layout F|P] [--order A|D] [--classes role|position]

Classes are the prover's true role (policy {1,2,3,4}, drawn uniformly at random per sample). Tests:
  * Welch's t for every pair of roles and for each role against the other three, on the raw cycle counts and after
    cropping at upper percentiles of the pooled data (dudect: keep samples <= the percentile). Reported crops: a fixed
    list, plus the maximum |t| over dudect's 100 thresholds p_k = 1 - 0.5^(10 (k+1) / 100), counting (as dudect does)
    only tests with at least 10,000 samples in the two groups together.
  * The same on dudect's second-order statistic (squared deviation from the class mean), raw and cropped.
  * Drift: first vs second half of the run (all roles), each role's first vs second half, and the role tests redone
    within each half.
Supplementary: Welch t after cropping both tails (p1-p99, p5-p95, p10-p90, p25-p75 of the pooled data), and a
two-sample Kolmogorov-Smirnov test per comparison (whole distributions; p-values, 10 tests).
Threshold: |t| > 4.5 is taken as evidence of leakage (dudect).  The minimum mean difference the raw pairwise test
could flag is 4.5 x its standard error, printed for scale.
"""
import argparse, json, os, re, sys

import numpy as np

T_THRESHOLD = 4.5
ENOUGH = 10000   # dudect's enough_measurements: a test enters the max over crops only with >= this many samples
FIXED_CROPS = [None, 99.9, 99.0, 95.0, 90.0, 75.0, 50.0]          # None = raw
DUDECT_CROPS = [100 * (1 - 0.5 ** (10 * (k + 1) / 100)) for k in range(100)]


def load(d, layout=None, order=None, classes="role"):
    """Rows (boot, sample, class, pool, cycles, us). v1 rows: S,i,role,pool,cycles,us. v2 rows (esp32/rust-leakage
    v2): S,i,role,pool,layout,order,cycles,us; --layout/--order keep only one level; --classes position uses the true
    role's branch position in the policy (order A: position = role; order D: position = 5 - role) instead of the role."""
    rows, boots, boot = [], [], None
    for line in open(os.path.join(d, "serial.txt"), errors="replace"):
        line = line.strip()
        m = re.match(r"# leak boot_id=(\w+)", line)
        if m:
            boot = m.group(1)
            boots.append(boot)
        elif line.startswith("S,"):
            p = line.split(",")
            if len(p) == 8:
                lay, ordr = p[4], p[5]
                p = p[:4] + p[6:]
            elif len(p) == 6:
                lay, ordr = None, None
            else:
                continue
            if (layout and lay != layout) or (order and ordr != order):
                continue
            try:
                role = int(p[2])
                cl = role if classes == "role" else (role if ordr in (None, "A") else 5 - role)
                rows.append((boot, int(p[1]), cl, int(p[3]), int(p[4]), int(p[5])))
            except ValueError:
                continue
    header = [l.strip() for l in open(os.path.join(d, "serial.txt"), errors="replace") if l.startswith("#")]
    return rows, boots, header


def welch(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    if len(a) < 2 or len(b) < 2:
        return float("nan")
    va, vb = a.var(ddof=1) / len(a), b.var(ddof=1) / len(b)
    return float((a.mean() - b.mean()) / np.sqrt(va + vb)) if va + vb > 0 else float("nan")


def second_order(x, cls):
    """dudect's second-order pre-processing: squared deviation from the sample's class mean."""
    y = np.empty_like(x, dtype=float)
    for c in np.unique(cls):
        m = cls == c
        y[m] = (x[m] - x[m].mean()) ** 2
    return y


def comparisons(roles):
    out = [(f"{a}v{b}", [a], [b]) for i, a in enumerate(roles) for b in roles[i + 1:]]
    out += [(f"{a}vrest", [a], [r for r in roles if r != a]) for a in roles]
    return out


def tests(x, cls, roles, crops):
    """|t| per comparison per crop, first and second order. Crop thresholds come from the pooled data."""
    res = {}
    for crop in crops:
        keep = np.ones(len(x), bool) if crop is None else x <= np.percentile(x, crop)
        xs, cs = x[keep], cls[keep]
        so = second_order(xs, cs)
        key = "raw" if crop is None else f"p{crop:g}"
        res[key] = {}
        for name, A, B in comparisons(roles):
            ma, mb = np.isin(cs, A), np.isin(cs, B)
            res[key][name] = {"t1": welch(xs[ma], xs[mb]), "t2": welch(so[ma], so[mb]),
                              "n": [int(ma.sum()), int(mb.sum())]}
    return res


def maxabs(res, order):
    best = (0.0, None, None)
    for crop, comps in res.items():
        for name, v in comps.items():
            t = v[order]
            if np.isfinite(t) and abs(t) > best[0]:
                best = (abs(t), name, crop)
    return best


def analyse(d, layout=None, order=None, classes="role"):
    rows, boots, header = load(d, layout, order, classes)
    if not rows:
        sys.exit("no sample rows")
    a = np.array([r[1:] for r in rows], dtype=np.int64)       # sample, role, pool, cycles, us
    boot_of = np.array([boots.index(r[0]) if r[0] in boots else -1 for r in rows])
    cyc, cls, us = a[:, 3].astype(float), a[:, 1], a[:, 4].astype(float)
    roles = sorted(int(r) for r in np.unique(cls))
    mhz_hdr = next((int(m.group(1)) for l in header for m in [re.search(r"cpu_mhz=(\d+)", l)] if m), None)
    ratio = cyc / np.where(us > 0, us, np.nan)
    rep = {"dir": d, "subset": f"layout={layout or 'all'} order={order or 'all'} classes={classes}", "boots": boots, "rows": len(rows), "rows_per_boot": [int((boot_of == i).sum()) for i in range(len(boots))],
           "cpu_mhz_header": mhz_hdr, "cycles_per_timer_us_median": float(np.nanmedian(ratio)),
           "cycles_per_timer_us_p1_p99": [float(np.nanpercentile(ratio, 1)), float(np.nanpercentile(ratio, 99))],
           "verify_lines": [l for l in header if "verified_ok" in l], "done": "# DONE" in header}
    mhz = mhz_hdr or 240
    per = {}
    for r in roles:
        x = cyc[cls == r]
        per[r] = {"n": int(len(x)), "median_cycles": float(np.median(x)), "mean_cycles": float(x.mean()),
                  "sd_cycles": float(x.std(ddof=1)), "min_cycles": float(x.min()), "max_cycles": float(x.max()),
                  "p1_cycles": float(np.percentile(x, 1)), "p99_cycles": float(np.percentile(x, 99)),
                  "median_us": float(np.median(x) / mhz), "mean_us": float(x.mean() / mhz), "sd_us": float(x.std(ddof=1) / mhz)}
    rep["per_role"] = per
    rep["median_spread_us"] = (max(v["median_cycles"] for v in per.values()) - min(v["median_cycles"] for v in per.values())) / mhz
    rep["mean_spread_us"] = (max(v["mean_cycles"] for v in per.values()) - min(v["mean_cycles"] for v in per.values())) / mhz

    fixed = tests(cyc, cls, roles, FIXED_CROPS)
    dud = tests(cyc, cls, roles, DUDECT_CROPS)
    rep["fixed"] = fixed
    rep["max_over_dudect_crops"] = {}
    for name, _, _ in comparisons(roles):
        for order in ("t1", "t2"):
            vals = [(abs(dud[c][name][order]), c) for c in dud
                    if np.isfinite(dud[c][name][order]) and sum(dud[c][name]["n"]) >= ENOUGH]
            m = max(vals) if vals else (float("nan"), None)
            rep["max_over_dudect_crops"].setdefault(name, {})[order] = {"max_abs_t": m[0], "at": m[1]}
    # Smallest mean difference (cycles) the raw pairwise test would flag at |t| = 4.5.
    mde = {}
    for name, A, B in comparisons(roles)[:6]:
        xa, xb = cyc[np.isin(cls, A)], cyc[np.isin(cls, B)]
        se = np.sqrt(xa.var(ddof=1) / len(xa) + xb.var(ddof=1) / len(xb))
        xa99, xb99 = [v[v <= np.percentile(cyc, 99)] for v in (xa, xb)]
        se99 = np.sqrt(xa99.var(ddof=1) / len(xa99) + xb99.var(ddof=1) / len(xb99))
        mde[name] = {"raw_cycles": float(T_THRESHOLD * se), "p99_cycles": float(T_THRESHOLD * se99)}
    rep["min_detectable_mean_diff"] = mde
    # Supplementary, not part of dudect: Welch t after cropping BOTH tails at pooled percentiles (dudect crops only the
    # top, so a small fast mode at the bottom can hide a shift of the bulk).
    two = {}
    for lo, hi in ((1, 99), (5, 95), (10, 90), (25, 75)):
        keep = (cyc >= np.percentile(cyc, lo)) & (cyc <= np.percentile(cyc, hi))
        two[f"p{lo}-p{hi}"] = {name: welch(cyc[keep & np.isin(cls, A)], cyc[keep & np.isin(cls, B)])
                               for name, A, B in comparisons(roles)}
    rep["two_sided_crops_t1"] = two
    best = max((abs(t), n, c) for c, v in two.items() for n, t in v.items() if np.isfinite(t))
    rep["two_sided_max_t1"] = best
    # Supplementary, whole distributions: two-sample Kolmogorov-Smirnov per comparison (p-values, not dudect's t).
    from scipy import stats
    rep["ks"] = {name: {"D": float(r.statistic), "p": float(r.pvalue)} for name, A, B in comparisons(roles)
                 for r in [stats.ks_2samp(cyc[np.isin(cls, A)], cyc[np.isin(cls, B)])]}

    # Drift.
    half = len(rows) // 2
    first = np.zeros(len(rows), bool)
    first[:half] = True
    drift = {"all_first_vs_second_t": welch(cyc[first], cyc[~first]),
             "all_first_vs_second_t_p99": welch(*[v[v <= np.percentile(cyc, 99)] for v in (cyc[first], cyc[~first])]),
             "median_first_cycles": float(np.median(cyc[first])), "median_second_cycles": float(np.median(cyc[~first])),
             "per_role_first_vs_second_t": {r: welch(cyc[first & (cls == r)], cyc[~first & (cls == r)]) for r in roles}}
    for tag, m in (("first_half", first), ("second_half", ~first)):
        res = tests(cyc[m], cls[m], roles, [None, 99.0, 90.0, 50.0])
        drift[tag] = {"max_t1": maxabs(res, "t1"), "max_t2": maxabs(res, "t2"), "tests": res}
    rep["drift"] = drift
    # Role balance over time (random interleaving check): counts per quarter.
    q = np.array_split(np.arange(len(rows)), 4)
    rep["role_counts_per_quarter"] = [[int((cls[ix] == r).sum()) for r in roles] for ix in q]
    rep["overall_max_t1"] = max(maxabs(fixed, "t1"), max((v["t1"]["max_abs_t"], k, v["t1"]["at"]) for k, v in rep["max_over_dudect_crops"].items()))
    rep["overall_max_t2"] = max(maxabs(fixed, "t2"), max((v["t2"]["max_abs_t"], k, v["t2"]["at"]) for k, v in rep["max_over_dudect_crops"].items()))
    rep["verdict_first_order"] = "LEAK (|t| > 4.5)" if rep["overall_max_t1"][0] > T_THRESHOLD else "no evidence of leakage (|t| <= 4.5)"
    rep["verdict_second_order"] = "LEAK (|t| > 4.5)" if rep["overall_max_t2"][0] > T_THRESHOLD else "no evidence of leakage (|t| <= 4.5)"
    return rep


def text(rep):
    L = [f"run: {rep['dir']}  subset: {rep['subset']}", f"boots: {len(rep['boots'])} rows per boot: {rep['rows_per_boot']}  total rows: {rep['rows']}  '# DONE': {rep['done']}",
         f"clock: header cpu_mhz={rep['cpu_mhz_header']}; cycles/esp_timer_us median {rep['cycles_per_timer_us_median']:.3f} "
         f"(p1 {rep['cycles_per_timer_us_p1_p99'][0]:.3f}, p99 {rep['cycles_per_timer_us_p1_p99'][1]:.3f})",
         f"verify: {rep['verify_lines']}", "", "role      n   median_cyc     mean_cyc     sd_cyc   median_us    mean_us    sd_us      p1_cyc     p99_cyc"]
    for r, v in rep["per_role"].items():
        L.append(f"{r:>4} {v['n']:>6} {v['median_cycles']:>12.0f} {v['mean_cycles']:>12.1f} {v['sd_cycles']:>10.1f} "
                 f"{v['median_us']:>11.2f} {v['mean_us']:>10.2f} {v['sd_us']:>8.2f} {v['p1_cycles']:>11.0f} {v['p99_cycles']:>11.0f}")
    L.append(f"spread between roles: medians {rep['median_spread_us']:.2f} us, means {rep['mean_spread_us']:.2f} us")
    L.append(f"role counts per quarter of the run: {rep['role_counts_per_quarter']}")
    L += ["", "Welch t, first order (t1) / second order (t2), by crop:"]
    crops = list(rep["fixed"])
    L.append("comparison " + " ".join(f"{c:>15}" for c in crops) + "   max|t| over dudect crops (t1 @crop; t2 @crop)")
    for name in rep["fixed"]["raw"]:
        cells = " ".join(f"{rep['fixed'][c][name]['t1']:>7.2f}/{rep['fixed'][c][name]['t2']:>7.2f}" for c in crops)
        m = rep["max_over_dudect_crops"][name]
        L.append(f"{name:<10} {cells}   {m['t1']['max_abs_t']:.2f} @{m['t1']['at']}; {m['t2']['max_abs_t']:.2f} @{m['t2']['at']}")
    L.append("")
    L.append("smallest mean difference flagged at |t|=4.5 (cycles): " +
             ", ".join(f"{k} raw {v['raw_cycles']:.0f} / p99-cropped {v['p99_cycles']:.0f}" for k, v in rep["min_detectable_mean_diff"].items()))
    L.append("supplementary Welch t1 after cropping both tails:")
    for c, v in rep["two_sided_crops_t1"].items():
        L.append(f"  {c:<8} " + " ".join(f"{n} {t:.2f}" for n, t in v.items()))
    L.append(f"  max |t1| both-tail crops = {rep['two_sided_max_t1'][0]:.2f} ({rep['two_sided_max_t1'][1]} @{rep['two_sided_max_t1'][2]})"
             + (" > 4.5" if rep['two_sided_max_t1'][0] > T_THRESHOLD else " <= 4.5"))
    L.append("supplementary two-sample KS (D, p): " + ", ".join(f"{k} {v['D']:.4f}/{v['p']:.3g}" for k, v in rep["ks"].items()))
    d = rep["drift"]
    L += ["", f"drift: first vs second half, all roles: t={d['all_first_vs_second_t']:.2f} (p99-cropped {d['all_first_vs_second_t_p99']:.2f}); "
          f"medians {d['median_first_cycles']:.0f} vs {d['median_second_cycles']:.0f} cycles",
          "drift: per role first vs second half t: " + ", ".join(f"{k}: {v:.2f}" for k, v in d["per_role_first_vs_second_t"].items()),
          f"role tests within first half: max|t1| {d['first_half']['max_t1'][0]:.2f} ({d['first_half']['max_t1'][1]} @{d['first_half']['max_t1'][2]}), "
          f"max|t2| {d['first_half']['max_t2'][0]:.2f}",
          f"role tests within second half: max|t1| {d['second_half']['max_t1'][0]:.2f} ({d['second_half']['max_t1'][1]} @{d['second_half']['max_t1'][2]}), "
          f"max|t2| {d['second_half']['max_t2'][0]:.2f}",
          "", f"overall max |t1| = {rep['overall_max_t1'][0]:.2f} ({rep['overall_max_t1'][1]} @{rep['overall_max_t1'][2]}) -> {rep['verdict_first_order']}",
          f"overall max |t2| = {rep['overall_max_t2'][0]:.2f} ({rep['overall_max_t2'][1]} @{rep['overall_max_t2'][2]}) -> {rep['verdict_second_order']}"]
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--out", action="store_true", help="write analysis[_<subset>].{txt,json} into the run folder")
    ap.add_argument("--layout", choices=["F", "P"], help="v2 runs: keep only this layout")
    ap.add_argument("--order", choices=["A", "D"], help="v2 runs: keep only this policy order")
    ap.add_argument("--classes", choices=["role", "position"], default="role")
    a = ap.parse_args()
    rep = analyse(os.path.normpath(a.dir), a.layout, a.order, a.classes)
    t = text(rep)
    print(t)
    if a.out:
        tag = "".join(f"_{k}{v}" for k, v in (("layout", a.layout), ("order", a.order)) if v)
        tag += "_by_position" if a.classes == "position" else ""
        open(os.path.join(a.dir, f"analysis{tag}.txt"), "w").write(t + "\n")
        json.dump(rep, open(os.path.join(a.dir, f"analysis{tag}.json"), "w"), indent=1, default=str)


if __name__ == "__main__":
    main()
