#!/usr/bin/env python3
"""Counts and medians for the Thread / Zigbee login campaigns (scripts/run_154_campaign.py), from saved files only.

  python3 -I scripts/radio154_stats.py DIR...     results/{thread,zigbee}_login/<session>/<campaign>/

Per campaign: ok/rows (client.csv, measured logins), message sizes, median total_us / e2e_us / prove_us (ms),
from metadata.txt '# <transport> run=' lines of MEASURED logins: per-message packet counts (tx_frags m1;m3,
rx_frags m2;m4) as count:logins, median rx RSSI / LQI of message_4 (last received), median of each counter delta
(Thread: OpenThread MAC frames; Zigbee: APS frames), median device send time per message (tx_us; Thread = hand-off
to OpenThread, Zigbee = APS request->confirm); gateway: server.csv ok rows and kids; bridge.log rx packet count.
Medians are statistics.median. Nothing else is derived.
"""
import csv, os, re, statistics as st, sys
from collections import Counter


def med(xs, scale=1.0, nd=1):
    return f"{st.median(xs) / scale:.{nd}f}" if xs else "na"


for d in sys.argv[1:]:
    d = os.path.normpath(d)
    cl = [r for r in csv.DictReader(open(os.path.join(d, "client.csv"))) if r.get("side") == "client"]
    ok = [r for r in cl if r["ok"] == "1"]
    ints = lambda k: [int(r[k]) for r in ok if (r.get(k) or "").lstrip("-").isdigit()]
    meta = open(os.path.join(d, "metadata.txt")).read()
    tr = re.search(r"^transport=(\w+)", meta, re.M).group(1)
    runs = []
    for line in meta.splitlines():
        if line.startswith(f"# {tr} run=") and " measured=1 " in line:
            runs.append(dict(kv.split("=", 1) for kv in line[2:].split()[1:] if "=" in kv))
    lists = lambda k: [x.split(";") for x in (r.get(k, "") for r in runs) if x]
    frag = lambda k: dict(Counter(";".join(v) for v in lists(k)))
    last = lambda k: [int(v[-1]) for v in lists(k)]
    counters = sorted(k for k in (runs[0] if runs else {}) if k.startswith(("mac_", "aps_")))
    txm = lambda i: [int(v[i]) for v in lists("tx_us") if len(v) > i]
    srv = list(csv.DictReader(open(os.path.join(d, "server.csv"))))
    blog = open(os.path.join(d, "gateway", "bridge.log")).read()
    print(f"== {d}")
    print(f"{tr}: ok={len(ok)}/{len(cl)} sizes={','.join(sorted({r['m1'] + '/' + r['m2'] + '/' + r['m3'] + '/' + r['m4'] for r in ok}))} "
          f"median_total_ms={med(ints('total_us'), 1e3)} median_e2e_ms={med(ints('e2e_us'), 1e3)} median_prove_ms={med(ints('prove_us'), 1e3)}")
    print(f"  packets(measured logins) tx_frags(m1;m3)={frag('tx_frags')} rx_frags(m2;m4)={frag('rx_frags')}")
    rssi = [x for x in last("rx_rssi_dbm") if x != 127]
    print(f"  m4_rx_rssi_dbm_median={med(rssi, nd=1) if rssi else 'not reported'} m4_rx_lqi_median={med(last('rx_lqi'))} "
          f"device_send_us_median m1={med(txm(0), nd=0)} m3={med(txm(1), nd=0)}")
    print("  counter_deltas_median " + " ".join(f"{k}={med([int(r[k]) for r in runs], nd=1)}" for k in counters)
          + f" ignored_packets_total={sum(int(r.get('ignored_packets', 0)) for r in runs)}")
    print(f"  gateway: server_ok={sum(r['ok'] == '1' for r in srv)}/{len(srv)} (incl. warm-ups) kids={dict(Counter(r.get('kid') or 'none' for r in srv))} "
          f"bridge_rx_messages={len(re.findall(r' rx seq=', blog))} bridge_rx_frags={len(re.findall(r' rx_frag ', blog))} "
          f"bridge_tx_done_fail={len(re.findall(r'tx_done status=[1-9]', blog))} tx_no_done={blog.count('tx_no_done')}")
