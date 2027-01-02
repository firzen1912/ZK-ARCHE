#!/usr/bin/env python3
"""Medians for LoRa login campaigns (results/lora_login/<session>/<campaign>/): python3 -I scripts/lora_stats.py DIR...

Airtimes are SetTx->TxDone times. A fragmented message (esp32/lora-common/frag.rs) counts as the sum of its
fragments' times (device: the firmware already sums them per message; bridge: summed here per seq/index).
Fragment counts: device tx_frags / rx_frags from the '# lora run=' lines (absent in campaigns made before
fragmentation, then 1); bridge from its log (' frag=k/n' on tx, lora_rx_frag lines on rx)."""
import csv, re, sys, statistics as st, os
from collections import Counter

for d in sys.argv[1:]:
    rows = [r for r in csv.DictReader(open(os.path.join(d, "client.csv"))) if r.get("side") == "client"]
    ok = [r for r in rows if r["ok"] == "1"]
    meta = open(os.path.join(d, "metadata.txt")).read()
    lines = [l for l in meta.splitlines() if l.startswith("# lora run=") and "measured=1" in l]
    tx1, tx3, rssi, snr, fr_tx, fr_rx = [], [], [], [], Counter(), Counter()
    for l in lines:
        t = re.search(r"tx_us=(\S+)", l).group(1).split(";")
        if len(t) == 2: tx1.append(int(t[0])); tx3.append(int(t[1]))
        ft = re.search(r"tx_frags=(\S*)", l)
        for i, n in enumerate((ft.group(1).split(";") if ft and ft.group(1) else ["1"] * len(t))):
            if n: fr_tx[(2 * i + 1, int(n))] += 1
        fx = re.search(r"rx_frags=(\S*)", l)
        for i, n in enumerate(fx.group(1).split(";") if fx and fx.group(1) else []):
            if n: fr_rx[(2 * i + 2, int(n))] += 1
        rs = re.search(r"rx_rssi_dbm=(\S*)", l).group(1); sn = re.search(r"rx_snr_db=(\S*)", l).group(1)
        rssi += [float(x) for x in rs.split(";") if x]; snr += [float(x) for x in sn.split(";") if x]
    blog = open(os.path.join(d, "gateway", "bridge.log")).read()
    btx = [int(x) for x in re.findall(r"lora_tx_done tx_us=(\d+)", blog)]
    req = re.findall(r"lora_tx_req seq=(\d+) index=(\d) len=\d+(?: frag=(\d+)/(\d+))?", blog)
    per_msg, bfr_tx = {}, Counter()
    for (seq, idx, k, n), t in zip(req, btx):
        if k in ("", "1"):
            per_msg[(seq, idx, len(per_msg))] = [t, int(n or 1)]
            bfr_tx[(int(idx), int(n or 1))] += 1
        else:
            last = [s for s in per_msg if s[:2] == (seq, idx)][-1]
            per_msg[last][0] += t
    b2 = [v[0] for s, v in per_msg.items() if s[1] == "2"]; b4 = [v[0] for s, v in per_msg.items() if s[1] == "4"]
    brx = re.findall(r"lora_rx(?:_frag)? seq=\d+ index=\d (?:frag=\d+/\d+ )?len=\d+ rssi_dbm=(\S+) snr_db=(\S+)(.*)", blog)
    brx = [(float(r), float(s)) for r, s, rest in brx if "frags=" not in rest]  # reassembled lines repeat the last fragment
    brssi, bsnr = [r for r, _ in brx], [s for _, s in brx]
    bfr_rx = Counter((int(i), int(n)) for i, n in re.findall(r"lora_rx seq=\d+ index=(\d) len=\d+ rssi_dbm=\S+ snr_db=\S+ frags=(\d+)", blog))
    srv = [r for r in csv.DictReader(open(os.path.join(d, "server.csv"))) if r["ok"] == "1"]
    m = lambda xs: st.median(xs) if xs else None
    fmt = lambda c: ",".join(f"m{i}x{n}:{c[(i, n)]}" for i, n in sorted(c)) or "none"
    print(os.path.basename(os.path.normpath(d)), f"ok={len(ok)}/{len(rows)}", "sizes=" + ",".join(sorted({f"{r['m1']}/{r['m2']}/{r['m3']}/{r['m4']}" for r in ok})),
          f"median_total_ms={m([int(r['total_us']) for r in ok])/1e3:.1f}", f"median_e2e_ms={m([int(r['e2e_us']) for r in ok])/1e3:.1f}",
          f"median_prove_ms={m([int(r['prove_us']) for r in ok])/1e3:.1f}",
          f"airtime_median_ms m1(dev)={m(tx1)/1e3:.1f} m2(bridge)={m(b2)/1e3 if b2 else 'na'} m3(dev)={m(tx3)/1e3:.1f} m4(bridge)={m(b4)/1e3 if b4 else 'na'} (bridge values incl. warm-ups)",
          f"fragments(message x count:logins) dev_tx={fmt(fr_tx)} dev_rx={fmt(fr_rx) if fr_rx else 'na'} bridge_tx={fmt(bfr_tx)} bridge_rx_reassembled={fmt(bfr_rx)}",
          f"device_rx rssi_median={m(rssi)} [{min(rssi)},{max(rssi)}] snr_median={m(snr)} [{min(snr)},{max(snr)}]",
          f"bridge_rx rssi_median={m(brssi)} snr_median={m(bsnr)}",
          f"server_ok={len(srv)}")
