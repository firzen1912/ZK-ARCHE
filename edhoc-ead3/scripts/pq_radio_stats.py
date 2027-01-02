#!/usr/bin/env python3
"""PQ (ML-KEM-768) vs classic login over LoRa and Thread: medians from the saved campaign files only.

Usage: python3 -I scripts/pq_radio_stats.py DIR...   (results/lora_login/<session>/<campaign>/ or
results/thread_login/<session>/<campaign>/, made by run_login_campaign.py --transport lora [--pq] or
run_154_campaign.py thread [--pq])

Per campaign: ok count (client.csv ok=1 over measured rows; server.csv ok=1 rows incl. warm-ups), message sizes,
median total_us / e2e_us, median device crypto column (encap_us in PQ campaigns, prove_us in classic ones),
gateway keygen_us / decap_us medians (PQ server.csv), fragments per message from the device's '# lora run=' /
'# thread run=' lines in metadata.txt (measured logins only; 'mNxK:C' = message N in K fragments in C logins),
and for LoRa the device airtime (SetTx->TxDone, summed over fragments) of message_1 / message_3 and the bridge
airtime of message_2 / message_4 from gateway/bridge.log (incl. warm-ups, as scripts/lora_stats.py).
Thread tx_us is the otUdpSend call time (enqueue), not airtime, and is printed as such."""
import csv, os, re, statistics as st, sys
from collections import Counter


def med(xs):
    return st.median(xs) if xs else None


def ms(x):
    return "na" if x is None else f"{x / 1e3:.1f}"


for d in sys.argv[1:]:
    rows = [r for r in csv.DictReader(open(os.path.join(d, "client.csv"))) if r.get("side") == "client"]
    ok = [r for r in rows if r["ok"] == "1"]
    srv = [r for r in csv.DictReader(open(os.path.join(d, "server.csv"))) if r.get("side") == "server"]
    meta = open(os.path.join(d, "metadata.txt")).read()
    transport = "lora" if "# lora run=" in meta else "thread" if "# thread run=" in meta else "?"
    runlines = [l for l in meta.splitlines() if re.match(r"# (lora|thread) run=", l) and "measured=1" in l]
    ftx, frx, tx_by_msg = Counter(), Counter(), {}
    for l in runlines:
        t = [int(x) for x in re.search(r"tx_us=(\S*)", l).group(1).split(";") if x]
        for i, us in enumerate(t):
            tx_by_msg.setdefault(2 * i + 1, []).append(us)
        for key, ctr, base in (("tx_frags", ftx, 1), ("rx_frags", frx, 2)):
            m = re.search(key + r"=(\S*)", l)
            for i, n in enumerate(m.group(1).split(";") if m and m.group(1) else []):
                ctr[(base + 2 * i, int(n))] += 1
    frag = lambda c: ",".join(f"m{i}x{n}:{c[(i, n)]}" for i, n in sorted(c)) or "none"
    crypto_col = "encap_us" if "encap_us" in (rows[0].keys() if rows else []) else "prove_us"
    out = [os.path.basename(os.path.normpath(d)), f"transport={transport}",
           f"ok={len(ok)}/{len(rows)}", f"server_ok={sum(r['ok'] == '1' for r in srv)}/{len(srv)}",
           "sizes=" + ",".join(sorted({f"{r['m1']}/{r['m2']}/{r['m3']}/{r['m4']}" for r in ok})),
           f"median_total_ms={ms(med([int(r['total_us']) for r in ok]))}",
           f"median_e2e_ms={ms(med([int(r['e2e_us']) for r in ok]))}",
           f"median_{crypto_col[:-3]}_ms={ms(med([int(r[crypto_col]) for r in ok if r[crypto_col]]))}"]
    if srv and "keygen_us" in srv[0]:
        sok = [r for r in srv if r["ok"] == "1"]
        out.append(f"gw_keygen_us_median={med([int(r['keygen_us']) for r in sok if r['keygen_us']])}")
        out.append(f"gw_decap_us_median={med([int(r['decap_us']) for r in sok if r['decap_us']])}")
    out.append(f"fragments dev_tx={frag(ftx)} dev_rx={frag(frx)}")
    if transport == "lora":
        blog = open(os.path.join(d, "gateway", "bridge.log")).read()
        btx = [int(x) for x in re.findall(r"lora_tx_done tx_us=(\d+)", blog)]
        req = re.findall(r"lora_tx_req seq=(\d+) index=(\d) len=\d+(?: frag=(\d+)/(\d+))?", blog)
        per, order = {}, []
        for (seq, idx, k, n), t in zip(req, btx):
            if k in ("", "1"):
                order.append([idx, t])
            else:
                order[-1][1] += t
        b2 = [t for i, t in order if i == "2"]
        b4 = [t for i, t in order if i == "4"]
        out.append(f"airtime_median_ms m1(dev)={ms(med(tx_by_msg.get(1, [])))} m2(bridge)={ms(med(b2))} "
                   f"m3(dev)={ms(med(tx_by_msg.get(3, [])))} m4(bridge)={ms(med(b4))} (bridge incl. warm-ups; "
                   f"tx_req={len(req)} tx_done={len(btx)})")
    elif transport == "thread":
        out.append(f"udp_send_call_median_ms m1={ms(med(tx_by_msg.get(1, [])))} m3={ms(med(tx_by_msg.get(3, [])))}")
    print(" ".join(out))
