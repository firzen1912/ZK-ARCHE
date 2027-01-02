#!/usr/bin/env python3
"""Zigbee adaptation of lora_bridge.py using the radio154 bridge session logic.
Usage: python3 -I scripts/zigbee_bridge.py --port /dev/ttyACMx [--gateway 127.0.0.1:5691] [--log FILE]

Serial framing (esp32/radio154-common/usb.rs): 0xA5 0x5A, type, 2-byte big-endian length, payload.
Host->node: 'H' hello, 'T' transmit one packet, 'C' counters. Node->host: 'H' hello text, 'P' packet (rssi i8,
lqi u8, bytes), 'D' tx done (status u8, us u32), 'C' counters (u32 BE each), 'E' error text.

Packets (esp32/radio154-common/frag.rs): [0xA0 | msg_index, login_seq] + message if it fits in max-packet, else
fragments [0xB0 | msg_index, login_seq, k << 4 | n] + chunk. message_1 with a new login_seq opens a new gateway
connection; message_3 goes on it; gateway frames go back as index 2 then 4. Each fragment waits for the node's
'D' before the next one. Counters are requested at every message_1 (and logged), so per-login node-side counter
deltas can be computed from consecutive lines.
"""
import argparse, socket, struct, sys, threading, time

import serial  # pyserial

MAGIC = b"\xa5\x5a"
FRAG_TIMEOUT_S = 10.0
MAX_PACKET = 64


def packets(idx, seq, msg, maxp=MAX_PACKET):
    """Same rules as esp32/radio154-common/frag.rs packets()."""
    if len(msg) + 2 <= maxp:
        return [bytes([0xA0 | idx, seq]) + msg]
    n = -(-len(msg) // (maxp - 3))
    if n > 15:
        raise ValueError(f"message too large for 15 fragments ({len(msg)} bytes)")
    size = -(-len(msg) // n)
    return [bytes([0xB0 | idx, seq, (k << 4) | n]) + msg[k * size:(k + 1) * size] for k in range(n)]


class Node:
    def __init__(self, port):
        self.s = serial.Serial()
        self.s.port, self.s.baudrate, self.s.timeout = port, 115200, 0.05
        self.s.dtr = False
        self.s.rts = False
        self.s.open()
        self.wlock = threading.Lock()
        self.buf = b""
        self.tx_done = threading.Event()

    def send(self, t, payload=b""):
        with self.wlock:
            self.s.write(MAGIC + t + struct.pack(">H", len(payload)) + payload)
            self.s.flush()

    def frames(self):
        while True:
            # Return as soon as bytes arrive (a plain read(4096) would wait the whole 50 ms timeout).
            self.buf += self.s.read(max(1, self.s.in_waiting))
            while True:
                i = self.buf.find(MAGIC)
                if i < 0:
                    self.buf = self.buf[-1:] if self.buf.endswith(b"\xa5") else b""
                    break
                self.buf = self.buf[i:]
                if len(self.buf) < 5:
                    break
                n = struct.unpack(">H", self.buf[3:5])[0]
                if n > 1024:
                    self.buf = self.buf[2:]
                    continue
                if len(self.buf) < 5 + n:
                    break
                t, p = self.buf[2:3], self.buf[5:5 + n]
                self.buf = self.buf[5 + n:]
                yield t, p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    ap.add_argument("--gateway", default="127.0.0.1:5691", help="HOST:PORT of zkead serve")
    ap.add_argument("--log")
    a = ap.parse_args()
    host, gport = a.gateway.rsplit(":", 1)
    logf = open(a.log, "a") if a.log else sys.stdout
    t0 = time.monotonic()
    llock = threading.Lock()

    def log(msg):
        with llock:
            logf.write(f"{time.monotonic() - t0:.6f} {msg}\n")
            logf.flush()

    nd = Node(a.port)
    state = {"conn": None, "seq": None}
    clock = threading.Lock()
    frags = {}

    def gateway_reader(conn, seq):
        idx = 2
        f = conn.makefile("rb")
        try:
            while idx <= 4:
                hdr = f.read(2)
                if len(hdr) < 2:
                    break
                n = struct.unpack(">H", hdr)[0]
                msg = f.read(n)
                if len(msg) < n:
                    break
                try:
                    pkts = packets(idx, seq, msg)
                except ValueError as e:
                    log(f"drop gw_msg seq={seq} index={idx} len={n} {e}")
                    break
                for k, pkt in enumerate(pkts):
                    with clock:
                        if state["conn"] is not conn:
                            return
                        nd.tx_done.clear()
                        nd.status = None
                        nd.send(b"T", pkt)
                    fr = f" frag={k + 1}/{len(pkts)}" if len(pkts) > 1 else ""
                    log(f"tx_req seq={seq} index={idx} len={n} pkt_len={len(pkt)}{fr}")
                    if not nd.tx_done.wait(5):
                        log(f"tx_no_done seq={seq} index={idx}{fr}")
                        return
                    if nd.status != 0:
                        log(f"tx_failed seq={seq} index={idx}{fr}")
                        return
                idx += 2
        except OSError as e:
            log(f"gw_read_error seq={seq} {e}")
        finally:
            f.close()
            with clock:
                if state["conn"] is conn:
                    state["conn"] = None
                conn.close()
            log(f"gw_closed seq={seq}")

    nd.send(b"H")
    for t, p in nd.frames():
        if ((t == b"D" and len(p) != 5) or (t == b"C" and len(p) != 16)
                or (t == b"P" and not 4 <= len(p) <= MAX_PACKET + 2)):
            log(f"invalid frame type={t!r} len={len(p)}")
            continue
        if t == b"H":
            log("hello " + p.decode("utf-8", "replace"))
            log("ready")
        elif t == b"D":
            st, us = p[0], struct.unpack(">I", p[1:5])[0]
            nd.status = st
            log(f"tx_done status={st} us={us}")
            nd.tx_done.set()
        elif t == b"C":
            vals = struct.unpack(f">{len(p) // 4}I", p)
            log("node_counters " + " ".join(str(v) for v in vals))
        elif t == b"E":
            log("node_error " + p.decode("utf-8", "replace"))
            nd.tx_done.set()
        elif t == b"P":
            rssi, lqi, pkt = struct.unpack(">b", p[:1])[0], p[1], p[2:]
            nfr = ""
            if len(pkt) >= 4 and pkt[0] & 0xF0 == 0xB0:
                idx, seq, k, n = pkt[0] & 0x0F, pkt[1], pkt[2] >> 4, pkt[2] & 0x0F
                now = time.monotonic()
                for key in [key for key, f in frags.items() if now - f["t"] > FRAG_TIMEOUT_S]:
                    log(f"frag_timeout seq={key[0]} index={key[1]} have={len(frags[key]['parts'])}/{frags[key]['n']}")
                    del frags[key]
                if n < 2 or k >= n:
                    log(f"rx_foreign len={len(pkt)} rssi_dbm={rssi} lqi={lqi} (bad fragment header)")
                    continue
                f = frags.setdefault((seq, idx), {"t": now, "n": n, "parts": {}})
                if f["n"] != n:
                    f.update(t=now, n=n, parts={})
                f["parts"][k] = pkt[3:]
                log(f"rx_frag seq={seq} index={idx} frag={k + 1}/{n} len={len(pkt) - 3} rssi_dbm={rssi} lqi={lqi}")
                if len(f["parts"]) < n:
                    continue
                del frags[(seq, idx)]
                msg, nfr = b"".join(f["parts"][i] for i in range(n)), f" frags={n}"
            elif len(pkt) < 2 or pkt[0] & 0xF0 != 0xA0:
                log(f"rx_foreign len={len(pkt)} rssi_dbm={rssi} lqi={lqi}")
                continue
            else:
                idx, seq, msg = pkt[0] & 0x0F, pkt[1], pkt[2:]
            log(f"rx seq={seq} index={idx} len={len(msg)} rssi_dbm={rssi} lqi={lqi}{nfr}")
            with clock:
                conn = state["conn"]
                if idx == 1:
                    if conn is not None and state["seq"] == seq:
                        log(f"dup message_1 seq={seq} ignored")
                        continue
                    nd.send(b"C")
                    if conn is not None:
                        log(f"abandon seq={state['seq']} (new message_1)")
                        try:
                            conn.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        conn.close()
                    try:
                        conn = socket.create_connection((host, int(gport)), timeout=5)
                        conn.settimeout(30)
                        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError as e:
                        log(f"gw_connect_error seq={seq} {e}")
                        state["conn"] = None
                        continue
                    state["conn"], state["seq"] = conn, seq
                    threading.Thread(target=gateway_reader, args=(conn, seq), daemon=True).start()
                elif idx != 3 or conn is None or state["seq"] != seq:
                    log(f"drop seq={seq} index={idx} (open seq={state['seq']})")
                    continue
                try:
                    conn.sendall(struct.pack(">H", len(msg)) + msg)
                except OSError as e:
                    log(f"gw_send_error seq={seq} {e}")


if __name__ == "__main__":
    main()
