#!/usr/bin/env python3
"""Host side of the LoRa login: connects the LoRa bridge board (esp32/rust-lora-bridge, on USB serial)
to `zkead serve` over TCP, exactly as a device would over Wi-Fi. Gateway code is unchanged.

Usage: python3 -I scripts/lora_bridge.py --port /dev/ttyACM2 --gateway 127.0.0.1:5691 [--log FILE]

Serial framing (see esp32/rust-lora-bridge/src/main.rs): 0xA5 0x5A, type, 2-byte big-endian length,
payload. Types host->bridge: 'H' hello, 'T' transmit. Bridge->host: 'H' hello text, 'P' packet
(rssi_x2 i16, snr_x4 i8, bytes), 'D' tx done (tx_us u32), 'B' bad packet (irq u16), 'E' error text.

LoRa packet (esp32/rust-login-lora): [0xA0 | msg_index, login_seq] + EDHOC message (<= 253 bytes), or for a
longer message fragments [0xB0 | msg_index, login_seq, k << 4 | n] + chunk (k = 0..n-1, <= 252 bytes each,
esp32/lora-common/frag.rs). Device fragments are reassembled here (kept FRAG_TIMEOUT_S after the first one)
and then handled as one packet; gateway frames longer than 253 bytes are sent as fragments, FRAG_GAP_S apart.
  * message_1 (index 1) with a new login_seq: close any open gateway connection, open a new one and
    send the message as a TCP frame (2-byte big-endian length + message, as rust-login does).
    A repeated message_1 with the login_seq of the open connection is ignored.
  * message_3 (index 3) with the open connection's login_seq: forwarded on that connection.
  * every frame the gateway sends back goes out as one LoRa packet, index 2 then 4, same login_seq.
  * anything else is logged and dropped.
Log: one line per event with a monotonic timestamp; `ready` once the bridge has said hello.
"""
import argparse, socket, struct, sys, threading, time

import serial  # pyserial

MAGIC = b"\xa5\x5a"
MAX_SINGLE, FRAG_CHUNK, FRAG_GAP_S, FRAG_TIMEOUT_S = 253, 252, 0.020, 5.0


def lora_packets(idx, seq, msg):
    """Same rules as esp32/lora-common/frag.rs packets()."""
    if len(msg) <= MAX_SINGLE:
        return [bytes([0xA0 | idx, seq]) + msg]
    n = -(-len(msg) // FRAG_CHUNK)
    if n > 15:
        raise ValueError(f"message too large for 15 LoRa fragments ({len(msg)} bytes)")
    size = -(-len(msg) // n)
    return [bytes([0xB0 | idx, seq, (k << 4) | n]) + msg[k * size:(k + 1) * size] for k in range(n)]


class Bridge:
    def __init__(self, port, log):
        self.s = serial.Serial()
        self.s.port, self.s.baudrate, self.s.timeout = port, 115200, 0.05
        self.s.dtr = False  # keep DTR/RTS low: the USB-Serial-JTAG resets the chip on some transitions
        self.s.rts = False
        self.s.open()
        self.wlock = threading.Lock()
        self.buf = b""
        self.log = log
        self.tx_done = threading.Event()
        self.last_tx = None

    def send(self, t, payload=b""):
        with self.wlock:
            self.s.write(MAGIC + t + struct.pack(">H", len(payload)) + payload)
            self.s.flush()

    def frames(self):
        while True:
            self.buf += self.s.read(4096)
            while True:
                i = self.buf.find(MAGIC)
                if i < 0:
                    self.buf = self.buf[-1:] if self.buf.endswith(b"\xa5") else b""
                    break
                self.buf = self.buf[i:]
                if len(self.buf) < 5:
                    break
                n = struct.unpack(">H", self.buf[3:5])[0]
                if len(self.buf) < 5 + n:
                    break
                t, p = self.buf[2:3], self.buf[5:5 + n]
                self.buf = self.buf[5 + n:]
                yield t, p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    ap.add_argument("--gateway", required=True, help="HOST:PORT of zkead serve")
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

    br = Bridge(a.port, log)
    state = {"conn": None, "seq": None}
    clock = threading.Lock()
    frags = {}  # (seq, index) -> {"t": first fragment time, "n": count, "parts": {k: chunk}}

    def gateway_reader(conn, seq):
        idx = 2
        f = conn.makefile("rb")
        try:
            while True:
                hdr = f.read(2)
                if len(hdr) < 2:
                    break
                n = struct.unpack(">H", hdr)[0]
                msg = f.read(n)
                if len(msg) < n:
                    break
                try:
                    pkts = lora_packets(idx, seq, msg)
                except ValueError as e:
                    log(f"drop gw_msg seq={seq} index={idx} len={n} {e}")
                    break
                for k, pkt in enumerate(pkts):
                    if k:
                        time.sleep(FRAG_GAP_S)
                    br.tx_done.clear()
                    br.send(b"T", pkt)
                    fr = f" frag={k + 1}/{len(pkts)}" if len(pkts) > 1 else ""
                    log(f"lora_tx_req seq={seq} index={idx} len={n}{fr}")
                    if not br.tx_done.wait(3):
                        log(f"lora_tx_no_done seq={seq} index={idx}{fr}")
                idx += 2
        except OSError as e:
            log(f"gw_read_error seq={seq} {e}")
        log(f"gw_closed seq={seq}")
        with clock:
            if state["conn"] is conn:
                conn.close()
                state["conn"] = None

    br.send(b"H")
    for t, p in br.frames():
        if t == b"H":
            log("hello " + p.decode("utf-8", "replace"))
            log("ready")
        elif t == b"D":
            log(f"lora_tx_done tx_us={struct.unpack('>I', p)[0]}")
            br.tx_done.set()
        elif t == b"E":
            log("bridge_error " + p.decode("utf-8", "replace"))
            br.tx_done.set()
        elif t == b"B":
            log(f"lora_rx_bad irq=0x{struct.unpack('>H', p)[0]:04x}")
        elif t == b"P":
            rssi = struct.unpack(">h", p[:2])[0] / 2
            snr = struct.unpack(">b", p[2:3])[0] / 4
            pkt = p[3:]
            nfr = ""
            if len(pkt) >= 4 and pkt[0] & 0xF0 == 0xB0:
                idx, seq, k, n = pkt[0] & 0x0F, pkt[1], pkt[2] >> 4, pkt[2] & 0x0F
                now = time.monotonic()
                for key in [key for key, f in frags.items() if now - f["t"] > FRAG_TIMEOUT_S]:
                    log(f"frag_timeout seq={key[0]} index={key[1]} have={len(frags[key]['parts'])}/{frags[key]['n']}")
                    del frags[key]
                if n < 2 or k >= n:
                    log(f"lora_rx_foreign len={len(pkt)} rssi_dbm={rssi} snr_db={snr} (bad fragment header)")
                    continue
                f = frags.setdefault((seq, idx), {"t": now, "n": n, "parts": {}})
                if f["n"] != n:
                    f.update(t=now, n=n, parts={})
                f["parts"][k] = pkt[3:]
                log(f"lora_rx_frag seq={seq} index={idx} frag={k + 1}/{n} len={len(pkt) - 3} rssi_dbm={rssi} snr_db={snr}")
                if len(f["parts"]) < n:
                    continue
                del frags[(seq, idx)]
                msg, nfr = b"".join(f["parts"][i] for i in range(n)), f" frags={n}"
            elif len(pkt) < 2 or pkt[0] & 0xF0 != 0xA0:
                log(f"lora_rx_foreign len={len(pkt)} rssi_dbm={rssi} snr_db={snr}")
                continue
            else:
                idx, seq, msg = pkt[0] & 0x0F, pkt[1], pkt[2:]
            log(f"lora_rx seq={seq} index={idx} len={len(msg)} rssi_dbm={rssi} snr_db={snr}{nfr}")
            with clock:
                conn = state["conn"]
                if idx == 1:
                    if conn is not None and state["seq"] == seq:
                        log(f"dup message_1 seq={seq} ignored")
                        continue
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
