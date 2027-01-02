#!/usr/bin/env python3
"""Thread <-> LoRa device-to-device relay (results/interop/d2d/<session>/thread-lora_*).

Usage: python3 -I scripts/d2d_relay.py --port <LoRa bridge board serial> --listen 127.0.0.1:5795 --log FILE

scripts/radio154_bridge.py (Thread node side, unchanged) connects here as if this were the gateway: one TCP
connection per login, 2-byte big-endian length + EDHOC message frames (message_1 and message_3 arrive, message_2 and
message_4 go back). Each frame goes out through the LoRa bridge board (esp32/rust-lora-bridge, serial protocol and
helpers imported from scripts/lora_bridge.py, unchanged) to the LoRa responder (esp32/rust-d2d-lora-responder) as
[0xA0|index, login_seq] + message or fragments [0xB0|index, login_seq, k<<4|n] + chunk; login_seq = accepted
connection count mod 256. Responder packets (index 2, 4) of the current login are reassembled and written back;
the connection is closed after message_4, and a new connection abandons the previous one. The relay holds no keys,
records or policy and reads nothing beyond these 2-3 byte headers. Log: one line per event (monotonic seconds);
`ready` after the board's hello; lora_rx lines carry the bridge board's RSSI/SNR of the responder's packets.
"""
import argparse
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lora_bridge import Bridge, lora_packets, FRAG_GAP_S, FRAG_TIMEOUT_S, MAGIC


class Relay:
    def __init__(self, bridge, log):
        self.bridge, self.log = bridge, log
        self.lock = threading.Lock()
        # TxDone has no sequence number. Finish an outstanding transmission
        # before the next connection can start one.
        self.tx_lock = threading.Lock()
        self.conn = self.seq = None
        self.parts = {}

    def close(self):
        if self.conn is not None:
            try:
                self.conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.conn.close()
            self.conn = None
            self.parts.clear()
            self.log(f"closed seq={self.seq}")

    def accept(self, listener):
        counter = 0
        while True:
            conn, _ = listener.accept()
            conn.settimeout(30)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            seq = counter % 256
            counter += 1
            with self.lock:
                if self.conn is not None:
                    self.log(f"abandon seq={self.seq}")
                    self.close()
                self.conn, self.seq, self.index = conn, seq, 1
                self.log(f"accepted seq={seq}")
            threading.Thread(target=self.reader, args=(conn, seq), daemon=True).start()

    def reader(self, conn, seq):
        try:
            with conn.makefile("rb") as stream:
                for idx in (1, 3):
                    header = stream.read(2)
                    if len(header) != 2:
                        return
                    size = int.from_bytes(header, "big")
                    msg = stream.read(size)
                    if len(msg) != size:
                        return
                    packets = lora_packets(idx, seq, msg)
                    with self.tx_lock:
                        for k, pkt in enumerate(packets, 1):
                            if k > 1:
                                time.sleep(FRAG_GAP_S)
                            with self.lock:
                                if self.conn is not conn:
                                    return
                                if idx != self.index:
                                    raise ValueError("unexpected TCP frame")
                                if k == len(packets):
                                    self.index += 1
                                self.bridge.tx_done.clear()
                                self.bridge.send(b"T", pkt)
                                self.log(f"lora_tx_req seq={seq} index={idx} len={size} frag={k}/{len(packets)}")
                            if not self.bridge.tx_done.wait(3):
                                raise TimeoutError("no TxDone")
                # The radio reader closes the connection after message_4.
                if stream.read(1):
                    raise ValueError("extra TCP data")
        except (OSError, ValueError) as exc:
            self.log(f"tcp_or_tx_error seq={seq} {exc}")
        finally:
            with self.lock:
                if self.conn is conn:
                    self.close()

    def packet(self, pkt):
        if not 2 <= len(pkt) <= 255:
            self.log(f"drop malformed len={len(pkt)}")
            return
        idx, seq = pkt[0] & 15, pkt[1]
        tag = f"seq={seq} index={idx}"
        with self.lock:
            if self.conn is None or seq != self.seq or idx != self.index or idx not in (2, 4):
                self.log(f"drop {tag} current={self.seq}")
                return
            if pkt[0] == 0xA0 | idx:
                msg = pkt[2:]
            elif pkt[0] == 0xB0 | idx and len(pkt) >= 4:
                k, n = pkt[2] >> 4, pkt[2] & 15
                if n < 2 or k >= n:
                    self.log(f"drop bad fragment {tag}")
                    return
                now = time.monotonic()
                if self.parts and now - self.start > FRAG_TIMEOUT_S:
                    self.log(f"frag_timeout {tag}")
                    self.parts.clear()
                if not self.parts or n != self.count:
                    self.start, self.count, self.parts = now, n, {}
                self.parts[k] = pkt[3:]
                self.log(f"lora_rx_frag {tag} frag={k+1}/{n}")
                if len(self.parts) < n:
                    return
                msg = b"".join(self.parts[i] for i in range(n))
            else:
                self.log(f"drop malformed {tag}")
                return
            self.parts.clear()
            self.log(f"lora_rx {tag} len={len(msg)}")
            try:
                self.conn.sendall(len(msg).to_bytes(2, "big") + msg)
                self.index += 1
            except OSError as exc:
                self.log(f"tcp_send_error {tag} {exc}")
                self.close()
            if idx == 4:
                self.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    ap.add_argument("--listen", default="127.0.0.1:5795")
    ap.add_argument("--log", required=True)
    args = ap.parse_args()
    host, port = args.listen.rsplit(":", 1)
    start = time.monotonic()
    lock = threading.Lock()
    with open(args.log, "w", buffering=1) as output, socket.create_server((host, int(port))) as listener:
        def log(event):
            with lock:
                print(f"{time.monotonic()-start:.6f}", " ".join(event.splitlines()), file=output)

        bridge = Bridge(args.port, log)
        relay = Relay(bridge, log)
        threading.Thread(target=relay.accept, args=(listener,), daemon=True).start()
        bridge.send(b"H")
        for kind, data in bridge.frames():
            if kind == b"H":
                log("hello " + data.decode(errors="replace"))
                log("ready")
            elif kind == b"D":
                log(f"lora_tx_done tx_us={int.from_bytes(data, 'big')}")
                bridge.tx_done.set()
            elif kind == b"P":
                rssi = int.from_bytes(data[:2], "big", signed=True) / 2
                snr = int.from_bytes(data[2:3], "big", signed=True) / 4
                log(f"lora_rx_raw len={len(data) - 3} rssi_dbm={rssi} snr_db={snr}")
                relay.packet(data[3:])
            elif kind == b"B":
                log(f"lora_rx_bad irq={data.hex()}")
            elif kind == b"E":
                log("bridge_error " + data.decode(errors="replace"))
                bridge.tx_done.set()


if __name__ == "__main__":
    main()
