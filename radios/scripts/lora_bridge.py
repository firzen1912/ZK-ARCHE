#!/usr/bin/env python3
"""LoRa bridge: relays the gateway board's USB serial lines to `zkead serve` over TCP (gateway code unchanged).

From the board: "O <rssi> <snr>" (device opens a session), "M <hex>" (EDHOC message from the device), "C" (close),
"# ..." (log). To the board: "A" (session open), "M <hex>" (the gateway's reply), or "C" (session failed).
Usage: python3 lora_bridge.py --port /dev/ttyACM1 --gateway 127.0.0.1:PORT [--log FILE]
"""
import argparse
import socket
import struct
import time

from contextlib import suppress


def now_ms():
    return int(time.time() * 1000)


def read_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("checker reply")
        sock.settimeout(left)
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError(f"short TCP read {len(data)}/{size}")
        data.extend(part)
    return data


def close(sock):
    if sock is not None:
        with suppress(OSError):
            sock.close()


def relay(board, address, note):
    sock = None
    try:
        for raw in iter(board.readline, None):
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith("#"):
                note("board", line)
                continue
            if line == "C":
                close(sock)
                sock = None
                note("close")
                continue
            try:
                if line.startswith("O"):
                    close(sock)
                    sock = None
                    sock = socket.create_connection(address, timeout=5)
                    response = b"A\n"
                elif line.startswith("M "):
                    if sock is None:
                        raise ConnectionError("no open session")
                    msg = bytes.fromhex(line[2:])
                    deadline = time.monotonic() + 25
                    sock.settimeout(25)
                    sock.sendall(struct.pack(">H", len(msg)) + msg)
                    header = read_exact(sock, 2, deadline)
                    size = struct.unpack(">H", header)[0]
                    reply = read_exact(sock, size, deadline)
                    response = b"M " + reply.hex().encode() + b"\n"
                else:
                    continue
            except (OSError, ValueError, struct.error) as exc:
                close(sock)
                sock = None
                note("error", str(exc))
                response = b"C\n"
            board.write(response)
            if response == b"A\n":
                note("open", line[1:].strip())
    finally:
        close(sock)


def main():
    import serial  # pyserial

    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    ap.add_argument("--gateway", required=True)
    ap.add_argument("--log")
    a = ap.parse_args()
    host, port = a.gateway.rsplit(":", 1)
    log = open(a.log, "a", buffering=1) if a.log else None

    def note(ev, detail=""):
        line = f"{now_ms()},{ev},{detail}"
        print(line, flush=True)
        if log:
            log.write(line + "\n")

    with serial.Serial(a.port, 115200, timeout=1) as board:
        note("ready", a.port)
        relay(board, (host, int(port)), note)


if __name__ == "__main__":
    main()
