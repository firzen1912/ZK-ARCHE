#!/usr/bin/env python3
"""BLE bridge for E3r (docs/radio-comparison.md): relays the ESP32-S3's GATT byte pipe to `zkead serve` over TCP,
so the gateway code is unchanged. The device notifies CTRL=0x01 before each login; the bridge opens a TCP
connection to the gateway and writes CTRL=0x01 back once it is up. TX notifications go to the socket, socket bytes
go to RX writes (chunks of ATT MTU - 3). CTRL=0x00 closes the socket.

Usage: python3 ble_bridge.py --gateway 127.0.0.1:PORT [--name zkarche-ble] [--log FILE]
Writes one line per event to the log: t_ms, event, detail. Runs until the device disconnects or SIGTERM.
"""
import argparse
import asyncio
import signal
import time

from bleak import BleakClient, BleakScanner

SVC = "5a4b4152-4348-452d-424c-450000000001"
TX = "5a4b4152-4348-452d-424c-450000000002"
RX = "5a4b4152-4348-452d-424c-450000000003"
CTRL = "5a4b4152-4348-452d-424c-450000000004"


def now_ms():
    return int(time.time() * 1000)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gateway", required=True)
    ap.add_argument("--name", default="zkarche-ble")
    ap.add_argument("--log")
    ap.add_argument("--scan-timeout", type=float, default=120.0)
    a = ap.parse_args()
    host, port = a.gateway.rsplit(":", 1)
    log = open(a.log, "a", buffering=1) if a.log else None

    def note(ev, detail=""):
        line = f"{now_ms()},{ev},{detail}"
        if log:
            log.write(line + "\n")
        print(line, flush=True)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    # Reconnect until stopped: flashing new firmware resets the board and drops the connection.
    while not stop.is_set():
        await serve_once(a, host, port, note, stop, loop)
        if not stop.is_set():
            note("reconnecting")
            await asyncio.sleep(1)
    return 0


async def serve_once(a, host, port, note, stop, loop):
    note("scan", a.name)
    dev = await BleakScanner.find_device_by_name(a.name, timeout=a.scan_timeout)
    if dev is None:
        note("not_found", a.name)
        return
    gone = asyncio.Event()

    def on_disconnect(_c):
        loop.call_soon_threadsafe(gone.set)

    async with BleakClient(dev, disconnected_callback=on_disconnect) as client:
        # BlueZ only reports the negotiated ATT MTU after it is acquired; without this bleak returns 23.
        try:
            await client._backend._acquire_mtu()
        except Exception as e:  # older bleak / backends without it
            note("mtu_acquire_failed", repr(e))
        mtu = client.mtu_size
        chunk = max(20, mtu - 3)
        note("connected", f"address={dev.address} att_mtu={mtu} chunk={chunk}")
        state = {"writer": None, "pump": None, "logins": 0}

        async def pump(reader):
            # Gateway -> device.
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        break
                    for i in range(0, len(data), chunk):
                        await client.write_gatt_char(RX, data[i:i + chunk], response=False)
            except (asyncio.CancelledError, ConnectionError):
                pass

        async def close_tcp():
            w, p = state["writer"], state["pump"]
            state["writer"] = state["pump"] = None
            if p:
                p.cancel()
            if w:
                w.close()
                try:
                    await w.wait_closed()
                except ConnectionError:
                    pass

        async def on_ctrl_async(v):
            if v == 1:
                await close_tcp()
                try:
                    reader, writer = await asyncio.open_connection(host, int(port))
                except OSError as e:
                    note("tcp_error", str(e))
                    return
                state["writer"], state["pump"] = writer, asyncio.create_task(pump(reader))
                state["logins"] += 1
                await client.write_gatt_char(CTRL, b"\x01", response=True)
            elif v == 0:
                await close_tcp()

        def on_ctrl(_s, data: bytearray):
            if data:
                asyncio.ensure_future(on_ctrl_async(data[0]))

        def on_tx(_s, data: bytearray):
            w = state["writer"]
            if w:
                w.write(bytes(data))

        await client.start_notify(TX, on_tx)
        await client.start_notify(CTRL, on_ctrl)
        note("ready")
        stopper = asyncio.ensure_future(stop.wait())
        await asyncio.wait([stopper, asyncio.ensure_future(gone.wait())], return_when=asyncio.FIRST_COMPLETED)
        stopper.cancel()
        await close_tcp()
        note("done", f"logins={state['logins']} reason={'stop' if stop.is_set() else 'disconnected'}")


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
