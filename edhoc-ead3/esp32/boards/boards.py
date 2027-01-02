#!/usr/bin/env python3
"""Inventory of connected ESP32 test boards.

  python3 -I esp32/boards/boards.py            # list boards, identify new ones, update inventory.json
  python3 -I esp32/boards/boards.py --port NAME # print the current /dev path of a named board (for scripts)

Each board is identified by its chip MAC (read with esptool), so names in names.json stay attached to the physical
board whatever port it lands on. Ports that another process has open (a running benchmark or campaign) are never
touched: probing resets the chip.
"""
import glob, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = os.path.join(HERE, "names.json")          # mac -> {"name": ..., "board": ..., "notes": ...} (edit freely)
INV = os.path.join(HERE, "inventory.json")        # written by this tool
PY = os.path.expanduser("~/.espressif/python_env/idf5.5_py3.12_env/bin/python")


def busy(dev):
    real = os.path.realpath(dev)
    for fd in glob.glob("/proc/[0-9]*/fd/*"):
        try:
            if os.path.realpath(fd) == real:
                return True
        except OSError:
            pass
    return False


def probe(dev):
    try:
        out = subprocess.run([PY, "-m", "esptool", "--port", dev, "flash_id"], capture_output=True, text=True,
                             timeout=60).stdout
    except subprocess.TimeoutExpired:
        return {"error": "esptool timeout"}
    info = {}
    for key, pat in (("chip", r"Chip is (.+)"), ("features", r"Features: (.+)"), ("mac", r"MAC: ([0-9a-f:]{17}(?::[0-9a-f]{2}:[0-9a-f]{2})?)"),
                     ("flash", r"Detected flash size: (\S+)")):
        m = re.search(pat, out)
        if m:
            info[key] = m.group(1).strip()
    if "mac" not in info:
        info["error"] = (out.strip().splitlines() or ["no answer (hold BOOT and tap RESET?)"])[-1][:120]
    return info


def main():
    names = json.load(open(NAMES)) if os.path.isfile(NAMES) else {}
    inv = json.load(open(INV)) if os.path.isfile(INV) else {}
    ports = sorted(glob.glob("/dev/serial/by-id/*"))
    if len(sys.argv) == 3 and sys.argv[1] == "--port":
        for mac, e in inv.items():
            if e.get("name") == sys.argv[2] and e.get("by_id") in ports:
                print(os.path.realpath(e["by_id"]))
                return
        sys.exit(f"board {sys.argv[2]} not connected")
    seen = set()
    for byid in ports:
        dev = os.path.realpath(byid)
        known = next((m for m, e in inv.items() if e.get("by_id") == byid), None)
        if not os.access(dev, os.R_OK | os.W_OK):
            print(f"{dev:14} NO ACCESS  (install 99-zkarche-esp.rules or: sudo chmod a+rw {dev})")
            continue
        if busy(dev):
            label = names.get(known, {}).get("name", known or "?")
            print(f"{dev:14} BUSY       {label} (in use by a running job; not probed)")
            if known:
                seen.add(known)
            continue
        info = probe(dev)
        if "mac" not in info:
            print(f"{dev:14} ?          {os.path.basename(byid)}: {info.get('error')}")
            continue
        mac = info["mac"]
        seen.add(mac)
        meta = names.get(mac, {})
        inv[mac] = {**info, "by_id": byid, "port": dev, "name": meta.get("name", "unnamed-" + mac[-5:].replace(":", "")),
                    "board": meta.get("board", ""), "last_seen": time.strftime("%Y-%m-%dT%H:%M:%S")}
        e = inv[mac]
        print(f"{dev:14} {e['name']:16} {e['chip']:34} {e['features'][:60]} flash={e.get('flash', '?')} mac={mac}")
    json.dump(inv, open(INV, "w"), indent=1, sort_keys=True)
    missing = [e["name"] for m, e in inv.items() if m not in seen]
    if missing:
        print("known but not connected:", ", ".join(missing))


if __name__ == "__main__":
    main()
