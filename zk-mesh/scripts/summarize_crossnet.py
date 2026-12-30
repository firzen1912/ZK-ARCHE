#!/usr/bin/env python3
"""Print Markdown tables with python3 -I scripts/summarize_crossnet.py RESULTS."""
from pathlib import Path
import sys


def table(columns, rows):
    print("| " + " | ".join(columns) + " |")
    print("|" + "---|" * len(columns))
    for row in rows:
        print("| " + " | ".join(map(str, row)) + " |")
    print()


def ms(value):
    return "N/A" if value == "N/A" else f"{float(value) / 1000:.2f}"


def delay(value):
    return "—" if value == "None" else value.removeprefix("Some(").removesuffix(")")


transports, faults = [], []
root = Path(sys.argv[1])
for summary in sorted(root.glob("*/summary.txt")):
    run = summary.parent.name
    lines = summary.read_text().splitlines()
    values = dict(line.split("=", 1) for line in lines if "=" in line)
    if values["scenario"] != "CrossNet":
        continue
    for line in lines:
        if line.startswith("transport="):
            t = dict(field.split("=", 1) for field in line.split())
            transports.append([
                run, t["transport"], t["coverage"], t["attempts"], t["success_rate"],
                ms(t["median_login_us"]), ms(t["p95_login_us"]),
                t["air_bytes_per_login"], t["resends"],
            ])
    faults.append([
        run, values["fault"], values["period_s"], values["relays_per_radio"],
        values["observation_ms"], values["observer"], values["status"],
        delay(values["detected_ms"]), delay(values["network_quarantined_ms"]),
        values["attacker_accepted"],
    ])

print(f"Source: `{root}`\n")
print("Coverage counts genuine devices over the full baseline or after fault injection. "
      "Attempt statistics cover the entire run.\n")
table(["Run", "Transport", "Device coverage", "Attempts", "Success rate",
       "Median (ms)", "p95 (ms)", "Air B/attempt", "Resends"], transports)
table(["Run", "Fault", "P (s)", "Relays/radio", "Observed (ms)", "Observer",
       "Final status", "Detected (ms)",
       "Network quarantine (ms)", "Revoked accepted"], faults)
