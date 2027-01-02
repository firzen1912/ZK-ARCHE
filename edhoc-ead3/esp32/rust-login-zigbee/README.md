# ZK-ARCHE over Zigbee on two XIAO ESP32-C6 boards

The coordinator (xiao-c6-d) forms a fresh PAN on channel 20 at boot and
opens joining. The router (xiao-c6-c) joins and sends EDHOC messages 1 and 3
to address 0. The coordinator replies to the last sender. Use one device
in an isolated lab. Both boards select the onboard antenna with GPIO3 and
GPIO14 low. The shared radio154-common glue uses native Zigbee, NWK security,
endpoint 10, profile 0x0104, cluster 0xfc01, radius 1 and MAC retries.
There is no application retry. Receive timeout is 10 s.

Each APS payload is at most 64 bytes. Up to 62 message bytes follow
`[0xA0 | index, seq]`. Longer messages use `[0xB0 | index, seq, k << 4 | n]`
and chunks of ceil(length/n) bytes, with a shorter final chunk if needed.
n = ceil(length/61), 2 through 15, k starts at zero. Reassembly accepts
any order for a given index (1–4) and login sequence (mod 256).

USB Serial/JTAG frames are `A5 5A type length:u16be payload`. H queries
hello, C queries four big-endian u32 counters, T submits one APS payload,
D returns status and u32be confirmation latency in µs, P carries 127
(RSSI unavailable), LQI and APS data, E carries error text. The Python
bridge reassembles 1 and 3 and fragments 2 and 4 on one TCP connection
per login with u16be message lengths.

In the LoRa CSV schema, `rssi_dbm` holds the last accepted frame's raw
LQI (0–255, unitless), empty if none. `connect_us` sums device transmit
latencies. See `# zigbee run=` for per-message APS request-to-confirm
times including stack delays. These are not RF airtime measurements.

## Five-login role smoke

From the repo root, source `~/export-esp.sh`. Both builds read
`~/.config/zkarche/zigbee.env` with `ZIGBEE_NETWORK_KEY=` followed by
32 hex digits. Keep the firmware and campaign files private.
Use the prepared directory listed in codex_zigbee2.READY as D, or
generate a new matching set with the local release CLI as follows.

```bash
umask 077
D=$(mktemp -d)
target/release/zkead owner --key "$D/owner.key" --pub "$D/owner.pub"
target/release/zkead enroll --role 2 --secret "$D/dev.secret" --owner-key "$D/owner.key" --record "$D/dev.record"
target/release/zkead policy --owner-key "$D/owner.key" --roles 2 --version 1 --out "$D/gw.policy"
python3 - "$D" <<'PY'
import pathlib, re, sys
src = pathlib.Path("src/testkeys.rs").read_text()
for key, name in [('CRED_I','cred_i.bin'), ('I','i.key'), ('CRED_R','cred_r.bin')]:
    value = re.search(r'pub const %s: &str = "([0-9A-Fa-f]+)"' % key, src)[1]
    (pathlib.Path(sys.argv[1])/name).write_bytes(bytes.fromhex(value))
PY
printf 'gateway=127.0.0.1:5691\nruns=5\nwarmup=0\ncampaign=zigbee_smoke\n' > "$D/config.txt"
```

Build both, then flash the coordinator first. Use the custom partition
tables for Zigbee storage. Start the server and bridge before the router.

```bash
export ZKLOGIN_DEVICE_DIR="$D"
(cd esp32/rust-zigbee-node && cargo build --release)
(cd esp32/rust-login-zigbee && cargo build --release)
NODE=$(python3 -I esp32/boards/boards.py --port xiao-c6-d)
DEV=$(python3 -I esp32/boards/boards.py --port xiao-c6-c)
R=target/riscv32imac-esp-espidf/release
espflash flash --port "$NODE" --partition-table esp32/rust-zigbee-node/partitions.csv esp32/rust-zigbee-node/$R/zk-ead3-zigbee-node
target/release/zkead serve 127.0.0.1:5691 --count 5 --owner-pub "$D/owner.pub" --policy "$D/gw.policy" --record "$D/dev.record" > "$D/server.csv" &
python3 -I scripts/zigbee_bridge.py --port "$NODE" --gateway 127.0.0.1:5691 &
BRIDGE=$!
# Wait for ready
espflash flash --monitor --port "$DEV" --partition-table esp32/rust-login-zigbee/partitions.csv esp32/rust-login-zigbee/$R/zk-ead3-esp32-login-zigbee
```

Expect a matching PAN and channel, five client rows with ok=1, zero
failures, `# DONE` and five successful server rows. Exit the monitor and
run `kill "$BRIDGE"`. Reset the coordinator before retrying if joining stalls.
