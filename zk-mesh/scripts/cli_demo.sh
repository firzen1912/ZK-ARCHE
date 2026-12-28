#!/usr/bin/env bash
# End-to-end with real processes: 3 verifiers, 5 devices (device 4 revoked), operator status and unmask.
# Usage (from zk-mesh/): scripts/cli_demo.sh [workdir]. Exit 0 only if the operator's check is as expected.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release --quiet 2>/dev/null
B=target/release/zkmesh
D=${1:-$(mktemp -d)}
$B init --dir "$D" >/dev/null
$B enroll --dir "$D" --devices 5 >/dev/null
$B verifiers --dir "$D" --names v1,v2,v3 >/dev/null
$B revoke --dir "$D" --device 4 --seq 1 >/dev/null
P1=127.0.0.1:47101; P2=127.0.0.1:47102; P3=127.0.0.1:47103
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT
$B verifier --dir "$D" --name v1 --listen $P1 --peers $P2,$P3 --period 3 --window 6 > "$D/v1.log" & pids+=($!)
$B verifier --dir "$D" --name v2 --listen $P2 --peers $P1,$P3 --period 3 --window 6 > "$D/v2.log" & pids+=($!)
$B verifier --dir "$D" --name v3 --listen $P3 --peers $P1,$P2 --period 3 --window 6 > "$D/v3.log" & pids+=($!)
sleep 1
for i in 0 1 2 3 4; do
  $B device --dir "$D" --index $i --verifier v1=$P1,v2=$P2,v3=$P3 --period 3 > "$D/d$i.log" & pids+=($!)
done
sleep 14
$B status --dir "$D" --via $P1 | tee "$D/status.txt"
nym=$(grep -m1 ' ok pseudonym=' "$D/d2.log" | sed 's/.*pseudonym=\([0-9a-f]*\).*/\1/')
$B unmask --dir "$D" --pseudonym "$nym" | tee "$D/unmask.txt"
trusted=$(grep -c ' Trusted$' "$D/status.txt" || true)
quar=$(grep -c ' Quarantined$' "$D/status.txt" || true)
echo "trusted=$trusted quarantined=$quar"
[ "$trusted" -eq 4 ] && [ "$quar" -eq 1 ] && grep -q 'device index 2' "$D/unmask.txt"
