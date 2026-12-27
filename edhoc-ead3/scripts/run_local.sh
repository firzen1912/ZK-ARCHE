#!/usr/bin/env bash
# Runs the local (single-machine) experiments and saves raw CSV plus the machine's details.
# Local numbers check the code; the paper's numbers come from the Raspberry Pis.
# Usage: scripts/run_local.sh [runs]     (default 1000 handshakes per configuration)
set -euo pipefail
cd "$(dirname "$0")/.."
RUNS=${1:-1000}
OUT="results/local/$(hostname)_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT"
cargo build --release --quiet 2>/dev/null
BIN=target/release/zkead

{
  echo "date=$(date -Is)"
  echo "host=$(hostname)"
  echo "kernel=$(uname -r)"
  echo "cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | xargs || true)"
  echo "nproc=$(nproc)"
  echo "governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
  echo "rustc=$(rustc --version)"
  echo "runs=$RUNS"
  echo "sources_sha256=$(cat Cargo.toml Cargo.lock lakers-0.8.0-zk-ead3.patch src/*.rs src/bin/*.rs | sha256sum | cut -d' ' -f1)"
} > "$OUT/metadata.txt"

$BIN sizes > "$OUT/sizes.csv"
$BIN bench --runs 500 > "$OUT/bench.csv"

# Full handshakes over loopback TCP: plain EDHOC, then 2, 4, 8 and 16 roles (owner-signed policy
# in EAD_2, role proof in EAD_3), in a shuffled order.
PORT=5690
SP=""
KEYS=$(mktemp -d)
trap '[ -n "$SP" ] && kill "$SP" 2>/dev/null || true; rm -rf "$KEYS"' EXIT
$BIN owner --key "$KEYS/owner.key" --pub "$KEYS/owner.pub" > /dev/null
$BIN enroll --role 1 --secret "$KEYS/dev.secret" --owner-key "$KEYS/owner.key" --record "$KEYS/dev.record" > /dev/null
for cfg in $(printf '%s\n' 0 2 4 8 16 | shuf); do
  if [ "$cfg" = 0 ]; then S_ARGS=(); C_ARGS=(); else
    $BIN policy --owner-key "$KEYS/owner.key" --roles "$cfg" --out "$KEYS/policy_n$cfg" > /dev/null
    S_ARGS=(--owner-pub "$KEYS/owner.pub" --policy "$KEYS/policy_n$cfg" --record "$KEYS/dev.record")
    C_ARGS=(--owner-pub "$KEYS/owner.pub" --secret "$KEYS/dev.secret"); fi
  $BIN serve "127.0.0.1:$PORT" "${S_ARGS[@]}" --count "$RUNS" > "$OUT/server_n$cfg.csv" 2>/dev/null &
  SP=$!
  sleep 0.3
  $BIN connect "127.0.0.1:$PORT" "${C_ARGS[@]}" --runs "$RUNS" > "$OUT/client_n$cfg.csv"
  wait "$SP"; SP=""
done
( cd "$OUT" && sha256sum ./*.csv metadata.txt > SHA256SUMS )
echo "$OUT"
