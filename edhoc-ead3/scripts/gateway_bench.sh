#!/usr/bin/env bash
# E5 gateway load. Run from the zk-ead3 folder: bash results/gateway/<ts>/run.sh results/gateway/<ts>
# Builds once, records machine details and sources, then runs the full sweep twice (pass1, pass2)
# with the load recorded before and after each pass (this machine is shared with other jobs).
set -euo pipefail
OUT=$1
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
  echo "sources_sha256=$(cat Cargo.toml Cargo.lock lakers-0.8.0-zk-ead3.patch src/*.rs src/bin/*.rs | sha256sum | cut -d' ' -f1)"
  echo "binary_sha256=$(sha256sum $BIN | cut -d' ' -f1)"
  echo "args=--sizes 10,100,1000,10000 --roles 2,4 --revoked-pct 1 (defaults: runs 2000 warmup 200, hs-runs 300 hs-warmup 20, sync-runs 15 sync-warmup 2)"
  echo "devices=fresh P-256 key + CCS credential per device (RFC 9529 CRED_R layout, empty subject), 2-byte kid idx+1; roles uniform in 1..4; ceil(1% of n) revoked at random"
} > "$OUT/metadata.txt"
for pass in pass1 pass2; do
  echo "${pass}_uptime_before=$(uptime)" >> "$OUT/metadata.txt"
  echo "${pass}_start=$(date -Is)" >> "$OUT/metadata.txt"
  $BIN gateway-bench --out "$OUT/$pass"
  echo "${pass}_end=$(date -Is)" >> "$OUT/metadata.txt"
  echo "${pass}_uptime_after=$(uptime)" >> "$OUT/metadata.txt"
done
( cd "$OUT" && sha256sum run.sh metadata.txt pass1/*.csv pass2/*.csv > SHA256SUMS )
