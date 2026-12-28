#!/usr/bin/env bash
# Runs the proof benchmark (zkead bench) and message sizes ON a Raspberry Pi and copies the raw results back.
# Usage (from zk-ead3/): scripts/run_pi_bench.sh khang@10.0.4.102 [runs]
# Saves results/pi/<hostname>_<timestamp>/{bench.csv,sizes.csv,metadata.txt,SHA256SUMS}. Raw rows only.
set -euo pipefail
HOST=${1:?usage: run_pi_bench.sh user@host [runs]}; RUNS=${2:-500}
cd "$(dirname "$0")/.."
SSH=(ssh -i "$HOME/.ssh/id_ed25519_zkpi" -o IdentitiesOnly=yes -o BatchMode=yes "$HOST")
PING=$(ping -c 10 -q "${HOST#*@}" | tail -1)
rsync -a --delete --exclude target --exclude results --exclude 'esp32' --exclude vectors \
  -e "ssh -i $HOME/.ssh/id_ed25519_zkpi -o IdentitiesOnly=yes -o BatchMode=yes" ./ "$HOST:zk-ead3/"
NAME=$("${SSH[@]}" hostname); OUT="results/pi/${NAME}_$(date +%Y%m%d_%H%M%S)"; mkdir -p "$OUT"
"${SSH[@]}" "bash -lc 'set -e; . ~/.cargo/env 2>/dev/null || true; cd zk-ead3; cargo build --release --quiet 2>/dev/null
  { echo \"date_start=\$(date -Is)\"; echo \"host=\$(hostname)\"; echo \"model=\$(tr -d \"\\0\" < /proc/device-tree/model)\";
    echo \"kernel=\$(uname -r)\"; echo \"rustc=\$(rustc --version)\";
    echo \"governors=\$(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor | sort | uniq -c | xargs)\";
    echo \"throttled_before=\$(vcgencmd get_throttled)\"; echo \"temp_before=\$(vcgencmd measure_temp)\"; } > /tmp/zkmeta.txt
  ./target/release/zkead sizes > /tmp/zksizes.csv
  ./target/release/zkead bench --runs $RUNS --warmup 20 > /tmp/zkbench.csv
  { echo \"throttled_after=\$(vcgencmd get_throttled)\"; echo \"temp_after=\$(vcgencmd measure_temp)\"; echo \"date_end=\$(date -Is)\"; } >> /tmp/zkmeta.txt'"
scp -q -i "$HOME/.ssh/id_ed25519_zkpi" -o IdentitiesOnly=yes "$HOST:/tmp/zkbench.csv" "$OUT/bench.csv"
scp -q -i "$HOME/.ssh/id_ed25519_zkpi" -o IdentitiesOnly=yes "$HOST:/tmp/zksizes.csv" "$OUT/sizes.csv"
scp -q -i "$HOME/.ssh/id_ed25519_zkpi" -o IdentitiesOnly=yes "$HOST:/tmp/zkmeta.txt" "$OUT/metadata.txt"
{ echo "runs=$RUNS"; echo "ping_from_gateway=$PING"
  echo "sources_sha256=$(cat Cargo.toml Cargo.lock lakers-0.8.0-zk-ead3.patch src/*.rs src/bin/*.rs | sha256sum | cut -d' ' -f1)"; } >> "$OUT/metadata.txt"
( cd "$OUT" && sha256sum bench.csv sizes.csv metadata.txt > SHA256SUMS )
echo "$OUT"
