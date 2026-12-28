#!/usr/bin/env bash
# Scalability and safety evaluation (plan Task 10). Each run waits until the 1-minute load stays below
# QUIET_MAX (default 2.5) for 5 minutes, then runs zkmesh-sim and saves raw CSV + metadata.
# Runs: baseline at 100 and 500 devices (10 min each, P=20 s, W=30 s, 3 verifiers), then every scenario at
# 100 devices (4 min each, fault at 60 s). Usage (from zk-mesh/): scripts/run_eval.sh [outdir]
set -uo pipefail
cd "$(dirname "$0")/.."
cargo build --release --quiet 2>/dev/null
# Paper work has priority: wait while the paper-campaign lock exists (created by the paper runner).
while [ -e /tmp/claude-1000/s/785656411012/scratchpad/paper.lock ]; do sleep 60; done
OUT=${1:-results/$(date +%Y%m%d_%H%M%S)}
mkdir -p "$OUT"
wait_quiet() {
  local q=0 deadline=$(( $(date +%s) + 12*3600 ))
  while [ "$q" -lt 5 ]; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "gave up waiting for a quiet machine"; exit 2; }
    if awk "BEGIN{exit !($(cut -d' ' -f1 /proc/loadavg) < ${QUIET_MAX:-2.5})}"; then q=$((q+1)); else q=0; fi
    sleep 60
  done
}
run() { # name devices duration scenario
  wait_quiet
  local d="$OUT/$1"; mkdir -p "$d"
  { echo "host=$(hostname)"; echo "cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"; echo "cores=$(nproc)"
    echo "commit=$(git rev-parse --short HEAD)"; echo "load_before=$(cut -d' ' -f1-3 /proc/loadavg)"; echo "date_start=$(date -Is)"; } > "$d/metadata.txt"
  /usr/bin/time -v target/release/zkmesh-sim --devices "$2" --verifiers 3 --duration "$3" --scenario "$4" \
     --period 20 --window 30 --fault-at 60 --rate 2 --out "$d" > "$d/stdout.txt" 2> "$d/time.txt"
  { echo "load_after=$(cut -d' ' -f1-3 /proc/loadavg)"; echo "date_end=$(date -Is)"; } >> "$d/metadata.txt"
  (cd "$d" && sha256sum ./*.csv ./*.txt > SHA256SUMS)
  echo "$1: $(cat "$d/stdout.txt")"
}
run baseline_n100 100 600 baseline
run baseline_n500 500 600 baseline
for s in fake replay revoked clone silent flood verifier-down; do run "${s}_n100" 100 240 "$s"; done
echo "all done $(date -Is) -> $OUT"
