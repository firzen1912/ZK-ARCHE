#!/usr/bin/env bash
# Usage: scripts/run_eval_crossnet.sh [outdir]
# At each of two verifiers, devices/4 use LoRa. With a ~4.7 s LoRa
# login, per-relay capacity = period / login time = 30 / 4.7 ~ 6.4.
# Allow for OPEN/CLOSE and loss: at most two sessions per period,
# ceil(10/5) = 2 at N=40 and ceil(25/13) = 2 at N=100.
set -euo pipefail
cd "$(dirname "$0")/.."
nice -n 19 cargo build --release -j 1 --bin zkmesh-sim
# Paper work has priority: wait while the paper-campaign lock exists (created by the paper runner).
while [ -e "${PAPER_LOCK:-/tmp/zkarche-paper.lock}" ]; do sleep 60; done
OUT=${1:-results/crossnet_$(date +%Y%m%d_%H%M%S)}
mkdir -p "$OUT"
wait_quiet() {
  local q=0 deadline=$(( $(date +%s) + 12*3600 ))
  while [ "$q" -lt 5 ]; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "gave up waiting for a quiet machine"; exit 2; }
    if awk "BEGIN{exit !($(cut -d' ' -f1 /proc/loadavg) < ${QUIET_MAX:-2.5})}"; then q=$((q+1)); else q=0; fi
    sleep 60
  done
}
run() { # name devices duration fault relays
  wait_quiet
  local d="$OUT/$1"; mkdir -p "$d"
  { echo "host=$(hostname)"; echo "cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"; echo "cores=$(nproc)"
    echo "commit=$(git rev-parse --short HEAD)"; echo "load_before=$(cut -d' ' -f1-3 /proc/loadavg)"; echo "date_start=$(date -Is)"; } > "$d/metadata.txt"
  /usr/bin/time -v target/release/zkmesh-sim --devices "$2" --verifiers 2 --duration "$3" --scenario cross-net \
     --period 30 --window 30 --k 2 --fault "$4" --fault-at 60 --relays-per-radio "$5" --rate 2 \
     --out "$d" > "$d/stdout.txt" 2> "$d/time.txt"
  { echo "load_after=$(cut -d' ' -f1-3 /proc/loadavg)"; echo "date_end=$(date -Is)"; } >> "$d/metadata.txt"
  (cd "$d" && sha256sum ./*.csv ./*.txt > SHA256SUMS)
  echo "$1: $(cat "$d/stdout.txt")"
}
# Repetitions (paper: distributions): 40-device baseline and faults, 3x each.
for rep in 1 2 3; do
  run "baseline_n40/rep$rep" 40 600 none 5
  for fault in revoked silent clone relay-down; do run "${fault}_n40/rep$rep" 40 300 "$fault" 5; done
done
echo "all done $(date -Is) -> $OUT"
