#!/usr/bin/env bash
# Re-runs every measurement that uses this computer as gateway/benchmark host, only once it is quiet:
# 1-minute load below QUIET_MAX (default 1.5) for 10 consecutive minutes (gives up after 12 h). Order is shuffled.
# Pi 5 login campaigns (E3), gateway sweep (E5), and ESP32-S3 login campaigns if ~/.config/zkarche/wifi.env exists.
set -uo pipefail
cd "$(dirname "$0")/.."
wait_quiet() {
  local quiet=0 deadline=$(( $(date +%s) + 12*3600 ))
  while [ "$quiet" -lt 10 ]; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "gave up: not quiet within 12 h"; exit 2; }
    if awk "BEGIN{exit !($(cut -d' ' -f1 /proc/loadavg) < ${QUIET_MAX:-1.5})}"; then quiet=$((quiet+1)); else quiet=0; fi
    sleep 60
  done
  echo "quiet at $(date -Is): $(cut -d' ' -f1-3 /proc/loadavg)"
}
cargo build --release --quiet 2>/dev/null
jobs=("pi5 0" "pi5 2" "pi5 4" "gateway")
[ -f "$HOME/.config/zkarche/wifi.env" ] && jobs+=("esp32 0" "esp32 2" "esp32 4")
# Pi 3B+ degraded-power logins only on request (ONLY=pi3).
[ "${ONLY:-}" = pi3 ] && jobs+=("pi3 0" "pi3 2" "pi3 4")
# ONLY=pi5|esp32|gateway restricts the run to one kind of job (e.g. ONLY=pi5 while the ESP32 has no Wi-Fi).
if [ -n "${ONLY:-}" ]; then
  mapfile -t jobs < <(printf '%s\n' "${jobs[@]}" | awk -v k="$ONLY" '$1 == k')
fi
mapfile -t order < <(printf '%s\n' "${jobs[@]}" | shuf)
for j in "${order[@]}"; do
  wait_quiet
  set -- $j
  case $1 in
    pi5)  python3 -I scripts/run_login_campaign.py pi5 --roles "$2" --runs 1000 2>&1 | tail -2 ;;
    pi3)  python3 -I scripts/run_login_campaign.py pi3 --roles "$2" --runs 1000 2>&1 | tail -2 ;;
    esp32) ( . ~/export-esp.sh >/dev/null 2>&1; python3 -I scripts/run_login_campaign.py esp32 --roles "$2" --runs 100 2>&1 | tail -2 ) ;;
    gateway) OUT=results/gateway/$(date +%Y%m%d_%H%M%S); mkdir -p "$OUT"; cp scripts/gateway_bench.sh "$OUT/run.sh"; bash "$OUT/run.sh" "$OUT" && echo "gateway: $OUT" ;;
  esac
done
echo "all done $(date -Is)"
