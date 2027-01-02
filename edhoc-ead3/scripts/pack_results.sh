#!/usr/bin/env bash
# Pack results/ into a release archive of the raw data behind the paper's numbers.
# Leaves out failed runs (results/failed/) and every *.secret file (per-campaign test enrollment keys).
# Usage: scripts/pack_results.sh OUT.tar.xz
set -euo pipefail
out=${1:?usage: pack_results.sh OUT.tar.xz}
cd "$(dirname "$0")/.."
tar --sort=name --owner=0 --group=0 --numeric-owner \
    --exclude='results/failed' --exclude='*.secret' \
    -cJf "$out" results
if tar -tJf "$out" | grep -E '\.secret$|^results/failed/' >/dev/null; then
    echo "refusing: archive contains secret or failed-run files" >&2
    rm -f -- "$out"
    exit 1
fi
sha256sum "$out"
