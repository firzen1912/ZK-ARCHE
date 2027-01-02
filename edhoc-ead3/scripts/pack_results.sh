#!/usr/bin/env bash
# Pack results/ into a release archive of the raw data behind the paper's numbers.
# Snapshots keep their source and the zkead binary, not the Rust build cache or Python virtualenvs.
# Leaves out failed runs (results/failed/) and every *.secret and *.key file (test enrollment, EDHOC and owner keys).
# Usage: scripts/pack_results.sh OUT.tar.xz
set -euo pipefail
out=${1:?usage: pack_results.sh OUT.tar.xz}
cd "$(dirname "$0")/.."
tar --sort=name --owner=0 --group=0 --numeric-owner \
    --exclude='results/failed' --exclude='*.secret' --exclude='*.key' \
    --exclude='.venv*' --exclude='__pycache__' \
    --exclude='results/*/_snapshot*/target/release/build' --exclude='results/*/_snapshot*/target/release/deps' \
    --exclude='results/*/_snapshot*/target/release/incremental' --exclude='results/*/_snapshot*/target/release/examples' \
    -cJf "$out" results
if tar -tJf "$out" | grep -E '\.(secret|key)$|^results/failed/' >/dev/null; then
    echo "refusing: archive contains secret or failed-run files" >&2
    rm -f -- "$out"
    exit 1
fi
sha256sum "$out"
