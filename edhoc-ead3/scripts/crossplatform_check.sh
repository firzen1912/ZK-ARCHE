#!/usr/bin/env bash
# Cross-platform known-answer check: the role proof must be byte-identical on every platform and in
# both implementations (Rust zk_ead3::role_proof, C esp32/c/common) against vectors/role_proof.json.
#
# Usage (from anywhere):  scripts/crossplatform_check.sh [user@pi-host ...]     (default: khang@10.0.4.102)
#   SKIP_PI=1        only this host
#   ESP32_FLASH=rust|c [ESP32_PORT=/dev/ttyACM0]  also flash esp32/vectorcheck-<impl> and save its
#                    serial output (via scripts/esp32_vectorcheck.py). Off by default.
#
# Per platform it runs (a) cargo test --release --test vectors and (b) the C host test
# (esp32/c/host_test, make). On a Pi it first rsyncs the tree and, if needed, builds libsodium from
# the official release tarball into ~/.local (no sudo); the tarball's GnuPG signature is checked on
# this host against the key published in the libsodium documentation, and its SHA-256 again on the Pi.
# Writes results/crossplatform/<timestamp>/{<platform>.txt, summary.txt, SHA256SUMS}. Raw output only.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
SODIUM_VERSION=${SODIUM_VERSION:-1.0.23}
SODIUM_URL=https://download.libsodium.org/libsodium/releases/libsodium-$SODIUM_VERSION.tar.gz
SODIUM_KEY_DOC=https://raw.githubusercontent.com/jedisct1/libsodium-doc/master/installation/README.md
KEY=$HOME/.ssh/id_ed25519_zkpi
SSHOPT=(-i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15)
PIS=("$@"); [ ${#PIS[@]} -eq 0 ] && PIS=(khang@10.0.4.102)
[ "${SKIP_PI:-0}" = 1 ] && PIS=()
TS=$(date +%Y%m%d_%H%M%S)
OUT=$ROOT/results/crossplatform/$TS
mkdir -p "$OUT"
FAIL=0
C_FLAGS_BASE="-std=c11 -O2 -Wall -Wextra -Werror"   # same as esp32/c/host_test/Makefile

sources_meta() {
  echo "vectors_sha256=$(sha256sum vectors/role_proof.json | cut -d' ' -f1)"
  echo "role_proof_rs_sha256=$(sha256sum src/role_proof.rs | cut -d' ' -f1)"
  echo "role_proof_c_sha256=$(cat esp32/c/common/role_proof.c esp32/c/common/role_proof.h | sha256sum | cut -d' ' -f1)"
  echo "vectors_test_sha256=$(sha256sum tests/vectors.rs | cut -d' ' -f1)"
}

# The commands run on each platform (locally, or on a Pi through ssh). $1 = extra C flags.
platform_script() {
  cat <<EOF
set -u
. "\$HOME/.cargo/env" 2>/dev/null || true
echo "## platform"
echo "date=\$(date -Is)"
echo "hostname=\$(hostname)"
echo "uname_m=\$(uname -m)"
echo "kernel=\$(uname -r)"
echo "os=\$(. /etc/os-release; echo "\$PRETTY_NAME")"
echo "model=\$(tr -d '\0' 2>/dev/null < /proc/device-tree/model || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
echo "rustc=\$(rustc --version)"
echo "cargo=\$(cargo --version)"
echo "cc=\$(gcc --version | head -1)"
echo "python3=\$(python3 --version 2>&1)"
echo "## rust: cargo test --release --test vectors"
cargo test --release --test vectors -- --nocapture 2>&1 | grep -v '^warning\|^ *|\|^ *= \|^ *-->\|^\$\|^[0-9]* |'
echo "rust_exit=\${PIPESTATUS[0]}"
echo "## c: make -B -C esp32/c/host_test"
make -B -C esp32/c/host_test test CFLAGS="$C_FLAGS_BASE $1" 2>&1
echo "c_exit=\$?"
echo "## libsodium linked by host_test"
ldd esp32/c/host_test/host_test | grep sodium
EOF
}

record() { # $1=platform name, $2=log file
  local log=$2 r c
  r=$(grep -m1 '^PASS rust vectors' "$log" || echo "FAIL rust vectors (see $1.txt)")
  c=$(grep -m1 '^PASS libsodium' "$log" || echo "FAIL C host test (see $1.txt)")
  grep -q '^rust_exit=0$' "$log" || r="FAIL rust vectors (exit $(grep -m1 '^rust_exit=' "$log"))"
  grep -q '^c_exit=0$' "$log" || c="FAIL C host test (exit $(grep -m1 '^c_exit=' "$log"))"
  case "$r$c" in *FAIL*) FAIL=1 ;; esac
  {
    echo "[$1] $(grep -m1 '^uname_m=' "$log") $(grep -m1 '^os=' "$log")"
    echo "[$1]   $(grep -m1 '^rustc=' "$log") | $(grep -m1 '^cc=' "$log")"
    echo "[$1]   rust: $r"
    echo "[$1]   c:    $c"
  } | tee -a "$OUT/summary.txt"
}

{ echo "# cross-platform role-proof check $TS"; sources_meta; } > "$OUT/summary.txt"

# ---- (a) this host ---------------------------------------------------------------------------
HOSTNAME_LOCAL=$(hostname)
{
  sources_meta
  echo "libsodium_pkgconfig=$(pkg-config --modversion libsodium 2>/dev/null || echo unknown)"
  bash -c "$(platform_script "")"
} > "$OUT/$(uname -m)_$HOSTNAME_LOCAL.txt" 2>&1
record "$(uname -m)_$HOSTNAME_LOCAL" "$OUT/$(uname -m)_$HOSTNAME_LOCAL.txt"

# ---- (b) Raspberry Pi(s) ---------------------------------------------------------------------
fetch_sodium() { # download and signature-check once per run, on this host
  [ -n "${SODIUM_DIR:-}" ] && return 0
  SODIUM_DIR=$(mktemp -d)
  (
    set -e
    cd "$SODIUM_DIR"
    curl -fsSLO "$SODIUM_URL"
    curl -fsSLO "$SODIUM_URL.sig"
    curl -fsSL "$SODIUM_KEY_DOC" | sed -n '/-----BEGIN PGP PUBLIC KEY BLOCK-----/,/-----END PGP PUBLIC KEY BLOCK-----/p' > key.asc
    mkdir -m 700 gnupg
    gpg --homedir gnupg --batch --quiet --import key.asc 2>/dev/null
    gpg --homedir gnupg --batch --status-fd 1 --verify "libsodium-$SODIUM_VERSION.tar.gz.sig" "libsodium-$SODIUM_VERSION.tar.gz" 2>/dev/null \
      | grep -E '^\[GNUPG:\] (GOODSIG|VALIDSIG)' > gpg_status.txt
    grep -q GOODSIG gpg_status.txt
    sha256sum "libsodium-$SODIUM_VERSION.tar.gz" > tarball.sha256
  ) || { echo "libsodium download or signature check FAILED" >&2; return 1; }
  {
    echo "libsodium_tarball=$SODIUM_URL"
    echo "libsodium_tarball_sha256=$(cut -d' ' -f1 "$SODIUM_DIR/tarball.sha256")"
    echo "libsodium_signing_key_source=$SODIUM_KEY_DOC"
    sed 's/^/libsodium_gpg: /' "$SODIUM_DIR/gpg_status.txt"
  } > "$SODIUM_DIR/provenance.txt"
}

for PI in "${PIS[@]}"; do
  SSH=(ssh "${SSHOPT[@]}" "$PI")
  NAME=$("${SSH[@]}" hostname 2>/dev/null) || { echo "[$PI] unreachable" | tee -a "$OUT/summary.txt"; FAIL=1; continue; }
  ARCH=$("${SSH[@]}" uname -m)
  LOG="$OUT/${ARCH}_$NAME.txt"
  {
    sources_meta
    rsync -a --delete --exclude target/ --exclude results/ --exclude 'esp32/*/target' --exclude 'esp32/c/*/build' \
      --exclude esp32/c/host_test/host_test --exclude .git/ --exclude .aws/ --exclude .codex/ --exclude .agents/ \
      --exclude 'esp32/*/managed_components' --exclude 'esp32/*/build' --exclude 'esp32/*/.cache' --exclude '*.secret' \
      -e "ssh ${SSHOPT[*]}" ./ "$PI:zk-ead3-xplat/" && echo "rsync=ok (~/zk-ead3-xplat)"

    # libsodium into ~/.local, unless that exact version is already there.
    HAVE=$("${SSH[@]}" "sed -n 's/^Version: //p' ~/.local/lib/pkgconfig/libsodium.pc 2>/dev/null")
    if [ "$HAVE" != "$SODIUM_VERSION" ]; then
      if fetch_sodium; then
        cat "$SODIUM_DIR/provenance.txt"
        scp -q "${SSHOPT[@]}" "$SODIUM_DIR/libsodium-$SODIUM_VERSION.tar.gz" "$SODIUM_DIR/tarball.sha256" "$PI:"
        "${SSH[@]}" "set -e; mkdir -p ~/src; mv libsodium-$SODIUM_VERSION.tar.gz tarball.sha256 ~/src/; cd ~/src
          sha256sum -c tarball.sha256; rm -rf libsodium-$SODIUM_VERSION && tar xzf libsodium-$SODIUM_VERSION.tar.gz
          cd libsodium-$SODIUM_VERSION && ./configure --prefix=\$HOME/.local > ../sodium-configure.log 2>&1
          make -j\$(nproc) > ../sodium-make.log 2>&1 && make install > ../sodium-install.log 2>&1
          echo libsodium_build=ok" 2>&1
      fi
    else
      echo "libsodium_build=reused (~/.local already has $HAVE)"
    fi
    echo "libsodium_pkgconfig=$("${SSH[@]}" "sed -n 's/^Version: //p' ~/.local/lib/pkgconfig/libsodium.pc 2>/dev/null")"
    "${SSH[@]}" "cd zk-ead3-xplat && bash -s" <<<"$(platform_script '-I$HOME/.local/include -L$HOME/.local/lib -Wl,-rpath,$HOME/.local/lib')"
  } > "$LOG" 2>&1
  record "${ARCH}_$NAME" "$LOG"
done

# ---- (c) optional: ESP32-S3 on-device run (flashes the board) ---------------------------------
if [ -n "${ESP32_FLASH:-}" ]; then
  python3 -I scripts/esp32_vectorcheck.py "$ESP32_FLASH" "${ESP32_PORT:-/dev/ttyACM0}" 2>&1 | tee "$OUT/esp32_$ESP32_FLASH.txt"
  L=$(grep -m1 '^# VECTORS ' "$OUT/esp32_$ESP32_FLASH.txt" || echo "# VECTORS FAIL no result line")
  echo "[esp32s3_$ESP32_FLASH] $L" | tee -a "$OUT/summary.txt"
  case "$L" in *PASS*) ;; *) FAIL=1 ;; esac
fi

[ -n "${SODIUM_DIR:-}" ] && rm -rf "$SODIUM_DIR"
( cd "$OUT" && sha256sum -- *.txt > SHA256SUMS )
echo "$OUT"
exit $FAIL
