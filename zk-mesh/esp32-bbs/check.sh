#!/usr/bin/env bash
# Build, report the unmerged application image, and test its exact inputs.
set -eo pipefail
cd "$(dirname "$0")"
. ~/export-esp.sh
BBS_TEST_FIXTURE=$(nice -n 19 cargo build --release -j 1 --message-format=json-render-diagnostics |
    python3 -c '
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg["reason"] == "build-script-executed" and "esp32-bbs" in msg["package_id"]:
        print(msg["out_dir"] + "/fixture.json")
')
export BBS_TEST_FIXTURE
test -f "$BBS_TEST_FIXTURE"
app=target/xtensa-esp32s3-espidf/release/esp32-bbs
espflash save-image --chip esp32s3 "$app" "$app.bin"
echo "# image_bytes=$(stat -c %s "$app.bin")"
nice -n 19 cargo +stable test --lib --target "$(rustc +stable -vV | sed -n 's/^host: //p')" -j 1 -- --nocapture
