#!/bin/sh
# setup_venv.sh <2026.11.0|2026.12.3> <target dir>   Creates a venv that can run the tests and, for 2026.12.3, live HA.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ha=$1; venv=$2
uv venv -q --python 3.14 "$venv"
# The PyPI harness pins HA 2026.10.4; the override files hold the dependency pins of the HA release we want.
ov="$here/overrides/ov-${ha%.*}.txt"
if [ "$(uname -s)" != Darwin ]; then  # the override pins include macOS-only PyObjC packages
  ov=$(mktemp)
  grep -v '^pyobjc-' "$here/overrides/ov-${ha%.*}.txt" > "$ov"
fi
uv pip install -q --python "$venv/bin/python" --overrides "$ov" \
  "homeassistant==$ha" "pytest-homeassistant-custom-component==0.13.375" jsonschema
"$here/patch_harness.sh" "$venv"
if [ "$ha" = 2026.12.3 ]; then  # live HA: frontend, and what the demo integration needs on macOS
  uv pip install -q --python "$venv/bin/python" home-assistant-frontend==20261125.7 PyTurboJPEG==1.8.3
fi
echo "ready: $venv"
