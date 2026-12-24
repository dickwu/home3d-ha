#!/bin/sh
# Usage: patch_harness.sh <venv>
# pytest-homeassistant-custom-component on PyPI stops at HA 2026.10.4. Two references moved since,
# so adjust the copy inside a throwaway venv. Neither is related to what our tests check.
set -eu
site=$("$1/bin/python" -c "import importlib.util as u; print(u.find_spec('pytest_homeassistant_custom_component').submodule_search_locations[0])")
"$1/bin/python" - "$site" <<'PY'
import re, sys, importlib.util
site = sys.argv[1]
path = site + "/common.py"
text = open(path).read()
moved = "from homeassistant.components.logger.helpers import _clear_logger_overwrites  # patched\n"
if moved not in text:
    text, n = re.subn(r"^    _clear_logger_overwrites,\n", "", text, flags=re.M)
    assert n == 1
    marker = "from homeassistant.components.logger import ("
    assert marker in text
    open(path, "w").write(text.replace(marker, moved + marker))
    print("patched", path)
import homeassistant, habluetooth.util
if not hasattr(habluetooth.util, "recover_adapter"):
    path = site + "/plugins.py"
    text = open(path).read()
    line = '        patch("habluetooth.util.recover_adapter"),\n'
    if line in text:
        open(path, "w").write(text.replace(line, ""))
        print("patched", path)
PY
