"""pytest entry point. HA 2026.12 aliases httpx and insists on being imported before respx does."""

import homeassistant  # noqa: F401  isort:skip
import sys

import pytest

sys.exit(pytest.main(["-p", "no:cacheprovider", *sys.argv[1:]]))
