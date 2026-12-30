"""Only local files and in-memory download fixtures."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from custom_components.home3d import automation_blueprints as bp
from custom_components.home3d.signing import SignatureError

URL = "https://raw.githubusercontent.com/demo/repo/main/test.yaml"


@pytest.mark.parametrize("url", [
    URL.replace("https", "http"), URL.replace(".com/", ".com.evil/"),
    URL.replace(".com/", ".com@evil/"), URL.replace(".com/", ".com:443/"),
    URL + "?download=true", URL + "#anchor", URL.replace("main", ".."),
    URL.replace("main", "%2e%2e"), URL.replace("main", "a\\b"),
    "https://127.0.0.1/a/b/c/test.yaml", None,
])
async def test_refuses_before_download(hass, url, monkeypatch):
    fetch = AsyncMock()
    monkeypatch.setattr(bp, "_download", fetch)
    with pytest.raises(SignatureError, match="bad_request"):
        await bp.async_import(hass, url, AsyncMock())
    fetch.assert_not_called()


@pytest.mark.parametrize("source", [
    b"key: !include local.yaml", b"key: !secret local", b"key: !env_var HOME",
    b"key: &a [*a]", b"[" * 21 + b"]" * 21, b"x" * (bp.MAX_CONFIG + 1),
])
def test_rejects_unsafe_yaml_before_ha_loading(source):
    with pytest.raises(SignatureError, match="bad_request"):
        bp._parse(source)


async def test_redirects_are_never_followed(monkeypatch):
    session = MagicMock()
    client = session.return_value.__aenter__.return_value
    client.get = MagicMock()
    response = client.get.return_value.__aenter__.return_value
    response.status = 302
    response.headers = {"Location": "https://127.0.0.1/"}
    monkeypatch.setattr(bp.aiohttp, "ClientSession", session)
    with pytest.raises(SignatureError, match="bad_request"):
        await bp._download(URL)
    assert client.get.call_args.kwargs["allow_redirects"] is False


async def test_catalog_only(hass, tmp_path, monkeypatch):
    hass.config.config_dir = str(tmp_path)
    store = bp.async_get_blueprints(hass)
    lookup = AsyncMock()
    monkeypatch.setattr(store, "async_get_blueprint", lookup)
    with pytest.raises(SignatureError):
        await bp.async_substitute(hass, {"use_blueprint": {"path": "unknown.yaml"}})
    lookup.assert_not_called()
