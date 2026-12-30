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


async def test_import_reauthorizes_and_never_replaces_existing_files(hass, tmp_path, monkeypatch):
    hass.config.config_dir = str(tmp_path)
    data = b"blueprint: {name: Local, domain: automation}\ntriggers: []\nactions: []"
    monkeypatch.setattr(bp, "_download", AsyncMock(return_value=data))
    authorize = AsyncMock(side_effect=SignatureError("stale_policy"))
    with pytest.raises(SignatureError, match="stale_policy"):
        await bp.async_import(hass, URL, authorize)
    assert not list(tmp_path.rglob("*.yaml"))
    authorize.side_effect = None
    installed = await bp.async_import(hass, URL, authorize)
    path = bp.async_get_blueprints(hass).blueprint_folder / installed["path"]
    original = path.read_bytes()
    monkeypatch.setattr(bp, "_download", AsyncMock(return_value=data.replace(b"Local", b"Different")))
    with pytest.raises(SignatureError, match="version_conflict"):
        await bp.async_import(hass, URL, authorize)
    assert path.read_bytes() == original
    await bp.async_get_blueprints(hass).async_reset_cache()
    assert installed in (await bp.async_list(hass))["items"]
