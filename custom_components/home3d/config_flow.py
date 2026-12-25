"""Pairing flow: server -> QR code -> HA admin confirms the home. Options: what is shared."""

from __future__ import annotations

import hashlib
import logging
import time
from typing import Any

import probatio
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
    OptionsFlowWithReload,
)
from homeassistant.core import callback
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from . import const
from .const import (
    ADVERTISE_LAN,
    ADVERTISE_OFF,
    CONF_ADVERTISE,
    CONF_BACKEND_URL,
    CONF_LAN_HOST,
    CONF_LAN_PORT,
    CONF_REALTIME_URL,
    CONF_ALARM_CODES,
    CONF_SHARE_PRESENCE,
    DEFAULT_BACKEND_URL,
    DEFAULT_LAN_HOST,
    DEFAULT_LAN_PORT,
    DEFAULT_REALTIME_URL,
    DOMAIN,
)
from .identity import LinkIdentity, new_pairing_code
from .pairing import BackendError, Claim, SessionExpired, check_backend_url, open_session, poll_claim
from .signing import SignatureError, unb64u
from .trust import load_roots
from .tunnel import tunnel_url

_LOGGER = logging.getLogger(__name__)
QR_PREFIX = "HOME3D1:"

SERVER_SCHEMA = probatio.Schema(
    {
        probatio.Required(CONF_BACKEND_URL, default=DEFAULT_BACKEND_URL): str,
        probatio.Required(CONF_REALTIME_URL, default=DEFAULT_REALTIME_URL): str,
    }
)
LAN_SCHEMA = SERVER_SCHEMA.extend(
    {
        probatio.Required(CONF_LAN_HOST, default=DEFAULT_LAN_HOST): str,
        probatio.Required(CONF_LAN_PORT, default=DEFAULT_LAN_PORT): probatio.All(
            probatio.Coerce(int), probatio.Range(min=0, max=65535)
        ),
        probatio.Required(CONF_ADVERTISE, default=ADVERTISE_LAN): probatio.In(
            [ADVERTISE_LAN, ADVERTISE_OFF]
        ),
    }
)


def _error_key(err: BackendError) -> str:
    return "rate_limited" if err.code == "rate_limited" else "cannot_connect"


class Home3DConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    def __init__(self) -> None:
        self._settings: dict[str, Any] = {}
        self._identity: LinkIdentity | None = None
        self._code = ""
        self._session_id = ""
        self._claim: Claim | None = None
        self._roots: dict[str, str] = {}

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return Home3DOptionsFlow()

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        self._roots = await self.hass.async_add_executor_job(load_roots)
        if not self._roots:  # nothing the backend sends could be verified
            return self.async_abort(reason="no_trust_roots")
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                user_input[CONF_BACKEND_URL] = check_backend_url(user_input[CONF_BACKEND_URL])
                tunnel_url(user_input[CONF_REALTIME_URL])
            except ValueError:
                errors["base"] = "insecure_url"
            else:
                self._settings = user_input
                try:
                    await self._async_new_code()
                except BackendError as err:
                    errors["base"] = _error_key(err)
                else:
                    return self._show_scan()
        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(
                LAN_SCHEMA if const.ENABLE_LAN else SERVER_SCHEMA, user_input or {}
            ),
            errors=errors,
        )

    async def _async_new_code(self) -> None:
        """Every code gets its own link: the backend keeps a claimed session for its link_id and refuses
        a second one. Nothing changes here if the backend can't be reached."""
        identity = await self.hass.async_add_executor_job(LinkIdentity.generate)
        code = new_pairing_code()
        self._session_id = await open_session(
            async_get_clientsession(self.hass), self._settings[CONF_BACKEND_URL], identity, code
        )
        self._identity, self._code = identity, code

    def _show_scan(self, error: str | None = None) -> ConfigFlowResult:
        text = QR_PREFIX + self._code
        return self.async_show_form(
            step_id="scan",
            data_schema=probatio.Schema(
                {
                    probatio.Optional("qr"): selector.QrCodeSelector(
                        selector.QrCodeSelectorConfig(
                            data=text, scale=6,
                            error_correction_level=selector.QrErrorCorrectionLevel.QUARTILE,
                        )
                    ),
                    probatio.Optional("code", default=text): selector.TextSelector(),
                }
            ),
            errors={"base": error} if error else None,
            description_placeholders={"code": text},
        )

    async def async_step_scan(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._identity is not None
        if user_input is None:
            return self._show_scan()
        try:
            try:
                claim = await poll_claim(
                    async_get_clientsession(self.hass), self._settings[CONF_BACKEND_URL],
                    self._identity, self._code, self._session_id, self._roots,
                )
            except SessionExpired:
                await self._async_new_code()
                return self._show_scan("code_expired")
        except BackendError as err:
            return self._show_scan(_error_key(err))
        except SignatureError as err:
            # One use: a claim that fails verification burns the code and the identity.
            _LOGGER.warning("Pairing refused: %s", err)
            reason = "untrusted_server" if err.code == "bad_key" else "claim_invalid"
            return self.async_abort(reason=reason)
        if claim is None:
            return self._show_scan("not_claimed")
        self._claim = claim
        self._code = ""
        return await self.async_step_confirm()

    async def async_step_confirm(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        claim, identity = self._claim, self._identity
        assert claim is not None and identity is not None
        if user_input is None:
            digest = hashlib.sha256(unb64u(claim.approval_pubkey)).hexdigest()[:12]
            return self.async_show_form(
                step_id="confirm",
                description_placeholders={
                    "home_name": claim.home_name,
                    "owner_name": claim.owner_name,
                    "fingerprint": " ".join(digest[i : i + 4] for i in range(0, 12, 4)),
                },
            )
        await self.async_set_unique_id(identity.link_id)
        self._abort_if_unique_id_configured()
        return self.async_create_entry(
            title=claim.home_name or "Home3D",
            data={
                **self._settings,
                "identity": identity.as_dict(),
                "home_id": claim.home_id,
                "home_name": claim.home_name,
                "backend_key": claim.backend_key,
                "paired_at": int(time.time()),
                "owner_device_id": claim.device_id,
                "owner_approver": {
                    "member_id": claim.member_id, "approval_pubkey": claim.approval_pubkey,
                },
            },
        )


class Home3DOptionsFlow(OptionsFlowWithReload):
    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        existing_codes = {
            k: v for k, v in (self.config_entry.options.get(CONF_ALARM_CODES) or {}).items()
            if isinstance(k, str) and isinstance(v, str) and v
        }
        if user_input is not None:
            panel = (user_input.get("alarm_panel") or "").strip()
            code = user_input.get("alarm_code") or ""
            clear = bool(user_input.get("clear_alarm_code", False))
            updated_codes = dict(existing_codes)
            changed: tuple[str, str] | None = None
            if panel:
                if clear:
                    if panel in updated_codes:
                        del updated_codes[panel]
                        changed = (panel, "user")
                elif code:
                    if len(code) > 32 or not all(0x20 <= ord(ch) <= 0x7E for ch in code):
                        errors["alarm_code"] = "invalid_alarm_code"
                    else:
                        updated_codes[panel] = code
                        changed = (panel, "plugin")
            if not errors:
                if changed is not None:
                    rd = getattr(self.config_entry, "runtime_data", None)
                    engine = getattr(rd, "engine", rd)
                    if engine is not None and hasattr(engine, "record_alarm_code_source_change"):
                        engine.record_alarm_code_source_change(*changed)
                out: dict[str, Any] = {CONF_SHARE_PRESENCE: bool(user_input[CONF_SHARE_PRESENCE])}
                if updated_codes:
                    out[CONF_ALARM_CODES] = updated_codes
                return self.async_create_entry(data=out)
        current = self.config_entry.options.get(CONF_SHARE_PRESENCE, False)
        return self.async_show_form(
            step_id="init",
            data_schema=probatio.Schema(
                {
                    probatio.Required(CONF_SHARE_PRESENCE, default=current): selector.BooleanSelector(),
                    probatio.Optional("alarm_panel"): selector.EntitySelector(
                        selector.EntitySelectorConfig(domain="alarm_control_panel")
                    ),
                    probatio.Optional("alarm_code"): selector.TextSelector(
                        selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
                    ),
                    probatio.Optional("clear_alarm_code", default=False): selector.BooleanSelector(),
                }
            ),
            errors=errors,
        )
