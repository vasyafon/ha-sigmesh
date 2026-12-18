"""Config flow: point the integration at the mesh state file (keys + nodes)."""
from __future__ import annotations

import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult

from .const import CONF_STATE_PATH, DEFAULT_STATE_PATH, DOMAIN
from .meshcore import StateStore, k3


def _validate(path: str) -> str:
    store = StateStore(path)
    data = store.load()
    if "netkey" not in data or "appkey" not in data:
        raise ValueError("missing keys")
    return k3(bytes.fromhex(data["netkey"])).hex()


class SigMeshConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input: dict | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                network_id = await self.hass.async_add_executor_job(_validate, user_input[CONF_STATE_PATH])
            except FileNotFoundError:
                errors["base"] = "not_found"
            except Exception:  # noqa: BLE001
                errors["base"] = "invalid"
            else:
                await self.async_set_unique_id(network_id)
                self._abort_if_unique_id_configured()
                return self.async_create_entry(title=f"SIG Mesh {network_id[:8]}", data=user_input)
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema({vol.Required(CONF_STATE_PATH, default=DEFAULT_STATE_PATH): str}),
            errors=errors,
        )
