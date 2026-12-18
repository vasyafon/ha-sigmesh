"""SIG Mesh Lights: local Bluetooth Mesh control through Home Assistant's Bluetooth proxies."""
from __future__ import annotations

from datetime import timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers.event import async_track_time_interval

from .const import CONF_STATE_PATH
from .meshcore import StateStore
from .proxy import MeshProxy

PLATFORMS = [Platform.LIGHT]
REFRESH_INTERVAL = timedelta(minutes=5)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    store = StateStore(entry.data[CONF_STATE_PATH])
    await hass.async_add_executor_job(store.load)
    proxy = MeshProxy(hass, entry, store)
    entry.runtime_data = proxy
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    proxy.start()
    entry.async_on_unload(async_track_time_interval(hass, proxy.refresh_all, REFRESH_INTERVAL))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if ok:
        await entry.runtime_data.stop()
    return ok
