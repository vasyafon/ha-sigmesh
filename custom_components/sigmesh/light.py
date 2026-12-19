"""Light entities for SIG Mesh nodes (Generic OnOff / Light Lightness / Light CTL)."""
from __future__ import annotations

import asyncio
import logging
import struct
from typing import Any

from homeassistant.components.light import (
    ATTR_BRIGHTNESS,
    ATTR_COLOR_TEMP_KELVIN,
    ATTR_TRANSITION,
    ColorMode,
    LightEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.device_registry import CONNECTION_BLUETOOTH, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.event import async_call_later, async_track_state_change_event

from . import meshcore as mc
from .const import DOMAIN
from .proxy import MeshProxy, key_to_mac

_LOGGER = logging.getLogger(__name__)

# Kelvin range shown in HA (the light's assumed physical range) ...
DEFAULT_MIN_K, DEFAULT_MAX_K = 2700, 6500
# ... and the mesh CTL temperature scale the light spreads that range over.
# Tuya SIG Mesh lights use the whole standard range 800-20000 linearly
# (calibrated by eye 2026-12-18: 6500 vs 20000 and 10400 vs 20000 clearly
# differ, 800 vs 2700 barely). Per node override: "temp_scale": [lo, hi].
DEFAULT_SCALE = (800, 20000)
RETRY_AFTER_FAILED_REFRESH = 30  # seconds
TUYA_VENDOR_OP = 0xCDD007  # Tuya vendor message sent by the lights after a change


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback) -> None:
    proxy: MeshProxy = entry.runtime_data
    lights = [MeshLight(proxy, key, node) for key, node in proxy.store.nodes.items() if node.get("bound")]
    groups = []
    for gaddr, g in proxy.store.data.get("groups", {}).items():
        members = [li for li in lights if gaddr in proxy.store.nodes[li.key].get("groups", [])]
        if members:
            groups.append(MeshGroupLight(proxy, int(gaddr, 16), g.get("name", f"Mesh group {gaddr}"), members))
    async_add_entities([*lights, *groups])
    for e in lights:
        proxy.add_refresher(e.async_refresh)


def _target(p: bytes, size: int, offset_target: int) -> int:
    """Target value of a status message if it carries one, else the present value."""
    fmt = "<B" if size == 1 else "<H"
    if len(p) > offset_target + size:
        return struct.unpack(fmt, p[offset_target:offset_target + size])[0]
    return struct.unpack(fmt, p[:size])[0]


def _near(a: int, b: int, tol: int) -> bool:
    return abs(a - b) <= tol


def _transition(kwargs: dict) -> bytes:
    """Generic Default Transition Time encoding (optional trailing params)."""
    t = kwargs.get(ATTR_TRANSITION)
    if t is None:
        # Explicit 0: without it Tuya lights use their own slow default fade, so
        # at low brightness they visibly come on one after another.
        return b"\x00\x00"
    t = max(0.0, float(t))
    if t <= 6.2:
        step = 0 << 6 | round(t * 10)
    elif t <= 62:
        step = 1 << 6 | round(t)
    elif t <= 620:
        step = 2 << 6 | round(t / 10)
    else:
        step = 3 << 6 | min(round(t / 600), 62)
    return bytes([step, 0])


class MeshLight(LightEntity):
    _attr_has_entity_name = True
    _attr_name = None
    _attr_should_poll = False

    def __init__(self, proxy: MeshProxy, key: str, node: dict) -> None:
        self.proxy = proxy
        self.key = key
        self.addr = node["unicast"]
        bound = {m for _a, m in node.get("bound", [])}
        self._ctl = mc.MODEL_CTL_SRV in bound
        self._lightness_model = mc.MODEL_LIGHTNESS_SRV in bound
        if self._ctl:
            self._attr_supported_color_modes = {ColorMode.COLOR_TEMP}
            self._attr_color_mode = ColorMode.COLOR_TEMP
        elif self._lightness_model:
            self._attr_supported_color_modes = {ColorMode.BRIGHTNESS}
            self._attr_color_mode = ColorMode.BRIGHTNESS
        else:
            self._attr_supported_color_modes = {ColorMode.ONOFF}
            self._attr_color_mode = ColorMode.ONOFF
        self._attr_min_color_temp_kelvin, self._attr_max_color_temp_kelvin = node.get(
            "kelvin_range", (DEFAULT_MIN_K, DEFAULT_MAX_K))
        self._scale = tuple(node.get("temp_scale", node.get("temp_range", DEFAULT_SCALE)))
        self._attr_unique_id = f"sigmesh_{key.lower()}"
        comp = node.get("composition", {})
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, key)},
            connections={(CONNECTION_BLUETOOTH, key_to_mac(key))},
            name=node.get("name", key),
            manufacturer="Tuya SIG Mesh" if comp.get("cid") == 0x07D0 else "SIG Mesh",
            model=f"pid {comp.get('pid', 0):#06x}" if comp else None,
            sw_version=f"{comp.get('vid', 0):#06x}" if comp else None,
        )
        self._attr_is_on = None
        self._lightness = 0xFFFF
        self._ok = False
        self._tid = 0
        self._retry_unsub = None
        self._ping_unsub = None

    # ------------------------------------------------------------ HA hooks
    async def async_added_to_hass(self) -> None:
        self.async_on_remove(self.proxy.add_connection_listener(self._on_conn))
        self.proxy.net.status_callbacks.append(self._on_status)
        self.async_on_remove(lambda: self.proxy.net.status_callbacks.remove(self._on_status))
        self.async_on_remove(self._cancel_retry)
        self.async_on_remove(lambda: self._ping_unsub and self._ping_unsub())

    @callback
    def _cancel_retry(self) -> None:
        if self._retry_unsub:
            self._retry_unsub()
            self._retry_unsub = None

    @callback
    def _schedule_retry(self) -> None:
        """A missed refresh is retried soon, not only at the next 5-minute poll."""
        if self._retry_unsub or not self.hass:
            return

        @callback
        def _fire(_now) -> None:
            self._retry_unsub = None
            if self.proxy.connected:
                self.hass.async_create_task(self.async_refresh())
            else:
                self._schedule_retry()

        self._retry_unsub = async_call_later(self.hass, RETRY_AFTER_FAILED_REFRESH, _fire)

    @property
    def available(self) -> bool:
        return self.proxy.connected and self._ok

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"mesh_address": f"{self.addr:#06x}", "proxy_node": self.proxy.proxy_node}

    @callback
    def _on_conn(self) -> None:
        if not self.proxy.connected:
            self._ok = False
        self.async_write_ha_state()

    # ------------------------------------------------------------ status
    def _set_lightness(self, lightness: int) -> None:
        # On/off comes from Generic OnOff only: Tuya lights keep reporting the
        # last lightness while off (the spec says 0), so only 0 means off here.
        self._lightness = lightness or self._lightness
        if lightness == 0:
            self._attr_is_on = False
        if lightness:
            self._attr_brightness = max(1, round(lightness * 255 / 65535))

    def _kelvin_to_mesh(self, kelvin: float) -> int:
        kmin, kmax = self._attr_min_color_temp_kelvin, self._attr_max_color_temp_kelvin
        lo, hi = self._scale
        f = (min(max(kelvin, kmin), kmax) - kmin) / (kmax - kmin)
        return round(lo + f * (hi - lo))

    def _mesh_to_kelvin(self, value: int) -> int:
        kmin, kmax = self._attr_min_color_temp_kelvin, self._attr_max_color_temp_kelvin
        lo, hi = self._scale
        f = (min(max(value, lo), hi) - lo) / (hi - lo)
        return round(kmin + f * (kmax - kmin))

    @callback
    def apply_optimistic(self, on: bool, kwargs: dict) -> None:
        """Show the state a group command asked for until the check confirms it."""
        self._attr_is_on = on
        if on and ATTR_BRIGHTNESS in kwargs:
            self._attr_brightness = kwargs[ATTR_BRIGHTNESS]
            self._lightness = max(1, round(kwargs[ATTR_BRIGHTNESS] * 65535 / 255))
        if on and ATTR_COLOR_TEMP_KELVIN in kwargs:
            self._attr_color_temp_kelvin = round(min(max(kwargs[ATTR_COLOR_TEMP_KELVIN], self.min_color_temp_kelvin),
                                                     self.max_color_temp_kelvin))
        self.async_write_ha_state()

    async def async_check(self, on: bool, kwargs: dict) -> None:
        """Read the real state; resend the command directly if the light missed it."""
        net = self.proxy.net
        try:
            p = await net.request(self.addr, mc.encode_opcode(mc.OP_ONOFF_GET), mc.OP_ONOFF_STATUS, timeout=2)
            ok = bool(_target(p, 1, 1)) == on
            if ok and on and self._ctl and (ATTR_BRIGHTNESS in kwargs or ATTR_COLOR_TEMP_KELVIN in kwargs):
                p = await net.request(self.addr, mc.encode_opcode(mc.OP_CTL_GET), mc.OP_CTL_STATUS, timeout=2)
                lp, tp = struct.unpack("<HH", p[4:8] if len(p) >= 9 else p[:4])
                if ATTR_BRIGHTNESS in kwargs:
                    ok &= _near(lp, max(1, round(kwargs[ATTR_BRIGHTNESS] * 65535 / 255)), 1500)
                if ATTR_COLOR_TEMP_KELVIN in kwargs:
                    ok &= _near(tp, self._kelvin_to_mesh(kwargs[ATTR_COLOR_TEMP_KELVIN]), 200)
        except (TimeoutError, ConnectionError):
            ok = False
        if ok:
            return
        _LOGGER.debug("%s missed group command, sending directly", self.entity_id)
        try:
            await (self.async_turn_on(**kwargs) if on else self.async_turn_off(**kwargs))
        except HomeAssistantError as err:
            _LOGGER.warning("%s: %s", self.entity_id, err)

    @callback
    def _vendor_ping(self) -> None:
        """Tuya lights send a vendor message (instead of a status) after changes."""
        if self._ping_unsub or not self.hass:
            return

        @callback
        def _fire(_now) -> None:
            self._ping_unsub = None
            self.hass.async_create_task(self.async_refresh())

        self._ping_unsub = async_call_later(self.hass, 1.0, _fire)

    @callback
    def _on_status(self, src: int, op: int, p: bytes) -> None:
        if src != self.addr:
            return
        if op == TUYA_VENDOR_OP:
            self._vendor_ping()
            return
        try:
            if op == mc.OP_ONOFF_STATUS:
                self._attr_is_on = bool(p[1] if len(p) >= 3 else p[0])
            elif op == mc.OP_LIGHTNESS_STATUS:
                present, = struct.unpack("<H", p[:2])
                self._set_lightness(struct.unpack("<H", p[2:4])[0] if len(p) >= 5 else present)
            elif op == mc.OP_CTL_STATUS:
                lp, tp = struct.unpack("<HH", p[:4])
                if len(p) >= 9:
                    lp, tp = struct.unpack("<HH", p[4:8])
                self._set_lightness(lp)
                self._attr_color_temp_kelvin = self._mesh_to_kelvin(tp)
            elif op == mc.OP_CTL_TEMP_STATUS:
                tp, = struct.unpack("<H", p[:2])
                if len(p) >= 9:
                    tp, = struct.unpack("<H", p[4:6])
                self._attr_color_temp_kelvin = self._mesh_to_kelvin(tp)
            else:
                return
        except struct.error:
            return
        self._ok = True
        if self.hass:
            self.async_write_ha_state()

    async def async_refresh(self) -> None:
        net = self.proxy.net
        try:
            await net.request(self.addr, mc.encode_opcode(mc.OP_ONOFF_GET), mc.OP_ONOFF_STATUS)
            if self._ctl:
                await net.request(self.addr, mc.encode_opcode(mc.OP_CTL_GET), mc.OP_CTL_STATUS)
            elif self._lightness_model:
                await net.request(self.addr, mc.encode_opcode(mc.OP_LIGHTNESS_GET), mc.OP_LIGHTNESS_STATUS)
        except (TimeoutError, ConnectionError) as err:
            _LOGGER.debug("%s: refresh failed: %s", self.key, err)
            self._ok = False
            self.async_write_ha_state()
            self.proxy.request_probe()
            self._schedule_retry()
        else:
            self._cancel_retry()

    # ------------------------------------------------------------ commands
    def _next_tid(self) -> int:
        self._tid = (self._tid + 1) & 0xFF
        return self._tid

    async def _cmd(self, op: int, params: bytes, reply: int, accept=None) -> None:
        try:
            await self.proxy.net.request(self.addr, mc.encode_opcode(op) + params, reply, timeout=3, retries=3,
                                         accept=accept)
        except (TimeoutError, ConnectionError) as err:
            self.proxy.request_probe()
            raise HomeAssistantError(f"{self.name or self.key}: no answer from the mesh ({err})") from err

    async def async_turn_on(self, **kwargs: Any) -> None:
        # Tuya SIG Mesh lights deviate from the spec in two ways:
        #  - Light CTL Set is ignored (vendor reply), so temperature goes separately;
        #  - Light Lightness Set does not switch an off light on, so "on" is an
        #    explicit Generic OnOff Set, sent after lightness/temperature so the
        #    light comes up directly at the new values.
        tr = _transition(kwargs)
        kelvin = kwargs.get(ATTR_COLOR_TEMP_KELVIN)
        if ATTR_BRIGHTNESS in kwargs and (self._lightness_model or self._ctl):
            lightness = max(1, round(kwargs[ATTR_BRIGHTNESS] * 65535 / 255))
            tol = max(700, lightness // 20)  # lights clamp to their minimum (about 720)
            await self._cmd(mc.OP_LIGHTNESS_SET, struct.pack("<HB", lightness, self._next_tid()) + tr,
                            mc.OP_LIGHTNESS_STATUS, lambda p: _near(_target(p, 2, 2), lightness, tol))
        if self._ctl and kelvin is not None:
            value = self._kelvin_to_mesh(kelvin)
            await self._cmd(mc.OP_CTL_TEMP_SET, struct.pack("<HhB", value, 0, self._next_tid()) + tr,
                            mc.OP_CTL_TEMP_STATUS, lambda p: _near(_target(p, 2, 4), value, 100))
        if not self.is_on or (ATTR_BRIGHTNESS not in kwargs and kelvin is None):
            await self._cmd(mc.OP_ONOFF_SET, bytes([1, self._next_tid()]) + tr, mc.OP_ONOFF_STATUS,
                            lambda p: _target(p, 1, 1) == 1)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._cmd(mc.OP_ONOFF_SET, bytes([0, self._next_tid()]) + _transition(kwargs), mc.OP_ONOFF_STATUS,
                        lambda p: _target(p, 1, 1) == 0)


class MeshGroupLight(LightEntity):
    """A mesh group address: one broadcast message switches all members at once.

    Group messages are unacknowledged, so each is sent a few times. Members show
    the new state at once; 1.5 s later each member's real state is read and any
    member that missed the command gets it again as a unicast message.
    """

    _attr_should_poll = False
    REPEATS = 3
    VERIFY_AFTER = 1.5

    def __init__(self, proxy: MeshProxy, addr: int, name: str, members: list[MeshLight]) -> None:
        self.proxy = proxy
        self.addr = addr
        self.members = members
        self._attr_name = name
        self._attr_unique_id = f"sigmesh_group_{addr:04x}"
        ref = members[0]
        self._attr_supported_color_modes = ref.supported_color_modes
        self._attr_color_mode = ref.color_mode
        self._attr_min_color_temp_kelvin = ref.min_color_temp_kelvin
        self._attr_max_color_temp_kelvin = ref.max_color_temp_kelvin
        self._tid = 0
        self._verify_unsub = None
        self._verify_task: asyncio.Task | None = None

    async def async_added_to_hass(self) -> None:
        ids = [m.entity_id for m in self.members if m.entity_id]
        self.async_on_remove(async_track_state_change_event(self.hass, ids, self._member_changed))
        self.async_on_remove(self.proxy.add_connection_listener(self.async_write_ha_state))
        self.async_on_remove(self._cancel_verify)

    @callback
    def _member_changed(self, _event) -> None:
        self.async_write_ha_state()

    @property
    def available(self) -> bool:
        return self.proxy.connected and any(m.available for m in self.members)

    def _on_members(self) -> list[MeshLight]:
        return [m for m in self.members if m.available and m.is_on]

    @property
    def is_on(self) -> bool | None:
        return bool(self._on_members())

    @property
    def brightness(self) -> int | None:
        on = self._on_members()
        return max((m.brightness or 0) for m in on) if on else None

    @property
    def color_temp_kelvin(self) -> int | None:
        on = [m.color_temp_kelvin for m in self._on_members() if m.color_temp_kelvin]
        return round(sum(on) / len(on)) if on else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"entity_id": [m.entity_id for m in self.members], "mesh_group": f"{self.addr:#06x}"}

    def _next_tid(self) -> int:
        self._tid = (self._tid + 1) & 0xFF
        return self._tid

    async def _broadcast(self, op: int, params: bytes) -> None:
        acc = mc.encode_opcode(op) + params
        try:
            for i in range(self.REPEATS):
                await self.proxy.net.send_access(self.addr, acc)
                if i < self.REPEATS - 1:
                    await asyncio.sleep(0.05)
        except (TimeoutError, ConnectionError) as err:
            raise HomeAssistantError(f"{self.name}: mesh not reachable ({err})") from err

    @callback
    def _cancel_verify(self) -> None:
        if self._verify_unsub:
            self._verify_unsub()
            self._verify_unsub = None
        if self._verify_task and not self._verify_task.done():
            self._verify_task.cancel()
        self._verify_task = None

    def _after_command(self, kwargs: dict, on: bool) -> None:
        self._cancel_verify()
        for m in self.members:
            if m.available:
                m.apply_optimistic(on, kwargs)

        async def _verify() -> None:
            for m in self.members:
                if m.available:
                    await m.async_check(on, kwargs)

        @callback
        def _fire(_now) -> None:
            self._verify_unsub = None
            self._verify_task = self.hass.async_create_task(_verify())

        self._verify_unsub = async_call_later(self.hass, self.VERIFY_AFTER, _fire)

    async def async_turn_on(self, **kwargs: Any) -> None:
        """"On" goes first as one broadcast, so all members react at once. Lights
        keep their brightness/temperature while on, so those are only sent when they
        differ. If any member was off they are always sent (a Tuya light may come
        back with other values than it last reported); the off lights glide (1 s)."""
        tr = _transition(kwargs)
        if ATTR_COLOR_TEMP_KELVIN in kwargs:  # e.g. Adaptive Lighting asks for 2000 K
            kwargs[ATTR_COLOR_TEMP_KELVIN] = min(max(kwargs[ATTR_COLOR_TEMP_KELVIN], self.min_color_temp_kelvin),
                                                 self.max_color_temp_kelvin)
        was_off = [m for m in self.members if m.available and not m.is_on]
        on_now = [m for m in self.members if m.available]
        await self._broadcast(mc.OP_ONOFF_SET_UNACK, bytes([1, self._next_tid()]) + tr)
        adjust_tr = tr if ATTR_TRANSITION in kwargs or not was_off else _transition({ATTR_TRANSITION: 1})
        if ATTR_BRIGHTNESS in kwargs and (was_off or any(
                m.brightness is None or abs(m.brightness - kwargs[ATTR_BRIGHTNESS]) > 1 for m in on_now)):
            lightness = max(1, round(kwargs[ATTR_BRIGHTNESS] * 65535 / 255))
            await self._broadcast(mc.OP_LIGHTNESS_SET_UNACK, struct.pack("<HB", lightness, self._next_tid()) + adjust_tr)
        if (ATTR_COLOR_TEMP_KELVIN in kwargs and ColorMode.COLOR_TEMP in self.supported_color_modes
                and (was_off or any(m.color_temp_kelvin is None
                                    or abs(m.color_temp_kelvin - kwargs[ATTR_COLOR_TEMP_KELVIN]) > 30 for m in on_now))):
            value = self.members[0]._kelvin_to_mesh(kwargs[ATTR_COLOR_TEMP_KELVIN])
            await self._broadcast(mc.OP_CTL_TEMP_SET_UNACK, struct.pack("<HhB", value, 0, self._next_tid()) + adjust_tr)
        self._after_command(kwargs, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._broadcast(mc.OP_ONOFF_SET_UNACK, bytes([0, self._next_tid()]) + _transition(kwargs))
        self._after_command({k: v for k, v in kwargs.items() if k == ATTR_TRANSITION}, False)
