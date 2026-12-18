"""GATT Proxy connection to the mesh through Home Assistant's Bluetooth stack."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Callable

from bleak.backends.characteristic import BleakGATTCharacteristic
from bleak_retry_connector import BleakClientWithServiceCache, establish_connection

from homeassistant.components import bluetooth
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .meshcore import MeshNetwork, ProxySAR, StateStore, uuid16

_LOGGER = logging.getLogger(__name__)

PROXY_SERVICE = uuid16(0x1828)
DATA_IN = uuid16(0x2ADD)
DATA_OUT = uuid16(0x2ADE)
WATCH_PERIOD = 30  # s between link checks
WATCH_IDLE = 120   # s without any received PDU before the link is probed


def key_to_mac(key: str) -> str:
    return ":".join(key[i:i + 2] for i in range(0, 12, 2))


class MeshProxy:
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, store: StateStore) -> None:
        self.hass = hass
        self.entry = entry
        self.store = store
        self.net = MeshNetwork(store, self._send, run_io=hass.async_add_executor_job)
        self.client: BleakClientWithServiceCache | None = None
        self.proxy_node: str | None = None
        self._in_char: BleakGATTCharacteristic | None = None
        self._sar = ProxySAR()
        self._rxq: asyncio.Queue = asyncio.Queue()
        self._disconnected = asyncio.Event()
        self._conn_listeners: list[Callable[[], None]] = []
        self._task: asyncio.Task | None = None
        self._refreshers: list[Callable[[], object]] = []
        self._last_rx = 0.0
        self._probe = asyncio.Event()

    @property
    def connected(self) -> bool:
        return self.client is not None and self.client.is_connected

    def add_connection_listener(self, cb: Callable[[], None]) -> Callable[[], None]:
        self._conn_listeners.append(cb)
        return lambda: self._conn_listeners.remove(cb)

    def add_refresher(self, cb: Callable[[], object]) -> None:
        self._refreshers.append(cb)

    def request_probe(self) -> None:
        """A command or refresh got no answer: check the link now instead of waiting for the watchdog."""
        self._probe.set()

    def _notify_conn(self) -> None:
        for cb in list(self._conn_listeners):
            cb()

    # ------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self._task = self.entry.async_create_background_task(self.hass, self._run(), "sigmesh proxy")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
        if self.client:
            try:
                await self.client.disconnect()
            except Exception:  # noqa: BLE001
                pass
        self.client = None

    def _pick_node(self) -> tuple[str, object] | None:
        best = None
        for key in self.store.nodes:
            mac = key_to_mac(key)
            si = bluetooth.async_last_service_info(self.hass, mac, connectable=True)
            if not si or (PROXY_SERVICE not in si.service_uuids and PROXY_SERVICE not in si.service_data):
                continue
            if best is None or si.rssi > best[1].rssi:
                best = (key, si)
        return best

    async def _run(self) -> None:
        backoff = 5
        while True:
            try:
                picked = self._pick_node()
                if not picked:
                    _LOGGER.debug("no mesh node in range yet")
                    await asyncio.sleep(15)
                    continue
                key, si = picked
                await self._connect(key, si.device)
                backoff = 5
                consumer = asyncio.create_task(self._consume())
                try:
                    if not await self.net.set_filter_accept_all():
                        # The link is up on paper but nothing comes back (e.g. after the ESPHome
                        # proxy was reloaded): drop it and connect again.
                        raise RuntimeError(f"proxy filter status not received from {key}")
                    self._notify_conn()
                    self.hass.async_create_task(self.refresh_all())
                    await self._watch(key)
                finally:
                    consumer.cancel()
                    await self._drop()
                _LOGGER.info("mesh proxy %s disconnected", key)
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("mesh proxy connection failed: %s", err)
            self.client = None
            self.proxy_node = None
            self.net.fail_pending()
            self._notify_conn()
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30)

    async def _watch(self, key: str) -> None:
        """Return when the link is gone or has gone silent.

        Silent = nothing received for WATCH_IDLE s (or a command just failed) and the proxy
        does not answer a filter set either.
        """
        self._probe.clear()
        while not self._disconnected.is_set():
            waits = [asyncio.ensure_future(self._disconnected.wait()), asyncio.ensure_future(self._probe.wait())]
            try:
                await asyncio.wait(waits, timeout=WATCH_PERIOD, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for w in waits:
                    w.cancel()
            if self._disconnected.is_set():
                return
            probe = self._probe.is_set()
            self._probe.clear()
            if not probe and time.monotonic() - self._last_rx < WATCH_IDLE:
                continue
            ok = False
            try:
                ok = await self.net.set_filter_accept_all()
            except Exception as err:  # noqa: BLE001
                _LOGGER.debug("link probe failed: %s", err)
            if not ok:
                _LOGGER.warning("mesh proxy %s stopped answering, reconnecting", key)
                return

    async def _drop(self) -> None:
        client, self.client = self.client, None
        if client:
            try:
                await client.disconnect()
            except Exception:  # noqa: BLE001
                pass

    async def _connect(self, key: str, device) -> None:
        self._disconnected.clear()
        self._sar = ProxySAR()

        def _on_disconnect(_client) -> None:
            self._disconnected.set()

        client = await establish_connection(BleakClientWithServiceCache, device, f"sigmesh {key}",
                                            disconnected_callback=_on_disconnect, max_attempts=3)
        try:
            svc = client.services.get_service(PROXY_SERVICE)
            if svc is None:
                await client.clear_cache()
                raise RuntimeError("proxy service 0x1828 not found")
            self._in_char = svc.get_characteristic(DATA_IN)
            await client.start_notify(svc.get_characteristic(DATA_OUT), self._on_notify)
        except Exception:
            await client.disconnect()
            raise
        self.client = client
        self.proxy_node = key
        _LOGGER.info("connected to mesh through %s (mtu %s)", key, client.mtu_size)

    def _on_notify(self, _char, data: bytearray) -> None:
        self._last_rx = time.monotonic()
        r = self._sar.feed(bytes(data))
        if r:
            self._rxq.put_nowait(r)

    async def _consume(self) -> None:
        while True:
            typ, payload = await self._rxq.get()
            try:
                await self.net.on_proxy_pdu(typ, payload)
            except Exception:  # noqa: BLE001
                _LOGGER.exception("error handling mesh PDU")

    async def _send(self, typ: int, payload: bytes) -> None:
        client = self.client
        if not client or not client.is_connected or not self._in_char:
            raise ConnectionError("mesh proxy not connected")
        for part in ProxySAR.split(typ, payload, client.mtu_size - 3):
            await client.write_gatt_char(self._in_char, part, response=False)

    async def refresh_all(self, *_args) -> None:
        if not self.connected:
            return
        for cb in list(self._refreshers):
            try:
                await cb()
            except Exception as err:  # noqa: BLE001
                _LOGGER.debug("refresh failed: %s", err)
