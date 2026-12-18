"""Command-line tool: provision and configure SIG Mesh nodes through an ESPHome Bluetooth proxy.

Runs inside the Home Assistant container (it has aioesphomeapi and cryptography):

  podman exec -e HA_TOKEN="$(cat token)" homeassistant python /config/custom_components/sigmesh/cli.py <command> [args]

HA_TOKEN (a long-lived HA token) lets the tool reload the proxy's ESPHome entry when it is done:
the proxy feeds advertisements to one API client only, so HA stops scanning while/after we use it.

Commands:
  selftest                   check crypto against Mesh spec sample data
  scan [secs]                list mesh nodes the proxy hears (UNPROVISIONED / ours / foreign)
  provision <MAC> <name>     provision an unprovisioned node (advertising 0x1827) into our network
  configure <MAC>            read composition data, add the AppKey, bind light models, set publication
  adopt [secs] [MAC...]      provision + configure every unprovisioned node heard (names from names.json
                             next to the state file: {"DC:23:..": "Corridor1"})
  group <addr> <name> <MAC...|all>  subscribe nodes to a group address (C000-FEFF); HA gets a group light
  raw <MAC> <dst:hex>...     send raw access messages (prefix dev: for device key), print replies
  get <MAC>                  read OnOff / Lightness / CTL state
  onoff <MAC> <0|1>          Generic OnOff Set

The proxy is taken from the ESPHome config entry given by --esphome <entry_id or title part>
(default: the first ESPHome entry with Bluetooth proxy support). Keys and nodes live in the
state file (--state, default /config/sigmesh/state.json, mode 600). Never print that file.

A node holds only one GATT connection: while the integration is connected through a node,
`configure`/`get`/`onoff` on that node can fail. Disable the integration entry first, or use
it once more lights are in the mesh.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import meshcore as mc  # noqa: E402

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # noqa: E402

PROV_ERR = {1: "invalid PDU", 2: "invalid format", 3: "unexpected PDU", 4: "confirmation failed",
            5: "out of resources", 6: "decryption failed", 7: "unexpected error", 8: "cannot assign addresses"}


def mac_key(mac: str) -> str:
    return mac.replace(":", "").upper()


# ---------------------------------------------------------------- ESPHome proxy
async def esp_client(which: str | None):
    from aioesphomeapi import APIClient

    entries = [e for e in json.load(open("/config/.storage/core.config_entries"))["data"]["entries"]
               if e["domain"] == "esphome" and not e.get("disabled_by")]
    if which:
        entries = [e for e in entries if e["entry_id"] == which or which.lower() in e["title"].lower()]
    last = None
    for e in entries:
        d = e["data"]
        c = APIClient(d["host"], d.get("port", 6053), d.get("password") or "", noise_psk=d.get("noise_psk") or None)
        try:
            await c.connect(login=True)
            info = await c.device_info()
        except Exception as err:  # noqa: BLE001
            last = err
            continue
        flags = info.bluetooth_proxy_feature_flags_compat(c.api_version)
        if not flags & 2:  # ACTIVE_CONNECTIONS
            await c.disconnect()
            continue
        c._flags = flags
        c._entry_id = e["entry_id"]
        # The proxy answers connection requests only for the client that is
        # subscribed to advertisements, so keep one subscription for the session.
        c._adv_listeners = []
        c.subscribe_bluetooth_le_raw_advertisements(lambda r: [f(r) for f in list(c._adv_listeners)])
        print(f"proxy: {e['title']} ({d['host']})")
        return c
    sys.exit(f"no usable ESPHome Bluetooth proxy found ({last})")


def parse_ad(data: bytes) -> dict[int, bytes]:
    out, i = {}, 0
    while i < len(data):
        ln = data[i]
        if ln == 0 or i + 1 + ln > len(data):
            break
        t, v = data[i + 1], bytes(data[i + 2:i + 1 + ln])
        i += 1 + ln
        if t == 0x16 and len(v) >= 2:
            out[struct.unpack("<H", v[:2])[0]] = v[2:]
    return out


async def scan(c, secs: float, want: str | None = None) -> dict:
    found: dict = {}
    done = asyncio.Event()

    def cb(resp):
        for a in resp.advertisements:
            sd = parse_ad(a.data)
            if 0x1827 in sd or 0x1828 in sd:
                mac = f"{a.address:012X}"
                f = found.setdefault(mac, {"rssi": a.rssi, "type": a.address_type, "sd": {}})
                f["rssi"] = a.rssi
                f["sd"].update(sd)
                if want and mac == want:
                    done.set()

    c._adv_listeners.append(cb)
    try:
        await asyncio.wait_for(done.wait(), secs)
    except asyncio.TimeoutError:
        pass
    c._adv_listeners.remove(cb)
    return found


class Link:
    """GATT link carrying proxy PDUs for service 0x1827 (provisioning) or 0x1828 (proxy)."""

    def __init__(self, c, key: str, addr_type: int) -> None:
        self.c, self.addr, self.addr_type = c, int(key, 16), addr_type
        self.q: asyncio.Queue = asyncio.Queue()
        self.sar = mc.ProxySAR()
        self.mtu = 23
        self.connected = False

    async def open(self, service: int) -> None:
        ev = asyncio.Event()

        def st(connected, mtu, err):
            self.connected = connected
            if connected:
                self.mtu = mtu or 23
            else:
                self.q.put_nowait(None)
            ev.set()

        try:
            await self.c.bluetooth_device_clear_cache(self.addr)
        except Exception:  # noqa: BLE001
            pass
        await self.c.bluetooth_device_connect(self.addr, st, timeout=30, feature_flags=self.c._flags,
                                              has_cache=False, address_type=self.addr_type)
        await asyncio.wait_for(ev.wait(), 10)
        if not self.connected:
            raise RuntimeError("connect failed")
        svcs = await self.c.bluetooth_gatt_get_services(self.addr)
        s = [x for x in svcs.services if x.uuid.lower() == mc.uuid16(service)]
        if not s:
            raise RuntimeError(f"service {service:04x} not found")
        chars = {ch.uuid.lower(): ch for ch in s[0].characteristics}
        din, dout = (0x2ADB, 0x2ADC) if service == 0x1827 else (0x2ADD, 0x2ADE)
        self.h_in = chars[mc.uuid16(din)].handle
        out = chars[mc.uuid16(dout)]
        await self.c.bluetooth_gatt_start_notify(self.addr, out.handle, self._notify)
        cccd = [d for d in out.descriptors if d.uuid.lower() == mc.uuid16(0x2902)]
        if cccd:
            await self.c.bluetooth_gatt_write_descriptor(self.addr, cccd[0].handle, b"\x01\x00")
        print(f"connected, mtu {self.mtu}")

    def _notify(self, _handle, data) -> None:
        r = self.sar.feed(bytes(data))
        if r:
            self.q.put_nowait(r)

    async def send(self, typ: int, payload: bytes) -> None:
        for part in mc.ProxySAR.split(typ, payload, self.mtu - 3):
            await self.c.bluetooth_gatt_write(self.addr, self.h_in, part, False)

    async def recv(self, timeout: float = 10):
        r = await asyncio.wait_for(self.q.get(), timeout)
        if r is None:
            raise RuntimeError("disconnected")
        return r

    async def close(self) -> None:
        try:
            await self.c.bluetooth_device_disconnect(self.addr)
        except Exception as e:  # noqa: BLE001
            print("disconnect:", e)


# ---------------------------------------------------------------- provisioning
async def provision(c, store: mc.StateStore, mac: str, name: str, seen: dict | None = None) -> None:
    key = mac_key(mac)
    if seen is None:
        found = await scan(c, 30, key)
        if key not in found or 0x1827 not in found[key]["sd"]:
            sys.exit(f"{key} not heard as unprovisioned (0x1827) within 30 s; power-cycle it to reopen pairing")
        seen = found[key]
    found = {key: seen}
    print("found", key, name, "rssi", found[key]["rssi"])
    link = Link(c, key, found[key]["type"])
    await link.open(0x1827)

    async def rx(expect: int) -> bytes:
        typ, pdu = await link.recv(30)
        if typ != mc.PROXY_PROVISIONING:
            raise RuntimeError(f"unexpected proxy type {typ}")
        if pdu[0] == 0x09:
            raise RuntimeError(f"provisioning failed: {PROV_ERR.get(pdu[1], pdu[1])}")
        if pdu[0] != expect:
            raise RuntimeError(f"expected prov PDU {expect}, got {pdu.hex()}")
        return pdu[1:]

    async def tx(t: int, body: bytes) -> None:
        await link.send(mc.PROXY_PROVISIONING, bytes([t]) + body)

    try:
        invite = b"\x00"
        await tx(0x00, invite)
        caps = await rx(0x01)
        nel, alg, pkt, soob, osz, oact, isz, iact = struct.unpack(">BHBBBHBH", caps)
        print(f"capabilities: elements={nel} algorithms={alg:#x} static_oob={soob} output_oob={osz} input_oob={isz}")
        start = bytes(5)  # FIPS P-256, no OOB public key, No OOB authentication
        await tx(0x02, start)
        priv = ec.generate_private_key(ec.SECP256R1())
        pn = priv.public_key().public_numbers()
        mypub = pn.x.to_bytes(32, "big") + pn.y.to_bytes(32, "big")
        await tx(0x03, mypub)
        devpub = await rx(0x03)
        dk = ec.EllipticCurvePublicNumbers(int.from_bytes(devpub[:32], "big"), int.from_bytes(devpub[32:], "big"),
                                           ec.SECP256R1()).public_key()
        shared = priv.exchange(ec.ECDH(), dk)
        conf_salt = mc.s1(invite + caps + start + mypub + devpub)
        conf_key = mc.k1(shared, conf_salt, b"prck")
        auth, rand_p = bytes(16), secrets.token_bytes(16)
        await tx(0x05, mc.cmac(conf_key, rand_p + auth))
        conf_d = await rx(0x05)
        await tx(0x06, rand_p)
        rand_d = await rx(0x06)
        if mc.cmac(conf_key, rand_d + auth) != conf_d:
            raise RuntimeError("device confirmation mismatch")
        prov_salt = mc.s1(conf_salt + rand_p + rand_d)
        skey = mc.k1(shared, prov_salt, b"prsk")
        snonce = mc.k1(shared, prov_salt, b"prsn")[3:]
        devkey = mc.k1(shared, prov_salt, b"prdk")
        store.load()
        unicast = store.data["next_unicast"]
        data = bytes.fromhex(store.data["netkey"]) + struct.pack(">HBIH", 0, 0, store.data["iv_index"], unicast)
        await tx(0x07, AESCCM(skey, tag_length=8).encrypt(snonce, data, None))
        await rx(0x08)
        store.data["next_unicast"] = (unicast + max(nel, 1) + 0x0F) & ~0x0F
        store.update_node(key, name=name, unicast=unicast, elements=nel, devkey=devkey.hex(),
                          addr_type=found[key]["type"], provisioned=time.strftime("%Y-%m-%d %H:%M:%S"))
        print(f"provisioned {name} as {unicast:#06x} ({nel} elements). Next: configure {mac}")
    finally:
        await link.close()


# ---------------------------------------------------------------- connected node commands
async def connect_node(c, store: mc.StateStore, mac: str):
    """Connect to the mesh for talking to `mac`: through that node, else through another of ours."""
    key = mac_key(mac)
    node = store.nodes[key]
    found = await scan(c, 20, key)
    others = sorted((k for k, v in found.items() if k != key and k in store.nodes and 0x1828 in v["sd"]),
                    key=lambda k: -found[k]["rssi"])
    link = None
    for cand in ([key] if key in found else []) + others[:3]:
        print("connecting through", cand, store.nodes[cand].get("name"), "rssi", found[cand]["rssi"])
        link = Link(c, cand, store.nodes[cand].get("addr_type", 0))
        try:
            await link.open(0x1828)
            break
        except Exception as err:  # noqa: BLE001
            print("  failed:", err)
            await link.close()
            link = None
    if link is None:
        raise RuntimeError("no node of our mesh reachable")
    net = mc.MeshNetwork(store, link.send)

    async def pump():
        while True:
            try:
                typ, data = await link.recv(3600)
            except Exception:  # noqa: BLE001
                net.fail_pending()
                return
            await net.on_proxy_pdu(typ, data)

    net._pump = asyncio.create_task(pump())
    print("proxy filter:", "ok" if await net.set_filter_accept_all() else "no status")
    return net, link, node


async def configure(c, store, mac):
    net, link, node = await connect_node(c, store, mac)
    dk, ua = bytes.fromhex(node["devkey"]), node["unicast"]
    try:
        comp = mc.parse_composition(await net.request(ua, b"\x80\x08\x00", mc.OP_COMPOSITION_STATUS, devkey=dk, timeout=15))
        print(f"composition: cid={comp['cid']:#06x} pid={comp['pid']:#06x} vid={comp['vid']:#06x} features={comp['features']:#x}")
        for i, e in enumerate(comp["elements"]):
            print(f"  element {i} ({ua + i:#06x}): " + ", ".join(f"{s:#06x} {mc.SIG_MODEL_NAMES.get(s, '')}" for s in e["sig"])
                  + ("; vendor " + ", ".join(f"{v:#010x}" for v in e["vendor"]) if e["vendor"] else ""))
        p = await net.request(ua, b"\x00" + (0).to_bytes(3, "little") + net.appkey, mc.OP_APPKEY_STATUS, devkey=dk, timeout=15)
        print("AppKey add status", p[0], "(0 = ok, 6 = already present)")
        bound = []
        for i, e in enumerate(comp["elements"]):
            for s in e["sig"]:
                if s in mc.BIND_MODELS:
                    p = await net.request(ua, b"\x80\x3D" + struct.pack("<HHH", ua + i, 0, s), mc.OP_MODEL_APP_STATUS, devkey=dk)
                    print(f"  bind {s:#06x} on element {i}: status {p[0]}")
                    if p[0] == 0:
                        bound.append([ua + i, s])
            for v in e["vendor"]:
                p = await net.request(ua, b"\x80\x3D" + struct.pack("<HHI", ua + i, 0, v), mc.OP_MODEL_APP_STATUS, devkey=dk)
                print(f"  bind vendor {v:#010x} on element {i}: status {p[0]}")
        # Publish state changes to us, so HA sees wall-switch / power changes at once.
        for addr, mod in bound:
            if mod in (mc.MODEL_ONOFF_SRV, mc.MODEL_LIGHTNESS_SRV, mc.MODEL_CTL_SRV, mc.MODEL_CTL_TEMP_SRV):
                par = struct.pack("<HHHBBBH", addr, mc.PROVISIONER_ADDR, 0, 5, 0, 0, mod)
                try:
                    p = await net.request(ua, b"\x03" + par, mc.OP_PUBLICATION_STATUS, devkey=dk)
                    print(f"  publish {mod:#06x} -> {mc.PROVISIONER_ADDR:#06x}: status {p[0]}")
                except TimeoutError:
                    print(f"  publish {mod:#06x}: no answer")
        rng = None
        if any(m == mc.MODEL_CTL_SRV for _a, m in bound):
            try:
                p = await net.request(ua, b"\x82\x62", mc.OP_CTL_TEMP_RANGE_STATUS, retries=0)
                lo, hi = struct.unpack("<HH", p[1:5])
                print(f"CTL temperature range: {lo}-{hi} K (status {p[0]})")
                if p[0] == 0 and 800 <= lo < hi <= 20000:
                    rng = [lo, hi]
            except TimeoutError:
                print("CTL temperature range: no answer (integration uses its default)")
        store.update_node(mac_key(mac), composition=comp, bound=bound, **({"temp_range": rng} if rng else {}))
        print("saved. Reload the SIG Mesh integration entry to get the light entity.")
    finally:
        await link.close()


async def get(c, store, mac):
    net, link, node = await connect_node(c, store, mac)
    ua = node["unicast"]
    try:
        print("OnOff:", (await net.request(ua, b"\x82\x01", mc.OP_ONOFF_STATUS)).hex())
        for addr, mod in node.get("bound", []):
            if mod == mc.MODEL_LIGHTNESS_SRV:
                print("Lightness:", (await net.request(addr, b"\x82\x4B", mc.OP_LIGHTNESS_STATUS)).hex())
            if mod == mc.MODEL_CTL_SRV:
                print("CTL:", (await net.request(addr, b"\x82\x5D", mc.OP_CTL_STATUS)).hex())
    finally:
        await link.close()


async def onoff(c, store, mac, val):
    net, link, node = await connect_node(c, store, mac)
    try:
        p = await net.request(node["unicast"], b"\x82\x02" + bytes([val, secrets.randbelow(256)]), mc.OP_ONOFF_STATUS)
        print("OnOff status:", p.hex())
    finally:
        await link.close()


def load_names(path: str) -> dict:
    try:
        with open(path) as f:
            return {mac_key(k): v for k, v in json.load(f).items()}
    except FileNotFoundError:
        return {}


async def adopt(c, store, secs: float, names: dict, only: list[str]) -> None:
    """Provision every unprovisioned node heard, then configure them all."""
    found = await scan(c, secs)
    todo = sorted(((k, v) for k, v in found.items() if 0x1827 in v["sd"] and (not only or k in only)),
                  key=lambda kv: -kv[1]["rssi"])
    if not todo:
        print("no unprovisioned nodes heard")
        return
    print("unprovisioned:", ", ".join(f"{k} {names.get(k, '?')} {v['rssi']}" for k, v in todo))
    done = []
    for key, seen in todo:
        name = names.get(key, f"Mesh {key[-4:]}")
        try:
            await provision(c, store, key, name, seen)
            done.append(key)
        except Exception as err:  # noqa: BLE001
            print(f"  provisioning {key} {name} failed: {err}")
    await asyncio.sleep(5)
    for key in done:
        for attempt in range(2):
            try:
                await configure(c, store, key)
                break
            except Exception as err:  # noqa: BLE001
                print(f"  configure {key} failed (attempt {attempt + 1}): {err}")
                await asyncio.sleep(5)
    print(f"adopted {len(done)} of {len(todo)}. Reload the SIG Mesh integration entry.")


async def group(c, store, gaddr: str, name: str, macs: list[str]) -> None:
    """Subscribe the light models of the given nodes (or 'all') to a group address."""
    g = int(gaddr, 16)
    if not 0xC000 <= g <= 0xFEFF:
        sys.exit("group address must be 0xC000..0xFEFF")
    keys = list(store.nodes) if macs == ["all"] else [mac_key(m) for m in macs]
    net, link, _ = await connect_node(c, store, keys[0])
    try:
        for key in keys:
            node = store.nodes[key]
            dk, ua = bytes.fromhex(node["devkey"]), node["unicast"]
            ok = True
            for addr, mod in node.get("bound", []):
                if mod not in mc.GROUP_MODELS:
                    continue
                try:
                    p = await net.request(ua, mc.encode_opcode(mc.OP_SUBSCRIPTION_ADD) + struct.pack("<HHH", addr, g, mod),
                                          mc.OP_SUBSCRIPTION_STATUS, devkey=dk, retries=2)
                    ok &= p[0] == 0
                    print(f"  {node.get('name', key)}: subscribe {mod:#06x} to {g:#06x}: status {p[0]}")
                except TimeoutError:
                    ok = False
                    print(f"  {node.get('name', key)}: subscribe {mod:#06x}: no answer")
            if ok:
                groups = sorted(set(node.get("groups", [])) | {f"{g:04x}"})
                store.update_node(key, groups=groups)
        store.load()
        store.data.setdefault("groups", {})[f"{g:04x}"] = {"name": name}
        store.save()
        print("saved. Reload the SIG Mesh integration entry to get the group light.")
    finally:
        await link.close()


async def raw(c, store, mac, msgs):
    """Send access messages (dst:hexpayload, 'dev:' prefix = device key) and print every reply for 3 s each."""
    net, link, node = await connect_node(c, store, mac)
    net.status_callbacks.append(lambda src, op, p: print(f"  <- {src:#06x} op {op:#06x} {p.hex()}"))
    try:
        for m in msgs:
            dev = m.startswith("dev:")
            dst, hx = m.removeprefix("dev:").split(":")
            print(f"-> {dst} {hx}")
            await net.send_access(int(dst, 16), bytes.fromhex(hx),
                                  devkey=bytes.fromhex(node["devkey"]) if dev else None)
            await asyncio.sleep(3)
    finally:
        await link.close()


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", default="/config/sigmesh/state.json")
    ap.add_argument("--esphome", default=None)
    ap.add_argument("cmd")
    ap.add_argument("args", nargs="*")
    a = ap.parse_args()
    mc.selftest()
    if a.cmd == "selftest":
        print("selftest ok")
        return
    store = mc.StateStore(a.state)
    store.load(create=True)
    c = await esp_client(a.esphome)
    try:
        if a.cmd == "scan":
            f = await scan(c, float(a.args[0]) if a.args else 20)
            nid = mc.k3(bytes.fromhex(store.data["netkey"]))
            for mac, v in sorted(f.items()):
                sd = v["sd"]
                tag = "UNPROVISIONED" if 0x1827 in sd else ""
                if 0x1828 in sd:
                    b = sd[0x1828]
                    tag += " ours" if b[:1] == b"\x00" and b[1:9] == nid else (
                        " ours?(node identity)" if b[:1] == b"\x01" else " foreign")
                name = store.nodes.get(mac, {}).get("name", "")
                print(mac, v["rssi"], tag, name)
        elif a.cmd == "provision":
            await provision(c, store, a.args[0], a.args[1])
        elif a.cmd == "configure":
            await configure(c, store, a.args[0])
        elif a.cmd == "get":
            await get(c, store, a.args[0])
        elif a.cmd == "adopt":
            names = load_names(os.path.join(os.path.dirname(a.state), "names.json"))
            await adopt(c, store, float(a.args[0]) if a.args else 40, names, [mac_key(m) for m in a.args[1:]])
        elif a.cmd == "group":
            await group(c, store, a.args[0], a.args[1], a.args[2:])
        elif a.cmd == "raw":
            await raw(c, store, a.args[0], a.args[1:])
        elif a.cmd == "onoff":
            await onoff(c, store, a.args[0], int(a.args[1]))
        else:
            ap.print_help()
    finally:
        await c.disconnect()
        await restore_ha_scanner(c)


async def restore_ha_scanner(c) -> None:
    """The proxy feeds advertisements to one API client only. After we used it,
    HA's scanner gets nothing until its ESPHome entry is reloaded."""
    token = os.environ.get("HA_TOKEN")
    entry = getattr(c, "_entry_id", None)
    if not entry:
        return
    if not token:
        print(f"NOTE: reload the ESPHome entry {entry} in HA (or pass -e HA_TOKEN=...) so HA scans again")
        return
    import aiohttp
    async with aiohttp.ClientSession() as s:
        async with s.post(f"http://localhost:8123/api/config/config_entries/entry/{entry}/reload",
                          headers={"Authorization": f"Bearer {token}"}) as r:
            print("reloaded ESPHome entry in HA:", r.status)


if __name__ == "__main__":
    asyncio.run(main())
