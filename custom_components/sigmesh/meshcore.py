"""Bluetooth SIG Mesh core: crypto, state file, network/transport/access layers.

Pure Python (cryptography only), no Home Assistant imports, so the CLI can use it too.
The transport (a GATT Proxy connection) is supplied by the caller as an async
``send_proxy(pdu_type, payload)`` function; incoming proxy PDUs are fed to
``MeshNetwork.on_proxy_pdu``.
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import struct
import time
from typing import Awaitable, Callable

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.cmac import CMAC

PROVISIONER_ADDR = 0x7F00
SEQ_BLOCK = 256

# Proxy PDU types
PROXY_NETWORK, PROXY_BEACON, PROXY_CONFIG, PROXY_PROVISIONING = 0, 1, 2, 3

# Access opcodes
OP_ONOFF_GET, OP_ONOFF_SET, OP_ONOFF_STATUS = 0x8201, 0x8202, 0x8204
OP_LIGHTNESS_GET, OP_LIGHTNESS_SET, OP_LIGHTNESS_STATUS = 0x824B, 0x824C, 0x824E
OP_CTL_GET, OP_CTL_SET, OP_CTL_STATUS = 0x825D, 0x825E, 0x8260
OP_CTL_TEMP_RANGE_GET, OP_CTL_TEMP_RANGE_STATUS = 0x8262, 0x8263
OP_CTL_TEMP_SET, OP_CTL_TEMP_STATUS = 0x8264, 0x8266
OP_COMPOSITION_GET, OP_COMPOSITION_STATUS = 0x8008, 0x02
OP_APPKEY_ADD, OP_APPKEY_STATUS = 0x00, 0x8003
OP_MODEL_APP_BIND, OP_MODEL_APP_STATUS = 0x803D, 0x803E
OP_PUBLICATION_SET, OP_PUBLICATION_STATUS = 0x03, 0x8019
OP_SUBSCRIPTION_ADD, OP_SUBSCRIPTION_DELETE, OP_SUBSCRIPTION_STATUS = 0x801B, 0x801C, 0x801F
# Unacknowledged sets, used for group addresses
OP_ONOFF_SET_UNACK, OP_LIGHTNESS_SET_UNACK, OP_CTL_TEMP_SET_UNACK = 0x8203, 0x824D, 0x8265
GROUP_MODELS = (0x1000, 0x1300, 0x1303, 0x1306)

MODEL_ONOFF_SRV, MODEL_LIGHTNESS_SRV, MODEL_CTL_SRV = 0x1000, 0x1300, 0x1303
MODEL_CTL_TEMP_SRV, MODEL_HSL_SRV, MODEL_LEVEL_SRV = 0x1306, 0x1307, 0x1002
BIND_MODELS = {MODEL_ONOFF_SRV, MODEL_LEVEL_SRV, MODEL_LIGHTNESS_SRV, MODEL_CTL_SRV, MODEL_CTL_TEMP_SRV, MODEL_HSL_SRV}

SIG_MODEL_NAMES = {
    0x0000: "ConfigSrv", 0x0002: "HealthSrv", 0x1000: "GenOnOffSrv", 0x1002: "GenLevelSrv",
    0x1004: "GenDefTransSrv", 0x1006: "GenPowerOnOffSrv", 0x1007: "GenPowerOnOffSetupSrv",
    0x1203: "SceneSrv", 0x1204: "SceneSetupSrv", 0x1300: "LightnessSrv", 0x1301: "LightnessSetupSrv",
    0x1303: "CTLSrv", 0x1304: "CTLSetupSrv", 0x1306: "CTLTempSrv", 0x1307: "HSLSrv",
    0x1308: "HSLSetupSrv", 0x130A: "HSLHueSrv", 0x130B: "HSLSatSrv",
}


def uuid16(x: int) -> str:
    return f"0000{x:04x}-0000-1000-8000-00805f9b34fb"


# ---------------------------------------------------------------- crypto
def cmac(k: bytes, m: bytes) -> bytes:
    c = CMAC(algorithms.AES(k))
    c.update(m)
    return c.finalize()


def aes_ecb(k: bytes, m: bytes) -> bytes:
    e = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
    return e.update(m) + e.finalize()


def s1(m: bytes) -> bytes:
    return cmac(bytes(16), m)


def k1(n: bytes, salt: bytes, p: bytes) -> bytes:
    return cmac(cmac(salt, n), p)


def k2(n: bytes, p: bytes = b"\x00") -> tuple[int, bytes, bytes]:
    t = cmac(s1(b"smk2"), n)
    t1 = cmac(t, p + b"\x01")
    t2 = cmac(t, t1 + p + b"\x02")
    t3 = cmac(t, t2 + p + b"\x03")
    return t1[15] & 0x7F, t2, t3


def k3(n: bytes) -> bytes:
    return cmac(cmac(s1(b"smk3"), n), b"id64\x01")[8:]


def k4(n: bytes) -> int:
    return cmac(cmac(s1(b"smk4"), n), b"id6\x01")[15] & 0x3F


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def selftest() -> None:
    """Check primitives against Mesh Profile spec sample data (section 8.1)."""
    h = bytes.fromhex
    assert s1(b"test") == h("b73cefbd641ef2ea598c2b6efb62f79c"), "s1"
    assert k1(h("3216d1509884b533248541792b877f98"), h("2ba14ffa0df84a2831938d57d276cab4"),
              h("5a09d60797eeb4478aada59db3352a0d")) == h("f6ed15a8934afbe7d83e8dcb57fcf5d7"), "k1"
    assert k2(h("f7a2a44f8e8a8029064f173ddc1e2b00")) == (
        0x7F, h("9f589181a0f50de73c8070c7a6d27f46"), h("4c715bd4a64b938f99b453351653124f")), "k2"
    assert k3(h("f7a2a44f8e8a8029064f173ddc1e2b00")) == h("ff046958233db014"), "k3"
    assert k4(h("3216d1509884b533248541792b877f98")) == 0x38, "k4"


# ---------------------------------------------------------------- state file
class StateStore:
    """JSON state file with keys, nodes and the sequence number.

    Sequence numbers are reserved in blocks written ahead to the file, so the
    CLI and the integration never reuse a number even if both run.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        self.data: dict = {}
        self._seq = 0
        self._seq_end = 0

    def load(self, create: bool = False) -> dict:
        if not os.path.exists(self.path):
            if not create:
                raise FileNotFoundError(self.path)
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            self.data = {"netkey": secrets.token_hex(16), "appkey": secrets.token_hex(16), "iv_index": 0,
                         "seq": 0, "next_unicast": 0x0100, "nodes": {}}
            self.save()
        with open(self.path) as f:
            self.data = json.load(f)
        return self.data

    def save(self) -> None:
        tmp = self.path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(self.data, f, indent=1)
        os.replace(tmp, self.path)

    def update_node(self, key: str, **fields) -> None:
        """Re-read the file, merge fields into one node, write back."""
        with open(self.path) as f:
            fresh = json.load(f)
        fresh["nodes"].setdefault(key, {}).update(fields)
        self.data["nodes"] = fresh["nodes"]
        for k in ("next_unicast",):
            self.data[k] = max(self.data.get(k, 0), fresh.get(k, 0))
        self.data["seq"] = max(fresh.get("seq", 0), self._seq_end)
        self.save()

    def reserve_seq_block(self) -> None:
        with open(self.path) as f:
            fresh = json.load(f)
        start = max(fresh.get("seq", 0), self._seq)
        fresh["seq"] = start + SEQ_BLOCK
        self.data = fresh
        self.save()
        self._seq, self._seq_end = start, start + SEQ_BLOCK

    def seq_needs_block(self) -> bool:
        return self._seq >= self._seq_end

    def take_seq(self) -> int:
        s = self._seq
        self._seq += 1
        return s

    @property
    def nodes(self) -> dict:
        return self.data.get("nodes", {})


# ---------------------------------------------------------------- composition
def parse_composition(p: bytes) -> dict:
    page, cid, pid, vid, crpl, feat = struct.unpack("<BHHHHH", p[:11])
    i, els = 11, []
    while i < len(p):
        loc, ns, nv = struct.unpack("<HBB", p[i:i + 4])
        i += 4
        sig = [struct.unpack("<H", p[i + 2 * j:i + 2 * j + 2])[0] for j in range(ns)]
        i += 2 * ns
        ven = [struct.unpack("<I", p[i + 4 * j:i + 4 * j + 4])[0] for j in range(nv)]
        i += 4 * nv
        els.append({"sig": sig, "vendor": ven})
    return {"cid": cid, "pid": pid, "vid": vid, "crpl": crpl, "features": feat, "elements": els}


def encode_opcode(op: int) -> bytes:
    if op < 0x7F:
        return bytes([op])
    if op <= 0xFFFF:
        return op.to_bytes(2, "big")
    return op.to_bytes(3, "big")


# ---------------------------------------------------------------- network
StatusCallback = Callable[[int, int, bytes], None]


class MeshNetwork:
    """Network + lower/upper transport + access for one proxy connection."""

    def __init__(self, store: StateStore, send_proxy: Callable[[int, bytes], Awaitable[None]],
                 run_io: Callable[[Callable[[], None]], Awaitable[None]] | None = None) -> None:
        self.store = store
        self.send_proxy = send_proxy
        self.run_io = run_io
        d = store.data
        self.netkey = bytes.fromhex(d["netkey"])
        self.appkey = bytes.fromhex(d["appkey"])
        self.nid, self.ek, self.pk = k2(self.netkey)
        self.aid = k4(self.appkey)
        self.network_id = k3(self.netkey)
        self.iv = d.get("iv_index", 0)
        self.src = PROVISIONER_ADDR
        self.status_callbacks: list[StatusCallback] = []
        self._waiters: list[tuple[int, int | None, asyncio.Future, Callable[[bytes], bool] | None]] = []
        self._acks: dict[int, int] = {}
        self._segs: dict[tuple[int, int], dict] = {}
        self._proxy_status: asyncio.Future | None = None
        self._tx_lock = asyncio.Lock()

    # -- sequence numbers
    async def _seq(self) -> int:
        if self.store.seq_needs_block():
            if self.run_io:
                await self.run_io(self.store.reserve_seq_block)
            else:
                self.store.reserve_seq_block()
        return self.store.take_seq()

    # -- network PDU
    def _ivb(self) -> bytes:
        return self.iv.to_bytes(4, "big")

    def _net_pdu(self, ctl: int, ttl: int, seq: int, dst: int, transport: bytes, proxy: bool = False) -> bytes:
        sq, src = seq.to_bytes(3, "big"), self.src.to_bytes(2, "big")
        nonce = bytes([0x03 if proxy else 0x00, 0 if proxy else (ctl << 7) | ttl]) + sq + src + b"\0\0" + self._ivb()
        enc = AESCCM(self.ek, tag_length=8 if ctl else 4).encrypt(nonce, dst.to_bytes(2, "big") + transport, None)
        pecb = aes_ecb(self.pk, bytes(5) + self._ivb() + enc[:7])
        return bytes([((self.iv & 1) << 7) | self.nid]) + xor(bytes([(ctl << 7) | ttl]) + sq + src, pecb[:6]) + enc

    def _parse_net(self, pdu: bytes) -> dict | None:
        if len(pdu) < 14 or pdu[0] & 0x7F != self.nid:
            return None
        enc = pdu[7:]
        pecb = aes_ecb(self.pk, bytes(5) + self._ivb() + enc[:7])
        hdr = xor(pdu[1:7], pecb[:6])
        ctl = hdr[0] >> 7
        for ntype in (0x00, 0x03):
            nonce = bytes([ntype, 0 if ntype == 3 else hdr[0]]) + hdr[1:6] + b"\0\0" + self._ivb()
            try:
                plain = AESCCM(self.ek, tag_length=8 if ctl else 4).decrypt(nonce, enc, None)
            except Exception:  # noqa: BLE001 - wrong nonce type / not for us
                continue
            return {"ctl": ctl, "ttl": hdr[0] & 0x7F, "seq": int.from_bytes(hdr[1:4], "big"),
                    "src": int.from_bytes(hdr[4:6], "big"), "dst": int.from_bytes(plain[:2], "big"),
                    "tp": plain[2:], "proxy": ntype == 3}
        return None

    # -- receive path
    async def on_proxy_pdu(self, typ: int, data: bytes) -> None:
        if typ not in (PROXY_NETWORK, PROXY_CONFIG):
            return
        n = self._parse_net(data)
        if not n:
            return
        if n["proxy"]:
            if self._proxy_status and not self._proxy_status.done():
                self._proxy_status.set_result(n["tp"])
            return
        await self._lower(n)

    async def _lower(self, n: dict) -> None:
        tp = n["tp"]
        b0 = tp[0]
        seg = b0 >> 7
        if n["ctl"]:
            if not seg and (b0 & 0x7F) == 0x00 and len(tp) >= 7:
                seqzero = (struct.unpack(">H", tp[1:3])[0] >> 2) & 0x1FFF
                self._acks[seqzero] = struct.unpack(">I", tp[3:7])[0]
            return
        akf = (b0 >> 6) & 1
        if not seg:
            self._upper(n, akf, n["seq"], tp[1:], 0)
            return
        szmic = tp[1] >> 7
        seqzero = ((tp[1] & 0x7F) << 6) | (tp[2] >> 2)
        sego = ((tp[2] & 3) << 3) | (tp[3] >> 5)
        segn = tp[3] & 0x1F
        d = self._segs.setdefault((n["src"], seqzero), {"parts": {}, "done": False, "t": time.monotonic()})
        d["parts"][sego] = tp[4:]
        if len(d["parts"]) == segn + 1:
            await self._send_ctl(n["src"], b"\x00" + struct.pack(">HI", seqzero << 2, (1 << (segn + 1)) - 1))
            if not d["done"]:
                d["done"] = True
                seqauth = n["seq"] - ((n["seq"] - seqzero) & 0x1FFF)
                self._upper(n, akf, seqauth, b"".join(d["parts"][i] for i in range(segn + 1)), szmic)
        # forget old partial messages
        now = time.monotonic()
        for k in [k for k, v in self._segs.items() if now - v["t"] > 30]:
            del self._segs[k]

    def node_for_addr(self, addr: int) -> dict | None:
        for v in self.store.nodes.values():
            if v["unicast"] <= addr < v["unicast"] + max(v.get("elements", 1), 1):
                return v
        return None

    def _upper(self, n: dict, akf: int, seqauth: int, up: bytes, szmic: int) -> None:
        if akf:
            key = self.appkey
        else:
            node = self.node_for_addr(n["src"])
            if not node:
                return
            key = bytes.fromhex(node["devkey"])
        nonce = bytes([0x01 if akf else 0x02, szmic << 7]) + (seqauth & 0xFFFFFF).to_bytes(3, "big") + \
            n["src"].to_bytes(2, "big") + n["dst"].to_bytes(2, "big") + self._ivb()
        try:
            acc = AESCCM(key, tag_length=8 if szmic else 4).decrypt(nonce, up, None)
        except Exception:  # noqa: BLE001
            return
        if acc[0] >> 7 == 0:
            op, par = acc[0], acc[1:]
        elif acc[0] >> 6 == 2:
            op, par = int.from_bytes(acc[:2], "big"), acc[2:]
        else:
            op, par = int.from_bytes(acc[:3], "big"), acc[3:]
        for w in list(self._waiters):
            wop, wsrc, fut, accept = w
            if wop == op and (wsrc is None or wsrc == n["src"]) and not fut.done() and (accept is None or accept(par)):
                fut.set_result(par)
                self._waiters.remove(w)
                break
        for cb in self.status_callbacks:
            cb(n["src"], op, par)

    # -- send path
    async def _send_ctl(self, dst: int, tp: bytes) -> None:
        await self.send_proxy(PROXY_NETWORK, self._net_pdu(1, 4, await self._seq(), dst, tp))

    async def set_filter_accept_all(self, timeout: float = 5) -> bool:
        """Proxy filter: reject list (empty) = forward everything to us."""
        loop = asyncio.get_running_loop()
        self._proxy_status = loop.create_future()
        await self.send_proxy(PROXY_CONFIG, self._net_pdu(1, 0, await self._seq(), 0, b"\x00\x01", proxy=True))
        try:
            await asyncio.wait_for(self._proxy_status, timeout)
            return True
        except asyncio.TimeoutError:
            return False

    async def send_access(self, dst: int, acc: bytes, devkey: bytes | None = None, ttl: int = 4) -> None:
        async with self._tx_lock:
            akf = 0 if devkey else 1
            aid = 0 if devkey else self.aid
            key = devkey or self.appkey
            seq = await self._seq()
            nonce = bytes([0x02 if devkey else 0x01, 0]) + seq.to_bytes(3, "big") + \
                self.src.to_bytes(2, "big") + dst.to_bytes(2, "big") + self._ivb()
            up = AESCCM(key, tag_length=4).encrypt(nonce, acc, None)
            if len(up) <= 15:
                await self.send_proxy(PROXY_NETWORK, self._net_pdu(0, ttl, seq, dst, bytes([(akf << 6) | aid]) + up))
                return
            seqzero = seq & 0x1FFF
            chunks = [up[i:i + 12] for i in range(0, len(up), 12)]
            segn = len(chunks) - 1
            pdus = [bytes([0x80 | (akf << 6) | aid, seqzero >> 6, ((seqzero & 0x3F) << 2) | (i >> 3),
                           ((i & 7) << 5) | segn]) + ch for i, ch in enumerate(chunks)]
            full = (1 << len(pdus)) - 1
            self._acks.pop(seqzero, None)
            for attempt in range(4):
                for i, p in enumerate(pdus):
                    if self._acks.get(seqzero, 0) >> i & 1:
                        continue
                    s = seq if (i == 0 and attempt == 0) else await self._seq()
                    await self.send_proxy(PROXY_NETWORK, self._net_pdu(0, ttl, s, dst, p))
                for _ in range(20):
                    if self._acks.get(seqzero, 0) == full:
                        return
                    await asyncio.sleep(0.1)
            raise TimeoutError("segmented message not acknowledged")

    async def request(self, dst: int, acc: bytes, reply_op: int, devkey: bytes | None = None,
                      timeout: float = 5, retries: int = 1, reply_src: int | None = None,
                      accept: Callable[[bytes], bool] | None = None) -> bytes:
        """Send and wait for reply_op from dst. `accept` filters replies, so a late
        status published for an earlier change is not taken as the answer."""
        loop = asyncio.get_running_loop()
        last: Exception | None = None
        for _ in range(retries + 1):
            fut = loop.create_future()
            w = (reply_op, reply_src if reply_src is not None else dst, fut, accept)
            self._waiters.append(w)
            try:
                await self.send_access(dst, acc, devkey)
                return await asyncio.wait_for(fut, timeout)
            except (asyncio.TimeoutError, TimeoutError) as e:
                last = e
            finally:
                if w in self._waiters:
                    self._waiters.remove(w)
        raise TimeoutError(f"no reply {reply_op:#x} from {dst:#06x}") from last

    def fail_pending(self) -> None:
        for _, _, fut, _ in self._waiters:
            if not fut.done():
                fut.set_exception(ConnectionError("proxy disconnected"))
        self._waiters.clear()


class ProxySAR:
    """Proxy PDU segmentation and reassembly."""

    def __init__(self) -> None:
        self._rx = b""

    def feed(self, data: bytes) -> tuple[int, bytes] | None:
        sar, typ = data[0] >> 6, data[0] & 0x3F
        if sar in (0, 1):
            self._rx = b""
        self._rx += data[1:]
        if sar in (0, 3):
            out, self._rx = self._rx, b""
            return typ, out
        return None

    @staticmethod
    def split(typ: int, payload: bytes, max_len: int) -> list[bytes]:
        mx = max(max_len - 1, 19)
        if len(payload) <= mx:
            return [bytes([typ]) + payload]
        chunks = [payload[i:i + mx] for i in range(0, len(payload), mx)]
        return [bytes([((1 if i == 0 else 3 if i == len(chunks) - 1 else 2) << 6) | typ]) + ch
                for i, ch in enumerate(chunks)]
