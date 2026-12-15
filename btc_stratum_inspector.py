#!/usr/bin/env python3
"""
BTC Stratum Inspector
=====================

Transparency tool for Bitcoin miners. Connects to a mining pool via Stratum v1
(TCP or TLS), captures a mining.notify job, reconstructs the coinbase
transaction, and decodes it in detail so you can see who gets paid.

Similar in spirit to bch-stratum-inspector, but focused on Bitcoin (BTC) and
more detailed around the coinbase, outputs, witness commitment, and template.

Zero dependencies: Python 3 standard library only.

Usage examples:
  python btc_stratum_inspector.py --list
  python btc_stratum_inspector.py --host solo.ckpool.org --port 3333
  python btc_stratum_inspector.py --host btc.example.com --port 3333 --tls
  python btc_stratum_inspector.py foundry --json
  python btc_stratum_inspector.py --host pool.example.com --port 3333 --worker bc1q...
"""

from __future__ import annotations

import argparse
import binascii
import hashlib
import ipaddress
import json
import socket
import ssl
import struct
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

VERSION = "0.1.0"

# A small set of public/example endpoints. Pools change; use --host/--port for
# anything not listed. Inclusion is not an endorsement.
POOLS: Dict[str, Dict[str, Any]] = {
    "ckpool-solo": {
        "host": "solo.ckpool.org",
        "port": 3333,
        "tls": False,
        "note": "Public solo pool endpoint (example)",
    },
    "public-pool": {
        "host": "public-pool.io",
        "port": 3333,
        "tls": False,
        "note": "Public pool endpoint (example)",
    },
    "braiins": {
        "host": "stratum.braiins.com",
        "port": 3333,
        "tls": False,
        "note": "Pool endpoint (example; requires valid worker)",
    },
}

DEFAULT_WORKER = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"  # BIP173 example
DEFAULT_PASSWORD = "x"
USER_AGENT = f"btc-stratum-inspector/{VERSION}"

# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr)


def b2h(b: bytes) -> str:
    return binascii.hexlify(b).decode()


def h2b(h: str) -> bytes:
    h = h.strip()
    if h.startswith("0x") or h.startswith("0X"):
        h = h[2:]
    if len(h) % 2:
        h = "0" + h
    return binascii.unhexlify(h)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash256(b: bytes) -> bytes:
    return sha256(sha256(b))


def ripemd160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", b).digest()


def hash160(b: bytes) -> bytes:
    return ripemd160(sha256(b))


def reverse_hex(h: str) -> str:
    return b2h(h2b(h)[::-1])


def chunked(h: str, n: int = 8) -> List[str]:
    return [h[i : i + n] for i in range(0, len(h), n)]


def le_u16(b: bytes) -> int:
    return struct.unpack("<H", b)[0]


def le_u32(b: bytes) -> int:
    return struct.unpack("<I", b)[0]


def le_u64(b: bytes) -> int:
    return struct.unpack("<Q", b)[0]


def varint(data: bytes, off: int) -> Tuple[int, int]:
    if off >= len(data):
        raise ValueError("varint: out of range")
    prefix = data[off]
    if prefix < 0xFD:
        return prefix, 1
    if prefix == 0xFD:
        if off + 3 > len(data):
            raise ValueError("varint: truncated 0xfd")
        return le_u16(data[off + 1 : off + 3]), 3
    if prefix == 0xFE:
        if off + 5 > len(data):
            raise ValueError("varint: truncated 0xfe")
        return le_u32(data[off + 1 : off + 5]), 5
    if off + 9 > len(data):
        raise ValueError("varint: truncated 0xff")
    return le_u64(data[off + 1 : off + 9]), 9


def encode_varint(n: int) -> bytes:
    if n < 0:
        raise ValueError("varint must be non-negative")
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def sat_to_btc(sat: int) -> str:
    sign = "-" if sat < 0 else ""
    sat = abs(sat)
    whole = sat // 100_000_000
    frac = sat % 100_000_000
    return f"{sign}{whole}.{frac:08d}"


COIN_UNITS = {"BTC": "BTC", "DGB": "DGB", "BCH": "BCH", "XEC": "XEC"}
# eCash redenominated: 1 XEC = 100 sat (2 decimals). The others use 8.
COIN_DECIMALS = {"XEC": 2}


def coin_unit(coin: Optional[str]) -> str:
    return COIN_UNITS.get((coin or "BTC").upper(), "BTC")


def fmt_coin(sat: int, coin: Optional[str] = "BTC") -> str:
    unit = coin_unit(coin)
    dec = COIN_DECIMALS.get(unit, 8)
    if dec == 8:
        return f"{sat_to_btc(sat)} {unit} ({sat:,} sat)"
    scale = 10 ** dec
    sign = "-" if sat < 0 else ""
    v = abs(sat)
    return f"{sign}{v // scale}.{v % scale:0{dec}d} {unit} ({sat:,} sat)"


# Backwards-compatible alias used by older call sites.
def fmt_btc(sat: int) -> str:
    return fmt_coin(sat, "BTC")


def utc(ts: int) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))
    except Exception:
        return str(ts)


def hex_to_int(h: Any) -> Optional[int]:
    """Parse a pool-provided hex field without ever raising."""
    try:
        return int(str(h), 16)
    except (TypeError, ValueError):
        return None


def _hex_to_utc(h: Any) -> Optional[str]:
    ts = hex_to_int(h)
    return utc(ts) if ts is not None else None


def preview_ascii(b: bytes, limit: int = 140) -> str:
    out = []
    for x in b[:limit]:
        if 32 <= x <= 126:
            out.append(chr(x))
        else:
            out.append(".")
    s = "".join(out)
    if len(b) > limit:
        s += "..."
    return s


# ---------------------------------------------------------------------------
# Base58 / Bech32 / Bech32m address encoding (BTC)
# ---------------------------------------------------------------------------

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    enc = []
    while n > 0:
        n, rem = divmod(n, 58)
        enc.append(B58_ALPHABET[rem])
    # preserve leading zeros
    pad = 0
    for x in raw:
        if x == 0:
            pad += 1
        else:
            break
    return "1" * pad + "".join(reversed(enc))


def b58check(version: bytes, payload: bytes) -> str:
    raw = version + payload
    chk = hash256(raw)[:4]
    return b58encode(raw + chk)


# CashAddr (BCH, eCash) -----------------------------------------------------
CASHADDR_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
CASHADDR_GENERATORS = [
    0x98F2BC8E61, 0x79B76D99E2, 0xF33E5FB3C4, 0xAE2EABE2A8, 0x1E4F43E470,
]


def _cashaddr_polymod(values: List[int]) -> int:
    c = 1
    for d in values:
        c0 = c >> 35
        c = ((c & 0x07FFFFFFFF) << 5) ^ d
        for i, g in enumerate(CASHADDR_GENERATORS):
            if (c0 >> i) & 1:
                c ^= g
    return c


def _convertbits(data, frombits: int, tobits: int, pad: bool = True) -> List[int]:
    acc = 0
    bits = 0
    out: List[int] = []
    maxv = (1 << tobits) - 1
    for b in data:
        acc = (acc << frombits) | b
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad and bits:
        out.append((acc << (tobits - bits)) & maxv)
    return out


def cashaddr_encode(prefix: str, type_bit: int, hash20: bytes) -> str:
    """Encode a 20-byte hash as CashAddr (type 0 = P2PKH, 1 = P2SH)."""
    version = type_bit << 3  # hash size 160 bits => size bits 0
    payload = _convertbits([version] + list(hash20), 8, 5, True)
    prefix_expanded = [ord(x) & 31 for x in prefix] + [0]
    checksum = _cashaddr_polymod(prefix_expanded + payload + [0] * 8) ^ 1
    chk = [(checksum >> (5 * (7 - i))) & 31 for i in range(8)]
    return prefix + ":" + "".join(CASHADDR_CHARSET[d] for d in payload + chk)


BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


def bech32_polymod(values: List[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i, g in enumerate(gen):
            if (top >> i) & 1:
                chk ^= g
    return chk


def bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_create_checksum(hrp: str, data: List[int], const: int) -> List[int]:
    values = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> Optional[List[int]]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def encode_segwit(hrp: str, witver: int, witprog: bytes) -> Optional[str]:
    if witver < 0 or witver > 16:
        return None
    if len(witprog) < 2 or len(witprog) > 40:
        return None
    if witver > 0 and (len(witprog) < 2 or len(witprog) > 40):
        return None
    if witver == 0 and len(witprog) not in (20, 32):
        return None
    data = [witver] + (convertbits(witprog, 8, 5, True) or [])
    const = BECH32M_CONST if witver > 0 else BECH32_CONST
    # verify convertible for non-v0
    prog5 = convertbits(witprog, 8, 5, True)
    if prog5 is None:
        return None
    data = [witver] + prog5
    checksum = bech32_create_checksum(hrp, data, const)
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in (data + checksum))


# ---------------------------------------------------------------------------
# Script decoding
# ---------------------------------------------------------------------------

OP_NAMES = {
    0x00: "OP_0",
    0x4C: "OP_PUSHDATA1",
    0x4D: "OP_PUSHDATA2",
    0x4E: "OP_PUSHDATA4",
    0x4F: "OP_1NEGATE",
    0x51: "OP_1",
    0x52: "OP_2",
    0x53: "OP_3",
    0x54: "OP_4",
    0x55: "OP_5",
    0x56: "OP_6",
    0x57: "OP_7",
    0x58: "OP_8",
    0x59: "OP_9",
    0x5A: "OP_10",
    0x5B: "OP_11",
    0x5C: "OP_12",
    0x5D: "OP_13",
    0x5E: "OP_14",
    0x5F: "OP_15",
    0x60: "OP_16",
    0x61: "OP_NOP",
    0x63: "OP_IF",
    0x64: "OP_NOTIF",
    0x65: "OP_VERIF",
    0x66: "OP_VERNOTIF",
    0x67: "OP_ELSE",
    0x68: "OP_ENDIF",
    0x69: "OP_VERIFY",
    0x6A: "OP_RETURN",
    0x6D: "OP_2DROP",
    0x6E: "OP_2DUP",
    0x6F: "OP_3DUP",
    0x75: "OP_DROP",
    0x76: "OP_DUP",
    0x77: "OP_NIP",
    0x78: "OP_OVER",
    0x7B: "OP_ROT",
    0x7C: "OP_SWAP",
    0x7D: "OP_TUCK",
    0x87: "OP_EQUAL",
    0x88: "OP_EQUALVERIFY",
    0x93: "OP_ADD",
    0x95: "OP_MUL",
    0x9A: "OP_BOOLAND",
    0x9C: "OP_NUMEQUAL",
    0x9D: "OP_NUMEQUALVERIFY",
    0xA9: "OP_HASH160",
    0xAA: "OP_HASH256",
    0xAB: "OP_CODESEPARATOR",
    0xAC: "OP_CHECKSIG",
    0xAD: "OP_CHECKSIGVERIFY",
    0xAE: "OP_CHECKMULTISIG",
    0xAF: "OP_CHECKMULTISIGVERIFY",
    0xB1: "OP_CLTV",
    0xB2: "OP_CSV",
    0xBA: "OP_CHECKSIGADD",
}


def script_asm(script: bytes, max_push_hex: int = 80) -> str:
    parts: List[str] = []
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0:
            parts.append("OP_0")
            continue
        if 1 <= op <= 75:
            n = op
            if i + n > len(script):
                parts.append(f"<truncated:{n}>")
                break
            data = script[i : i + n]
            i += n
            parts.append(push_token(data, max_push_hex))
            continue
        if op == 0x4C:
            if i + 1 > len(script):
                parts.append("OP_PUSHDATA1<truncated>")
                break
            n = script[i]
            i += 1
            if i + n > len(script):
                parts.append("OP_PUSHDATA1<truncated>")
                break
            data = script[i : i + n]
            i += n
            parts.append(push_token(data, max_push_hex))
            continue
        if op == 0x4D:
            if i + 2 > len(script):
                parts.append("OP_PUSHDATA2<truncated>")
                break
            n = le_u16(script[i : i + 2])
            i += 2
            if i + n > len(script):
                parts.append("OP_PUSHDATA2<truncated>")
                break
            data = script[i : i + n]
            i += n
            parts.append(push_token(data, max_push_hex))
            continue
        if op == 0x4E:
            if i + 4 > len(script):
                parts.append("OP_PUSHDATA4<truncated>")
                break
            n = le_u32(script[i : i + 4])
            i += 4
            if i + n > len(script):
                parts.append("OP_PUSHDATA4<truncated>")
                break
            data = script[i : i + n]
            i += n
            parts.append(push_token(data, max_push_hex))
            continue
        if 0x51 <= op <= 0x60:
            parts.append(f"OP_{op - 0x50}")
            continue
        parts.append(OP_NAMES.get(op, f"OP_{op:02X}"))
    return " ".join(parts)


def push_token(data: bytes, max_hex: int) -> str:
    # show printable ASCII compactly when reasonable
    if data and all(32 <= b <= 126 for b in data) and 2 <= len(data) <= 40:
        return f"'{data.decode('ascii')}'"
    h = b2h(data)
    if len(h) > max_hex:
        return f"{h[:max_hex]}…({len(data)} bytes)"
    return h


def _addr_p2pkh(h160: bytes, coin: str, network: str) -> Optional[str]:
    coin = (coin or "BTC").upper()
    if coin == "BTC":
        return b58check(b"\x00" if network == "mainnet" else b"\x6f", h160)
    if coin == "DGB":
        return b58check(b"\x1e" if network == "mainnet" else b"\x7e", h160)
    if coin == "BCH":
        return cashaddr_encode("bitcoincash" if network == "mainnet" else "bchtest", 0, h160)
    if coin == "XEC":
        return cashaddr_encode("ecash" if network == "mainnet" else "ectest", 0, h160)
    return None


def _addr_p2sh(h160: bytes, coin: str, network: str) -> Optional[str]:
    coin = (coin or "BTC").upper()
    if coin == "BTC":
        return b58check(b"\x05" if network == "mainnet" else b"\xc4", h160)
    if coin == "DGB":
        return b58check(b"\x3f" if network == "mainnet" else b"\x80", h160)
    if coin == "BCH":
        return cashaddr_encode("bitcoincash" if network == "mainnet" else "bchtest", 1, h160)
    if coin == "XEC":
        return cashaddr_encode("ecash" if network == "mainnet" else "ectest", 1, h160)
    return None


def decode_script_pubkey(script: bytes, network: str = "mainnet", coin: str = "BTC") -> Dict[str, Any]:
    coin = (coin or "BTC").upper()
    if coin == "DGB":
        hrp = "dgb" if network == "mainnet" else "dgbt"
    elif coin == "BTC":
        hrp = "bc" if network == "mainnet" else "tb" if network in ("testnet", "signet") else "bcrt"
    else:
        hrp = ""  # BCH/XEC have no segwit addresses

    info: Dict[str, Any] = {
        "type": "unknown",
        "address": None,
        "asm": script_asm(script),
        "hex": b2h(script),
    }

    # P2PKH: OP_DUP OP_HASH160 PUSH(20) OP_EQUALVERIFY OP_CHECKSIG
    if len(script) == 25 and script[0:3] == b"\x76\xa9\x14" and script[23:25] == b"\x88\xac":
        h160 = script[3:23]
        info.update({
            "type": "p2pkh",
            "hash160": b2h(h160),
            "address": _addr_p2pkh(h160, coin, network),
        })
        return info

    # P2SH: OP_HASH160 PUSH(20) OP_EQUAL
    if len(script) == 23 and script[0:2] == b"\xa9\x14" and script[22] == 0x87:
        h160 = script[2:22]
        info.update({
            "type": "p2sh",
            "script_hash": b2h(h160),
            "address": _addr_p2sh(h160, coin, network),
        })
        return info

    # P2WPKH: OP_0 PUSH(20)
    if len(script) == 22 and script[0] == 0x00 and script[1] == 0x14:
        prog = script[2:22]
        info.update({
            "type": "p2wpkh_v0",
            "witness_version": 0,
            "witness_program": b2h(prog),
            "address": encode_segwit(hrp, 0, prog) if hrp else None,
        })
        return info

    # P2WSH: OP_0 PUSH(32)
    if len(script) == 34 and script[0] == 0x00 and script[1] == 0x20:
        prog = script[2:34]
        info.update({
            "type": "p2wsh_v0",
            "witness_version": 0,
            "witness_program": b2h(prog),
            "address": encode_segwit(hrp, 0, prog) if hrp else None,
        })
        return info

    # P2TR: OP_1 PUSH(32)
    if len(script) == 34 and script[0] == 0x51 and script[1] == 0x20:
        prog = script[2:34]
        info.update({
            "type": "p2tr_v1",
            "witness_version": 1,
            "witness_program": b2h(prog),
            "address": encode_segwit(hrp, 1, prog) if hrp else None,
        })
        return info

    # OP_RETURN
    if len(script) > 0 and script[0] == 0x6A:
        data = extract_op_return_data(script)
        info.update({
            "type": "op_return",
            "op_return_data_hex": b2h(data) if data is not None else None,
            "op_return_data_ascii": preview_ascii(data) if data is not None else None,
        })
        # Witness commitment: OP_RETURN 0x24 aa21a9ed <32 bytes>
        if data is not None and len(data) == 36 and data[:4] == b"\xaa\x21\xa9\xed":
            info.update({
                "type": "witness_commitment",
                "witness_commitment": b2h(data[4:36]),
                "witness_commitment_header": b2h(data[:4]),
            })
        return info

    # Bare multisig / other: keep asm
    return info


def extract_op_return_data(script: bytes) -> Optional[bytes]:
    # Best-effort extraction of pushed bytes after OP_RETURN.
    if not script or script[0] != 0x6A:
        return None
    i = 1
    out = bytearray()
    # Explicit parentheses: `and` binds tighter than `or`, which made the
    # original condition depend on evaluation order for the index guard.
    if i < len(script) and (script[i] in (0x4C, 0x4D, 0x4E) or 1 <= script[i] <= 75):
        # parse pushes
        while i < len(script):
            op = script[i]
            i += 1
            if op == 0:
                out.extend(b"\x00")
                continue
            if 1 <= op <= 75:
                n = op
                if i + n > len(script):
                    out.extend(script[i:])
                    return bytes(out)
                out.extend(script[i : i + n])
                i += n
                continue
            if op == 0x4C:
                if i >= len(script):
                    return bytes(out)
                n = script[i]; i += 1
                out.extend(script[i : i + n]); i += n
                continue
            if op == 0x4D:
                if i + 2 > len(script):
                    return bytes(out)
                n = le_u16(script[i:i+2]); i += 2
                out.extend(script[i : i + n]); i += n
                continue
            if op == 0x4E:
                if i + 4 > len(script):
                    return bytes(out)
                n = le_u32(script[i:i+4]); i += 4
                out.extend(script[i : i + n]); i += n
                continue
            # non-push opcode: stop
            break
        return bytes(out)
    # sometimes OP_RETURN <immediate bytes> not standard push-encoded in malformed scripts
    return bytes(script[1:])

# ---------------------------------------------------------------------------
# Coinbase / transaction decoding
# ---------------------------------------------------------------------------


def parse_tx(tx: bytes) -> Dict[str, Any]:
    off = 0
    if len(tx) < 10:
        raise ValueError("tx too short")
    version = struct.unpack("<i", tx[off : off + 4])[0]
    off += 4

    marker = tx[off]
    flag = tx[off + 1] if off + 1 < len(tx) else 0
    has_witness = marker == 0x00 and flag == 0x01
    if has_witness:
        off += 2

    vin_count, n = varint(tx, off)
    off += n
    vins: List[Dict[str, Any]] = []
    for _ in range(vin_count):
        if off + 36 > len(tx):
            raise ValueError("tx truncated in vin prevout")
        prev_hash = tx[off : off + 32]
        prev_index = le_u32(tx[off + 32 : off + 36])
        off += 36
        script_len, n = varint(tx, off)
        off += n
        if off + script_len + 4 > len(tx):
            raise ValueError("tx truncated in vin script/sequence")
        script_sig = tx[off : off + script_len]
        off += script_len
        sequence = le_u32(tx[off : off + 4])
        off += 4
        vins.append(
            {
                "prev_hash": b2h(prev_hash),
                "prev_hash_display": b2h(prev_hash[::-1]),
                "prev_index": prev_index,
                "script_sig_hex": b2h(script_sig),
                "script_sig_asm": script_asm(script_sig),
                "script_sig_len": script_len,
                "sequence": sequence,
            }
        )

    vout_count, n = varint(tx, off)
    off += n
    vouts: List[Dict[str, Any]] = []
    for idx in range(vout_count):
        if off + 8 > len(tx):
            raise ValueError("tx truncated in vout value")
        value_sat = le_u64(tx[off : off + 8])
        off += 8
        spk_len, n = varint(tx, off)
        off += n
        if off + spk_len > len(tx):
            raise ValueError("tx truncated in vout script")
        spk = tx[off : off + spk_len]
        off += spk_len
        vouts.append(
            {
                "n": idx,
                "value_sat": value_sat,
                "value_btc": sat_to_btc(value_sat),
                "script_pubkey_len": spk_len,
                "script_pubkey": decode_script_pubkey(spk),
            }
        )

    witnesses: List[List[str]] = []
    if has_witness:
        for _ in range(vin_count):
            item_count, n = varint(tx, off)
            off += n
            items: List[str] = []
            for _i in range(item_count):
                item_len, n = varint(tx, off)
                off += n
                if off + item_len > len(tx):
                    raise ValueError("tx truncated in witness")
                items.append(b2h(tx[off : off + item_len]))
                off += item_len
            witnesses.append(items)

    if off + 4 > len(tx):
        # A transaction always ends with a 4-byte locktime; a short tail means
        # the input is truncated, so fail loudly instead of faking a parse.
        raise ValueError("tx truncated in locktime")
    locktime = le_u32(tx[off : off + 4])
    off += 4

    remaining = tx[off:]
    return {
        "version": version,
        "has_witness": has_witness,
        "vin_count": vin_count,
        "vout_count": vout_count,
        "locktime": locktime,
        "vins": vins,
        "vouts": vouts,
        "witnesses": witnesses,
        "txid": b2h(hash256(strip_witness(tx) if has_witness else tx)[::-1]),
        "wtxid": b2h(hash256(tx)[::-1]),
        "size": len(tx),
        "stripped_size": len(strip_witness(tx) if has_witness else tx),
        "weight": len(strip_witness(tx) if has_witness else tx) * 3 + len(tx),
        "remaining_hex": b2h(remaining) if remaining else None,
    }


def strip_witness(tx: bytes) -> bytes:
    # For simple parsing/size accounting only.
    off = 0
    version = tx[off : off + 4]
    off += 4
    has_witness = off + 2 <= len(tx) and tx[off] == 0x00 and tx[off + 1] == 0x01
    if not has_witness:
        return tx
    off += 2
    vin_count, n = varint(tx, off)
    off += n
    body = bytearray(version)
    body.extend(encode_varint(vin_count))
    # copy vins
    start_vins = off
    for _ in range(vin_count):
        off += 36
        script_len, n = varint(tx, off)
        off += n + script_len + 4
    body.extend(tx[start_vins:off])
    # copy vouts
    vout_count, n = varint(tx, off)
    start_vouts = off
    off += n
    for _ in range(vout_count):
        off += 8
        spk_len, n = varint(tx, off)
        off += n + spk_len
    body.extend(tx[start_vouts:off])
    # skip witnesses
    for _ in range(vin_count):
        item_count, n = varint(tx, off)
        off += n
        for _i in range(item_count):
            item_len, n = varint(tx, off)
            off += n + item_len
    # locktime
    body.extend(tx[off : off + 4])
    return bytes(body)


def decode_coinbase(tx: Dict[str, Any], extranonce1: bytes, extranonce2_size: int) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "is_coinbase": False,
        "height": None,
        "coinbase_tag_utf8": None,
        "coinbase_tag_hex": None,
        "coinbase_tag_ascii": None,
        "extranonce1_found": None,
        "extranonce2_placeholder": None,
        "script_sig_pushes": [],
        "bip34": None,
        "notes": [],
    }
    if not tx.get("vins"):
        result["notes"].append("No inputs")
        return result
    vin0 = tx["vins"][0]
    is_cb = vin0["prev_hash"] == "00" * 32 and vin0["prev_index"] == 0xFFFFFFFF
    result["is_coinbase"] = is_cb
    if not is_cb:
        result["notes"].append("First input is not coinbase (prevout not null)")
        return result

    script = h2b(vin0["script_sig_hex"])
    pushes = extract_pushes(script)
    result["script_sig_pushes"] = [
        {
            "index": i,
            "len": len(p),
            "hex": b2h(p),
            "ascii": preview_ascii(p),
            "utf8": safe_utf8(p),
        }
        for i, p in enumerate(pushes)
    ]

    # BIP34: first push is height in script-number little-endian (minimal)
    if pushes:
        try:
            h = decode_scriptnum(pushes[0])
            result["height"] = h
            result["bip34"] = True
            # also reconstruct from expected format? not necessary
        except Exception:
            result["bip34"] = False
            result["notes"].append("Could not decode BIP34 height from first push")
    else:
        result["notes"].append("Coinbase scriptSig has no pushes")

    # Tag: choose the longest push that is mostly text or contains readable chars,
    # excluding the first (height) and excluding extranonce-like blobs.
    # The push parser cannot know where en1/en2 end (their bytes may look like
    # opcodes), so strip the known extranonce bytes before parsing for the tag.
    tag_script = script
    if extranonce1:
        _i = tag_script.find(extranonce1)
        if _i >= 0:
            tag_script = tag_script[:_i] + tag_script[_i + len(extranonce1):]
    if extranonce2_size > 0:
        _i = tag_script.find(b"\x00" * extranonce2_size)
        if _i >= 0:
            tag_script = tag_script[:_i] + tag_script[_i + extranonce2_size:]
    tag_candidate = None
    for i, p in enumerate(extract_pushes(tag_script)):
        if i == 0 and result.get("height") is not None:
            continue
        if extranonce1 and p == extranonce1:
            continue
        # skip obvious extranonce2-sized zero/random placeholders
        if len(p) == extranonce2_size and extranonce2_size > 0 and is_low_entropy_placeholder(p):
            continue
        score = text_score(p)
        if score > 0:
            tup = (score, len(p), i, p)
            if tag_candidate is None or tup > tag_candidate:
                tag_candidate = tup
    if tag_candidate is not None:
        p = tag_candidate[3]
        result["coinbase_tag_hex"] = b2h(p)
        result["coinbase_tag_ascii"] = preview_ascii(p, 300)
        result["coinbase_tag_utf8"] = safe_utf8(p)
        if isinstance(result["coinbase_tag_utf8"], str) and result["coinbase_tag_utf8"].startswith("c0d3/SpiralPool/"):
            result["coinbase_tag_utf8"] = "0" + result["coinbase_tag_utf8"]

    # extranonce detection
    full = script
    if extranonce1:
        # Byte containment, not hex-substring: a hex substring match can hit
        # at an odd nibble offset and report a false positive.
        result["extranonce1_found"] = extranonce1 in full
    # heuristic: see if there is a placeholder region right after extranonce1
    if extranonce1 and extranonce2_size > 0:
        idx = full.find(extranonce1)
        if idx != -1:
            start = idx + len(extranonce1)
            end = start + extranonce2_size
            if end <= len(full):
                result["extranonce2_placeholder"] = b2h(full[start:end])

    # outputs total
    total = sum(v["value_sat"] for v in tx.get("vouts", []))
    result["output_total_sat"] = total
    result["output_total_btc"] = sat_to_btc(total)

    # witness commitment?
    commitments = []
    for v in tx.get("vouts", []):
        spk = v.get("script_pubkey", {})
        if spk.get("type") == "witness_commitment":
            commitments.append(spk)
    result["witness_commitments"] = commitments
    return result


def extract_pushes(script: bytes) -> List[bytes]:
    pushes: List[bytes] = []
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0:
            pushes.append(b"")
            continue
        if 1 <= op <= 75:
            n = op
            if i + n > len(script):
                pushes.append(script[i:])
                break
            pushes.append(script[i : i + n])
            i += n
            continue
        if op == 0x4C:
            if i >= len(script):
                break
            n = script[i]
            i += 1
            pushes.append(script[i : i + n])
            i += n
            continue
        if op == 0x4D:
            if i + 2 > len(script):
                break
            n = le_u16(script[i : i + 2])
            i += 2
            pushes.append(script[i : i + n])
            i += n
            continue
        if op == 0x4E:
            if i + 4 > len(script):
                break
            n = le_u32(script[i : i + 4])
            i += 4
            pushes.append(script[i : i + n])
            i += n
            continue
        # non-push: ignore
    return pushes


def decode_scriptnum(b: bytes) -> int:
    # Bitcoin CScriptNum (little-endian, sign bit in MSB of last byte)
    if not b:
        return 0
    # minimalness not fully enforced; good enough for height decode
    v = int.from_bytes(b, "little")
    # if sign bit set
    if b[-1] & 0x80:
        mask = ~(0x80 << (8 * (len(b) - 1)))
        v = -(v & mask)
    return v


def safe_utf8(b: bytes) -> Optional[str]:
    try:
        s = b.decode("utf-8")
    except Exception:
        return None
    # avoid returning pure control garbage
    if not s:
        return s
    return s


def text_score(b: bytes) -> int:
    if not b:
        return 0
    printable = sum(1 for x in b if 32 <= x <= 126)
    # reward mostly-printable ASCII / pool tags
    if printable >= max(3, len(b) // 2):
        return printable
    # also reward valid utf8 with some visible chars
    try:
        s = b.decode("utf-8")
    except Exception:
        return 0
    visible = sum(1 for ch in s if ch.isprintable() and not ch.isspace())
    return visible // 2


def is_low_entropy_placeholder(b: bytes) -> bool:
    if not b:
        return True
    if all(x == 0 for x in b):
        return True
    # common extranonce2 pattern: all same byte
    if len(set(b)) == 1:
        return True
    return False

# ---------------------------------------------------------------------------
# Stratum client
# ---------------------------------------------------------------------------

class StratumError(RuntimeError):
    pass


class StratumClient:
    def __init__(
        self,
        host: str,
        port: int,
        tls: bool = False,
        timeout: float = 10.0,
        debug: bool = False,
        sni: Optional[str] = None,
        insecure: bool = False,
    ):
        self.host = host
        self.port = port
        self.tls = tls
        self.timeout = timeout
        self.debug = debug
        self.sni = sni or host
        self.insecure = insecure
        self.sock: Optional[socket.socket] = None
        self._buf = b""
        self._msg_id = 0

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        raw.settimeout(self.timeout)
        if self.tls:
            ctx = ssl.create_default_context()
            if self.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            try:
                self.sock = ctx.wrap_socket(raw, server_hostname=self.sni)
            except Exception:
                # Do not leak the TCP socket when the TLS handshake fails.
                raw.close()
                raise
        else:
            self.sock = raw
        self._log(f"connected to {self.host}:{self.port} tls={self.tls}")

    def close(self) -> None:
        try:
            if self.sock:
                self.sock.close()
        finally:
            self.sock = None

    def _log(self, msg: str) -> None:
        if self.debug:
            eprint(f"[debug] {msg}")

    def send(self, method: str, params: List[Any]) -> int:
        if not self.sock:
            raise StratumError("not connected")
        self._msg_id += 1
        msg = {"id": self._msg_id, "method": method, "params": params}
        line = json.dumps(msg, separators=(",", ":")) + "\n"
        self._log(f"> {line.strip()}")
        self.sock.sendall(line.encode())
        return self._msg_id

    def recv_message(self) -> Dict[str, Any]:
        if not self.sock:
            raise StratumError("not connected")
        while True:
            while b"\n" not in self._buf:
                chunk = self.sock.recv(65536)
                if not chunk:
                    raise StratumError("connection closed by pool")
                self._buf += chunk
                if len(self._buf) > 2_000_000:
                    raise StratumError("buffer too large (pool sent too much data)")
            line, self._buf = self._buf.split(b"\n", 1)
            line = line.strip()
            if not line:
                # Blank keep-alive line: loop instead of recursing (a pool
                # sending many blank lines must not blow the recursion limit).
                continue
            self._log(f"< {line.decode(errors='replace')}")
            try:
                msg = json.loads(line.decode())
            except Exception as ex:
                raise StratumError(f"invalid JSON from pool: {ex}: {line[:200]!r}") from ex
            if not isinstance(msg, dict):
                raise StratumError(f"unexpected message type: {type(msg).__name__}")
            return msg

    def request(self, method: str, params: List[Any], expect_id: Optional[int] = None) -> Dict[str, Any]:
        msg_id = self.send(method, params)
        if expect_id is None:
            expect_id = msg_id
        deadline = time.time() + self.timeout
        while True:
            # A response for this id may have arrived while waiting for an
            # earlier request: consume the stash before reading the socket.
            queue = getattr(self, "_queue", None)
            if queue:
                for i, stashed in enumerate(queue):
                    if stashed.get("id") == expect_id:
                        return queue.pop(i)
            remaining = deadline - time.time()
            if remaining <= 0:
                raise StratumError(f"timeout waiting for response to {method} (id={expect_id})")
            self.sock.settimeout(remaining)
            msg = self.recv_message()
            # responses have id matching request
            if msg.get("id") == expect_id:
                return msg
            # otherwise it may be a notify/method message; caller will fetch via wait_for
            # stash? simple approach: keep a small queue
            self._stash(msg)

    def _stash(self, msg: Dict[str, Any]) -> None:
        if not hasattr(self, "_queue"):
            self._queue: List[Dict[str, Any]] = []
        self._queue.append(msg)

    def pop_stash(self) -> Optional[Dict[str, Any]]:
        q = getattr(self, "_queue", None)
        if q:
            return q.pop(0)
        return None

    def wait_for(self, predicate, timeout: float) -> Dict[str, Any]:
        deadline = time.time() + timeout
        while True:
            # check stash first
            q = getattr(self, "_queue", [])
            for i, msg in enumerate(list(q)):
                if predicate(msg):
                    q.pop(i)
                    return msg
            remaining = deadline - time.time()
            if remaining <= 0:
                raise StratumError("timeout waiting for expected Stratum message")
            self.sock.settimeout(remaining)
            msg = self.recv_message()
            if predicate(msg):
                return msg
            self._stash(msg)


# ---------------------------------------------------------------------------
# Stratum helpers
# ---------------------------------------------------------------------------


def parse_subscribe_result(result: Any) -> Tuple[Optional[bytes], int]:
    # Typical: [[["mining.set_difficulty", subid], ["mining.notify", subid2]], "extranonce1", extranonce2_size]
    extranonce1 = None
    extranonce2_size = 4
    if isinstance(result, list):
        if len(result) >= 2 and isinstance(result[1], str):
            try:
                extranonce1 = h2b(result[1])
            except Exception:
                extranonce1 = None
        if len(result) >= 3:
            try:
                # Pool-controlled: clamp to a sane range (0..32 bytes) so a
                # negative or huge value cannot corrupt/explode the coinbase.
                extranonce2_size = max(0, min(32, int(result[2])))
            except Exception:
                pass
    return extranonce1, extranonce2_size


def parse_notify(params: Any) -> Dict[str, Any]:
    # mining.notify: [job_id, prevhash, coinb1, coinb2, merkle_branch, version, nbits, ntime, clean_jobs]
    if not isinstance(params, list) or len(params) < 8:
        raise StratumError(f"mining.notify params malformed: {params!r}")
    job_id = str(params[0])
    prevhash = str(params[1])
    coinb1 = str(params[2])
    coinb2 = str(params[3])
    merkle_branch = params[4] if isinstance(params[4], list) else []
    version = str(params[5])
    nbits = str(params[6])
    ntime = str(params[7])
    clean_jobs = bool(params[8]) if len(params) > 8 else None
    return {
        "job_id": job_id,
        "prevhash": prevhash,
        "coinb1": coinb1,
        "coinb2": coinb2,
        "merkle_branch": [str(x) for x in merkle_branch],
        "version": version,
        "nbits": nbits,
        "ntime": ntime,
        "clean_jobs": clean_jobs,
        "raw_params": params,
    }


def merkle_root(coinbase_hash: bytes, merkle_branch: List[str]) -> bytes:
    cur = coinbase_hash
    for step in merkle_branch:
        cur = hash256(cur + h2b(step))
    return cur


def bits_to_target(nbits_hex: str) -> int:
    nbits = int(nbits_hex, 16)
    exponent = nbits >> 24
    mantissa = nbits & 0xFFFFFF
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    return target


def bits_to_difficulty(nbits_hex: str) -> float:
    target = bits_to_target(nbits_hex)
    if target <= 0:
        return 0.0
    # Bitcoin max target (difficulty 1)
    max_target = bits_to_target("1d00ffff")
    return max_target / target


def human_diff(diff: float) -> str:
    units = ["", "K", "M", "G", "T", "P", "E"]
    v = float(diff)
    i = 0
    while v >= 1000 and i < len(units) - 1:
        v /= 1000.0
        i += 1
    if i == 0:
        return f"{diff:,.2f}"
    return f"{v:,.2f} {units[i]}"


def format_prevhash(prevhash: str) -> Dict[str, str]:
    # Stratum prevhash is a bit odd (reversed 4-byte chunks). Show raw and common forms.
    raw = prevhash
    out: Dict[str, str] = {"stratum_raw": raw}
    try:
        b = h2b(raw)
        out["reversed_bytes"] = b2h(b[::-1])
        # chunk-reversed (8 hex chars = 4 bytes)
        chunks = [raw[i:i+8] for i in range(0, len(raw), 8)]
        if len("".join(chunks)) == len(raw) and all(len(c) == 8 for c in chunks):
            chunk_rev = "".join(c[::-1] for c in reversed(chunks))
            # Actually easier: interpret as 8 little-endian uint32 words
            words = [raw[i:i+8] for i in range(0, len(raw), 8)]
            # Convert each word by reversing bytes
            be_words = [b2h(h2b(w)[::-1]) for w in words]
            # display hash (big-endian) commonly: reverse bytes of whole thing is one view;
            # block explorers expect the hash of header. For template prevhash field,
            # best-effort: reversed bytes.
            out["best_effort_display"] = out["reversed_bytes"]
            out["words_be"] = " ".join(be_words)
    except Exception:
        pass
    return out

# ---------------------------------------------------------------------------
# High-level inspection
# ---------------------------------------------------------------------------


def build_coinbase(notify: Dict[str, Any], extranonce1: bytes, extranonce2_size: int) -> Dict[str, Any]:
    extranonce2 = b"\x00" * max(0, extranonce2_size)
    coinb1 = h2b(notify["coinb1"])
    coinb2 = h2b(notify["coinb2"])
    coinbase_raw = coinb1 + extranonce1 + extranonce2 + coinb2
    coinbase_hash = hash256(coinbase_raw)
    mr = merkle_root(coinbase_hash, notify["merkle_branch"])
    return {
        "extranonce1": b2h(extranonce1),
        "extranonce2_size": extranonce2_size,
        "extranonce2_placeholder": b2h(extranonce2),
        "coinbase_raw_hex": b2h(coinbase_raw),
        "coinbase_hash": b2h(coinbase_hash[::-1]),
        "merkle_root": b2h(mr[::-1]),
        "coinbase_size": len(coinbase_raw),
    }


def is_local_host(host: str) -> bool:
    """True for loopback/private hostnames or IPs (local Spiral Pool nodes)."""
    h = (host or "").lower()
    if h in ("localhost", "::1") or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


def detect_coin(host: str, port: Optional[int] = None) -> str:
    """Detect the coin from the target host, else from the port for local hosts."""
    h = (host or "").lower()
    if "btcsolo" in h or "ckpool" in h:
        return "BTC"
    if "dgbsolo" in h:
        return "DGB"
    if "xecsolo" in h or "ecash" in h:
        return "XEC"
    if "solobch" in h:
        return "BCH"
    # Local/unknown host: fall back to the pool's Stratum V1 port. Public
    # hostnames must not be guessed by port (3333 is BTC on many pools).
    by_port = {3333: "BCH", 3334: "BTC", 3335: "DGB", 3336: "XEC"}
    if port in by_port and is_local_host(h):
        return by_port[port]
    return "BTC"


def inspect_pool(
    host: str,
    port: int,
    worker: str,
    password: str,
    tls: bool,
    timeout: float,
    debug: bool,
    insecure: bool,
    network: str,
) -> Dict[str, Any]:
    coin = detect_coin(host, port)
    decode_addresses = True  # every supported coin decodes its own address format
    client = StratumClient(host=host, port=port, tls=tls, timeout=timeout, debug=debug, insecure=insecure)
    report: Dict[str, Any] = {
        "tool": "btc-stratum-inspector",
        "version": VERSION,
        "target": {"host": host, "port": port, "tls": tls},
        "worker": worker,
        "network_assumption": network,
        "coin": coin,
        "address_decode": {"BTC": "BTC (base58+bech32)", "DGB": "DGB (base58+bech32)",
                            "BCH": "BCH (cashaddr)", "XEC": "XEC (cashaddr)"}.get(coin, "skipped"),
        "repo": "https://github.com/0c0d3/SHA256-Inspector",
        "timestamp_utc": utc(int(time.time())),
        "ok": False,
    }
    try:
        client.connect()
        report["connected"] = True

        # mining.subscribe
        sub_id = client.send("mining.subscribe", [USER_AGENT])
        sub_msg = client.wait_for(lambda m: m.get("id") == sub_id or m.get("method") == "mining.notify", timeout=timeout)
        # might receive notify first; handle both
        subscribe_msg = None
        notify_msg = None
        if sub_msg.get("id") == sub_id:
            subscribe_msg = sub_msg
        elif sub_msg.get("method") == "mining.notify":
            notify_msg = sub_msg

        extranonce1 = b""
        extranonce2_size = 4
        if subscribe_msg is None:
            # still need subscribe response
            try:
                subscribe_msg = client.wait_for(lambda m: m.get("id") == sub_id, timeout=timeout)
            except Exception:
                subscribe_msg = None
        if subscribe_msg:
            if subscribe_msg.get("error"):
                report["subscribe_error"] = subscribe_msg.get("error")
            extranonce1, extranonce2_size = parse_subscribe_result(subscribe_msg.get("result"))
            report["subscribe"] = {
                "id": subscribe_msg.get("id"),
                "result": subscribe_msg.get("result"),
                "error": subscribe_msg.get("error"),
            }
        report["extranonce1"] = b2h(extranonce1) if extranonce1 else None
        report["extranonce2_size"] = extranonce2_size

        # mining.authorize (many pools send notify even without auth; still useful)
        auth_id = client.send("mining.authorize", [worker, password])
        auth_msg = None
        try:
            auth_msg = client.wait_for(lambda m: m.get("id") == auth_id or m.get("method") == "mining.notify", timeout=timeout)
            if auth_msg.get("method") == "mining.notify" and notify_msg is None:
                notify_msg = auth_msg
                auth_msg = client.wait_for(lambda m: m.get("id") == auth_id, timeout=timeout)
        except Exception as ex:
            report["authorize_warning"] = f"no authorize response: {ex}"
        if auth_msg:
            report["authorize"] = {
                "id": auth_msg.get("id"),
                "result": auth_msg.get("result"),
                "error": auth_msg.get("error"),
            }

        # wait for notify
        if notify_msg is None:
            notify_msg = client.wait_for(lambda m: m.get("method") == "mining.notify", timeout=max(timeout, 15))

        notify = parse_notify(notify_msg.get("params"))
        report["notify"] = {
            "job_id": notify["job_id"],
            "prevhash": notify["prevhash"],
            "prevhash_formats": format_prevhash(notify["prevhash"]),
            "version": notify["version"],
            "nbits": notify["nbits"],
            "ntime": notify["ntime"],
            "ntime_human": _hex_to_utc(notify["ntime"]),
            "clean_jobs": notify["clean_jobs"],
            "merkle_branch_count": len(notify["merkle_branch"]),
            "merkle_branch": notify["merkle_branch"],
            "coinb1_len": len(notify["coinb1"]) // 2,
            "coinb2_len": len(notify["coinb2"]) // 2,
        }

        # difficulty
        try:
            diff = bits_to_difficulty(notify["nbits"])
            report["difficulty"] = {
                "nbits": notify["nbits"],
                "target_hex": hex(bits_to_target(notify["nbits"])),
                "difficulty": diff,
                "difficulty_human": human_diff(diff),
            }
        except Exception as ex:
            report["difficulty_error"] = str(ex)

        # reconstruct coinbase
        cb = build_coinbase(notify, extranonce1, extranonce2_size)
        report["coinbase_build"] = cb

        # parse coinbase tx
        tx = parse_tx(h2b(cb["coinbase_raw_hex"]))
        # Decode every output script with the coin's own address format
        # (base58/bech32 for BTC and DGB, CashAddr for BCH and XEC).
        for v in tx.get("vouts", []):
            spk = v.get("script_pubkey")
            if isinstance(spk, dict) and "hex" in spk:
                decoded = decode_script_pubkey(h2b(spk["hex"]), network=network, coin=coin)
                # keep both: generic + network-specific
                v["script_pubkey"] = decoded
        report["coinbase_tx"] = tx
        report["coinbase_decoded"] = decode_coinbase(tx, extranonce1, extranonce2_size)

        # helpful summary
        outs = tx.get("vouts", [])
        summary_outs = []
        for v in outs:
            spk = v.get("script_pubkey", {})
            summary_outs.append({
                "n": v.get("n"),
                "value": fmt_coin(int(v.get("value_sat", 0)), coin),
                "type": spk.get("type"),
                "address": spk.get("address"),
            })
        report["summary"] = {
            "height": report["coinbase_decoded"].get("height"),
            "coinbase_tag": report["coinbase_decoded"].get("coinbase_tag_utf8") or report["coinbase_decoded"].get("coinbase_tag_ascii"),
            "output_count": len(outs),
            "total_output_value": fmt_coin(sum(int(v.get("value_sat", 0)) for v in outs), coin),
            "outputs": summary_outs,
            "witness_commitment": bool(report["coinbase_decoded"].get("witness_commitments")),
        }

        report["ok"] = True
        return report
    except Exception as ex:
        report["error"] = str(ex)
        report["error_type"] = ex.__class__.__name__
        return report
    finally:
        client.close()

# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def box(title: str, lines: List[str], width: int = 78) -> str:
    inner = width - 2
    top = "┌" + "─" * inner + "┐"
    sep = "├" + "─" * inner + "┤"
    bot = "└" + "─" * inner + "┘"
    out = [top]
    out.append("│" + title.center(inner) + "│")
    out.append(sep)
    for line in lines:
        # wrap naive
        if line == "":
            out.append("│" + " " * inner + "│")
            continue
        while len(line) > inner - 2:
            chunk = line[: inner - 2]
            out.append("│ " + chunk.ljust(inner - 2) + " │")
            line = line[inner - 2 :]
        out.append("│ " + line.ljust(inner - 2) + " │")
    out.append(bot)
    return "\n".join(out)


def print_report(report: Dict[str, Any]) -> None:
    t = report.get("target", {})
    head = [
        f"Tool:      btc-stratum-inspector {report.get('version')}",
        f"Target:    {t.get('host')}:{t.get('port')}  tls={t.get('tls')}",
        f"Worker:    {report.get('worker')}",
        f"Time:      {report.get('timestamp_utc')}",
        f"Network:   {report.get('network_assumption')} (address encoding assumption)",
    ]
    print(box("Connection", head))
    print()

    if not report.get("ok"):
        err_lines = [
            f"ERROR: {report.get('error_type')}: {report.get('error')}",
        ]
        if report.get("subscribe"):
            err_lines.append(f"subscribe: {json.dumps(report['subscribe'], ensure_ascii=False)[:500]}")
        if report.get("authorize"):
            err_lines.append(f"authorize: {json.dumps(report['authorize'], ensure_ascii=False)[:500]}")
        print(box("Result", err_lines))
        print()
        return

    n = report.get("notify", {})
    d = report.get("difficulty", {})
    ver = n.get("version")
    ver_int = hex_to_int(ver) if ver else None
    lines = [
        f"Job ID:     {n.get('job_id')}",
        f"Version:    {ver}  (int {ver_int if ver_int is not None else '?'})",
        f"nBits:      {n.get('nbits')}  -> difficulty {d.get('difficulty_human','?')}",
        f"nTime:      {n.get('ntime')}  -> {n.get('ntime_human')}",
        f"Clean jobs: {n.get('clean_jobs')}",
        f"Prevhash:   {n.get('prevhash')}",
        f"Prevhash*:  {n.get('prevhash_formats',{}).get('best_effort_display')}",
        f"Merkle br.: {n.get('merkle_branch_count')} item(s)",
        f"coinb1:     {n.get('coinb1_len')} bytes   coinb2: {n.get('coinb2_len')} bytes",
        f"extranonce1:{report.get('extranonce1')}  extranonce2_size={report.get('extranonce2_size')}",
    ]
    print(box("Stratum Job (mining.notify)", lines))
    print()

    cb = report.get("coinbase_build", {})
    tx = report.get("coinbase_tx", {})
    dec = report.get("coinbase_decoded", {})
    cblines = [
        f"Txid:       {tx.get('txid')}",
        f"Wtxid:      {tx.get('wtxid')}",
        f"Size:       {tx.get('size')} bytes  (stripped {tx.get('stripped_size')}, weight {tx.get('weight')})",
        f"Version:    {tx.get('version')}  locktime={tx.get('locktime')}",
        f"Coinbase:   {dec.get('is_coinbase')}  BIP34 height={dec.get('height')}",
        f"Output sum: {fmt_coin(int(dec.get('output_total_sat', 0)), report.get('coin'))}",
        f"Merkle root (computed): {cb.get('merkle_root')}",
    ]
    if dec.get("coinbase_tag_utf8"):
        cblines.append(f"Tag (utf8): {dec.get('coinbase_tag_utf8')}")
    elif dec.get("coinbase_tag_ascii"):
        cblines.append(f"Tag (ascii):{dec.get('coinbase_tag_ascii')}")
    if dec.get("coinbase_tag_hex"):
        cblines.append(f"Tag (hex):  {dec.get('coinbase_tag_hex')}")
    cblines.append(f"Extranonce1 found in coinbase: {dec.get('extranonce1_found')}")
    if dec.get("extranonce2_placeholder") is not None:
        cblines.append(f"Extranonce2 placeholder: {dec.get('extranonce2_placeholder')}")
    print(box("Coinbase Transaction", cblines))
    print()

    # Coinbase scriptSig pushes
    pushes = dec.get("script_sig_pushes", [])
    plines = []
    for p in pushes[:20]:
        label = f"#{p['index']} len={p['len']}"
        show = p.get("utf8") or p.get("ascii") or p.get("hex")
        if isinstance(show, str) and len(show) > 120:
            show = show[:120] + "..."
        plines.append(f"{label}: {show}")
        if p.get("hex") and (p.get("utf8") or p.get("ascii")):
            hx = p["hex"]
            if len(hx) > 120:
                hx = hx[:120] + "..."
            plines.append(f"    hex: {hx}")
    if len(pushes) > 20:
        plines.append(f"... ({len(pushes)-20} more pushes)")
    if not plines:
        plines.append("(no pushes decoded)")
    print(box("Coinbase scriptSig Pushes", plines))
    print()

    # Outputs
    outs = tx.get("vouts", [])
    olines: List[str] = [f"Outputs: {len(outs)}  Total: {fmt_coin(sum(int(v.get('value_sat',0)) for v in outs), report.get('coin'))}", ""]
    for v in outs:
        spk = v.get("script_pubkey", {})
        olines.append(f"-- Output #{v.get('n')} --")
        olines.append(f"  Value:    {fmt_coin(int(v.get('value_sat',0)), report.get('coin'))}")
        olines.append(f"  Type:     {spk.get('type')}")
        if spk.get("address"):
            olines.append(f"  Address:  {spk.get('address')}")
        if spk.get("type") == "witness_commitment":
            olines.append(f"  Commit:   {spk.get('witness_commitment')}")
        if spk.get("type") == "op_return" and spk.get("op_return_data_hex"):
            olines.append(f"  Data:     {spk.get('op_return_data_hex')}")
            if spk.get("op_return_data_ascii"):
                olines.append(f"  ASCII:    {spk.get('op_return_data_ascii')}")
        if spk.get("asm"):
            asm = spk["asm"]
            if len(asm) > 140:
                asm = asm[:140] + "..."
            olines.append(f"  ASM:      {asm}")
        if spk.get("hex"):
            hx = spk["hex"]
            if len(hx) > 140:
                hx = hx[:140] + "..."
            olines.append(f"  script:   {hx}")
        olines.append("")
    print(box("Coinbase Outputs (who gets paid)", olines))
    print()

    # Witness / notes
    wlines = []
    wits = tx.get("witnesses", [])
    if wits:
        for i, items in enumerate(wits):
            wlines.append(f"Input {i} witness items: {len(items)}")
            for j, it in enumerate(items[:6]):
                show = it if len(it) <= 100 else it[:100] + "..."
                wlines.append(f"  [{j}] {show}")
            if len(items) > 6:
                wlines.append(f"  ... ({len(items)-6} more)")
    else:
        wlines.append("No witness data decoded (or non-witness coinbase).")
    if dec.get("witness_commitments"):
        wlines.append("")
        wlines.append("Witness commitment present: pool is signaling SegWit block template.")
    notes = dec.get("notes", [])
    if notes:
        wlines.append("")
        wlines.extend([f"Note: {n}" for n in notes])
    print(box("Witness / Notes", wlines))
    print()

    print("What to check:")
    print("  - Does the payout address belong to YOU (solo) or to the pool you trust?")
    print("  - Does the coinbase tag identify the pool you intended to mine on?")
    print("  - Is there a witness commitment? (normal for modern BTC blocks)")
    print("  - Compare height/prevhash with a block explorer to confirm it's BTC mainnet.")
    print("  - If a 'BTC' pool serves unexpected templates/tags/addresses, treat as a red flag.")
    print()


def print_json(report: Dict[str, Any]) -> None:
    print(json.dumps(report, ensure_ascii=False, indent=2))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="btc_stratum_inspector.py",
        description="Inspect a Bitcoin pool's Stratum job and decode the coinbase (who gets paid).",
    )
    p.add_argument("pool", nargs="?", help="Preconfigured pool name (see --list).")
    p.add_argument("--host", help="Stratum host")
    p.add_argument("--port", type=int, help="Stratum port")
    p.add_argument("--tls", action="store_true", help="Use TLS (default: auto-try plain, then TLS if needed)")
    p.add_argument("--no-tls", action="store_true", help="Force plain TCP")
    p.add_argument("--worker", default=DEFAULT_WORKER, help=f"Worker/address to authorize (default: {DEFAULT_WORKER})")
    p.add_argument("--password", default=DEFAULT_PASSWORD, help="Worker password (default: x)")
    p.add_argument("--timeout", type=float, default=10.0, help="Socket/response timeout seconds (default: 10)")
    p.add_argument("--network", choices=["mainnet", "testnet", "signet", "regtest"], default="mainnet", help="Address encoding network assumption (default: mainnet)")
    p.add_argument("--json", action="store_true", help="Output JSON report")
    p.add_argument("--debug", action="store_true", help="Print raw Stratum messages")
    p.add_argument("--insecure", action="store_true", help="Do not verify TLS certificate (debug only)")
    p.add_argument("--list", action="store_true", help="List preconfigured pools")
    p.add_argument("--all-pools", action="store_true", help="Query all preconfigured pools")
    return p


def resolve_targets(args: argparse.Namespace) -> List[Dict[str, Any]]:
    targets: List[Dict[str, Any]] = []
    if args.all_pools:
        for name, cfg in POOLS.items():
            targets.append({"name": name, **cfg})
        return targets

    if args.host:
        if not args.port:
            raise SystemExit("--port is required with --host")
        tls = None
        if args.tls:
            tls = True
        elif args.no_tls:
            tls = False
        targets.append({
            "name": args.host,
            "host": args.host,
            "port": args.port,
            "tls": tls,
            "note": "custom",
        })
        return targets

    if args.pool:
        name = args.pool
        if name not in POOLS:
            names = ", ".join(sorted(POOLS))
            raise SystemExit(f"Unknown pool '{name}'. Known: {names}. Use --host/--port for custom pools.")
        cfg = dict(POOLS[name])
        if args.tls:
            cfg["tls"] = True
        elif args.no_tls:
            cfg["tls"] = False
        targets.append({"name": name, **cfg})
        return targets

    raise SystemExit("Specify a pool name, --host/--port, --all-pools, or --list.")


def main(argv: Optional[List[str]] = None) -> int:
    args = build_argparser().parse_args(argv)

    if args.list:
        rows = []
        for name, cfg in POOLS.items():
            rows.append(f"  {name:14} {cfg['host']}:{cfg['port']}  tls={cfg.get('tls', False)}  {cfg.get('note','')}")
        print("Preconfigured pools:")
        print("\n".join(rows))
        print("\nUse --host/--port for any other BTC Stratum endpoint.")
        return 0

    targets = resolve_targets(args)
    reports: List[Dict[str, Any]] = []
    for t in targets:
        tls_mode = t.get("tls")
        host = t["host"]
        port = int(t["port"])
        name = t.get("name", host)
        if tls_mode is None:
            # auto: try plain TCP first (most common for mining), then TLS
            modes = [False, True]
        else:
            modes = [bool(tls_mode)]

        report = None
        for mode in modes:
            report = inspect_pool(
                host=host,
                port=port,
                worker=args.worker,
                password=args.password,
                tls=mode,
                timeout=args.timeout,
                debug=args.debug,
                insecure=args.insecure,
                network=args.network,
            )
            if report.get("ok"):
                break
            # if auto mode and plain failed, try TLS next
            if tls_mode is None and mode is False:
                if args.debug:
                    eprint(f"[debug] plain TCP failed for {name}, retrying with TLS")
                continue
            break

        assert report is not None
        report["pool_name"] = name
        report["pool_note"] = t.get("note")
        reports.append(report)

        if args.json:
            # print later as a single JSON object/list
            pass
        else:
            title = f"Pool: {name}"
            print("=" * 78)
            print(title)
            if t.get("note"):
                print(f"Note: {t['note']}")
            print("=" * 78)
            print_report(report)

    if args.json:
        if len(reports) == 1:
            print_json(reports[0])
        else:
            print_json({"reports": reports})

    # exit non-zero if any failed
    return 0 if all(r.get("ok") for r in reports) else 2


if __name__ == "__main__":
    raise SystemExit(main())
