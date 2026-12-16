"""Checksum-aware cryptocurrency address extraction.

This module is deliberately pure: it neither performs network access nor
assigns a single chain to an EVM address without contextual evidence.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass, field

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
EVM_RE = re.compile(r"(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9A-Za-z])")
BTC_RE = re.compile(r"(?<![0-9A-Za-z])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![0-9A-Za-z])")
LTC_RE = re.compile(r"(?<![0-9A-Za-z])[LM][1-9A-HJ-NP-Za-km-z]{26,33}(?![0-9A-Za-z])")
TRON_RE = re.compile(r"(?<![0-9A-Za-z])T[1-9A-HJ-NP-Za-km-z]{33}(?![0-9A-Za-z])")
DOGE_RE = re.compile(
    r"(?<![0-9A-Za-z])D[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}(?![0-9A-Za-z])"
)
SOL_RE = re.compile(r"(?<![0-9A-Za-z])[1-9A-HJ-NP-Za-km-z]{32,44}(?![0-9A-Za-z])")
XRP_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
XRP_RE = re.compile(r"(?<![0-9A-Za-z])r[" + XRP_ALPHABET + r"]{24,34}(?![0-9A-Za-z])")
XLM_RE = re.compile(r"(?<![0-9A-Za-z])G[A-Z2-7]{55}(?![0-9A-Za-z])")
BECH32_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:bc1|ltc1)[0-9a-z]{11,87}(?![0-9A-Za-z])", re.I
)
SOL_CONTEXT = ("solana", "sol ", " sol", "spl", "phantom", "solflare")
HINTS = {
    "bsc": ("bsc", "bep20", "bnb smart"),
    "eth": ("ethereum", "erc20"),
    "tron": ("tron", "trc20"),
    "polygon": ("polygon", "matic"),
    "arbitrum": ("arbitrum",),
    "optimism": ("optimism",),
    "avalanche": ("avalanche", "avax"),
    "base": ("base network",),
    "btc": ("bitcoin", "btc"),
    "doge": ("dogecoin", "doge"),
    "sol": SOL_CONTEXT,
    "xrp": ("xrp", "ripple", "xrpl"),
    "xlm": ("xlm", "stellar", "lumens"),
}


@dataclass(frozen=True)
class FoundAddress:
    address: str
    family: str
    source: str = ""
    context: str = ""
    hints: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "address": self.address,
            "family": self.family,
            "source": self.source,
            "context": self.context,
            "hints": list(self.hints),
        }


def _b58decode(value: str) -> bytes:
    number = 0
    for char in value:
        number = number * 58 + B58.index(char)
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\0" * (len(value) - len(value.lstrip("1"))) + raw


def _b58check(value: str) -> bytes:
    raw = _b58decode(value)
    if (
        len(raw) < 5
        or hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] != raw[-4:]
    ):
        raise ValueError("invalid base58 checksum")
    return raw[:-4]


def _bech32(value: str) -> tuple[bool, str]:
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    if value.lower() != value and value.upper() != value:
        return False, ""
    value = value.lower()
    pos = value.rfind("1")
    if pos < 1 or pos + 7 > len(value) or len(value) > 90:
        return False, ""
    data = [charset.find(char) for char in value[pos + 1 :]]
    if min(data, default=-1) < 0:
        return False, ""
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    check = 1
    for item in (
        [ord(c) >> 5 for c in value[:pos]]
        + [0]
        + [ord(c) & 31 for c in value[:pos]]
        + data
    ):
        top = check >> 25
        check = ((check & 0x1FFFFFF) << 5) ^ item
        for i, generator in enumerate(generators):
            if (top >> i) & 1:
                check ^= generator
    return check in (1, 0x2BC830A3), value[:pos]


def _keccak256(data: bytes) -> bytes:
    """Keccak-256 puro (padding Keccak, non SHA3-256) per EIP-55."""
    rc = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
    rot = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
    mask = (1 << 64) - 1
    def rol(v: int, n: int) -> int:
        return ((v << n) | (v >> (64 - n))) & mask if n else v & mask
    rate = 136
    padded = bytearray(data); padded.append(0x01)
    while len(padded) % rate != rate - 1: padded.append(0)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off+rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i*8:(i+1)*8], "little")
        for rnd in range(24):
            c = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20] for x in range(5)]
            d = [c[(x-1) % 5] ^ rol(c[(x+1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5): state[x+5*y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5*((2*x + 3*y) % 5)] = rol(state[x+5*y], rot[x][y])
            for x in range(5):
                for y in range(5):
                    state[x+5*y] = b[x+5*y] ^ ((~b[(x+1)%5+5*y]) & b[(x+2)%5+5*y]) & mask
            state[0] ^= rc[rnd]
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))

def _valid_evm_checksum(address: str) -> bool:
    body = address[2:]
    if body.lower() == body or body.upper() == body:
        return True  # nessuna informazione checksum EIP-55
    digest = _keccak256(body.lower().encode()).hex()
    return all(
        char == (char.upper() if int(digest[i], 16) >= 8 else char.lower())
        for i, char in enumerate(body) if char.isalpha()
    )

def _xrp_payload(value: str) -> bytes | None:
    number = 0
    for char in value:
        index = XRP_ALPHABET.find(char)
        if index < 0: return None
        number = number * 58 + index
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    raw = b"\0" * (len(value) - len(value.lstrip(XRP_ALPHABET[0]))) + raw
    if len(raw) != 25 or raw[0] != 0: return None
    if hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] != raw[-4:]: return None
    return raw[:-4]

def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc

def _valid_xlm(value: str) -> bool:
    try: raw = base64.b32decode(value)
    except (binascii.Error, ValueError): return False
    return len(raw) == 35 and raw[0] == 48 and _crc16_xmodem(raw[:-2]) == int.from_bytes(raw[-2:], "little")

def _valid_segwit(value: str, hrp: str) -> bool:
    valid, found_hrp = _bech32(value)
    if not valid or found_hrp != hrp: return False
    lowered = value.lower(); pos = lowered.rfind("1")
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    data = [charset.find(c) for c in lowered[pos+1:-6]]
    if not data or data[0] > 16: return False
    # convertbits 5->8 senza padding
    acc = bits = 0; program = []
    for item in data[1:]:
        acc = (acc << 5) | item; bits += 5
        while bits >= 8:
            bits -= 8; program.append((acc >> bits) & 0xFF)
    if bits >= 5 or ((acc << (8-bits)) & 0xFF): return False
    if not 2 <= len(program) <= 40: return False
    if data[0] == 0: return len(program) in (20, 32) and _bech32(value)[0] and _bech32_const(value) == 1
    if data[0] == 1: return len(program) == 32 and _bech32_const(value) == 0x2BC830A3
    return _bech32_const(value) == 0x2BC830A3

def _bech32_const(value: str) -> int:
    # Ricalcola la costante checksum (1=bech32, 0x2bc830a3=bech32m).
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"; value = value.lower(); pos = value.rfind("1")
    data = [charset.find(c) for c in value[pos+1:]]
    generators = [0x3B6A57B2,0x26508E6D,0x1EA119FA,0x3D4233DD,0x2A1462B3]; check = 1
    for item in [ord(c)>>5 for c in value[:pos]]+[0]+[ord(c)&31 for c in value[:pos]]+data:
        top = check >> 25; check = ((check & 0x1FFFFFF) << 5) ^ item
        for i, gen in enumerate(generators):
            if (top >> i) & 1: check ^= gen
    return check


def find_addresses(text: str, source: str = "") -> list[FoundAddress]:
    found: dict[tuple[str, str], FoundAddress] = {}

    def add(match: re.Match[str], family: str) -> None:
        address = match.group(0)
        context = re.sub(
            r"\s+", " ", text[max(0, match.start() - 90) : match.end() + 90]
        ).strip()
        hints = tuple(
            network
            for network, words in HINTS.items()
            if any(word in context.lower() for word in words)
        )
        key = (family, address.lower() if family in {"evm", "btc", "ltc"} else address)
        found.setdefault(key, FoundAddress(address, family, source, context, hints))

    for match in EVM_RE.finditer(text):
        if len(set(match.group(0)[2:].lower())) > 3 and _valid_evm_checksum(match.group(0)):
            add(match, "evm")
    for regex, family, versions in (
        (BTC_RE, "btc", (0, 5)),
        (LTC_RE, "ltc", (0x30, 0x32, 5)),
        (TRON_RE, "tron", (0x41,)),
        (DOGE_RE, "doge", (0x1E, 0x16)),
    ):
        for match in regex.finditer(text):
            try:
                payload = _b58check(match.group(0))
            except (ValueError, IndexError):
                continue
            if len(payload) == 21 and payload[0] in versions:
                add(match, family)
    for match in BECH32_RE.finditer(text):
        valid, hrp = _bech32(match.group(0))
        if valid and hrp in {"bc", "ltc"} and _valid_segwit(match.group(0), hrp):
            add(match, "btc" if hrp == "bc" else "ltc")
    for match in XRP_RE.finditer(text):
        if _xrp_payload(match.group(0)) is not None:
            add(match, "xrp")
    for match in XLM_RE.finditer(text):
        if _valid_xlm(match.group(0)):
            add(match, "xlm")
    for match in SOL_RE.finditer(text):
        try:
            raw = _b58decode(match.group(0))
        except (ValueError, IndexError):
            continue
        context = text[max(0, match.start() - 90) : match.end() + 90].lower()
        if (
            len(raw) == 32
            and any(word in context for word in SOL_CONTEXT)
            and len(set(match.group(0))) > 12
        ):
            add(match, "sol")
    return list(found.values())


def classify_address(address: str) -> str:
    value = address.strip()
    # Target esplicito: niente guard di entropia testuale (un indirizzo
    # 0x111... dato dall'utente e' un wallet, non rumore in una pagina).
    if EVM_RE.fullmatch(value) and _valid_evm_checksum(value):
        return "evm"
    if XRP_RE.fullmatch(value) and _xrp_payload(value) is not None:
        return "xrp"
    if XLM_RE.fullmatch(value) and _valid_xlm(value):
        return "xlm"
    hits = find_addresses(f" {value} ")
    if hits and hits[0].address.lower() == value.lower():
        return hits[0].family
    try:
        if (
            32 <= len(value) <= 44
            and len(_b58decode(value)) == 32
            and len(set(value)) > 12
        ):
            return "sol"
    except (ValueError, IndexError):
        pass
    return ""


def b58encode_check(payload: bytes) -> str:
    """Base58Check encoding (used to build synthetic valid addresses in tests)."""

    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, remainder = divmod(number, 58)
        out = B58[remainder] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


classify = classify_address
