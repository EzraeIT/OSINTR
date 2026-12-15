"""Checksum-aware cryptocurrency address extraction.

This module is deliberately pure: it neither performs network access nor
assigns a single chain to an EVM address without contextual evidence.
"""

from __future__ import annotations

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
        if len(set(match.group(0)[2:].lower())) > 3:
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
        if valid and hrp in {"bc", "ltc"}:
            add(match, "btc" if hrp == "bc" else "ltc")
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
