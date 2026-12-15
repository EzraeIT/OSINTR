"""Small pure formatting and hashing helpers shared by analysis and presentation."""

from __future__ import annotations

import hashlib


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def sha256_file(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest().upper()


def fmt_num(x: float, dec: int = 2, lang: str = "it") -> str:
    """1500.99 -> '1.500,99' (it) / '1,500.99' (en)."""
    out = f"{x:,.{dec}f}"
    return (
        out.replace(",", "X").replace(".", ",").replace("X", ".")
        if lang == "it"
        else out
    )


def short(s: str, head: int = 6, tail: int = 4) -> str:
    """Abbrevia un identificativo (indirizzo, tx hash) per le copie privacy-safe."""
    if not s or len(s) <= head + tail + 3:
        return s
    return f"{s[:head]}...{s[-tail:]}"


# --------------------------------------------------------------------------- findings
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_W = {"critical": 5, "high": 3, "medium": 2, "low": 1, "info": 0}
CONF_W = {"high": 1.0, "medium-high": 0.8, "medium": 0.6, "low": 0.3}
KINDS = ("fact", "interpretation", "limit")
