"""Testo metadati sicuro: i metadati sono input non fidato.

Un file fornito da terzi puo' contenere nei campi autore/software/
commento caratteri di controllo o sequenze terminale (escape ANSI,
override bidirezionale), valori enormi o credenziali incollate per
errore. Prima di mostrare, persistere o esportare un valore di
metadato lo si ripulisce: controlli rimossi, segreti evidenti
redatti, lunghezza limitata con troncamento dichiarato.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

__all__ = ["clean_metadata_text", "MAX_METADATA_TEXT"]

MAX_METADATA_TEXT = 512

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN[^-]*PRIVATE KEY-----.*?-----END[^-]*PRIVATE KEY-----", re.S),
     "[chiave privata redatta]"),
    (re.compile(r"\bsk-(?:live|test|proj|ant)?-?[A-Za-z0-9_\-]{16,}\b"), "[segreto redatto]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[segreto redatto]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[segreto redatto]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[segreto redatto]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[segreto redatto]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[segreto redatto]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b"),
     "[token redatto]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer [redatto]"),
    (re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}"), "Basic [redatto]"),
    (re.compile(
        r"(?i)([?&](?:api[_-]?key|apikey|key|token|access[_-]?token|refresh[_-]?token|"
        r"id[_-]?token|secret|password|passwd|auth|session(?:id)?|signature|sig|code|"
        r"x-amz-signature|x-amz-credential|x-goog-signature)=)[^&#\s\"']+"),
     r"\1[redatto]"),
    (re.compile(
        r"(?i)[\"']?\b([A-Z0-9_.-]*?(?:api[_-]?key|apikey|secret|password|passwd|"
        r"access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|private[_-]?key|"
        r"sessionid|client[_-]?secret|token|credential))\b[\"']?(\s*[:=]\s*)[\"']?([^\s\"',}]+)"),
     r"\1\2[redatto]"),
)

# Controlli C0/C1, DEL, zero-width e override/isolati bidirezionali:
# mai utili in un metadato, utili a falsare terminale e report.
_UNSAFE = {
    chr(code) for code in range(0x20)
} | {chr(0x7F)} | {chr(code) for code in range(0x80, 0xA0)} | {
    "​", "‌", "‍", "⁠", "﻿",
    "‪", "‫", "‬", "‭", "‮",
    "⁦", "⁧", "⁨", "⁩",
}


def clean_metadata_text(value: Any, limit: int = MAX_METADATA_TEXT) -> str:
    """Valore metadato ripulito, redatto e limitato (troncamento dichiarato)."""
    if value is None:
        return ""
    text = unicodedata.normalize("NFC", str(value))
    text = "".join(
        " " if char in "\t\r\n" else char
        for char in text
        if char in "\t\r\n" or char not in _UNSAFE
    )
    text = re.sub(r"\s+", " ", text).strip()
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    if limit > 0 and len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text
