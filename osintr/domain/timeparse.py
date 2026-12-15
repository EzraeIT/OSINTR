"""Parsing ISO 8601 compatibile con Python 3.10.

``datetime.fromisoformat`` accetta il suffisso ``Z`` e offset senza
due punti (``+0000``) solo da Python 3.11: qui normalizziamo prima
del parsing, senza cambiare il significato del timestamp.
"""

from __future__ import annotations

import re
from datetime import datetime

_OFFSET_RE = re.compile(r"([+-])(\d{2})(\d{2})$")
_OFFSET_HOUR_RE = re.compile(r"([+-])(\d{2})$")


def parse_iso_datetime(value: str) -> datetime:
    """Come ``datetime.fromisoformat`` ma con ``Z``/offset compatti su 3.10."""
    text = value.strip()
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    else:
        match = _OFFSET_RE.search(text)
        if match and ":" not in text[match.start():]:
            text = text[: match.start()] + f"{match.group(1)}{match.group(2)}:{match.group(3)}"
        else:
            match = _OFFSET_HOUR_RE.search(text)
            # Solo se c'e' una parte oraria: una data "2026-12-10" non
            # deve essere toccata (il trattino non e' un offset).
            if match and ("T" in text or " " in text):
                text = text[: match.start()] + f"{match.group(1)}{match.group(2)}:00"
    return datetime.fromisoformat(text)
