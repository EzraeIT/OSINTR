"""Metadati di un PDF locale (nessuna rete, solo stdlib).

Estrae il dizionario Info del PDF (titolo, autore, creatore, producer,
date di creazione/modifica, parole chiave) e una stima delle pagine,
con un parser stdlib tollerante: i PDF reali possono avere stream
compressi e riferimenti indiretti, quindi il parser cerca le coppie
/Chiave (valore) nel testo grezzo e negli stream decompressi con zlib
quando possibile. Se ``pypdf`` e' installato lo usa come prima scelta
(piu' robusto); se manca (es. dispositivo iSH/Alpine) degrada al
parser stdlib con una nota in italiano, mai un crash.

Limiti onesti: i metadati sono dichiarati da chi ha prodotto il file e
possono essere falsificati o assenti; date e autore sono indizi da
corroborare, non prove.
"""

from __future__ import annotations

import re
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .safe_metadata import clean_metadata_text

_INFO_KEYS = {
    "Title": "title",
    "Author": "author",
    "Creator": "creator",
    "Producer": "producer",
    "Subject": "subject",
    "Keywords": "keywords",
    "CreationDate": "creation_date",
    "ModDate": "modification_date",
    "Trapped": "trapped",
}

_DATE_RE = re.compile(
    r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?"
    r"(?:\s*([+-])(\d{2})'?(\d{2})?'?|\s*(Z))?"
)

# Limiti anti zip-bomb: uno stream PDF piccolo puo' espandersi a
# centinaia di MB; per i soli metadati basta un tetto dichiarato.
_MAX_STREAM_BYTES = 5 * 1024 * 1024
_MAX_TOTAL_STREAM_BYTES = 20 * 1024 * 1024
_MAX_STREAMS = 64
MAX_PDF_METADATA_BYTES = 128 * 1024 * 1024


def _decode_pdf_string(raw: bytes) -> str:
    """Decodifica una stringa PDF (UTF-16BE con BOM o PDFDocEncoding)."""
    if raw.startswith(b"\xfe\xff"):
        try:
            return raw[2:].decode("utf-16-be", "replace")
        except (UnicodeDecodeError, ValueError):
            pass
    return raw.decode("latin-1", "replace")


def _unescape(value: bytes) -> bytes:
    out = bytearray()
    i = 0
    escapes = {ord("n"): 10, ord("r"): 13, ord("t"): 9,
               ord("("): 40, ord(")"): 41, ord("\\"): 92}
    while i < len(value):
        byte = value[i]
        if byte == 92 and i + 1 < len(value):  # backslash
            nxt = value[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if 48 <= nxt <= 55:  # ottale \ddd
                j = i + 1
                digits = b""
                while j < len(value) and len(digits) < 3 and 48 <= value[j] <= 55:
                    digits += bytes([value[j]])
                    j += 1
                out.append(int(digits, 8) & 0xFF)
                i = j
                continue
            i += 1
            continue
        out.append(byte)
        i += 1
    return bytes(out)


def _parse_date(value: str | None) -> str | None:
    """Data PDF ``D:YYYYMMDDHHmmSS+01'00'`` -> ISO con fuso se presente.

    Componenti fuori intervallo (mese 13, giorno 45) restituiscono
    None: una data impossibile non deve diventare un fatto ISO.
    """
    if not value:
        return None
    match = _DATE_RE.search(value)
    if not match:
        return None
    year = int(match.group(1))
    month = int(match.group(2) or 1)
    day = int(match.group(3) or 1)
    hour = int(match.group(4) or 0)
    minute = int(match.group(5) or 0)
    second = int(match.group(6) or 0)
    tzinfo = None
    if match.group(10):
        tzinfo = timezone.utc
    elif match.group(7):
        off_h, off_m = int(match.group(8)), int(match.group(9) or 0)
        if off_h > 14 or off_m >= 60 or (off_h == 14 and off_m):
            return None
        sign = 1 if match.group(7) == "+" else -1
        tzinfo = timezone(sign * timedelta(hours=off_h, minutes=off_m))
    try:
        parsed = datetime(year, month, day, hour, minute, second, tzinfo=tzinfo)
    except ValueError:
        return None
    return parsed.isoformat()


def _info_from_bytes(data: bytes) -> dict[str, Any]:
    """Cerca le coppie /Chiave (valore) nel grezzo e negli stream zlib."""
    chunks = [data]
    total = 0
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        if len(chunks) > _MAX_STREAMS or total >= _MAX_TOTAL_STREAM_BYTES:
            break
        try:
            chunk = zlib.decompressobj().decompress(
                match.group(1), _MAX_STREAM_BYTES + 1
            )[:_MAX_STREAM_BYTES]
        except zlib.error:
            continue
        total += len(chunk)
        chunks.append(chunk)
    info: dict[str, Any] = {}
    pattern = re.compile(
        rb"/(Title|Author|Creator|Producer|Subject|Keywords|"
        rb"CreationDate|ModDate|Trapped)\s*\(((?:\\.|[^()\\])*)\)"
    )
    hex_pattern = re.compile(
        rb"/(Title|Author|Creator|Producer|Subject|Keywords|"
        rb"CreationDate|ModDate)\s*<([0-9A-Fa-f\s]+)>"
    )
    for chunk in chunks:
        for match in pattern.finditer(chunk):
            key = _INFO_KEYS[match.group(1).decode()]
            if key not in info:
                info[key] = _decode_pdf_string(_unescape(match.group(2)))
        for match in hex_pattern.finditer(chunk):
            key = _INFO_KEYS[match.group(1).decode()]
            if key not in info:
                hex_text = re.sub(rb"\s+", b"", match.group(2))
                if len(hex_text) % 2:
                    hex_text += b"0"
                try:
                    info[key] = _decode_pdf_string(bytes.fromhex(
                        hex_text.decode("ascii")
                    ))
                except ValueError:
                    continue
    return info


def _page_count(data: bytes) -> int | None:
    counts = [
        int(m.group(1))
        for m in re.finditer(rb"/Type\s*/Pages\b[^>]*?/Count\s+(\d+)", data, re.S)
    ]
    if counts:
        return max(counts)
    pages = len(re.findall(rb"/Type\s*/Page\b(?!s)", data))
    return pages or None


def _with_pypdf(data: bytes) -> dict[str, Any] | None:
    try:
        from pypdf import PdfReader  # type: ignore[import-not-found]
    except ImportError:
        return None
    import io

    try:
        reader = PdfReader(io.BytesIO(data))
        meta = reader.metadata or {}
        info: dict[str, Any] = {}
        for pdf_key, key in _INFO_KEYS.items():
            value = meta.get(f"/{pdf_key}")
            if value:
                info[key] = str(value)
        info["pages"] = len(reader.pages)
        info["_parser"] = "pypdf"
        return info
    except Exception:
        return None


def extract_pdf_metadata_from_bytes(data: bytes) -> dict[str, Any]:
    """Metadati PDF da byte; solleva ValueError (italiano) se non e' PDF."""
    if len(data) > MAX_PDF_METADATA_BYTES:
        raise ValueError(
            "file PDF oltre il limite di lettura metadati "
            f"({MAX_PDF_METADATA_BYTES // (1024 * 1024)} MB)"
        )
    if not data.startswith(b"%PDF-"):
        raise ValueError(
            "il file non sembra un PDF (manca l'intestazione %PDF-): "
            "controlla il percorso o il formato"
        )
    version = data[5:8].decode("ascii", "replace")
    info = _with_pypdf(data)
    parser_note = None
    if info is None:
        info = _info_from_bytes(data)
        pages = _page_count(data)
        if pages is not None:
            info["pages"] = pages
        info["_parser"] = "stdlib"
        parser_note = (
            "pypdf non disponibile: metadati estratti con il parser "
            "stdlib integrato (dizionario Info); su PDF con stream "
            "compressi alcuni campi possono mancare."
        )
    for date_key in ("creation_date", "modification_date"):
        if info.get(date_key):
            parsed_date = _parse_date(str(info[date_key]))
            if parsed_date:
                info[date_key] = parsed_date
            else:
                # Data dichiarata ma impossibile: fuori dai metadati,
                # mai presentata come ISO valida.
                del info[date_key]
    for key, value in list(info.items()):
        if isinstance(value, str) and not key.startswith("_"):
            cleaned = clean_metadata_text(value)
            if cleaned:
                info[key] = cleaned
            else:
                del info[key]
    result: dict[str, Any] = {
        "format": "pdf",
        "pdf_version": version,
        "size_bytes": len(data),
        "metadata": {
            key: value
            for key, value in info.items()
            if not key.startswith("_")
        },
        "parser": info.get("_parser", "stdlib"),
        "_note": (
            "Metadati dichiarati da chi ha prodotto il file: possono "
            "essere falsificati o assenti. Autore e date sono indizi da "
            "corroborare, non prove."
        ),
    }
    if parser_note:
        result["parser_note"] = parser_note
    return result


def extract_pdf_metadata_from_file(path: str | Path) -> dict[str, Any]:
    """Metadati PDF da un file locale; errori in italiano, mai crash."""
    file_path = Path(path)
    if not file_path.is_file():
        raise ValueError(f"file non trovato: {path}")
    try:
        data = file_path.read_bytes()
    except OSError as exc:
        raise ValueError(f"impossibile leggere il file {path}: {exc}") from exc
    result = extract_pdf_metadata_from_bytes(data)
    result["file"] = str(path)
    return result


__all__ = [
    "extract_pdf_metadata_from_bytes",
    "extract_pdf_metadata_from_file",
]
