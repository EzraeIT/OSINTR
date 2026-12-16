"""Analisi tecnica di immagini fornite (hash, similarita', formato, integrita').

Limiti obbligatori: verifica di contenuti, mai riconoscimento facciale
e mai attribuzione di identita' a persone. Le funzioni lavorano su
byte/pixel forniti dal chiamante: nessun I/O di rete, nessun filesystem.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence
from urllib.parse import quote, urlparse

__all__ = [
    "MediaEvidence",
    "MediaEvidenceManager",
    "analyze_image_format",
    "analyze_image_integrity",
    "compare_images",
    "hamming_distance",
    "image_ahash",
    "image_sha256",
    "prepare_reverse_image_search",
]

_REVERSE_ENGINES = {
    "google_lens": "https://lens.google.com/uploadbyurl?url={url}",
    "yandex": "https://yandex.com/images/search?rpt=imageview&url={url}",
    "tineye": "https://tineye.com/search?url={url}",
    "bing": "https://www.bing.com/images/searchbyimage/upload?imgurl={url}",
}


def _require_bytes(value: Any, nome: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or not value:
        raise ValueError(f"{nome} deve essere bytes non vuoti")
    return bytes(value)


def image_sha256(data: bytes) -> str:
    """Hash SHA-256 esadecimale dei byte forniti."""
    return hashlib.sha256(_require_bytes(data, "data")).hexdigest()


def _pixel_gray(pixel: Any) -> int:
    if isinstance(pixel, bool):
        raise ValueError("ogni pixel deve essere un numero o una tupla RGB")
    if isinstance(pixel, (int, float)):
        if not math.isfinite(float(pixel)):
            raise ValueError("ogni pixel deve essere un numero finito")
        return max(0, min(255, int(pixel)))
    if isinstance(pixel, (tuple, list)) and len(pixel) >= 3:
        values = []
        for v in pixel[:3]:
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or not math.isfinite(float(v)):
                raise ValueError("ogni pixel deve essere un numero finito o una tupla RGB")
            values.append(max(0, min(255, int(v))))
        r, g, b = values
        return int(0.299 * r + 0.587 * g + 0.114 * b)
    raise ValueError("ogni pixel deve essere un numero o una tupla RGB")


def image_ahash(pixels: Sequence[Sequence[Any]], size: int = 8) -> str:
    """Perceptual hash semplice (aHash) su pixel in scala di grigi forniti.

    ``pixels`` e' una griglia ``size x size`` di valori 0-255 o tuple RGB.
    Restituisce una stringa esadecimale di ``size*size`` bit. E' un hash
    di similarita' visiva, non un identificatore di persone o contenuti.
    """
    if size < 2 or size > 32:
        raise ValueError("size deve essere tra 2 e 32")
    rows = list(pixels)
    if len(rows) != size or any(len(r) != size for r in rows):
        raise ValueError(f"pixels deve essere una griglia {size}x{size}")
    gray = [[_pixel_gray(p) for p in row] for row in rows]
    mean = sum(sum(r) for r in gray) / (size * size)
    bits = 0
    for row in gray:
        for value in row:
            bits = (bits << 1) | (1 if value >= mean else 0)
    return format(bits, f"0{size * size // 4}x")


def hamming_distance(hash_a: str, hash_b: str) -> int:
    """Distanza di Hamming tra due hash esadecimali della stessa lunghezza."""
    if not isinstance(hash_a, str) or not isinstance(hash_b, str):
        raise ValueError("gli hash devono essere stringhe")
    if len(hash_a) != len(hash_b) or not hash_a or not hash_b:
        raise ValueError("gli hash devono avere la stessa lunghezza non nulla")
    try:
        return bin(int(hash_a, 16) ^ int(hash_b, 16)).count("1")
    except ValueError:
        raise ValueError("gli hash devono essere esadecimali") from None


def compare_images(
    hash_a: str, hash_b: str, threshold: int = 10
) -> dict[str, Any]:
    """Confronta due immagini tramite i loro aHash (nessuna attribuzione).

    ``threshold``: distanza massima per considerarle visivamente simili.
    La similarita' visiva non prova stessa origine ne' stessa identita'.
    """
    if threshold < 0:
        raise ValueError("threshold non puo' essere negativo")
    distance = hamming_distance(hash_a, hash_b)
    max_bits = len(hash_a) * 4
    return {
        "hamming_distance": distance,
        "max_bits": max_bits,
        "similarity": round(1 - distance / max_bits, 3),
        "visually_similar": distance <= threshold,
        "note": "Similarita' visiva: non prova stessa origine o identita'.",
    }


def prepare_reverse_image_search(
    image_url: str, engines: Sequence[str] | None = None
) -> dict[str, Any]:
    """Prepara URL di reverse image search; NON esegue richieste di rete.

    Restituisce solo link pronti da aprire manualmente. Nessun upload
    automatico (rispetta i ToS dei motori).
    """
    if not isinstance(image_url, str) or not image_url.strip():
        raise ValueError("image_url deve essere una stringa non vuota")
    parsed = urlparse(image_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"image_url non valido: {image_url!r}")
    wanted = list(engines) if engines else list(_REVERSE_ENGINES)
    links: dict[str, str] = {}
    for engine in wanted:
        if engine not in _REVERSE_ENGINES:
            raise ValueError(f"motore non supportato: {engine!r}")
        links[engine] = _REVERSE_ENGINES[engine].format(url=quote(image_url.strip(), safe=""))
    return {"image_url": image_url.strip(), "engines": links,
            "note": "Nessuna richiesta eseguita: aprire i link manualmente."}


def analyze_image_format(header: bytes) -> dict[str, Any]:
    """Rileva formato e dimensioni dall'header fornito (magic bytes).

    Supporta PNG (IHDR), JPEG (SOF), GIF e BMP. Header sconosciuto ->
    formato ``unknown`` senza errore.
    """
    data = _require_bytes(header, "header")
    result: dict[str, Any] = {"format": "unknown", "width": None, "height": None}
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
        width, height = struct.unpack(">II", data[16:24])
        result.update(
            format="PNG",
            width=width or None,
            height=height or None,
        )
    elif data[:2] == b"\xff\xd8":
        result["format"] = "JPEG"
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                i += 1
                continue
            marker = data[i + 1]
            if marker == 0x00 or marker == 0xFF:
                i += 1  # byte stuffed / padding: non e' un marcatore
                continue
            if marker in (0xC0, 0xC1, 0xC2):
                height, width = struct.unpack(">HH", data[i + 5:i + 9])
                result.update(width=width or None, height=height or None)
                break
            if marker in (0x01, 0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                i += 2
                continue
            if marker == 0xDA:
                break  # inizio dati compressi: nessun SOF trovato
            length = struct.unpack(">H", data[i + 2:i + 4])[0]
            if length < 2:
                break
            i += 2 + length
    elif data[:6] in (b"GIF87a", b"GIF89a") and len(data) >= 10:
        width, height = struct.unpack("<HH", data[6:10])
        result.update(format="GIF", width=width, height=height)
    elif data[:2] == b"BM" and len(data) >= 26:
        width, height = struct.unpack("<ii", data[18:26])
        # Altezza negativa = righe top-down, dimensione resta positiva.
        result.update(format="BMP", width=abs(width) or None,
                      height=abs(height) or None)
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        result["format"] = "WEBP"
        chunk = data[12:16]
        if chunk == b"VP8X" and len(data) >= 30:
            width = int.from_bytes(data[24:27], "little") + 1
            height = int.from_bytes(data[27:30], "little") + 1
            result.update(width=width, height=height)
        elif chunk == b"VP8L" and len(data) >= 25 and data[20] == 0x2F:
            bits = int.from_bytes(data[21:25], "little")
            result.update(width=(bits & 0x3FFF) + 1,
                          height=((bits >> 14) & 0x3FFF) + 1)
        elif chunk == b"VP8 " and len(data) >= 30 and data[23:26] == b"\x9d\x01\x2a":
            width = struct.unpack("<H", data[26:28])[0] & 0x3FFF
            height = struct.unpack("<H", data[28:30])[0] & 0x3FFF
            result.update(width=width or None, height=height or None)
    return result


def analyze_image_integrity(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """Indicatori tecnici di integrita' dai metadati forniti (EXIF ecc.).

    Segnala assenze/incongruenze (es. software di editing, date
    incoerenti, GPS assente). Nessun indicatore prova da solo una
    manipolazione.
    """
    if not isinstance(metadata, Mapping):
        raise ValueError("metadata deve essere un mapping")
    indicators: list[str] = []
    software = str(metadata.get("software") or "")
    if software:
        indicators.append(f"software di elaborazione dichiarato: {software}")
    created = str(metadata.get("date_created") or "")
    modified = str(metadata.get("date_modified") or "")
    if created and modified and modified < created:
        indicators.append("data di modifica precedente alla data di creazione")
    if metadata.get("has_gps") is False:
        indicators.append("nessun dato GPS nei metadati forniti")
    if not metadata.get("camera_make") and not metadata.get("camera_model"):
        indicators.append("nessuna informazione sulla fotocamera")
    if metadata.get("dimensions") and metadata.get("file_size_bytes"):
        try:
            w, h = metadata["dimensions"]
            if int(w) <= 0 or int(h) <= 0:
                indicators.append("dimensioni non valide")
        except (TypeError, ValueError):
            indicators.append("dimensioni non interpretabili")
    return {"indicators": indicators, "indicator_count": len(indicators),
            "risk": "alto" if len(indicators) >= 3 else "medio" if indicators else "basso",
            "note": "Indicatori tecnici: nessuno prova da solo una manipolazione."}


@dataclass
class MediaEvidence:
    """Evidenza multimediale: file/hash/metadati/provenienza (strutture dati)."""

    evidence_id: str
    sha256: str
    source_url: str = ""
    source_description: str = ""
    captured_at: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.evidence_id.strip():
            raise ValueError("evidence_id non puo' essere vuoto")
        if len(self.sha256) != 64 or any(c not in "0123456789abcdef" for c in self.sha256.lower()):
            raise ValueError("sha256 deve essere un hash esadecimale di 64 caratteri")


class MediaEvidenceManager:
    """Archivio in memoria di evidenze multimediali (nessun filesystem)."""

    def __init__(self) -> None:
        self._items: dict[str, MediaEvidence] = {}

    def add(self, evidence: MediaEvidence) -> None:
        if not isinstance(evidence, MediaEvidence):
            raise ValueError("evidence deve essere MediaEvidence")
        if evidence.evidence_id in self._items:
            raise ValueError(f"evidence_id duplicato: {evidence.evidence_id!r}")
        self._items[evidence.evidence_id] = evidence

    def get(self, evidence_id: str) -> MediaEvidence | None:
        return self._items.get(evidence_id)

    def find_by_hash(self, sha256: str) -> list[MediaEvidence]:
        return [e for e in self._items.values() if e.sha256.lower() == sha256.lower()]

    def list_all(self) -> list[MediaEvidence]:
        return list(self._items.values())

    def to_dict(self) -> dict[str, Any]:
        return {"count": len(self._items),
                "items": [{"evidence_id": e.evidence_id, "sha256": e.sha256,
                           "source_url": e.source_url, "captured_at": e.captured_at,
                           "metadata": dict(e.metadata)} for e in self._items.values()]}
