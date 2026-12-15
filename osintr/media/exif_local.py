"""Estrazione EXIF da file immagine locali forniti dall'utente.

A differenza di ``osintr.sources.web_content.WebContentSources.image_metadata``
(che scarica l'immagine da un URL), qui il file e' gia' in possesso
dell'utente: nessuna rete, nessuna lettura di foto altrui.

Parser EXIF in Python puro (solo libreria standard, nessuna dipendenza
da ``exifread``): legge il segmento APP1 ``Exif`` di un JPEG e il
sottostante TIFF (IFD0, IFD Exif, IFD GPS). Se il file non e' un JPEG
con segmento EXIF, si prova ``exifread`` se installato (copre TIFF e
altri casi); altrimenti l'errore e' esplicito in italiano.

Campi estratti: marca/modello fotocamera, software, data/ora di scatto,
coordinate GPS (latitudine/longitudine decimali, con link a Google
Maps), altitudine e data/ora GPS se presenti.

Collegamento GPS -> posizione: :func:`exif_to_position_record`
converte le coordinate EXIF in un ``PositionRecord`` dello stesso tipo
prodotto da ``osintr.geospatial.geotags.geotag_to_record`` (quindi
riutilizzabile da ricostruzione movimenti, mappa e report), con
affidabilita' 0.85 (valore documentato in
``osintr.geospatial.movement`` per la fonte GPS) e ``accuracy_m``
assente (l'EXIF non dichiara la precisione: non viene inventata).
A differenza di un geotag (citta', evidenza debole, affidabilita'
limitata a 0.3), un GPS EXIF e' una coordinata precisa.

Errori sempre in italiano chiaro, come ``ValueError``:
- file assente / non leggibile / non un'immagine JPEG valida;
- immagine senza metadati EXIF.
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from ..domain.timeparse import parse_iso_datetime
from ..geospatial.movement import PositionRecord

__all__ = [
    "EXIF_GPS_RELIABILITY",
    "exif_to_position_record",
    "exif_position_info",
    "extract_exif_from_bytes",
    "extract_exif_from_file",
]

# Affidabilita' documentata per la fonte GPS (osintr.geospatial.movement).
EXIF_GPS_RELIABILITY = 0.85

# Tipi TIFF: (dimensione in byte, formato struct)
_TIFF_TYPES: dict[int, tuple[int, str]] = {
    1: (1, "B"),  # BYTE
    2: (1, "c"),  # ASCII
    3: (2, "H"),  # SHORT
    4: (4, "I"),  # LONG
    5: (8, "II"),  # RATIONAL (due LONG)
    6: (1, "b"),  # SBYTE
    7: (1, "B"),  # UNDEFINED
    8: (2, "h"),  # SSHORT
    9: (4, "i"),  # SLONG
    10: (8, "ii"),  # SRATIONAL (due SLONG)
    11: (4, "f"),  # FLOAT
    12: (8, "d"),  # DOUBLE
}

_IFD0_TAGS = {
    0x010F: "camera_make",
    0x0110: "camera_model",
    0x0131: "software",
    0x0132: "date_taken",
}
_EXIF_TAGS = {
    0x9003: "date_taken",
    0x9004: "date_digitized",
}
_GPS_TAGS = {
    0x0001: "gps_latitude_ref",
    0x0002: "gps_latitude_dms",
    0x0003: "gps_longitude_ref",
    0x0004: "gps_longitude_dms",
    0x0005: "gps_altitude_ref",
    0x0006: "gps_altitude",
    0x0007: "gps_time",
    0x001D: "gps_date",
}


def _dms_to_decimal(dms: Any, ref: str) -> float | None:
    """Converte gradi/minuti/secondi EXIF in decimali (arrotondati a 6)."""
    try:
        parts = [float(v) for v in dms]
        if len(parts) != 3:
            return None
        decimal = parts[0] + parts[1] / 60.0 + parts[2] / 3600.0
        if str(ref).strip().upper() in ("S", "W"):
            decimal = -decimal
        return round(decimal, 6)
    except (TypeError, ValueError):
        return None


def _parse_exif_datetime(value: Any) -> str | None:
    """'YYYY:MM:DD HH:MM:SS' EXIF -> ISO 8601; None se non interpretabile."""
    if not isinstance(value, str):
        return None
    text = value.strip().replace("\x00", "")
    try:
        return datetime.strptime(text, "%Y:%m:%d %H:%M:%S").isoformat()
    except ValueError:
        return None


class _TiffReader:
    """Lettore minimo di un blocco TIFF EXIF (IFD0, Exif, GPS)."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 8:
            raise ValueError("dati EXIF troppo corti o illeggibili")
        if data[:2] == b"II":
            self._endian = "<"
        elif data[:2] == b"MM":
            self._endian = ">"
        else:
            raise ValueError("dati EXIF illeggibili: intestazione TIFF non valida")
        (magic,) = struct.unpack(self._endian + "H", data[2:4])
        if magic != 42:
            raise ValueError("dati EXIF illeggibili: numero magico TIFF non valido")
        (offset,) = struct.unpack(self._endian + "I", data[4:8])
        self._data = data
        self._first_ifd = offset

    def _read_values(self, type_id: int, count: int, offset: int) -> Any:
        info = _TIFF_TYPES.get(type_id)
        if info is None:
            return None
        size, fmt = info
        total = size * count
        raw = self._data[offset : offset + total] if total > 4 else None
        if raw is None:  # valore inline nei 4 byte del campo offset
            raw = struct.pack(self._endian + "I", offset)[:total]
        if len(raw) < total:
            return None
        if type_id == 2:  # ASCII
            return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
        if type_id in (5, 10):  # (S)RATIONAL
            fmt_char = "I" if type_id == 5 else "i"
            out = []
            for i in range(count):
                num, den = struct.unpack_from(
                    self._endian + fmt_char * 2, raw, i * 8
                )
                out.append(num / den if den else 0.0)
            return out
        if count == 1:
            return struct.unpack(self._endian + fmt, raw[:size])[0]
        return list(struct.unpack(self._endian + fmt * count, raw))

    def _read_ifd(self, offset: int) -> dict[int, Any]:
        entries: dict[int, Any] = {}
        if offset <= 0 or offset + 2 > len(self._data):
            return entries
        (count,) = struct.unpack_from(self._endian + "H", self._data, offset)
        pos = offset + 2
        for _ in range(count):
            if pos + 12 > len(self._data):
                break
            tag, type_id, n = struct.unpack_from(self._endian + "HHI", self._data, pos)
            (value_offset,) = struct.unpack_from(self._endian + "I", self._data, pos + 8)
            value = self._read_values(type_id, n, value_offset)
            if value is not None:
                entries[tag] = value
            pos += 12
        return entries

    def read(self) -> dict[str, Any]:
        ifd0 = self._read_ifd(self._first_ifd)
        result: dict[str, Any] = {}
        for tag, key in _IFD0_TAGS.items():
            if tag in ifd0:
                result[key] = ifd0[tag]
        exif_offset = ifd0.get(0x8769)
        if isinstance(exif_offset, int):
            for tag, key in _EXIF_TAGS.items():
                value = self._read_ifd(exif_offset).get(tag)
                if value is not None and key not in result:
                    result[key] = value
        gps_offset = ifd0.get(0x8825)
        if isinstance(gps_offset, int):
            gps = self._read_ifd(gps_offset)
            for tag, key in _GPS_TAGS.items():
                if tag in gps:
                    result[key] = gps[tag]
        return result


def _find_exif_segment(data: bytes) -> bytes | None:
    """Restituisce il blocco TIFF del segmento APP1 EXIF di un JPEG, o None."""
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return None
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        marker = data[pos + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if pos + 4 > len(data):
            break
        (length,) = struct.unpack(">H", data[pos + 2 : pos + 4])
        if length < 2 or pos + 2 + length > len(data) + 2:
            break
        segment = data[pos + 4 : pos + 2 + length]
        if marker == 0xE1 and segment[:6] == b"Exif\x00\x00":
            return segment[6:]
        if marker == 0xDA:  # inizio dati compressi: niente piu' segmenti
            break
        pos += 2 + length
    return None


def _exifread_fallback(data: bytes) -> dict[str, Any]:
    """Prova exifread (se installato) per formati non-JPEG; {} se assente."""
    try:
        import exifread
    except ImportError:
        return {}
    from io import BytesIO

    from ..analysis.content import gps_to_decimal

    tags = exifread.process_file(BytesIO(data), details=False)
    if not tags:
        return {}
    result: dict[str, Any] = {}
    for tag, key in (
        ("Image Make", "camera_make"),
        ("Image Model", "camera_model"),
        ("Image Software", "software"),
        ("EXIF DateTimeOriginal", "date_taken"),
    ):
        if tag in tags:
            result[key] = str(tags[tag])
    lat, lon = tags.get("GPS GPSLatitude"), tags.get("GPS GPSLongitude")
    if lat and lon:
        lat_dec = gps_to_decimal(lat, str(tags.get("GPS GPSLatitudeRef", "")))
        lon_dec = gps_to_decimal(lon, str(tags.get("GPS GPSLongitudeRef", "")))
        if lat_dec is not None and lon_dec is not None:
            result["gps_latitude"] = lat_dec
            result["gps_longitude"] = lon_dec
    return result


def _finalize(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalizza i campi grezzi: date ISO, GPS decimali, link mappa."""
    result: dict[str, Any] = {"has_exif": True}
    for key in ("camera_make", "camera_model", "software"):
        if raw.get(key):
            result[key] = str(raw[key]).strip()
    date_iso = _parse_exif_datetime(raw.get("date_taken"))
    if date_iso:
        result["date_taken"] = date_iso
    elif raw.get("date_digitized"):
        digitized = _parse_exif_datetime(raw["date_digitized"])
        if digitized:
            result["date_taken"] = digitized
    lat = _dms_to_decimal(raw.get("gps_latitude_dms"), raw.get("gps_latitude_ref", "N"))
    lon = _dms_to_decimal(raw.get("gps_longitude_dms"), raw.get("gps_longitude_ref", "E"))
    if lat is None and isinstance(raw.get("gps_latitude"), (int, float)):
        lat = round(float(raw["gps_latitude"]), 6)
    if lon is None and isinstance(raw.get("gps_longitude"), (int, float)):
        lon = round(float(raw["gps_longitude"]), 6)
    if lat is not None and lon is not None:
        result["gps_latitude"] = lat
        result["gps_longitude"] = lon
        result["gps_maps_link"] = f"https://www.google.com/maps?q={lat},{lon}"
    if isinstance(raw.get("gps_altitude"), (int, float)):
        result["gps_altitude_m"] = round(float(raw["gps_altitude"]), 2)
    gps_date = raw.get("gps_date")
    if isinstance(gps_date, str) and gps_date.strip():
        result["gps_date"] = gps_date.strip()
    return result


def extract_exif_from_bytes(data: bytes) -> dict[str, Any]:
    """Estrae l'EXIF dai byte di un'immagine.

    Solleva ``ValueError`` in italiano se i byte non sono un'immagine
    valida o se l'immagine non contiene metadati EXIF.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("nessun dato immagine fornito")
    data = bytes(data)
    segment = _find_exif_segment(data)
    if segment is not None:
        try:
            raw = _TiffReader(segment).read()
        except ValueError as exc:
            raise ValueError(f"dati EXIF illeggibili: {exc}") from None
        if not raw:
            raise ValueError("nessun metadato EXIF presente nel file")
        return _finalize(raw)
    if data[:2] != b"\xff\xd8":
        fallback = _exifread_fallback(data)
        if fallback:
            return _finalize(fallback)
        raise ValueError(
            "il file non è un'immagine JPEG valida (l'estrazione EXIF "
            "locale supporta JPEG; per altri formati serve la libreria "
            "'exifread')"
        )
    fallback = _exifread_fallback(data)
    if fallback:
        return _finalize(fallback)
    raise ValueError(
        "nessun metadato EXIF presente nel file "
        "(comune per immagini già ripulite da social o CMS)"
    )


def extract_exif_from_file(path: str | Path) -> dict[str, Any]:
    """Estrae l'EXIF da un file immagine locale (percorso fornito dall'utente).

    Il risultato include ``"file"`` (percorso come passato) e, se c'e'
    GPS, ``gps_latitude``/``gps_longitude``/``gps_maps_link``.
    Errori in italiano chiaro (``ValueError``): file assente, non un
    file, illeggibile, non un'immagine valida, senza EXIF.
    """
    if not isinstance(path, (str, Path)) or not str(path).strip():
        raise ValueError("serve il percorso di un file immagine")
    file_path = Path(path)
    if not file_path.exists():
        raise ValueError(f"file non trovato: {path}")
    if not file_path.is_file():
        raise ValueError(f"il percorso non è un file: {path}")
    try:
        data = file_path.read_bytes()
    except OSError as exc:
        raise ValueError(f"impossibile leggere il file {path}: {exc.strerror or exc}") from None
    result = extract_exif_from_bytes(data)
    result["file"] = str(path)
    return result


def exif_position_info(exif: Mapping[str, Any]) -> dict[str, Any]:
    """Info di posizione da un EXIF con GPS (stessa forma del geotag).

    Restituisce latitudine/longitudine, data/ora, affidabilita' e link
    mappa; solleva ``ValueError`` in italiano se manca il GPS o la
    data/ora (un record di posizione richiede entrambi).
    """
    if not isinstance(exif, Mapping):
        raise ValueError("i metadati EXIF devono essere una mappa")
    lat, lon = exif.get("gps_latitude"), exif.get("gps_longitude")
    if lat is None or lon is None:
        raise ValueError(
            "l'immagine non contiene coordinate GPS nei metadati EXIF: "
            "nessun record di posizione ricavabile"
        )
    date_taken = exif.get("date_taken")
    if not date_taken:
        raise ValueError(
            "l'immagine ha coordinate GPS ma nessuna data/ora di scatto "
            "nei metadati EXIF: serve la data per un record di posizione"
        )
    try:
        timestamp = parse_iso_datetime(str(date_taken))
    except ValueError:
        raise ValueError(
            f"data/ora di scatto EXIF non interpretabile: {date_taken!r}"
        ) from None
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return {
        "latitude": float(lat),
        "longitude": float(lon),
        "timestamp": timestamp.isoformat(),
        "date_taken": str(date_taken),
        "accuracy_m": None,
        "reliability": EXIF_GPS_RELIABILITY,
        "reliability_label": "alta",
        "source": "EXIF GPS (file locale)",
        "gps_maps_link": exif.get("gps_maps_link")
        or f"https://www.google.com/maps?q={lat},{lon}",
    }


def exif_to_position_record(
    exif: Mapping[str, Any],
    *,
    source: str = "EXIF GPS (file locale)",
) -> PositionRecord:
    """Converte l'EXIF con GPS in un ``PositionRecord``.

    Stesso tipo restituito da ``geotag_to_record``: il record entra
    quindi in ricostruzione movimenti, mappa e report senza
    conversioni. Affidabilita' 0.85 (fonte GPS, valore documentato in
    ``osintr.geospatial.movement``); ``accuracy_m`` resta None perche'
    l'EXIF non dichiara la precisione della misura.
    """
    info = exif_position_info(exif)
    return PositionRecord(
        timestamp=parse_iso_datetime(info["timestamp"]),
        latitude=info["latitude"],
        longitude=info["longitude"],
        accuracy_m=None,
        source=source,
        reliability=EXIF_GPS_RELIABILITY,
    )
