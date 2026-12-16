"""Estrazione EXIF da file immagine locali forniti dall'utente.

A differenza di ``osintr.sources.web_content.WebContentSources.image_metadata``
(che scarica l'immagine da un URL), qui il file e' gia' in possesso
dell'utente: nessuna rete, nessuna lettura di foto altrui.

Parser EXIF in Python puro (solo libreria standard, nessuna dipendenza
da ``exifread``): legge il segmento APP1 ``Exif`` di un JPEG, il chunk
``eXIf`` di un PNG, il chunk ``EXIF`` di un WebP e un TIFF diretto,
con il sottostante TIFF (IFD0, IFD Exif, IFD GPS). Per gli altri
formati si prova ``exifread`` se installato; altrimenti l'errore e'
esplicito in italiano. I valori sono validati (coordinate e date
fuori intervallo scartate con avviso, mai presentate come fatti) e
ripuliti (controlli/segreti/lunghezza) prima di uscire.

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

import binascii
import math
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from ..domain.timeparse import parse_iso_datetime
from ..geospatial.movement import PositionRecord
from .safe_metadata import clean_metadata_text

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
    0x9010: "offset_time",
    0x9011: "offset_time_original",
    0x9012: "offset_time_digitized",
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


def _dms_to_decimal(
    dms: Any, ref: Any, *, axis: str = "lat"
) -> float | None:
    """Converte gradi/minuti/secondi EXIF in decimali (arrotondati a 6).

    Valori fuori intervallo (gradi oltre il polo/antimeridiano,
    minuti/secondi >= 60, non finiti, riferimento emisfero non
    valido) restituiscono None: una coordinata impossibile non deve
    mai essere presentata come posizione.
    """
    valid_refs = ("N", "S") if axis == "lat" else ("E", "W")
    ref_text = str(ref or "").strip().upper().replace("\x00", "")
    if ref_text not in valid_refs:
        return None
    try:
        parts = [float(v) for v in dms]
    except (TypeError, ValueError):
        return None
    if len(parts) != 3 or not all(math.isfinite(v) for v in parts):
        return None
    degrees, minutes, seconds = parts
    limit = 90.0 if axis == "lat" else 180.0
    if not (0.0 <= degrees <= limit and 0.0 <= minutes < 60.0
            and 0.0 <= seconds < 60.0):
        return None
    decimal = degrees + minutes / 60.0 + seconds / 3600.0
    if decimal > limit:
        return None
    if ref_text in ("S", "W"):
        decimal = -decimal
    return round(decimal, 6)


def _parse_exif_datetime(value: Any, offset: Any = None) -> str | None:
    """'YYYY:MM:DD HH:MM:SS' EXIF -> ISO 8601; None se non interpretabile.

    Se e' presente l'offset EXIF (``+02:00``) viene applicato: senza,
    la data resta locale senza fuso e chi la usa deve dichiarare
    l'assunzione, non trattarla in silenzio come UTC.
    """
    if not isinstance(value, str):
        return None
    text = value.strip().replace("\x00", "")
    try:
        parsed = datetime.strptime(text, "%Y:%m:%d %H:%M:%S")
    except ValueError:
        return None
    if isinstance(offset, str):
        match = offset.strip().replace("\x00", "")
        if len(match) == 6 and match[0] in "+-" and match[3] == ":":
            try:
                hours, minutes = int(match[1:3]), int(match[4:6])
            except ValueError:
                hours = minutes = 99
            if hours <= 14 and minutes < 60 and (hours < 14 or minutes == 0):
                from datetime import timedelta, timezone as _tz

                sign = 1 if match[0] == "+" else -1
                parsed = parsed.replace(
                    tzinfo=_tz(sign * timedelta(hours=hours, minutes=minutes))
                )
    return parsed.isoformat()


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
        if info is None or count < 0:
            return None
        size, fmt = info
        total = size * count
        # Un conteggio dichiarato enorme non deve far copiare/allocare
        # oltre il ragionevole: i campi utili sono piccoli.
        if total > 1024 * 1024:
            return None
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
                # Denominatore zero = valore non dichiarato: NaN fa
                # scartare la coordinata in validazione, non inventa 0.
                out.append(num / den if den else math.nan)
            return out
        if count == 1:
            return struct.unpack(self._endian + fmt, raw[:size])[0]
        return list(struct.unpack(self._endian + fmt * count, raw))

    def _read_ifd(self, offset: int) -> dict[int, Any]:
        entries: dict[int, Any] = {}
        if offset <= 0 or offset + 2 > len(self._data):
            return entries
        (count,) = struct.unpack_from(self._endian + "H", self._data, offset)
        # Tetto difensivo: una IFD reale ha decine di voci, non migliaia.
        count = min(count, 512)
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
        if length < 2 or pos + 2 + length > len(data):
            break  # segmento troncato: mai parsare un EXIF parziale
        segment = data[pos + 4 : pos + 2 + length]
        if marker == 0xE1 and segment[:6] == b"Exif\x00\x00":
            return segment[6:]
        if marker == 0xDA:  # inizio dati compressi: niente piu' segmenti
            break
        pos += 2 + length
    return None



_MAX_EXIF_BLOCK = 8 * 1024 * 1024
_PNG_TEXT_KEYS = {
    "software": "software",
    "author": "author",
    "creator": "author",
    "creation time": "png_creation_time",
    "creationtime": "png_creation_time",
    "title": "title",
    "description": "description",
}


def _find_png_exif_and_text(data: bytes) -> tuple[bytes | None, dict[str, Any]]:
    """Chunk PNG ``eXIf`` (TIFF diretto) e testi tEXt/iTXt/zTXt limitati.

    Camminata chunk con lunghezze validate e CRC verificato per i
    chunk letti: un chunk corrotto/troncato viene ignorato, mai
    parsato a meta'. Decompressione zTXt limitata (anti zip-bomb).
    """
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None, {}
    exif: bytes | None = None
    texts: dict[str, Any] = {}
    pos = 8
    for _ in range(4096):
        if pos + 8 > len(data):
            break
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        chunk_type = data[pos + 4 : pos + 8]
        end = pos + 8 + length
        if length > _MAX_EXIF_BLOCK or end + 4 > len(data):
            break
        payload = data[pos + 8 : end]
        (crc,) = struct.unpack(">I", data[end : end + 4])
        crc_ok = (binascii.crc32(chunk_type + payload) & 0xFFFFFFFF) == crc
        if crc_ok and chunk_type == b"eXIf" and exif is None:
            exif = payload
        elif crc_ok and chunk_type in (b"tEXt", b"iTXt", b"zTXt"):
            keyword, sep, rest = payload.partition(b"\x00")
            key = _PNG_TEXT_KEYS.get(
                keyword.decode("latin-1", "replace").strip().lower()
            )
            if sep and key and key not in texts:
                value = b""
                if chunk_type == b"tEXt":
                    value = rest
                elif chunk_type == b"zTXt" and rest[:1] == b"\x00":
                    try:
                        value = zlib.decompressobj().decompress(
                            rest[1:], 64 * 1024 + 1
                        )[: 64 * 1024]
                    except zlib.error:
                        value = b""
                elif chunk_type == b"iTXt":
                    # keyword\0 compression_flag compression_method
                    # language\0 translated\0 testo UTF-8
                    parts = rest.split(b"\x00", 2)
                    if len(parts) == 3 and parts[0][:1] == b"\x00":
                        value = parts[2]
                text = clean_metadata_text(
                    value.decode("utf-8", "replace")
                    if chunk_type == b"iTXt"
                    else value.decode("latin-1", "replace")
                )
                if text:
                    texts[key] = text
        if chunk_type == b"IEND":
            break
        pos = end + 4
    return exif, texts


def _find_webp_exif(data: bytes) -> bytes | None:
    """Chunk ``EXIF`` di un WebP (RIFF), lunghezze e padding validati."""
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return None
    (riff_size,) = struct.unpack("<I", data[4:8])
    limit = min(len(data), 8 + riff_size)
    pos = 12
    for _ in range(4096):
        if pos + 8 > limit:
            return None
        chunk_type = data[pos : pos + 4]
        (length,) = struct.unpack("<I", data[pos + 4 : pos + 8])
        end = pos + 8 + length
        if length > _MAX_EXIF_BLOCK or end > limit:
            return None
        if chunk_type == b"EXIF":
            return data[pos + 8 : end]
        pos = end + (length % 2)  # chunk RIFF allineati a byte pari
    return None


def _find_tiff_block(data: bytes) -> bytes | None:
    """TIFF diretto (II*\0 o MM\0*): il blocco e' l'intero file."""
    if data[:4] in (b"II*\x00", b"MM\x00*") and len(data) <= _MAX_EXIF_BLOCK:
        return data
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
    """Normalizza i campi grezzi: date ISO, GPS decimali, link mappa.

    Valori impossibili (coordinate fuori intervallo, altitudine non
    finita) vengono scartati con avviso in ``metadata_warnings``:
    mai presentati come posizione o fatto.
    """
    result: dict[str, Any] = {"has_exif": True}
    warnings: list[str] = []
    for key in ("camera_make", "camera_model", "software",
                "author", "title", "description", "png_creation_time"):
        if raw.get(key):
            cleaned = clean_metadata_text(raw[key])
            if cleaned:
                result[key] = cleaned
    date_iso = _parse_exif_datetime(
        raw.get("date_taken"),
        raw.get("offset_time_original") or raw.get("offset_time"),
    )
    if not date_iso and raw.get("date_digitized"):
        date_iso = _parse_exif_datetime(
            raw["date_digitized"], raw.get("offset_time_digitized")
        )
    if date_iso:
        result["date_taken"] = date_iso
        try:
            parsed = parse_iso_datetime(date_iso)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            from datetime import timedelta

            if parsed > datetime.now(timezone.utc) + timedelta(days=1):
                warnings.append(
                    "data di scatto nel futuro: orologio fotocamera "
                    "errato o metadati manipolati, da corroborare"
                )
        except ValueError:
            pass
    lat = _dms_to_decimal(
        raw.get("gps_latitude_dms"), raw.get("gps_latitude_ref"), axis="lat"
    )
    lon = _dms_to_decimal(
        raw.get("gps_longitude_dms"), raw.get("gps_longitude_ref"), axis="lon"
    )
    if lat is None and isinstance(raw.get("gps_latitude"), (int, float)):
        candidate = float(raw["gps_latitude"])
        lat = round(candidate, 6) if math.isfinite(candidate) and abs(candidate) <= 90 else None
    if lon is None and isinstance(raw.get("gps_longitude"), (int, float)):
        candidate = float(raw["gps_longitude"])
        lon = round(candidate, 6) if math.isfinite(candidate) and abs(candidate) <= 180 else None
    had_gps = any(
        raw.get(k) is not None
        for k in ("gps_latitude_dms", "gps_longitude_dms",
                  "gps_latitude", "gps_longitude")
    )
    if lat is not None and lon is not None:
        result["gps_latitude"] = lat
        result["gps_longitude"] = lon
        result["gps_maps_link"] = f"https://www.google.com/maps?q={lat},{lon}"
    elif had_gps:
        warnings.append(
            "coordinate GPS presenti ma non valide (fuori intervallo o "
            "riferimento emisfero errato): scartate, nessuna posizione ricavata"
        )
    altitude = raw.get("gps_altitude")
    if isinstance(altitude, (int, float)) and math.isfinite(float(altitude)):
        value = float(altitude)
        # GPSAltitudeRef 1 = sotto il livello del mare.
        if raw.get("gps_altitude_ref") in (1, "1", b"\x01"):
            value = -abs(value)
        if abs(value) <= 20000:
            result["gps_altitude_m"] = round(value, 2)
        else:
            warnings.append("altitudine GPS fuori intervallo plausibile: scartata")
    gps_date = raw.get("gps_date")
    gps_time = raw.get("gps_time")
    if isinstance(gps_date, str) and gps_date.strip():
        cleaned_date = clean_metadata_text(gps_date, limit=32)
        result["gps_date"] = cleaned_date
        # Data+ora GPS sono UTC per specifica: combinate solo se valide.
        if isinstance(gps_time, (list, tuple)) and len(gps_time) == 3:
            try:
                hours, minutes, seconds = (float(v) for v in gps_time)
                base = datetime.strptime(cleaned_date, "%Y:%m:%d")
                if all(math.isfinite(v) for v in (hours, minutes, seconds)) \
                        and 0 <= hours < 24 and 0 <= minutes < 60 \
                        and 0 <= seconds < 61:
                    from datetime import timedelta

                    stamp = base + timedelta(
                        hours=hours, minutes=minutes, seconds=seconds
                    )
                    result["gps_datetime_utc"] = stamp.replace(
                        tzinfo=timezone.utc
                    ).isoformat()
            except (TypeError, ValueError, OverflowError):
                warnings.append("data/ora GPS non valida: non combinata")
    if warnings:
        result["metadata_warnings"] = warnings
    return result


# Oltre questa dimensione il file non viene caricato in memoria per
# i soli metadati (telefono): errore dichiarato, non crash/OOM.
MAX_IMAGE_METADATA_BYTES = 128 * 1024 * 1024


def extract_exif_from_bytes(data: bytes) -> dict[str, Any]:
    """Estrae l'EXIF dai byte di un'immagine.

    Supporta JPEG (APP1), PNG (eXIf + testi), WebP (chunk EXIF) e
    TIFF diretto in Python puro; altri formati via ``exifread`` se
    installato. Solleva ``ValueError`` in italiano se i byte non
    sono un'immagine valida o se non contiene metadati EXIF.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("nessun dato immagine fornito")
    data = bytes(data)
    if len(data) > MAX_IMAGE_METADATA_BYTES:
        raise ValueError(
            "file immagine oltre il limite di lettura metadati "
            f"({MAX_IMAGE_METADATA_BYTES // (1024 * 1024)} MB): "
            "riduci il file o usa un estratto"
        )
    segment = _find_exif_segment(data)
    png_texts: dict[str, Any] = {}
    if segment is None:
        segment, png_texts = _find_png_exif_and_text(data)
    if segment is None:
        segment = _find_webp_exif(data)
    if segment is None:
        segment = _find_tiff_block(data)
    if segment is not None:
        try:
            raw = _TiffReader(segment).read()
        except ValueError as exc:
            raise ValueError(f"dati EXIF illeggibili: {exc}") from None
        raw = {**png_texts, **raw}
        if not raw:
            raise ValueError("nessun metadato EXIF presente nel file")
        return _finalize(raw)
    if png_texts:
        # PNG con soli testi (software/autore/data): metadati veri,
        # anche senza EXIF/GPS.
        return _finalize(png_texts)
    fallback = _exifread_fallback(data)
    if fallback:
        return _finalize(fallback)
    if data[:2] == b"\xff\xd8" or data[:8] == b"\x89PNG\r\n\x1a\n" \
            or data[8:12] == b"WEBP":
        raise ValueError(
            "nessun metadato EXIF presente nel file "
            "(comune per immagini già ripulite da social o CMS)"
        )
    raise ValueError(
        "il file non è un'immagine supportata per l'estrazione EXIF "
        "locale (JPEG, PNG, WebP, TIFF; per altri formati serve la "
        "libreria 'exifread')"
    )


def extract_exif_from_file(path: str | Path) -> dict[str, Any]:
    """Estrae l'EXIF da un file immagine locale (percorso fornito dall'utente).

    Il risultato include ``"file"`` (percorso come passato) e, se c'e'
    GPS, ``gps_latitude``/``gps_longitude``/``gps_maps_link``.
    Errori in italiano chiaro (``ValueError``): file assente, non un
    file, illeggibile, troppo grande, non un'immagine valida, senza EXIF.
    """
    if not isinstance(path, (str, Path)) or not str(path).strip():
        raise ValueError("serve il percorso di un file immagine")
    file_path = Path(path)
    if not file_path.exists():
        raise ValueError(f"file non trovato: {path}")
    if not file_path.is_file():
        raise ValueError(f"il percorso non è un file: {path}")
    try:
        if file_path.stat().st_size > MAX_IMAGE_METADATA_BYTES:
            raise ValueError(
                "file immagine oltre il limite di lettura metadati "
                f"({MAX_IMAGE_METADATA_BYTES // (1024 * 1024)} MB): "
                "riduci il file o usa un estratto"
            )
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
    if isinstance(lat, bool) or isinstance(lon, bool) or not (
        isinstance(lat, (int, float)) and isinstance(lon, (int, float))
        and math.isfinite(float(lat)) and math.isfinite(float(lon))
        and abs(float(lat)) <= 90 and abs(float(lon)) <= 180
    ):
        lat = lon = None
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
    timezone_assumed_utc = timestamp.tzinfo is None
    if timezone_assumed_utc:
        # L'EXIF senza offset e' ora locale ignota: l'assunzione UTC
        # va dichiarata, puo' spostare il record di ore.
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
        "timezone_assumed_utc": timezone_assumed_utc,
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
