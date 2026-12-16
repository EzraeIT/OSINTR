"""Test EXIF da file locali (osintr.media.exif_local) e aggancio web_content.

Le immagini di prova sono JPEG minimali GENERATI via codice in questo
file (segmento APP1 EXIF costruito a mano con struct): nessuna foto
reale, nessun file personale. Solo stdlib, nessun network.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from osintr.geospatial.movement import PositionRecord
from osintr.media.exif_local import (
    EXIF_GPS_RELIABILITY,
    exif_position_info,
    exif_to_position_record,
    extract_exif_from_bytes,
    extract_exif_from_file,
)
from osintr.sources.web_content import WebContentSources

# Tipi TIFF usati dal generatore.
_ASCII = 2
_LONG = 4
_RATIONAL = 5


def _ascii(value: str) -> bytes:
    return value.encode("ascii") + b"\x00"


def _rational(num: int, den: int) -> bytes:
    return struct.pack("<II", num, den)


def _build_ifd(entries, start_offset: int) -> tuple[bytes, int]:
    """Serializza una IFD; restituisce (byte_ifd, offset_fine_valori).

    ``entries``: lista di (tag, tipo, payload grezzo). I payload > 4
    byte vanno nell'area valori dopo la IFD; i LONG singoli sono inline.
    """
    count = len(entries)
    ifd_size = 2 + 12 * count + 4
    values_at = start_offset + ifd_size
    out = bytearray(struct.pack("<H", count))
    values = bytearray()
    for tag, type_id, payload in entries:
        if type_id == _ASCII:
            n = len(payload)
        elif type_id == _RATIONAL:
            n = len(payload) // 8
        else:
            n = 1
        if len(payload) <= 4:
            inline = payload + b"\x00" * (4 - len(payload))
            out += struct.pack("<HHI", tag, type_id, n) + inline
        else:
            out += struct.pack("<HHI", tag, type_id, n) + struct.pack(
                "<I", values_at + len(values)
            )
            values += payload
    out += struct.pack("<I", 0)  # next IFD: nessuno
    return bytes(out) + bytes(values), start_offset + ifd_size + len(values)


def build_test_jpeg(*, with_gps: bool = True, lat_ref: str = "N",
                    lon_ref: str = "E", with_exif: bool = True) -> bytes:
    """JPEG minimale con segmento EXIF (o senza, se with_exif=False).

    GPS: 45°27'50.4" N, 9°11'24" E -> 45.464, 9.19 (Milano, coordinate
    di prova generiche, non legate a persone reali).
    """
    if not with_exif:
        return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
    tiff_header_len = 8
    ifd0_at = tiff_header_len
    # IFD0: 5 voci con GPS, 3 senza. I valori ASCII (Make 11, Model 13,
    # DateTime 20 byte) stanno nell'area valori dopo la IFD0: la IFD
    # Exif inizia solo dopo quell'area.
    n_ifd0 = 5 if with_gps else 3
    ifd0_size = 2 + 12 * n_ifd0 + 4
    ifd0_values_len = len(_ascii("TestCamera")) + len(_ascii("TestModel X1")) + len(
        _ascii("2026:12:01 10:20:30")
    )
    exif_at = ifd0_at + ifd0_size + ifd0_values_len
    exif_entries = [(0x9003, _ASCII, _ascii("2026:12:01 10:20:30"))]
    exif_blob, exif_end = _build_ifd(exif_entries, exif_at)
    if with_gps:
        gps_at = exif_end
        lat = _rational(45, 1) + _rational(27, 1) + _rational(50400, 1000)
        lon = _rational(9, 1) + _rational(11, 1) + _rational(24000, 1000)
        gps_entries = [
            (0x0001, _ASCII, _ascii(lat_ref)),
            (0x0002, _RATIONAL, lat),
            (0x0003, _ASCII, _ascii(lon_ref)),
            (0x0004, _RATIONAL, lon),
        ]
        gps_blob, _ = _build_ifd(gps_entries, gps_at)
    else:
        gps_blob = b""
        gps_at = 0
    ifd0_entries = [
        (0x010F, _ASCII, _ascii("TestCamera")),
        (0x0110, _ASCII, _ascii("TestModel X1")),
        (0x0132, _ASCII, _ascii("2026:12:01 10:20:30")),
        (0x8769, _LONG, struct.pack("<I", exif_at)),
    ]
    if with_gps:
        ifd0_entries.append((0x8825, _LONG, struct.pack("<I", gps_at)))
    ifd0_blob, _ = _build_ifd(ifd0_entries, ifd0_at)
    tiff = b"II*\x00" + struct.pack("<I", ifd0_at) + ifd0_blob + exif_blob + gps_blob
    app1 = b"Exif\x00\x00" + tiff
    return (
        b"\xff\xd8\xff\xe1"
        + struct.pack(">H", len(app1) + 2)
        + app1
        + b"\xff\xd9"
    )


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self.body = body
        self.status = status
        self.headers: dict[str, str] = {}
        self.set_cookies: list[str] = []
        self.error = ""
        self.ok = status == 200
        self.text = ""


class _FakeHttp:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def get(self, url, headers=None, params=None):  # noqa: ANN001, ANN202
        return _FakeResponse(self._body)


class TestExtractExifFromBytes(unittest.TestCase):
    def test_full_exif(self):
        out = extract_exif_from_bytes(build_test_jpeg())
        self.assertTrue(out["has_exif"])
        self.assertEqual(out["camera_make"], "TestCamera")
        self.assertEqual(out["camera_model"], "TestModel X1")
        self.assertEqual(out["date_taken"], "2026-12-01T10:20:30")
        self.assertAlmostEqual(out["gps_latitude"], 45.464, places=3)
        self.assertAlmostEqual(out["gps_longitude"], 9.19, places=3)
        self.assertIn("45.464,9.19", out["gps_maps_link"])

    def test_gps_south_west_negative(self):
        out = extract_exif_from_bytes(
            build_test_jpeg(lat_ref="S", lon_ref="W")
        )
        self.assertAlmostEqual(out["gps_latitude"], -45.464, places=3)
        self.assertAlmostEqual(out["gps_longitude"], -9.19, places=3)

    def test_no_gps_but_exif(self):
        out = extract_exif_from_bytes(build_test_jpeg(with_gps=False))
        self.assertTrue(out["has_exif"])
        self.assertEqual(out["camera_model"], "TestModel X1")
        self.assertNotIn("gps_latitude", out)

    def test_jpeg_without_exif_raises_italian(self):
        with self.assertRaises(ValueError) as ctx:
            extract_exif_from_bytes(build_test_jpeg(with_exif=False))
        self.assertIn("nessun metadato EXIF", str(ctx.exception))

    def test_not_an_image_raises_italian(self):
        with self.assertRaises(ValueError) as ctx:
            extract_exif_from_bytes(b"questo non e' un file immagine")
        self.assertIn("non è un'immagine supportata", str(ctx.exception))

    def test_empty_bytes_raises(self):
        with self.assertRaises(ValueError):
            extract_exif_from_bytes(b"")

    def test_png_without_exif_raises_italian(self):
        # PNG e' supportato (chunk eXIf/testi): senza metadati l'errore
        # dichiara l'assenza, non un formato non supportato.
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        with self.assertRaises(ValueError) as ctx:
            extract_exif_from_bytes(png)
        self.assertIn("nessun metadato EXIF", str(ctx.exception))


class TestExtractExifFromFile(unittest.TestCase):
    def test_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "prova.jpg"
            path.write_bytes(build_test_jpeg())
            out = extract_exif_from_file(path)
            self.assertEqual(out["camera_make"], "TestCamera")
            self.assertEqual(out["file"], str(path))
            self.assertAlmostEqual(out["gps_latitude"], 45.464, places=3)

    def test_missing_file_italian(self):
        with self.assertRaises(ValueError) as ctx:
            extract_exif_from_file("/percorso/che/non/esiste/foto.jpg")
        self.assertIn("file non trovato", str(ctx.exception))

    def test_directory_raises_italian(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError) as ctx:
                extract_exif_from_file(tmp)
            self.assertIn("non è un file", str(ctx.exception))

    def test_empty_path_raises(self):
        with self.assertRaises(ValueError):
            extract_exif_from_file("   ")


class TestExifToPositionRecord(unittest.TestCase):
    def test_record_from_gps_exif(self):
        record = exif_to_position_record(
            extract_exif_from_bytes(build_test_jpeg())
        )
        self.assertIsInstance(record, PositionRecord)
        self.assertAlmostEqual(record.latitude, 45.464, places=3)
        self.assertAlmostEqual(record.longitude, 9.19, places=3)
        self.assertEqual(record.timestamp.isoformat(), "2026-12-01T10:20:30+00:00")
        self.assertEqual(record.reliability, EXIF_GPS_RELIABILITY)
        self.assertEqual(record.effective_reliability, 0.85)
        self.assertEqual(record.reliability_label, "alta")
        self.assertIsNone(record.accuracy_m)  # l'EXIF non la dichiara
        self.assertIn("EXIF", record.source)

    def test_info_shape_matches_geotag_info(self):
        info = exif_position_info(extract_exif_from_bytes(build_test_jpeg()))
        self.assertEqual(
            set(info),
            {"latitude", "longitude", "timestamp", "date_taken", "accuracy_m",
             "reliability", "reliability_label", "source", "gps_maps_link",
             "timezone_assumed_utc"},
        )

    def test_no_gps_raises_italian(self):
        exif = extract_exif_from_bytes(build_test_jpeg(with_gps=False))
        with self.assertRaises(ValueError) as ctx:
            exif_to_position_record(exif)
        self.assertIn("non contiene coordinate GPS", str(ctx.exception))

    def test_gps_without_date_raises_italian(self):
        exif = dict(extract_exif_from_bytes(build_test_jpeg()))
        del exif["date_taken"]
        with self.assertRaises(ValueError) as ctx:
            exif_to_position_record(exif)
        self.assertIn("nessuna data/ora", str(ctx.exception))

    def test_bad_date_raises_italian(self):
        exif = dict(extract_exif_from_bytes(build_test_jpeg()))
        exif["date_taken"] = "data incomprensibile"
        with self.assertRaises(ValueError):
            exif_to_position_record(exif)


class TestWebContentExifHook(unittest.TestCase):
    def test_image_metadata_from_url_bytes(self):
        sources = WebContentSources(http=_FakeHttp(build_test_jpeg()))  # type: ignore[arg-type]
        result = sources.image_metadata("https://example.com/foto.jpg")
        self.assertTrue(result.ok)
        assert result.data is not None
        self.assertTrue(result.data["has_exif"])
        self.assertAlmostEqual(result.data["gps_latitude"], 45.464, places=3)

    def test_image_metadata_no_exif_ok(self):
        sources = WebContentSources(http=_FakeHttp(build_test_jpeg(with_exif=False)))  # type: ignore[arg-type]
        result = sources.image_metadata("https://example.com/foto.jpg")
        self.assertTrue(result.ok)
        assert result.data is not None
        self.assertFalse(result.data["has_exif"])

    def test_local_image_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "prova.jpg"
            path.write_bytes(build_test_jpeg())
            sources = WebContentSources(http=_FakeHttp(b""))  # type: ignore[arg-type]
            result = sources.local_image_metadata(str(path))
            self.assertTrue(result.ok)
            assert result.data is not None
            self.assertEqual(result.data["camera_model"], "TestModel X1")

    def test_local_image_metadata_missing_file_error(self):
        sources = WebContentSources(http=_FakeHttp(b""))  # type: ignore[arg-type]
        result = sources.local_image_metadata("/percorso/che/non/esiste.jpg")
        self.assertFalse(result.ok)
        assert result.status.error is not None
        self.assertIn("file non trovato", result.status.error)


if __name__ == "__main__":
    unittest.main()
