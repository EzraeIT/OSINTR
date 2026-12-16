"""Regressione v0.18.28: metadati immagini/documenti sicuri.

Solo fixture sintetiche generate in codice: nessun file reale,
nessuna persona/sito dei casi testati.
"""

from __future__ import annotations

import binascii
import io
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

from osintr.media.document_forensics import (
    analyze_document_file,
    analyze_ooxml_bytes,
    analyze_pdf_bytes,
)
from osintr.media.exif_local import (
    exif_position_info,
    extract_exif_from_bytes,
)
from osintr.media.images import analyze_image_format, image_ahash
from osintr.media.pdf_metadata import (
    _info_from_bytes,
    _parse_date,
    extract_pdf_metadata_from_bytes,
)
from osintr.media.safe_metadata import clean_metadata_text
from tests.test_exif_local import build_test_jpeg


def _tiff_payload() -> bytes:
    jpeg = build_test_jpeg()
    # APP1: FF D8 FF E1 len(2) "Exif\0\0" TIFF...
    return jpeg[12:-2]


def _png_chunk(chunk_type: bytes, payload: bytes, *, bad_crc: bool = False) -> bytes:
    crc = binascii.crc32(chunk_type + payload) & 0xFFFFFFFF
    if bad_crc:
        crc ^= 0xFF
    return struct.pack(">I", len(payload)) + chunk_type + payload + struct.pack(">I", crc)


def _png(*chunks: bytes) -> bytes:
    ihdr = struct.pack(">IIBBBBB", 4, 3, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + b"".join(chunks)
        + _png_chunk(b"IEND", b"")
    )


def _webp_exif(tiff: bytes) -> bytes:
    chunk = b"EXIF" + struct.pack("<I", len(tiff)) + tiff
    if len(tiff) % 2:
        chunk += b"\x00"
    body = b"WEBP" + chunk
    return b"RIFF" + struct.pack("<I", len(body)) + body


class TestSafeText(unittest.TestCase):
    def test_control_bidi_and_secret_removed(self):
        dirty = "Autore\x1b[31m Sintetico‮ api_key=valoresintetico123456"
        cleaned = clean_metadata_text(dirty)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("‮", cleaned)
        self.assertNotIn("valoresintetico123456", cleaned)
        self.assertIn("[redatto]", cleaned)

    def test_truncation_declared(self):
        cleaned = clean_metadata_text("a" * 5000, limit=100)
        self.assertEqual(len(cleaned), 100)
        self.assertTrue(cleaned.endswith("…"))


class TestExifFormats(unittest.TestCase):
    def test_png_exif_and_text(self):
        png = _png(
            _png_chunk(b"eXIf", _tiff_payload()),
            _png_chunk(b"tEXt", b"Software\x00EditorSintetico"),
        )
        out = extract_exif_from_bytes(png)
        self.assertEqual(out["camera_make"], "TestCamera")
        self.assertAlmostEqual(out["gps_latitude"], 45.464, places=3)

    def test_png_text_only_and_bad_crc_ignored(self):
        png = _png(
            _png_chunk(b"eXIf", _tiff_payload(), bad_crc=True),
            _png_chunk(b"zTXt", b"Author\x00\x00" + zlib.compress(b"Autore Sintetico")),
        )
        out = extract_exif_from_bytes(png)
        self.assertEqual(out["author"], "Autore Sintetico")
        self.assertNotIn("gps_latitude", out)

    def test_webp_and_tiff_direct(self):
        self.assertEqual(
            extract_exif_from_bytes(_webp_exif(_tiff_payload()))["camera_model"],
            "TestModel X1",
        )
        self.assertEqual(
            extract_exif_from_bytes(_tiff_payload())["camera_model"],
            "TestModel X1",
        )

    def test_invalid_gps_discarded_with_warning(self):
        out = extract_exif_from_bytes(
            build_test_jpeg(lat_ref="X", lon_ref="E")
        )
        self.assertNotIn("gps_latitude", out)
        self.assertTrue(out["metadata_warnings"])

    def test_position_info_rejects_out_of_range(self):
        with self.assertRaises(ValueError):
            exif_position_info({
                "gps_latitude": 999.0, "gps_longitude": 9.0,
                "date_taken": "2026-12-01T10:20:30",
            })
        info = exif_position_info({
            "gps_latitude": 45.0, "gps_longitude": 9.0,
            "date_taken": "2026-12-01T10:20:30",
        })
        self.assertTrue(info["timezone_assumed_utc"])


class TestPdfMetadata(unittest.TestCase):
    def test_date_validation_and_timezone(self):
        self.assertIsNone(_parse_date("D:20261345000000"))
        self.assertEqual(
            _parse_date("D:20261201102030+02'00'"),
            "2026-12-01T10:20:30+02:00",
        )

    def test_stream_decompression_capped(self):
        big = zlib.compress(b"/Author (Sintetico) " + b"A" * 20_000_000)
        pdf = b"%PDF-1.7\nstream\n" + big + b"\nendstream"
        info = _info_from_bytes(pdf)
        self.assertEqual(info.get("author"), "Sintetico")

    def test_metadata_sanitized_and_invalid_date_dropped(self):
        pdf = (
            b"%PDF-1.7\n1 0 obj<</Author (Autore\\033[31m Sintetico) "
            b"/CreationDate (D:20261345000000)>>endobj"
        )
        out = extract_pdf_metadata_from_bytes(pdf)
        self.assertNotIn("\x1b", out["metadata"].get("author", ""))
        self.assertNotIn("creation_date", out["metadata"])

    def test_hex_escaped_javascript_detected(self):
        pdf = b"%PDF-1.7\n1 0 obj<</J#61vaScript 2 0 R>>endobj"
        out = analyze_pdf_bytes(pdf)
        self.assertTrue(out["has_javascript"])


def _ooxml(parts: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, content in parts.items():
            zf.writestr(name, content)
    return buffer.getvalue()


class TestDocumentForensics(unittest.TestCase):
    def test_ooxml_external_file_target_and_dde(self):
        data = _ooxml({
            "docProps/core.xml": (
                '<cp:coreProperties xmlns:cp="x" xmlns:dc="y">'
                "<dc:creator>Autore Sintetico</dc:creator>"
                "<dcterms:created xmlns:dcterms=\"z\">2999-01-01T00:00:00Z"
                "</dcterms:created></cp:coreProperties>"
            ),
            "word/_rels/document.xml.rels": (
                '<Relationships xmlns="x">'
                "<Relationship Id='r1' TargetMode='External' "
                "Target='file:///tmp/sintetico.txt'/></Relationships>"
            ),
            "word/document.xml": (
                '<w:document xmlns:w="x"><w:body>'
                '<w:instrText>DDEAUTO sintetico</w:instrText>'
                '<w:ins w:author="Revisore Sintetico"/>'
                "</w:body></w:document>"
            ),
        })
        out = analyze_ooxml_bytes(data, ".docx")
        self.assertIn("file:///tmp/sintetico.txt", out["external_links"])
        self.assertTrue(out["external_fields"])
        self.assertIn("Revisore Sintetico", out["revision_authors"])
        codes = {f["code"] for f in out["findings"]}
        self.assertIn("DOC_EXTERNAL_FIELDS", codes)
        self.assertIn("DOC_DATE_FUTURE", codes)

    def test_no_crash_and_format_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            png = Path(tmp) / "foto.png"
            png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
            out = analyze_document_file(str(png))
            self.assertEqual(out["kind"], "image")
            self.assertFalse(out["exif"]["has_exif"])

            fake = Path(tmp) / "finto.pdf"
            fake.write_bytes(b"PK\x03\x04junk")
            out = analyze_document_file(str(fake))
            codes = {f["code"] for f in out["findings"]}
            self.assertIn("DOC_FORMAT_MISMATCH", codes)


class TestImageFormat(unittest.TestCase):
    def test_webp_vp8x_dimensions(self):
        header = (
            b"RIFF" + struct.pack("<I", 22) + b"WEBPVP8X"
            + struct.pack("<I", 10) + b"\x00" * 4
            + (639).to_bytes(3, "little") + (479).to_bytes(3, "little")
        )
        out = analyze_image_format(header)
        self.assertEqual((out["width"], out["height"]), (640, 480))

    def test_ahash_nan_rejected(self):
        with self.assertRaises(ValueError):
            image_ahash([[float("nan")] * 8 for _ in range(8)])


if __name__ == "__main__":
    unittest.main()
