"""Triage CodeQL 0.18.7: veri positivi corretti, nessuna soppressione."""

from __future__ import annotations

import io
import unittest
import zipfile

from osintr.media.document_forensics import analyze_ooxml_bytes
from osintr.satellite.copernicus import raster_crop


def _ooxml(core_xml: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("docProps/core.xml", core_xml)
    return buffer.getvalue()


class CodeqlTriageTests(unittest.TestCase):
    def test_ooxml_dtd_entities_never_parsed(self):
        payload = _ooxml(
            b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "boom">]>'
            b"<core><creator>&a;</creator></core>"
        )
        result = analyze_ooxml_bytes(payload, ".docx")
        self.assertEqual(result["core_properties"], {})

    def test_ooxml_oversized_member_not_decompressed(self):
        payload = _ooxml(b"<core><creator>" + b"A" * (2 * 1024 * 1024)
                         + b"</creator></core>")
        result = analyze_ooxml_bytes(payload, ".docx")
        self.assertEqual(result["core_properties"], {})

    def test_raster_crop_rejects_local_and_non_https_urls(self):
        for url in ("file:///etc/passwd", "/tmp/locale.tif",
                    "http://example.com/B04.tif",
                    "https://localhost/B04.tif"):
            result = raster_crop(url, (12.4, 41.8, 12.6, 42.0), "/tmp/x.tif")
            self.assertFalse(result["ok"], url)
            self.assertIn("https", result["reason"])


if __name__ == "__main__":
    unittest.main()
