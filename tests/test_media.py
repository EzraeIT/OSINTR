"""Test per osintr.media (images, video, reports). Solo stdlib, nessun network."""

from __future__ import annotations

import hashlib
import struct
import unittest

from osintr.media.images import (
    MediaEvidence,
    MediaEvidenceManager,
    analyze_image_format,
    analyze_image_integrity,
    compare_images,
    hamming_distance,
    image_ahash,
    image_sha256,
    prepare_reverse_image_search,
)
from osintr.media.reports import MediaReport, generate_media_report, media_report_to_markdown
from osintr.media.video import (
    OCRResult,
    VideoFrame,
    analyze_video_integrity,
    analyze_video_metadata,
    extract_frame_info,
    normalize_ocr_text,
    validate_ocr_result,
)


class TestImageHash(unittest.TestCase):
    def test_sha256_matches_hashlib(self):
        self.assertEqual(image_sha256(b"abc"), hashlib.sha256(b"abc").hexdigest())

    def test_sha256_empty_raises(self):
        with self.assertRaises(ValueError):
            image_sha256(b"")

    def test_ahash_uniform(self):
        pixels = [[128] * 8 for _ in range(8)]
        self.assertEqual(image_ahash(pixels), "ff" * 8)

    def test_ahash_wrong_grid_raises(self):
        with self.assertRaises(ValueError):
            image_ahash([[0] * 8 for _ in range(4)])

    def test_ahash_rgb(self):
        pixels = [[(255, 255, 255)] * 8 for _ in range(8)]
        self.assertEqual(len(image_ahash(pixels)), 16)


class TestImageSimilarity(unittest.TestCase):
    def test_hamming_identical_zero(self):
        self.assertEqual(hamming_distance("ff00", "ff00"), 0)

    def test_hamming_differs(self):
        self.assertEqual(hamming_distance("ff00", "00ff"), 16)

    def test_hamming_mismatch_raises(self):
        with self.assertRaises(ValueError):
            hamming_distance("ff", "ffff")

    def test_compare_similar(self):
        out = compare_images("ffff", "fffe")
        self.assertTrue(out["visually_similar"])
        self.assertAlmostEqual(out["similarity"], 0.9375, places=3)

    def test_compare_dissimilar(self):
        out = compare_images("ffff", "0000", threshold=2)
        self.assertFalse(out["visually_similar"])

    def test_compare_negative_threshold(self):
        with self.assertRaises(ValueError):
            compare_images("ffff", "ffff", threshold=-1)


class TestReverseSearchAndFormat(unittest.TestCase):
    def test_prepare_links_no_network(self):
        out = prepare_reverse_image_search("https://example.com/img.jpg")
        self.assertIn("google_lens", out["engines"])
        self.assertIn("example.com", out["engines"]["google_lens"])

    def test_prepare_bad_url(self):
        with self.assertRaises(ValueError):
            prepare_reverse_image_search("notaurl")

    def test_prepare_unknown_engine(self):
        with self.assertRaises(ValueError):
            prepare_reverse_image_search("https://example.com/i.jpg", engines=["nope"])

    def test_png_format(self):
        header = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8 + struct.pack(">II", 640, 480)
        out = analyze_image_format(header)
        self.assertEqual((out["format"], out["width"], out["height"]), ("PNG", 640, 480))

    def test_gif_format(self):
        out = analyze_image_format(b"GIF89a" + struct.pack("<HH", 10, 20))
        self.assertEqual((out["format"], out["width"]), ("GIF", 10))

    def test_unknown_format(self):
        self.assertEqual(analyze_image_format(b"ZZZZZZZZ")["format"], "unknown")

    def test_format_empty_raises(self):
        with self.assertRaises(ValueError):
            analyze_image_format(b"")


class TestImageIntegrityAndEvidence(unittest.TestCase):
    def test_integrity_flags_software(self):
        out = analyze_image_integrity({"software": "Photoshop", "has_gps": False})
        self.assertGreaterEqual(out["indicator_count"], 2)

    def test_integrity_clean(self):
        out = analyze_image_integrity({"camera_make": "Canon", "has_gps": True})
        self.assertEqual(out["risk"], "basso")

    def test_integrity_non_mapping(self):
        with self.assertRaises(ValueError):
            analyze_image_integrity("no")

    def test_evidence_manager(self):
        mgr = MediaEvidenceManager()
        ev = MediaEvidence(evidence_id="e1", sha256="a" * 64, source_url="https://example.com/i.jpg")
        mgr.add(ev)
        self.assertIs(mgr.get("e1"), ev)
        self.assertEqual(mgr.find_by_hash("A" * 64), [ev])
        self.assertEqual(mgr.to_dict()["count"], 1)

    def test_evidence_duplicate_raises(self):
        mgr = MediaEvidenceManager()
        ev = MediaEvidence(evidence_id="e1", sha256="a" * 64)
        mgr.add(ev)
        with self.assertRaises(ValueError):
            mgr.add(ev)

    def test_evidence_bad_hash(self):
        with self.assertRaises(ValueError):
            MediaEvidence(evidence_id="e1", sha256="xyz")


class TestVideo(unittest.TestCase):
    def test_metadata_normalizes(self):
        out = analyze_video_metadata({"duration_seconds": 60, "width": 1920, "height": 1080,
                                      "fps": 30, "codec": "h264", "has_audio": True})
        self.assertEqual(out["resolution"], "1920x1080")

    def test_metadata_missing_duration(self):
        with self.assertRaises(ValueError):
            analyze_video_metadata({"width": 10})

    def test_metadata_negative_duration(self):
        with self.assertRaises(ValueError):
            analyze_video_metadata({"duration_seconds": -5})

    def test_frame_info(self):
        frames = [VideoFrame(0, 0.0, ahash="aaaa"), VideoFrame(1, 1.0, ahash="bbbb"),
                  VideoFrame(2, 2.0, ahash="aaaa")]
        out = extract_frame_info(frames)
        self.assertEqual(out["frame_count"], 3)
        self.assertEqual(out["duplicate_hashes"], 1)

    def test_frame_info_empty(self):
        with self.assertRaises(ValueError):
            extract_frame_info([])

    def test_frame_negative_index(self):
        with self.assertRaises(ValueError):
            VideoFrame(-1, 0.0)

    def test_integrity_frame_beyond_duration(self):
        out = analyze_video_integrity(
            {"duration_seconds": 5}, [VideoFrame(0, 0.0), VideoFrame(1, 10.0)])
        self.assertIn("frame oltre la durata dichiarata", out["indicators"])

    def test_integrity_clean(self):
        out = analyze_video_integrity({"duration_seconds": 10}, [VideoFrame(0, 1.0)])
        self.assertEqual(out["risk"], "basso")


class TestOCR(unittest.TestCase):
    def test_normalize_cleans(self):
        out = normalize_ocr_text("  ciao   mondo\n\n\nfine  ")
        self.assertEqual(out.text, "ciao mondo\n\nfine")
        self.assertEqual(out.engine, "external")

    def test_normalize_empty_raises(self):
        with self.assertRaises(ValueError):
            normalize_ocr_text("   ")

    def test_validate_low_confidence(self):
        out = validate_ocr_result(OCRResult(text="testo chiaro", engine="tesseract", confidence=0.2))
        self.assertFalse(out["valid"])

    def test_validate_good(self):
        out = validate_ocr_result({"text": "testo chiaro e leggibile", "engine": "tesseract",
                                   "confidence": 0.95})
        self.assertTrue(out["valid"])

    def test_validate_bad_confidence_range(self):
        with self.assertRaises(ValueError):
            OCRResult(text="x", engine="e", confidence=1.5)

    def test_validate_bad_min_confidence(self):
        with self.assertRaises(ValueError):
            validate_ocr_result(OCRResult(text="ciao mondo", engine="e", confidence=0.9),
                                min_confidence=2.0)


class TestMediaReports(unittest.TestCase):
    def test_generate(self):
        report = generate_media_report("Caso 1", [
            {"type": "image", "reference": "img1", "sha256": "a" * 64},
            {"type": "video", "reference": "vid1"},
        ], generated_at="2026-01-01")
        self.assertEqual(report.to_dict()["item_count"], 2)
        self.assertTrue(report.limitations)

    def test_generate_empty_raises(self):
        with self.assertRaises(ValueError):
            generate_media_report("T", [])

    def test_generate_missing_reference(self):
        with self.assertRaises(ValueError):
            generate_media_report("T", [{"type": "image"}])

    def test_markdown(self):
        report = generate_media_report("Caso 1", [{"type": "image", "reference": "img1"}])
        md = media_report_to_markdown(report)
        self.assertIn("# Caso 1", md)
        self.assertIn("img1", md)
        self.assertIn("## Limiti", md)

    def test_markdown_no_title(self):
        with self.assertRaises(ValueError):
            media_report_to_markdown({"items": []})

    def test_report_empty_title(self):
        with self.assertRaises(ValueError):
            MediaReport(title="  ")


if __name__ == "__main__":
    unittest.main()
