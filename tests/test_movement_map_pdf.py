"""Test della mappa dei movimenti nel PDF forense.

Solo stdlib + reportlab (già dipendenza del PDF), nessun network,
solo dati sintetici di prova: nessuna persona reale, nessuna vittima.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from osintr.geospatial import PositionRecord, reconstruct_movement
from osintr.use_cases.forensic_case import ForensicCase
from osintr.use_cases.forensic_integration import (
    attach,
    movement_attachment,
    summarize_attachment,
)

try:  # reportlab non è installato nel python di sistema: i test PDF
    # vengono saltati lì e girano nel venv con le dipendenze PDF.
    from osintr.presentation.movement_map import (
        movement_map_drawing,
        reliability_color,
    )
    from osintr.presentation.pdf import render as render_pdf
except ImportError:  # pragma: no cover
    movement_map_drawing = None  # type: ignore[assignment]
    reliability_color = None  # type: ignore[assignment]
    render_pdf = None  # type: ignore[assignment]

BASE = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
AUTH = {
    "authorized": True,
    "case_ref": "CASE-PROVA",
    "provenance": "dati sintetici di prova",
}


def _records():
    return [
        PositionRecord(BASE, 45.4642, 9.19, accuracy_m=100.0, source="traccia GPX", reliability=0.9),
        PositionRecord(
            BASE + timedelta(minutes=20), 45.4742, 9.20, accuracy_m=1000.0,
            source="traccia GPX", reliability=0.9,
        ),
        PositionRecord(
            BASE + timedelta(minutes=40), 45.4842, 9.21, accuracy_m=15000.0,
            source="Instagram geotag", reliability=0.3,
        ),
    ]


def _summary(records=None):
    return reconstruct_movement(records or _records(), **AUTH)


def _empty_case_dict():
    return ForensicCase().build(target="example.com").to_dict()


class TestMovementMapDrawing(unittest.TestCase):
    def setUp(self):
        if movement_map_drawing is None:
            self.skipTest("reportlab non installato in questo interprete")

    def test_single_point_no_crash(self):
        drawing = movement_map_drawing(_records()[:1])
        self.assertEqual((drawing.width, drawing.height), (480, 320))

    def test_coincident_points_no_crash(self):
        records = [
            PositionRecord(BASE, 45.4642, 9.19, accuracy_m=100.0, source="GPX"),
            PositionRecord(BASE + timedelta(minutes=5), 45.4642, 9.19, accuracy_m=100.0, source="GPX"),
        ]
        drawing = movement_map_drawing(records)
        self.assertGreater(len(drawing.contents), 0)

    def test_empty_records_raise(self):
        with self.assertRaises(ValueError):
            movement_map_drawing([])

    def test_uncertainty_circles_scale_with_accuracy(self):
        from reportlab.graphics.shapes import Circle

        # Accuratezze proporzionabili sulla scala della mappa locale
        # (100/300/600 m: sotto il clamp massimo di 90 punti).
        records = [
            PositionRecord(BASE, 45.4642, 9.19, accuracy_m=100.0, source="GPX"),
            PositionRecord(BASE + timedelta(minutes=10), 45.4742, 9.20, accuracy_m=300.0, source="GPX"),
            PositionRecord(BASE + timedelta(minutes=20), 45.4842, 9.21, accuracy_m=600.0, source="GPX"),
        ]
        drawing = movement_map_drawing(records)
        circles = [
            item for item in drawing.contents
            if isinstance(item, Circle) and item.r > 4.5
        ]
        # Un cerchio di incertezza per record (il punto ha r=4).
        self.assertEqual(len(circles), 3)
        radii = sorted(item.r for item in circles)
        self.assertLess(radii[0], radii[1])
        self.assertLess(radii[1], radii[2])
        # Accuratezze enormi vengono limitate al raggio massimo.
        drawing = movement_map_drawing(_records())
        big = [
            item for item in drawing.contents
            if isinstance(item, Circle) and item.r > 4.5
        ]
        self.assertEqual(max(item.r for item in big), 90.0)

    def test_colors_follow_reliability(self):
        self.assertEqual(reliability_color(0.9), "#16a34a")
        self.assertEqual(reliability_color(0.5), "#2563eb")
        self.assertEqual(reliability_color(0.3), "#ea580c")
        self.assertEqual(reliability_color(0.1), "#dc2626")

    def test_points_numbered_chronologically(self):
        from reportlab.graphics.shapes import String

        shuffled = [_records()[2], _records()[0], _records()[1]]
        drawing = movement_map_drawing(shuffled)
        labels = [
            item.text for item in drawing.contents
            if isinstance(item, String) and item.text in ("1", "2", "3")
        ]
        self.assertEqual(labels, ["1", "2", "3"])

    def test_dict_records_accepted(self):
        drawing = movement_map_drawing(
            [
                {
                    "timestamp": "2026-12-10T10:00:00+00:00",
                    "latitude": 45.4642,
                    "longitude": 9.19,
                    "accuracy_m": 500.0,
                    "effective_reliability": 0.9,
                }
            ]
        )
        self.assertGreater(len(drawing.contents), 0)


class TestMovementAttachmentWithRecords(unittest.TestCase):
    def test_records_serialized_in_attachment(self):
        records = _records()
        att = movement_attachment(
            _summary(records),
            source="Traccia GPX in possesso legittimo",
            provenance=AUTH["provenance"],
            case_ref=AUTH["case_ref"],
            records=records,
        )
        self.assertEqual(len(att["data"]["records"]), 3)
        self.assertEqual(att["data"]["records"][0]["latitude"], 45.4642)

    def test_records_optional(self):
        att = movement_attachment(
            _summary(),
            source="Traccia GPX in possesso legittimo",
            provenance=AUTH["provenance"],
            case_ref=AUTH["case_ref"],
        )
        self.assertNotIn("records", att["data"])

    def test_summary_rows_include_reliability(self):
        att = movement_attachment(
            _summary(),
            source="Traccia GPX in possesso legittimo",
            provenance=AUTH["provenance"],
            case_ref=AUTH["case_ref"],
        )
        rows = dict(summarize_attachment(att))
        self.assertIn("Affidabilità media", rows)
        self.assertIn("Affidabilità minima", rows)


class TestPdfWithMovementMap(unittest.TestCase):
    def setUp(self):
        if render_pdf is None:
            self.skipTest("reportlab non installato in questo interprete")

    def test_pdf_with_movement_map_renders(self):
        case = _empty_case_dict()
        att = movement_attachment(
            _summary(),
            source="Traccia GPX in possesso legittimo",
            provenance=AUTH["provenance"],
            case_ref=AUTH["case_ref"],
            records=_records(),
        )
        updated = attach(case, att)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.pdf")
            out = render_pdf(updated, path)
            self.assertEqual(out, path)
            self.assertGreater(os.path.getsize(path), 0)

    def test_pdf_without_records_still_renders(self):
        case = _empty_case_dict()
        att = movement_attachment(
            _summary(),
            source="Traccia GPX in possesso legittimo",
            provenance=AUTH["provenance"],
            case_ref=AUTH["case_ref"],
        )
        updated = attach(case, att)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.pdf")
            render_pdf(updated, path)
            self.assertGreater(os.path.getsize(path), 0)


if __name__ == "__main__":
    unittest.main()
