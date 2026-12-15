"""Test di integrazione forense (Fase 2): allegati geospaziale, satellite,
radio/triangolazione, movimenti, timeline, grafi e threat intel in un caso
forense e nel report PDF.

Solo stdlib + reportlab (gia' dipendenza del PDF), nessun network.
Verifica: forma fissa degli allegati, limiti/incertezza espliciti,
gate authorized/case_ref/provenance mai bypassato (triangolazione e
movimenti), stima sempre come zona con raggio (mai posizione esatta),
finding a severita' contenuta, round-trip CaseDocument <-> dict, e
rendering PDF della sezione allegati.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from osintr.analysis.audit import AuditLog
from osintr.analysis.graph import EvidenceGraph, GraphEdge, GraphNode
from osintr.domain.cases import CaseDocument
from osintr.geospatial import (
    PositionRecord,
    reconstruct_movement,
)
from osintr.geospatial.coordinates import Coordinate, bounding_box

try:  # reportlab non e' installato nel python di sistema: i test PDF
    # vengono saltati li' e girano nel venv con le dipendenze PDF.
    from osintr.presentation.pdf import render as render_pdf
except ImportError:  # pragma: no cover
    render_pdf = None  # type: ignore[assignment]
from osintr.radio import PositionEstimate, TowerObservation, estimate_position
from osintr.satellite import generate_satellite_report
from osintr.threatintel import analyze_iocs
from osintr.timeline.engine import TimelineEngine, TimelineEvent, normalize_timestamp
from osintr.use_cases.forensic_case import ForensicCase
from osintr.use_cases.forensic_integration import (
    ATTACHMENT_KINDS,
    attach,
    attach_many,
    attachment_finding,
    attachments_of,
    geospatial_attachment,
    graph_attachment,
    integration_sections,
    movement_attachment,
    normalize_attachment,
    satellite_attachment,
    summarize_attachment,
    threatintel_attachment,
    timeline_attachment,
    triangulation_attachment,
)

AUTH = {
    "authorized": True,
    "case_ref": "CASE-TEST-001",
    "provenance": "dataset autorizzato, dispositivo proprio",
}
CASE_REF = "CASE-TEST-001"


def _tower(lat, lon, **kwargs):
    base = {"mcc": 222, "mnc": 1, "cid": 12345,
            "latitude": lat, "longitude": lon, "source": "dataset-test"}
    base.update(kwargs)
    return TowerObservation(**base)


def _estimate():
    return estimate_position(
        [_tower(45.4642, 9.19, cid=1, rssi_dbm=-70),
         _tower(45.4742, 9.20, cid=2, rssi_dbm=-90),
         _tower(45.4642, 9.20, cid=3, rssi_dbm=-100)],
        **AUTH,
    )


def _movement():
    base = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
    records = [
        PositionRecord(base, 45.4642, 9.19, source="traccia-test"),
        PositionRecord(base + timedelta(minutes=20), 45.4742, 9.20, source="traccia-test"),
        PositionRecord(base + timedelta(minutes=40), 45.4842, 9.21, source="traccia-test"),
    ]
    return reconstruct_movement(records, **AUTH)


def _timeline():
    engine = TimelineEngine([
        TimelineEvent("e1", normalize_timestamp("2026-12-01T10:00:00Z"),
                      "Registrazione dominio", source="RDAP", kind="domain"),
        TimelineEvent("e2", normalize_timestamp("2026-12-02T11:00:00Z"),
                      "Primo deposito", source="ledger", kind="onchain",
                      references=["0xabc"]),
    ])
    return engine


def _graph():
    graph = EvidenceGraph()
    graph.add_node(GraphNode("wallet-a", "Wallet A", kind="wallet"))
    graph.add_node(GraphNode("site", "example.com", kind="domain"))
    graph.add_edge(GraphEdge("wallet-a", "site", "depositato_da",
                             strength=0.8, evidence=["tx 0xabc"],
                             sources=["ledger", "frontend"]))
    return graph


def _all_attachments():
    return [
        geospatial_attachment(
            bounding_box([Coordinate(45.46, 9.19), Coordinate(45.48, 9.21)]).to_dict(),
            source="Coordinate dichiarate nel caso"),
        satellite_attachment(
            generate_satellite_report(
                title="Area di interesse", area="Milano",
                images=[{"name": "img-1", "date": "2026-11-01",
                         "source": "Sentinel-2", "resolution_m": 10.0}],
                findings=["Nessuna variazione rilevata"]),
            source="Sentinel-2 (dati pubblici)"),
        triangulation_attachment(
            _estimate(), source="Dataset torri pubblico/autorizzato",
            provenance=AUTH["provenance"], case_ref=CASE_REF),
        movement_attachment(
            _movement(), source="Traccia GPX in possesso legittimo",
            provenance=AUTH["provenance"], case_ref=CASE_REF),
        timeline_attachment(_timeline(), source="RDAP + ledger pubblico"),
        graph_attachment(_graph(), source="Evidenze del caso"),
        threatintel_attachment(
            analyze_iocs(["example.com", "1.2.3.4"]),
            source="Analisi IOC documentale"),
    ]


def _empty_case_dict():
    return ForensicCase().build(target="example.com").to_dict()


class TestNormalizeAttachment(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(len(ATTACHMENT_KINDS), 7)
        for kind in ATTACHMENT_KINDS:
            self.assertIn(kind, ("geospatial", "satellite", "triangulation",
                                 "movement", "timeline", "graph", "threatintel"))

    def test_bad_kind(self):
        with self.assertRaises(ValueError):
            normalize_attachment("telepatia", {}, source="x")

    def test_source_required(self):
        with self.assertRaises(ValueError):
            normalize_attachment("timeline", {"events": []}, source="  ")

    def test_limitations_never_empty(self):
        with self.assertRaises(ValueError):
            normalize_attachment("timeline", {"events": []}, source="x", limitations=[])
        att = normalize_attachment("timeline", {"events": []}, source="x")
        self.assertTrue(att["limitations"])  # default espliciti

    def test_triangulation_requires_gate_and_radius(self):
        est = _estimate()
        with self.assertRaises(ValueError):  # senza provenance
            triangulation_attachment(est, source="x", provenance="", case_ref=CASE_REF)
        with self.assertRaises(ValueError):  # senza case_ref
            triangulation_attachment(est, source="x",
                                     provenance=AUTH["provenance"], case_ref="")
        with self.assertRaises(ValueError):  # dict senza uncertainty_km
            normalize_attachment("triangulation", {"latitude": 45.0, "longitude": 9.0},
                                 source="x", provenance="p", case_ref="c",
                                 uncertainty="±5 km")

    def test_triangulation_never_exact_position(self):
        att = triangulation_attachment(
            _estimate(), source="dataset torri",
            provenance=AUTH["provenance"], case_ref=CASE_REF)
        self.assertGreater(att["data"]["uncertainty_km"], 0)
        self.assertIn("MAI posizione esatta", att["uncertainty"])
        self.assertEqual(att["data"]["confidence"], "media")  # mai "alta"
        self.assertIn("non forniscono la posizione reale",
                      " ".join(att["limitations"]))

    def test_movement_requires_gate(self):
        summary = _movement()
        with self.assertRaises(ValueError):
            movement_attachment(summary, source="x", provenance="", case_ref=CASE_REF)
        att = movement_attachment(summary, source="traccia",
                                  provenance=AUTH["provenance"], case_ref=CASE_REF)
        self.assertIn("gap", att["uncertainty"])
        self.assertTrue(any("assenza di dati" in lim for lim in att["limitations"]))

    def test_underlying_gate_not_bypassed(self):
        # estimate_position / reconstruct_movement rifiutano senza gate:
        # l'integrazione non puo' produrre stime da sola.
        with self.assertRaises(ValueError):
            estimate_position([_tower(45.46, 9.19)], authorized=False,
                              case_ref=CASE_REF, provenance="x")
        with self.assertRaises(ValueError):
            reconstruct_movement(
                [PositionRecord(datetime(2026, 12, 10, 10, tzinfo=timezone.utc),
                                45.46, 9.19)],
                authorized=False, case_ref=CASE_REF, provenance="x")


class TestConstructors(unittest.TestCase):
    def test_satellite_validated(self):
        with self.assertRaises(ValueError):
            satellite_attachment({"title": "", "area": ""}, source="x")
        att = satellite_attachment(
            generate_satellite_report(title="T", area="A"), source="x")
        self.assertEqual(att["kind"], "satellite")
        self.assertTrue(att["limitations"])

    def test_timeline_from_engine_and_list(self):
        att = timeline_attachment(_timeline(), source="s")
        self.assertEqual(att["data"]["event_count"], 2)
        self.assertEqual(att["data"]["conflicts"], [])
        events = _timeline().sorted_events()
        att2 = timeline_attachment(events, source="s")
        self.assertEqual(att2["data"]["event_count"], 2)

    def test_graph_includes_metrics_and_guard(self):
        att = graph_attachment(_graph(), source="s")
        self.assertEqual(att["data"]["metrics"]["node_count"], 2)
        self.assertEqual(att["data"]["metrics"]["edge_count"], 1)
        self.assertEqual(att["data"]["false_positive_guard"]["removed_count"], 0)
        self.assertTrue(att["data"]["independent_sources"]["all_independently_sourced"])

    def test_threatintel_scores_are_heuristic(self):
        att = threatintel_attachment(analyze_iocs(["example.com"]), source="s")
        self.assertIn("max_score", att["data"])
        self.assertIn("non verdetti", " ".join(att["limitations"]))

    def test_geospatial_accepts_to_dict(self):
        att = geospatial_attachment(
            bounding_box([Coordinate(45.46, 9.19)]).to_dict(), source="s")
        self.assertEqual(att["kind"], "geospatial")


class TestAttachToCase(unittest.TestCase):
    def test_attach_dict_does_not_mutate_input(self):
        case = _empty_case_dict()
        att = timeline_attachment(_timeline(), source="RDAP + ledger")
        updated = attach(case, att)
        self.assertEqual(case.get("attachments"), None)
        self.assertEqual(len(updated["attachments"]), 1)
        self.assertIn("RDAP + ledger", updated["sources_used"])
        self.assertEqual(updated["attachments"][0]["kind"], "timeline")

    def test_attach_adds_contained_finding(self):
        case = _empty_case_dict()
        updated = attach(case, triangulation_attachment(
            _estimate(), source="torri", provenance=AUTH["provenance"],
            case_ref=CASE_REF))
        finding = attachment_finding(updated["attachments"][0])
        self.assertEqual(finding.kind, "limit")  # escluso da assess
        self.assertEqual(finding.severity, "info")
        # La sola triangolazione non alza la valutazione complessiva.
        self.assertEqual(updated["assessment"]["level"], "low")

    def test_threatintel_finding_never_critical(self):
        att = threatintel_attachment(
            analyze_iocs(["https://login-paypal-verify.xyz/"]),
            source="analisi IOC")
        finding = attachment_finding(att)
        self.assertNotIn(finding.severity, ("critical", "high"))

    def test_attach_many_all_kinds(self):
        updated = attach_many(_empty_case_dict(), _all_attachments())
        self.assertEqual(len(updated["attachments"]), 7)
        self.assertEqual(
            sorted(a["kind"] for a in updated["attachments"]),
            sorted(ATTACHMENT_KINDS))
        self.assertEqual(len(updated["findings"]), 7)

    def test_case_ref_mismatch_rejected(self):
        case = _empty_case_dict()
        case["meta"] = dict(case["meta"], case_ref="CASE-ALTRO-999")
        att = triangulation_attachment(
            _estimate(), source="torri", provenance=AUTH["provenance"],
            case_ref=CASE_REF)
        with self.assertRaises(ValueError):
            attach(case, att)

    def test_round_trip_case_document(self):
        doc = attach(ForensicCase().build(target="example.com"),
                     timeline_attachment(_timeline(), source="RDAP"))
        self.assertIsInstance(doc, CaseDocument)
        self.assertEqual(len(attachments_of(doc)), 1)
        restored = CaseDocument.from_dict(doc.to_dict())
        self.assertEqual(len(attachments_of(restored)), 1)
        self.assertEqual(attachments_of(restored)[0]["kind"], "timeline")
        # attachments_of restituisce copie
        copy = attachments_of(doc)
        copy[0]["kind"] = "manomesso"
        self.assertEqual(attachments_of(doc)[0]["kind"], "timeline")

    def test_forensic_case_build_with_attachments(self):
        doc = ForensicCase().build(
            target="example.com",
            attachments=tuple(_all_attachments()),
        )
        self.assertIsInstance(doc, CaseDocument)
        self.assertEqual(len(attachments_of(doc)), 7)
        self.assertEqual(doc.assessment["level"], "low")

    def test_integration_sections_format(self):
        sections = integration_sections(attach_many(_empty_case_dict(), _all_attachments()))
        self.assertEqual(len(sections), 7)
        for section in sections:
            self.assertIn("title", section)
            self.assertIn("cols", section)
            self.assertTrue(section["rows"])
            self.assertIn("Limiti:", section["note"])

    def test_summarize_triangulation_shows_radius(self):
        att = triangulation_attachment(
            _estimate(), source="torri", provenance=AUTH["provenance"],
            case_ref=CASE_REF)
        rows = dict(summarize_attachment(att))
        self.assertIn("Raggio incertezza (km)", rows)
        self.assertGreater(float(rows["Raggio incertezza (km)"]), 0)


class TestPdfRendering(unittest.TestCase):
    def setUp(self):
        if render_pdf is None:
            self.skipTest("reportlab non installato in questo interprete")

    def test_pdf_with_attachments_renders(self):
        case = attach_many(_empty_case_dict(), _all_attachments())
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.pdf")
            out = render_pdf(case, path)
            self.assertEqual(out, path)
            self.assertGreater(os.path.getsize(path), 0)

    def test_pdf_without_attachments_still_renders(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.pdf")
            render_pdf(_empty_case_dict(), path)
            self.assertGreater(os.path.getsize(path), 0)

    def test_pdf_english(self):
        case = attach_many(_empty_case_dict(), _all_attachments())
        case["meta"] = dict(case["meta"], lang="en")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report-en.pdf")
            render_pdf(case, path, lang="en")
            self.assertGreater(os.path.getsize(path), 0)


if __name__ == "__main__":
    unittest.main()
