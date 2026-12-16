"""Export JSON/GraphML/CSV sicuro + accessibilita' report (v0.18.20)."""

from __future__ import annotations

import csv
import io
import json
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET

from osintr.analysis.interop_export import (
    export_csv,
    export_graphml,
    export_json,
    export_jsonl,
    render_export,
)
from osintr.cli_new import main_new
from osintr.presentation.case_report import render_case_report_html
from osintr.presentation.html_report import render_html_report

SECRET = "segreto-sintetico-01820"
MODEL = {
    "title": "Caso sintetico",
    "kind": "pivot",
    "verdict": {"verdict": "DA VERIFICARE", "score": 5, "reasons": []},
    "nodes": [
        {"id": "n1", "label": "=formula-sintetica", "type": "domain",
         "kind": "target", "scanned": True, "verdict": "DA VERIFICARE",
         "score": float("nan"), "findings_count": 1, "confidence": "media",
         "provenance": "fixture", "detail": {"api_key": SECRET}},
        {"id": "n2", "label": "Entita Sintetica", "type": "company_name",
         "kind": "entity", "scanned": False, "verdict": None, "score": None,
         "findings_count": 0, "confidence": "bassa", "provenance": "fixture"},
        {"id": "n1", "label": "duplicato", "type": "domain", "kind": "entity"},
    ],
    "edges": [
        {"source": "n1", "target": "n2", "kind": "correlation",
         "strength": "weak", "confidence": "bassa", "label": "collegamento",
         "reason": "provenienza sintetica", "provenance": "fixture"},
        {"source": "n1", "target": "assente", "kind": "correlation"},
    ],
    "findings": [{"target": "esempio.com", "code": "SINTETICO",
                  "severity": "low", "points": 1, "detail": "ok",
                  "source": "fixture", "nested": {"password": SECRET},
                  "value": float("inf")}],
    "timeline": [{"date": "2026-01-01", "label": "Evento sintetico",
                  "target": "esempio.com", "source": "fixture",
                  "confidence": "media"}],
    "notes": [],
}


class TestExports01820(unittest.TestCase):
    def test_json_versioned_redacted_no_nan(self):
        payload = export_json(MODEL)
        self.assertEqual(payload["schema"], "osintr.graph-model")
        self.assertEqual(payload["schema_version"], 1)
        text = render_export(MODEL, "json")
        self.assertNotIn(SECRET, text)
        self.assertNotIn("NaN", text)
        self.assertIsNone(json.loads(text)["model"]["nodes"][0]["score"])

    def test_graphml_valid_typed_dedup_missing_edge(self):
        root = ET.fromstring(export_graphml(MODEL))
        ns = "{http://graphml.graphdrawing.org/xmlns}"
        nodes = root.findall(f".//{ns}node")
        edges = root.findall(f".//{ns}edge")
        self.assertEqual([n.get("id") for n in nodes], ["n1", "n2"])
        self.assertEqual(len(edges), 1)
        self.assertNotIn(SECRET, export_graphml(MODEL))
        self.assertNotIn("node_score", export_graphml(MODEL).split('id="n1"')[1].split("</node>")[0])

    def test_csv_formula_injection_neutralized(self):
        rows = list(csv.DictReader(io.StringIO(export_csv(MODEL))))
        self.assertTrue(rows[0]["label"].startswith("'="))
        self.assertEqual(rows[0]["score"], "")

    def test_jsonl_recursive_redaction_and_finite(self):
        text = export_jsonl(MODEL)
        self.assertNotIn(SECRET, text)
        self.assertNotIn("Infinity", text)
        finding = [json.loads(x) for x in text.splitlines()
                   if json.loads(x)["record"] == "finding"][0]
        self.assertIsNone(finding["value"])
        self.assertEqual(finding["nested"]["password"], "[redatto]")

    def test_cli_export_json_graphml(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = os.path.join(tmp, "report.json")
            with open(report, "w", encoding="utf-8") as handle:
                json.dump({"target": "esempio.com", "type": "domain",
                           "verdict": {"verdict": "PULITO", "score": 0,
                                       "reasons": []}}, handle)
            for fmt, suffix in (("json", ".json"), ("graphml", ".graphml")):
                out = os.path.join(tmp, "out" + suffix)
                self.assertEqual(
                    main_new(["export", fmt, report, "--output", out]), 0)
                self.assertTrue(os.path.getsize(out) > 0)


class TestAccessibility01820(unittest.TestCase):
    def test_graph_report_a11y(self):
        page = render_html_report(MODEL)
        for marker in ('class="skip"', 'aria-live="polite"', 'role="status"',
                       'scope="col"', "<caption>", "aria-pressed",
                       "Premi Invio per dettagli", ":focus-visible",
                       "prefers-reduced-motion", 'role="group"'):
            self.assertIn(marker, page)
        self.assertNotIn('role="img"', page)

    def test_case_report_a11y(self):
        page = render_case_report_html({
            "target": "esempio.com", "type": "domain",
            "verdict": {"verdict": "PULITO", "score": 0, "reasons": []},
        })
        for marker in ('class="skip"', 'aria-label="Sezioni del rapporto"',
                       'scope="col"', "<caption>", ":focus-visible"):
            self.assertIn(marker, page)


if __name__ == "__main__":
    unittest.main()
