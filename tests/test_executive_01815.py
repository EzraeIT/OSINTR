"""Regressioni v0.18.15: executive, timeline, entita', confidenza.

Solo fixture sintetiche.
"""

import unittest

from osintr.analysis.correlation import find_correlations
from osintr.analysis.executive import (
    build_executive_summary,
    calibrate_evidence_confidence,
    resolve_entities,
)
from osintr.analysis.timeline_extract import extract_timeline, merge_timelines, timeline_to_markdown
from osintr.analysis.verdict import _finding_points
from osintr.presentation.case_report import build_case_report_data, render_case_report_html


class TestTimeline01815(unittest.TestCase):
    def test_precision_month_year_and_nan(self):
        events = extract_timeline({
            "target": "alfa.example",
            "whois": {"creation_date": "2024"},
            "registry": {"date": "2024-02"},
            "tx": {"timestamp": float("nan")},
            "bad": {"created_at": "2024-02-30"},
        })
        by_precision = {e["precision"]: e for e in events}
        self.assertEqual(by_precision["anno"]["display_date"], "2024")
        self.assertEqual(by_precision["mese"]["display_date"], "2024-02")
        self.assertEqual(by_precision["mese"]["date_confidence"], "approssimata")

    def test_merge_unions_sources_and_markdown_escapes(self):
        a = [{"date": "2024-01-01T00:00:00+00:00", "display_date": "2024-01-01",
              "precision": "giorno", "label": "Evento | sintetico", "target": "alfa.example",
              "source": "registro", "date_confidence": "approssimata"}]
        b = [dict(a[0], source="archivio")]
        merged = merge_timelines(a, b, None, ["junk"])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["sources"], ["registro", "archivio"])
        self.assertIn("Evento \\| sintetico", timeline_to_markdown(merged))


class TestConfidence01815(unittest.TestCase):
    def test_calibration_distinguishes_evidence(self):
        strong = calibrate_evidence_confidence({
            "type": "Telefono", "strength": "strong", "confidence": "high",
            "source": "registro ufficiale",
            "provenance": {"a.example": ["registro"], "b.example": ["sito"]},
        })
        weak = calibrate_evidence_confidence({
            "type": "Nome simile (da verificare)", "strength": "weak",
            "confidence": "low", "source": "euristica similarita' archivio",
            "age_days": 900,
        })
        self.assertGreater(strong["score"], weak["score"] + 40)
        self.assertEqual(strong["band"], "alta")
        self.assertIn(weak["band"], {"bassa", "molto bassa"})

    def test_malformed_confidence_never_crashes_or_inflates(self):
        for value in (float("nan"), float("inf"), True, "molto"):
            result = calibrate_evidence_confidence({"confidence": value})
            self.assertLessEqual(result["score"], 60)

    def test_known_finding_low_confidence_weighs_less(self):
        self.assertEqual(_finding_points({"code": "WEB_ENV_EXPOSED", "confidence": "high"}), 25)
        self.assertEqual(_finding_points({"code": "WEB_ENV_EXPOSED", "confidence": "low"}), 10)


class TestEntityResolution01815(unittest.TestCase):
    def test_homonym_infra_and_strong_are_distinct(self):
        entities = resolve_entities([
            {"type": "Nome persona", "value": "Persona Sintetica", "strength": "weak",
             "targets": ["a.example", "b.example"]},
            {"type": "IP", "value": "192.0.2.10", "strength": "weak",
             "targets": ["a.example", "b.example"]},
            {"type": "Telefono", "value": "+0000001", "strength": "strong",
             "targets": ["b.example", "c.example"],
             "provenance": {"b.example": ["registro"], "c.example": ["registro"]}},
            {"type": "Email", "value": "x@alfa.example", "strength": "strong",
             "targets": ["b.example", "c.example"]},
        ])
        self.assertEqual(len(entities), 1)
        entity = entities[0]
        self.assertFalse(entity["identity_assertion"])
        self.assertEqual(entity["status_counts"]["possibile_omonimia"], 1)
        self.assertEqual(entity["status_counts"]["infrastruttura_condivisa"], 1)
        self.assertEqual(entity["status_counts"]["collegamento_forte_provvisorio"], 2)
        self.assertIn("attribuzione ancora da provare", entity["reading"])

    def test_correlation_carries_status_and_confidence(self):
        reports = {
            "a.example": {"company_registry": {"telefone": "+55 11 90000-0001"}},
            "b.example": {"company_registry": {"telefone": "+55 11 90000-0001"}},
        }
        correlations = find_correlations(reports)
        self.assertTrue(correlations)
        self.assertFalse(correlations[0]["identity_assertion"])
        self.assertIn("evidence_confidence", correlations[0])
        self.assertIn("entity_status", correlations[0])


class TestExecutive01815(unittest.TestCase):
    def _data(self):
        report = {
            "target": "alfa.example", "target_type": "domain",
            "scanned_at": "2026-01-02T10:00:00Z",
            "verdict": {"verdict": "SOSPETTO", "score": 35,
                        "reasons": ["prova sintetica"]},
            "findings": [{
                "code": "WEB_ENV_EXPOSED", "severity": "high",
                "confidence": "low", "detail": "dettaglio sintetico",
                "source": "registro sintetico",
            }],
            "whois": {"creation_date": "2024-02"},
        }
        correlations = [{
            "type": "Nome persona", "value": "Persona Sintetica",
            "strength": "weak", "targets": ["alfa.example", "beta.example"],
            "provenance": {"alfa.example": ["registro"], "beta.example": ["sito"]},
        }]
        return build_case_report_data(report=report, correlations=correlations, case_ref="SYN-1")

    def test_case_data_executive_and_preserved_fields(self):
        data = self._data()
        executive = data["executive"]
        self.assertEqual(executive["headline"], "SOSPETTO (35)")
        self.assertTrue(executive["decision_basis"])
        self.assertEqual(executive["timeline_key"][0]["display_date"], "2024-02")
        self.assertEqual(data["findings"][0]["source"], "registro sintetico")
        self.assertIn("evidence_confidence", data["findings"][0])
        self.assertEqual(data["entity_resolution"][0]["status_counts"]["possibile_omonimia"], 1)
        self.assertTrue(any("omonimia" in item for item in executive["uncertainties"]))

    def test_html_has_executive_and_entity_sections(self):
        html = render_case_report_html(self._data())
        self.assertIn("Sintesi esecutiva (una pagina)", html)
        self.assertIn("Risoluzione entità e omonimie", html)
        self.assertIn("confidenza evidenza", html)

    def test_executive_caps_are_declared(self):
        data = {
            "cover": {}, "verdict_summary": {"counts": {"SOSPETTO": 1}},
            "targets": [{"target": "a.example", "scanned": True, "score": 35, "reasons": ["x"]}],
            "findings": [{"code": f"SYN_{i}", "severity": "high", "points": i} for i in range(20)],
            "correlations": [], "timeline": [], "coverage": [], "errors": [],
        }
        executive = build_executive_summary(data)
        self.assertEqual(len(executive["key_evidence"]), 5)
        self.assertEqual(executive["truncation"]["key_evidence_total"], 20)


if __name__ == "__main__":
    unittest.main()
