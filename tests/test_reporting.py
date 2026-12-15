"""Test per osintr.reporting (stdlib unittest, nessun network)."""

from __future__ import annotations

import json
import unittest

from osintr.reporting import (
    CSVReporter,
    HTMLReporter,
    JSONReporter,
    MarkdownReporter,
    ReportEngine,
    confidence_report,
    contradiction_report,
    csv_report,
    evidence_report,
    get_template,
    graph_report,
    html_report,
    integrity_metadata,
    json_report,
    map_report,
    markdown_report,
    report_hash,
    source_report,
    timeline_report,
    verify_integrity,
)

SAMPLE = {
    "title": "Report di test",
    "generated_at": "2026-12-10T10:00:00+01:00",
    "sections": {"Sommario": "Due finding di esempio."},
    "findings": [
        {"code": "F1", "severity": "high", "confidence": "medium",
         "detail": "Primo finding"},
        {"code": "F2", "severity": "low", "confidence": "low",
         "detail": "Secondo finding"},
    ],
    "sources": ["fonte-a", "fonte-b"],
}


class TestReporters(unittest.TestCase):
    def test_markdown_report(self):
        text = markdown_report(SAMPLE)
        self.assertIn("# Report di test", text)
        self.assertIn("**F1**", text)
        self.assertIn("fonte-a", text)

    def test_markdown_invalid(self):
        with self.assertRaises(ValueError):
            markdown_report("nope")  # type: ignore[arg-type]

    def test_json_report_roundtrip(self):
        text = json_report(SAMPLE)
        self.assertEqual(json.loads(text)["title"], "Report di test")
        with self.assertRaises(ValueError):
            json_report(SAMPLE, indent=-1)

    def test_csv_report(self):
        text = csv_report({"rows": [{"code": "F1", "severity": "high"},
                                    {"code": "F2", "severity": "low"}]})
        lines = text.strip().splitlines()
        self.assertEqual(lines[0], "code,severity")
        self.assertEqual(len(lines), 3)

    def test_csv_empty_raises(self):
        with self.assertRaises(ValueError):
            csv_report({"rows": []})
        with self.assertRaises(ValueError):
            csv_report({"rows": ["nope"]})  # type: ignore[dict-item]

    def test_html_report_escapes(self):
        text = html_report({"title": "<b>X</b>", "findings": [
            {"code": "F1", "severity": "high", "detail": "<script>"}]})
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)

    def test_reporter_classes(self):
        self.assertIn("F1", MarkdownReporter().render(SAMPLE))
        self.assertIn("F1", JSONReporter().render(SAMPLE))
        self.assertIn("F1", CSVReporter().render(SAMPLE))
        self.assertIn("F1", HTMLReporter().render(SAMPLE))


class TestEngine(unittest.TestCase):
    def test_generate_all_formats(self):
        engine = ReportEngine()
        self.assertEqual(engine.formats(), ["csv", "html", "json", "markdown"])
        self.assertIn("F1", engine.generate("markdown", SAMPLE))
        self.assertIn("F1", engine.generate("json", SAMPLE))

    def test_generate_unknown_format(self):
        with self.assertRaises(ValueError):
            ReportEngine().generate("pdf", SAMPLE)

    def test_register_custom_reporter(self):
        engine = ReportEngine()
        engine.register("txt", lambda data: "custom")
        self.assertEqual(engine.generate("txt", SAMPLE), "custom")
        with self.assertRaises(ValueError):
            engine.register("txt", "not-callable")  # type: ignore[arg-type]

    def test_generate_with_integrity(self):
        result = ReportEngine().generate_with_integrity(
            "json", SAMPLE, generated_at="2026-12-10T10:00:00+01:00")
        self.assertTrue(verify_integrity(result["content"],
                                          result["integrity"]["sha256"]))
        self.assertEqual(result["format"], "json")


class TestMapGraphTimeline(unittest.TestCase):
    def test_map_report(self):
        result = map_report({"points": [
            {"lat": 38.34, "lon": -0.49, "label": "Alicante"},
            {"lat": 41.39, "lon": 2.17, "label": "Barcellona"}]})
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["features"][0]["geometry"]["coordinates"],
                         [-0.49, 38.34])

    def test_map_invalid(self):
        with self.assertRaises(ValueError):
            map_report({"points": []})
        with self.assertRaises(ValueError):
            map_report({"points": [{"lat": 999, "lon": 0}]})
        with self.assertRaises(ValueError):
            map_report({"points": [{"lat": 1}]})

    def test_graph_report(self):
        result = graph_report({
            "nodes": [{"id": "a"}, {"id": "b"}],
            "edges": [{"from": "a", "to": "b", "label": "collegato"}]})
        self.assertEqual(result["node_count"], 2)
        self.assertEqual(result["edge_count"], 1)

    def test_graph_unknown_node(self):
        with self.assertRaises(ValueError):
            graph_report({"nodes": [{"id": "a"}],
                          "edges": [{"from": "a", "to": "z"}]})
        with self.assertRaises(ValueError):
            graph_report({"nodes": []})

    def test_timeline_sorts(self):
        events = timeline_report({"events": [
            {"timestamp": "2026-12-10T12:00:00+01:00", "label": "b"},
            {"timestamp": "2026-12-10T09:00:00+01:00", "label": "a"}]})
        self.assertEqual([e["label"] for e in events], ["a", "b"])

    def test_timeline_invalid(self):
        with self.assertRaises(ValueError):
            timeline_report({"events": []})
        with self.assertRaises(ValueError):
            timeline_report({"events": [{"timestamp": "ieri"}]})
        with self.assertRaises(ValueError):
            timeline_report({"events": [{"label": "x"}]})


class TestSpecialReports(unittest.TestCase):
    def test_evidence_report(self):
        result = evidence_report([
            {"evidence_id": "E1", "kind": "log", "content_hash": "abc"},
            {"evidence_id": "E2", "kind": "log", "content_hash": "def"},
            {"evidence_id": "E3", "kind": "screenshot", "content_hash": "ghi"}])
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["by_kind"], {"log": 2, "screenshot": 1})
        with self.assertRaises(ValueError):
            evidence_report([])
        with self.assertRaises(ValueError):
            evidence_report([{"evidence_id": "E1"}])

    def test_source_report(self):
        result = source_report([
            {"name": "a", "status": "ok"}, {"name": "b", "status": "error"}])
        self.assertEqual(result["by_status"], {"ok": 1, "error": 1})
        with self.assertRaises(ValueError):
            source_report([{"status": "ok"}])

    def test_confidence_report(self):
        result = confidence_report([
            {"confidence": "high"}, {"confidence": "low"}, {"confidence": "low"}])
        self.assertEqual(result["average_confidence"], 0.53)
        self.assertEqual(result["low_confidence_count"], 2)
        with self.assertRaises(ValueError):
            confidence_report([{"confidence": "altissima"}])
        with self.assertRaises(ValueError):
            confidence_report([])

    def test_contradiction_report(self):
        result = contradiction_report([
            {"subject": "sede", "value": "Italia", "source": "a"},
            {"subject": "sede", "value": "Spagna", "source": "b"},
            {"subject": "nome", "value": "X", "source": "a"}])
        self.assertEqual(result["contradiction_count"], 1)
        self.assertEqual(result["contradictions"][0]["subject"], "sede")
        clean = contradiction_report([
            {"subject": "sede", "value": "Italia"},
            {"subject": "sede", "value": "Italia"}])
        self.assertEqual(clean["contradiction_count"], 0)
        with self.assertRaises(ValueError):
            contradiction_report([{"subject": "x"}])


class TestTemplatesIntegrity(unittest.TestCase):
    def test_get_template(self):
        template = get_template("incident")
        self.assertIn("Timeline", template["sections"])
        with self.assertRaises(ValueError):
            get_template("inesistente")
        with self.assertRaises(ValueError):
            get_template("")

    def test_hash_and_verify(self):
        content = "report"
        digest = report_hash(content)
        self.assertEqual(len(digest), 64)
        self.assertTrue(verify_integrity(content, digest))
        self.assertFalse(verify_integrity(content + "x", digest))
        with self.assertRaises(ValueError):
            report_hash(123)  # type: ignore[arg-type]

    def test_integrity_metadata(self):
        meta = integrity_metadata("abc", generated_at="2026-12-10T10:00:00+01:00")
        self.assertEqual(meta["length"], 3)
        self.assertEqual(meta["sha256"], report_hash("abc"))
        with self.assertRaises(ValueError):
            integrity_metadata("abc", generated_at="ieri")


if __name__ == "__main__":
    unittest.main()
