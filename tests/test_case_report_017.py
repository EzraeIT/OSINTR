"""v0.17 parte B: report caso completo HTML+PDF offline.

Copertina, target/verdetti, correlazioni/grafo analytics, timeline,
finding, fonti/errori/copertura, evidenze/hash, limiti. Escaping
anti-XSS, segreti mascherati, fallback reportlab chiaro. Offline.
"""

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from osintr.analysis.watch_alerts import build_watch_alert
from osintr.analysis.watch import diff_states
from osintr.presentation.case_report import (
    CaseReportError,
    build_case_report_data,
    generate_case_report,
    render_case_report_html,
    render_case_report_pdf,
    write_case_report,
    write_case_report_html,
)

try:
    import reportlab  # noqa: F401
    from pypdf import PdfReader

    HAS_PDF = True
except ImportError:  # pragma: no cover - dipende dall'interprete
    HAS_PDF = False


def _reports():
    return {
        "a.com": {
            "target": "a.com",
            "target_normalized": "a.com",
            "target_type": "domain",
            "scanned_at": "2026-12-13T10:00:00+00:00",
            "verdict": {
                "verdict": "SOSPETTO",
                "score": 42,
                "reasons": ["nessuna societa' dichiarata <script>alert(1)</script>"],
                "coverage": {"total": 10, "ok": 8, "error": 1, "skipped": 1,
                             "pct_ok": 0.8, "scan_mode": "full",
                             "decisive_missing": ["registro"]},
            },
            "findings": [
                {"code": "ENT_NO_ENTITY", "severity": "high", "points": 15,
                 "detail": "Dettaglio & markup <b>api_key=segreto123</b>",
                 "source": "http_fingerprint"}
            ],
            "timeline": [
                {"date": "2026-01-02", "label": "Dominio registrato",
                 "source": "whois", "confidence": "alta"}
            ],
            "source_status": {
                "whois": {"status": "ok"},
                "registro": {"status": "error", "reason": "timeout"},
            },
            "errors": [{"source": "registro", "message": "timeout <i>rete</i>"}],
            "evidence_bundle": {
                "bundle_dir": "evidenze/a.com",
                "manifest": "evidenze/a.com/manifest.json",
                "manifest_sha256": "a" * 64,
                "files": [{"name": "homepage.html", "sha256": "b" * 64, "size": 123}],
            },
        },
        "b.com": {
            "target": "b.com",
            "target_normalized": "b.com",
            "target_type": "domain",
            "scanned_at": "2026-12-13T11:00:00+00:00",
            "verdict": {"verdict": "DA VERIFICARE", "score": 20, "reasons": []},
        },
    }


def _case():
    return {
        "ref": "CASO-001",
        "title": "Caso <di prova>",
        "notes": "Note analista",
        "targets": [
            {"target": "a.com", "target_type": "domain"},
            {"target": "b.com", "target_type": "domain"},
            {"target": "c.com", "target_type": "domain"},
        ],
        "events": [
            {"kind": "scan", "target": "a.com", "summary": "Scansione a.com",
             "created_at": "2026-12-13T10:05:00+00:00", "data": {}}
        ],
    }


def _correlations():
    return [
        {"type": "email", "value": "id@x.example", "strength": "strong",
         "targets": ["a.com", "b.com"],
         "provenance": {"a.com": ["footer"], "b.com": ["whois"]},
         "reason": "email condivisa: da verificare"}
    ]


def _data(**kwargs):
    return build_case_report_data(
        _case(), _reports(), correlations=_correlations(),
        analyst="Analista", generated_at="2026-12-14T08:00:00+00:00", **kwargs
    )


class BuildDataTests(unittest.TestCase):
    def test_sections_counts_and_unscanned_target(self):
        data = _data()
        self.assertEqual(data["cover"]["case_ref"], "CASO-001")
        self.assertEqual(data["cover"]["target_count"], 3)
        self.assertEqual(data["cover"]["scanned_count"], 2)
        self.assertEqual(data["cover"]["correlation_count"], 1)
        by_target = {row["target"]: row for row in data["targets"]}
        self.assertEqual(by_target["a.com"]["verdict"], "SOSPETTO")
        self.assertFalse(by_target["c.com"]["scanned"])
        self.assertIsNone(by_target["c.com"]["verdict"])
        self.assertEqual(len(by_target["a.com"]["report_sha256"]), 64)
        self.assertEqual(data["verdict_summary"]["counts"],
                         {"DA VERIFICARE": 1, "SOSPETTO": 1})

    def test_no_invented_network_verdict(self):
        data = _data()
        self.assertIsNone(data["verdict_summary"]["network_verdict"])
        self.assertIn("senza sintesi inventata", data["verdict_summary"]["note"])

    def test_network_verdict_only_if_in_source_model(self):
        model = {
            "title": "Rete", "kind": "rete", "case_ref": "CASO-9",
            "verdict": {"verdict": "SOSPETTO", "score": 55,
                        "reasons": ["rete collegata"]},
            "nodes": [{"id": "a", "label": "a.com", "kind": "target",
                       "type": "domain", "verdict": "SOSPETTO", "score": 42}],
            "edges": [], "findings": [], "timeline": [], "evidence": [],
            "notes": [],
        }
        data = build_case_report_data(model=model)
        self.assertEqual(
            data["verdict_summary"]["network_verdict"]["verdict"], "SOSPETTO"
        )

    def test_correlations_feed_graph_analytics(self):
        data = _data()
        analytics = data["graph_analytics"]
        labels = [row["label"] for row in analytics["centrality"]]
        self.assertIn("id@x.example", labels)
        ident = next(r for r in analytics["centrality"]
                     if r["label"] == "id@x.example")
        self.assertEqual(ident["degree"], 2)
        self.assertGreater(ident["betweenness"], 0)

    def test_sources_errors_coverage_evidence_timeline(self):
        data = _data()
        self.assertTrue(any(s["source"] == "whois" for s in data["sources"]))
        self.assertEqual(data["errors"][0]["source"], "registro")
        coverage = data["coverage"][0]
        self.assertEqual((coverage["ok"], coverage["total"]), (8, 10))
        self.assertEqual(coverage["decisive_missing"], ["registro"])
        evidence = data["evidence"][0]
        self.assertEqual(evidence["manifest_sha256"], "a" * 64)
        self.assertEqual(evidence["files"][0]["sha256"], "b" * 64)
        dates = [event["date"] for event in data["timeline"]]
        self.assertEqual(dates, sorted(dates))
        self.assertTrue(any("Scansione a.com" in e["label"]
                            for e in data["timeline"]))

    def test_secrets_redacted_everywhere_in_data(self):
        data = _data()
        blob = repr(data)
        self.assertNotIn("segreto123", blob)
        self.assertIn("[redatto]", blob)

    def test_empty_input_is_clear_error(self):
        with self.assertRaisesRegex(ValueError, "nessun dato"):
            build_case_report_data()
        with self.assertRaisesRegex(ValueError, "non riconosciuti"):
            render_case_report_html({"qualcosa": 1})

    def test_single_report_and_watch_alerts(self):
        alert = build_watch_alert(
            diff_states(
                {"target": "a.com", "verdict": "PULITO", "score": 0},
                {"target": "a.com", "verdict": "SOSPETTO", "score": 42},
            ),
            case_ref="CASO-001",
        )
        data = build_case_report_data(
            report=_reports()["a.com"], watch_alerts=[alert]
        )
        self.assertEqual(data["cover"]["target_count"], 1)
        self.assertEqual(data["watch"]["alert_count"], 1)
        self.assertFalse(data["watch"]["invio_automatico"])


class HtmlTests(unittest.TestCase):
    def test_html_complete_offline_escaped_no_script(self):
        page = render_case_report_html(_data())
        for heading in (
            "Target e verdetti", "Correlazioni", "Analitica del grafo",
            "Timeline", "Finding", "Fonti, errori e copertura",
            "Evidenze e hash", "Limiti e metodo",
        ):
            self.assertIn(heading, page)
        self.assertNotIn("<script", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        self.assertNotIn("src=", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("segreto123", page)
        self.assertIn("a" * 64, page)  # hash manifest resta (verificabile)
        self.assertIn("non prova di stesso proprietario", page)
        self.assertIn("id@x.example", page)
        self.assertIn("c.com", page)

    def test_html_write_atomic_with_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "caso.html"
            result = write_case_report_html(_data(), path)
            payload = path.read_bytes()
            self.assertEqual(result["bytes"], len(payload))
            self.assertEqual(result["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(list(path.parent.glob("*.tmp")), [])


class PdfTests(unittest.TestCase):
    @unittest.skipUnless(HAS_PDF, "reportlab/pypdf non installati")
    def test_pdf_complete_with_sections_and_footer(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "caso.pdf"
            result = render_case_report_pdf(_data(), path)
            self.assertTrue(path.read_bytes().startswith(b"%PDF"))
            self.assertGreater(result["bytes"], 2000)
            text = "\n".join(
                page.extract_text() or "" for page in PdfReader(str(path)).pages
            )
            for needle in (
                "RAPPORTO DI CASO", "CASO-001", "Target e verdetti",
                "Correlazioni", "Analitica del grafo", "Timeline",
                "Finding", "Fonti, errori e copertura", "Evidenze e hash",
                "Limiti e metodo", "Pagina 1 di", "id@x.example",
            ):
                self.assertIn(needle, text)
            self.assertNotIn("segreto123", text)
            # Escaping PDF: il markup e' stampato come testo inerte,
            # non interpretato (se non fosse escapato, reportlab
            # solleverebbe un errore di parsing del Paragraph).
            self.assertIn("<script>alert(1)</script>", text)

    def test_pdf_fallback_without_reportlab_is_clear_and_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "caso.pdf"
            with mock.patch.dict(sys.modules, {"reportlab": None}):
                with self.assertRaisesRegex(
                    CaseReportError, "reportlab non è installato"
                ):
                    render_case_report_pdf(_data(), path)
            self.assertFalse(path.exists())
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

    def test_write_both_pdf_first_no_partial_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "caso.html"
            pdf_path = Path(tmp) / "caso.pdf"
            with mock.patch.dict(sys.modules, {"reportlab": None}):
                with self.assertRaises(CaseReportError):
                    write_case_report(
                        _data(), html_path=html_path, pdf_path=pdf_path
                    )
            self.assertFalse(html_path.exists())
            self.assertFalse(pdf_path.exists())
        with self.assertRaisesRegex(ValueError, "almeno html_path o pdf_path"):
            write_case_report(_data())

    @unittest.skipUnless(HAS_PDF, "reportlab/pypdf non installati")
    def test_generate_one_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = generate_case_report(
                _case(), _reports(), correlations=_correlations(),
                html_path=Path(tmp) / "caso.html",
                pdf_path=Path(tmp) / "caso.pdf",
            )
            self.assertIn("data", result)
            self.assertTrue(Path(result["html"]["path"]).exists())
            self.assertTrue(Path(result["pdf"]["path"]).exists())


if __name__ == "__main__":
    unittest.main()
