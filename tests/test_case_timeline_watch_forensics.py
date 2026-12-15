"""Test case/timeline/watch + forensics email/documenti (v0.11.0), offline."""

import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from osintr.analysis.timeline_extract import extract_timeline, merge_timelines
from osintr.analysis.verdict import compute_verdict
from osintr.analysis.watch import diff_states, snapshot_state
from osintr.media.document_forensics import analyze_document_file
from osintr.media.email_forensics import analyze_eml_bytes
from osintr.persistence.cases import CaseStore, case_to_markdown

EML_SPOOF = b"""From: Banca <supporto@banca-esempio.it>
To: vittima@esempio.it
Reply-To: risposte@altro-dominio.example
Return-Path: <bounce@mailer-sconosciuto.example>
Subject: Verifica account
Date: Mon, 01 Dec 2026 10:00:00 +0100
Message-ID: <abc@mailer-sconosciuto.example>
X-Mailer: PHPMailer
Authentication-Results: mx.esempio.it; spf=fail smtp.mailfrom=mailer-sconosciuto.example; dkim=fail; dmarc=fail
Received: from mailer-sconosciuto.example by mx.esempio.it
Content-Type: multipart/mixed; boundary="B"

--B
Content-Type: text/plain

Verifica su https://phishing.example/login ora.
--B
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="fattura.pdf.exe"

MZfake
--B--
"""

EML_OK = b"""From: Mario <mario@esempio.it>
To: luigi@esempio.it
Return-Path: <mario@esempio.it>
Subject: Ciao
Date: Mon, 01 Dec 2026 10:00:00 +0100
Message-ID: <1@esempio.it>
Authentication-Results: mx.esempio.it; spf=pass; dkim=pass; dmarc=pass
Received: from mail.esempio.it by mx.esempio.it
Content-Type: text/plain

Ciao, tutto bene.
"""


def _ooxml(macro=False, external=False, created="2026-01-01T10:00:00Z",
           modified="2025-01-01T10:00:00Z"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0"?><cp:coreProperties '
            'xmlns:cp="x" xmlns:dc="y" xmlns:dcterms="z">'
            "<dc:creator>Autore Test</dc:creator>"
            f"<dcterms:created>{created}</dcterms:created>"
            f"<dcterms:modified>{modified}</dcterms:modified>"
            "</cp:coreProperties>",
        )
        zf.writestr("word/document.xml", "<w:document/>")
        if macro:
            zf.writestr("word/vbaProject.bin", b"\x00macro")
        if external:
            zf.writestr(
                "word/_rels/document.xml.rels",
                '<Relationships><Relationship Target="https://esterno.example/x" '
                'TargetMode="External"/></Relationships>',
            )
    return buf.getvalue()


class TestCases(unittest.TestCase):
    def test_record_list_show_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = CaseStore(Path(tmp) / "cases.db")
            store.ensure_case("CASO-1", title="Prova")
            store.record_scan(
                "CASO-1", "esempio.com", "domain",
                {"verdict": {"verdict": "SOSPETTO", "score": 33},
                 "scanned_at": "2026-12-12T10:00:00+00:00"},
                "/tmp/report.json",
            )
            cases = store.list_cases()
            self.assertEqual(cases[0]["ref"], "CASO-1")
            self.assertEqual(cases[0]["targets"], 1)
            case = store.show_case("CASO-1")
            self.assertEqual(case["events"][0]["data"]["score"], 33)
            self.assertIn("CASO-1", case_to_markdown(case))
            self.assertIsNone(store.show_case("NON-ESISTE"))
            mode = oct(os.stat(Path(tmp) / "cases.db").st_mode)[-3:]
            self.assertEqual(mode, "600")

    def test_watch_snapshot_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = CaseStore(Path(tmp) / "cases.db")
            store.save_snapshot("esempio.com", {"verdict": "PULITO"}, "CASO-1")
            latest = store.latest_snapshot("esempio.com")
            self.assertEqual(latest["state"]["verdict"], "PULITO")
            self.assertEqual(store.list_snapshots()[0]["snapshots"], 1)


class TestTimeline(unittest.TestCase):
    def test_extract_only_evidence_dates(self):
        report = {
            "target_normalized": "esempio.com",
            "scanned_at": "2026-12-12T10:00:00+00:00",
            "whois": {"creation_date": "2026-06-23", "expiration_date": "2027-06-23"},
            "historical": {"first_seen": "2026-07-01", "last_seen": "2026-12-01"},
            "company": {"incorporation_date": "2026-07-01"},
            "gemini_analysis": {"created_at": "2020-01-01"},
            "junk": {"created_at": "non-una-data"},
        }
        events = extract_timeline(report)
        labels = [e["label"] for e in events]
        self.assertIn("Scansione eseguita", labels)
        self.assertIn("Costituzione società", labels)
        self.assertTrue(all(e["date"][:4] != "2020" for e in events))
        self.assertEqual(events, sorted(events, key=lambda e: e["date"]))
        approx = [e for e in events if e["date"].startswith("2026-06-23")]
        self.assertEqual(approx[0]["date_confidence"], "approssimata")
        merged = merge_timelines(events, events)
        self.assertEqual(len(merged), len(events))


class TestWatch(unittest.TestCase):
    def _report(self, verdict, score, subs, findings):
        return {
            "target_normalized": "esempio.com",
            "scanned_at": "2026-12-12T10:00:00+00:00",
            "verdict": {"verdict": verdict, "score": score},
            "site_findings": [{"code": c} for c in findings],
            "domain_surface": {"hosts": [{"host": s} for s in subs]},
            "http_fingerprint": {"emails_found": [], "title": "X"},
        }

    def test_diff_severities(self):
        old = snapshot_state(self._report("DA VERIFICARE", 10, ["www.esempio.com"], []))
        new = snapshot_state(
            self._report("SOSPETTO", 35, ["www.esempio.com", "dev.esempio.com"],
                         ["WEB_ENV_EXPOSED"])
        )
        diff = diff_states(old, new)
        self.assertTrue(diff["changed"])
        severities = {c["severity"] for c in diff["changes"]}
        self.assertIn("alta", severities)
        self.assertIn("media", severities)
        self.assertFalse(diff_states(new, new)["changed"])


class TestEmailForensics(unittest.TestCase):
    def test_spoofing_strong(self):
        result = analyze_eml_bytes(EML_SPOOF, "test.eml")
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("EMAIL_SPOOFING_STRONG", codes)
        self.assertIn("EMAIL_EXECUTABLE_ATTACHMENT", codes)
        self.assertEqual(result["authentication"]["spf"], "fail")
        self.assertIn("https://phishing.example/login", result["urls"])
        self.assertTrue(result["attachments"][0]["sha256"])

    def test_legit_email_clean(self):
        result = analyze_eml_bytes(EML_OK)
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["domains"]["from_return_aligned"])


class TestDocumentForensics(unittest.TestCase):
    def _analyze(self, name, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_bytes(data)
            return analyze_document_file(str(path))

    def test_pdf_js_and_dates(self):
        pdf = (
            b"%PDF-1.7\n1 0 obj<</Type/Catalog/OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</S/JavaScript/JS(app.alert(1))>>endobj\n"
            b"3 0 obj<</Title(Test)/Author(A)/CreationDate(D:20260101100000)"
            b"/ModDate(D:20250101100000)>>endobj\n%%EOF"
        )
        result = self._analyze("doc.pdf", pdf)
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("DOC_PDF_JAVASCRIPT", codes)
        self.assertIn("DOC_DATE_INCONSISTENT", codes)

    def test_ooxml_macro_external(self):
        result = self._analyze("doc.docm", _ooxml(macro=True, external=True))
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("DOC_MACRO_EXTERNAL_LINKS", codes)
        self.assertIn("DOC_DATE_INCONSISTENT", codes)
        self.assertEqual(result["core_properties"]["creator"], "Autore Test")

    def test_ooxml_clean(self):
        result = self._analyze(
            "doc.docx",
            _ooxml(created="2025-01-01T10:00:00Z", modified="2026-01-01T10:00:00Z"),
        )
        self.assertEqual(result["findings"], [])


class TestVerdictIntegration(unittest.TestCase):
    def test_forensics_findings_weighted(self):
        report = {
            "target": "x", "type": "domain",
            "email_forensics": {"findings": [
                {"code": "EMAIL_SPOOFING_STRONG", "severity": "high",
                 "confidence": "high", "detail": "test"}]},
        }
        verdict = compute_verdict(report)
        self.assertGreaterEqual(verdict["score"], 25)


class TestCliNewCommands(unittest.TestCase):
    def test_case_watch_media_cli(self):
        from osintr.cli_new import main_new

        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "cases.db")
            eml = Path(tmp) / "x.eml"
            eml.write_bytes(EML_SPOOF)
            with mock.patch.dict(os.environ, {"OSINTR_CASES_DB": db}):
                self.assertEqual(main_new(["case", "create", "CASO-9", "--title", "T"]), 0)
                self.assertEqual(main_new(["case", "list"]), 0)
                self.assertEqual(
                    main_new(["media", "email", "--file", str(eml),
                              "--case-ref", "CASO-9"]), 0)
                self.assertEqual(main_new(["case", "show", "CASO-9"]), 0)
                self.assertEqual(main_new(["case", "export", "CASO-9",
                                           "--format", "markdown"]), 0)
                self.assertEqual(main_new(["watch", "list"]), 0)
                self.assertEqual(main_new(["case", "show", "MANCA"]), 2)


if __name__ == "__main__":
    unittest.main()
