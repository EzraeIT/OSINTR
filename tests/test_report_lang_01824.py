"""Lingua report IT/EN coerente (v0.18.24), solo fixture sintetiche."""

import unittest

from osintr.domain.findings import Finding
from osintr.presentation.case_report import render_case_report_html
from osintr.presentation.findings_text import TEXT, render_finding
from osintr.presentation.html_report import render_html_report
from osintr.presentation.i18n import normalize_lang, verdict_label

DATA = {
    "cover": {"title": "Caso sintetico", "case_ref": "SYN-1", "target_count": 1,
              "scanned_count": 1, "finding_count": 0, "correlation_count": 0},
    "verdict_summary": {"counts": {"DA VERIFICARE": 1},
                        "network_verdict": {"verdict": "SOSPETTO", "score": 40}},
    "targets": [{"target": "esempio.invalid", "type": "domain",
                 "verdict": "DA VERIFICARE", "score": 10, "reasons": ["motivo sintetico"]}],
    "correlations": [], "timeline": [], "findings": [], "coverage": [],
    "sources": [], "errors": [], "evidence": [], "limits": ["limite sintetico"],
    "graph_analytics": {},
}



class ReportLangTests(unittest.TestCase):
    def test_normalize_and_verdict_labels(self):
        self.assertTrue(normalize_lang("en-US") == "en")
        self.assertTrue(normalize_lang("xx") == "it")
        self.assertTrue(normalize_lang(None) == "it")
        self.assertTrue(verdict_label("PULITO", "en") == "CLEAN")
        self.assertTrue(verdict_label("ALTO RISCHIO", "en") == "HIGH RISK")
        self.assertTrue(verdict_label("PULITO", "it") == "PULITO")
        self.assertTrue(verdict_label("ALTRO", "en") == "ALTRO")

    def test_case_html_english_chrome_data_unchanged(self):
        html = render_case_report_html(DATA, lang="en")
        self.assertTrue('<html lang="en">' in html)
        self.assertTrue("Executive summary (one page)" in html)
        self.assertTrue("Targets and verdicts" in html)
        self.assertTrue("NEEDS CHECKING" in html and "SUSPICIOUS" in html)
        self.assertTrue("motivo sintetico" in html)  # dettaglio sorgente invariato
        self.assertTrue("remain in their original language" in html)
        it = render_case_report_html(DATA)
        self.assertTrue('<html lang="it">' in it and "DA VERIFICARE" in it)

    def test_graph_html_english(self):
        model = {"title": "Synthetic", "kind": "pivot", "nodes": [], "edges": [],
                 "verdict": {"verdict": "PULITO", "score": 0, "reasons": []},
                 "findings": [], "timeline": [], "notes": []}
        html = render_html_report(model, lang="en")
        self.assertTrue('<html lang="en">' in html and "Verdict: CLEAN" in html)
        self.assertTrue("HIGH RISK" in html)

    def test_all_finding_texts_bilingual_and_lists_formatted(self):
        for code, texts in TEXT.items():
            self.assertTrue("it" in texts and "en" in texts, code)
        f = Finding(code="REGISTRY_PIVOT_LINK", severity="info", confidence="medium", kind="fact", area="domain",
                    params={"type": "email", "value": "a@esempio.invalid",
                            "linked_targets": ["uno.invalid", "due.invalid"]})
        title, detail = render_finding(f, "en")
        self.assertTrue("registry" in title and "uno.invalid, due.invalid" in detail)
        self.assertTrue("[" not in detail)


if __name__ == "__main__":
    unittest.main()
