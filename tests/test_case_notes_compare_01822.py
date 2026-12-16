"""Regressioni v0.18.22: casi/note/decisioni e confronto nel tempo.

Solo fixture sintetiche.
"""
import json
import math
import sqlite3

import tempfile
import unittest
from pathlib import Path

from osintr.analysis.case_compare import compare_case_scans, render_case_compare
from osintr.persistence.cases import CaseStore, case_to_markdown


def _report(score, verdict, scanned, findings=(), mode=None, errors=0):
    report = {
        "target": "AlfaEsempio.example",
        "target_normalized": "alfaesempio.example",
        "type": "domain",
        "scanned_at": scanned,
        "verdict": {"verdict": verdict, "score": score},
        "findings": [{"code": code} for code in findings],
    }
    if mode:
        report["performance"] = {"mode": mode}
    if errors:
        report["coverage"] = {
            "source_outcomes": {f"fonte{i}": "error_blocked" for i in range(errors)}
        }
    return report


class TestCaseNotesCompare(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_note_decisioni_stato_e_ref_normalizzato(self):
        store = CaseStore(self.dir / "cases.db")
        store.ensure_case(" CASO-SINT-1 ", title="Caso sintetico")
        store.add_note("CASO-SINT-1", "Verificare registro sintetico", author="Analista")
        store.add_note(" CASO-SINT-1 ", "Non contattare il target",
                       kind="decisione", rationale="prove insufficienti")
        case = store.set_status(" CASO-SINT-1", "in corso")
        self.assertEqual(case["status"], "in-corso")
        self.assertEqual([n["text"] for n in case["note_utente"]],
                         ["Verificare registro sintetico"])
        self.assertEqual(case["decisioni"][0]["rationale"], "prove insufficienti")
        listed = store.list_cases(status="in-corso")
        self.assertEqual((listed[0]["note_utente"], listed[0]["decisioni"]), (1, 1))
        self.assertEqual(store.list_cases(status="chiuso"), [])
        markdown = case_to_markdown(case)
        self.assertIn("## Decisioni", markdown)
        self.assertIn("prove insufficienti", markdown)
        with self.assertRaises(ValueError):
            store.set_status("CASO-SINT-1", "quasi-chiuso")
        with self.assertRaises(ValueError):
            store.add_note("CASO-SINT-1", "  ")

    def test_migrazione_db_vecchio_senza_status(self):
        path = self.dir / "old.db"
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE cases(ref TEXT PRIMARY KEY,title TEXT NOT NULL DEFAULT '',"
            "notes TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,updated_at TEXT NOT NULL)"
        )
        conn.execute("INSERT INTO cases VALUES('CASO-SINT-OLD','','','2026-01-01','2026-01-01')")
        conn.commit(); conn.close()
        case = CaseStore(path).show_case("CASO-SINT-OLD")
        self.assertEqual(case["status"], "aperto")
        self.assertEqual(case["note_utente"], [])
        self.assertEqual(case["decisioni"], [])

    def test_evento_ref_spazi_e_nan_json(self):
        store = CaseStore(self.dir / "cases.db")
        store.record_event(" CASO-SINT-2 ", "scansione",
                           target="alfaesempio.example", data={"score": math.nan})
        store.record_event("CASO-SINT-2", "scansione",
                           target="alfaesempio.example", target_type="domain")
        case = store.show_case("CASO-SINT-2")
        self.assertEqual(case["targets"][0]["target_type"], "domain")
        self.assertIsNone(case["events"][0]["data"]["score"])
        json.dumps(case, allow_nan=False)

    def test_compare_dedupe_trend_e_avvertenze_copertura(self):
        old = _report(10, "PULITO", "2026-01-01T10:00:00+0000",
                      findings=("ALFA_SEGNALE",), mode="full")
        new = _report(35, "DA VERIFICARE", "2026-01-11T10:00:00Z",
                      findings=(), mode="fast", errors=2)
        comparison = compare_case_scans([old, dict(old), new])
        self.assertEqual(comparison["duplicati_rimossi"], 1)
        self.assertEqual(comparison["totale_scansioni"], 2)
        entry = comparison["target"][0]
        self.assertEqual(entry["andamento"]["delta_totale"], 25)
        self.assertEqual(entry["andamento"]["cambi_verdetto"], 1)
        self.assertEqual(entry["andamento"]["giorni_prima_ultima"], 10.0)
        warnings = entry["prima_ultima"]["avvertenze"]
        self.assertTrue(any("modalita" in w for w in warnings))
        self.assertTrue(any("copertura ridotta" in w for w in warnings))
        self.assertIn("avvertenza:", render_case_compare(comparison))

    def test_compare_score_nan_non_contamina(self):
        bad = _report(math.nan, "DA VERIFICARE", "2026-01-01T10:00:00Z")
        good = _report(20, "DA VERIFICARE", "2026-01-02T10:00:00Z")
        comparison = compare_case_scans([bad, good])
        entry = comparison["target"][0]
        self.assertIsNone(entry["scansioni"][0]["punteggio"])
        self.assertIsNone(entry["prima_ultima"]["punteggio"]["delta"])
        json.dumps(comparison, allow_nan=False, default=str)


if __name__ == "__main__":
    unittest.main()
