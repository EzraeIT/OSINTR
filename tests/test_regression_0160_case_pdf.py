"""Regressione v0.16.0: confronto scansioni caso, avvisi watch locali,
PDF forense singolo target. Solo mock/tmp/offline, nessuna rete."""

import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from osintr.analysis.case_compare import compare_case_scans, render_case_compare
from osintr.analysis.watch import diff_states, snapshot_state
from osintr.analysis.watch_alerts import (
    acknowledge_all_watch_alerts,
    acknowledge_watch_alert,
    build_watch_alert,
    default_watch_alerts_path,
    list_watch_alerts,
    load_watch_alerts,
    save_watch_alert,
)
from osintr.presentation.forensic_pdf import ForensicPdfError, render_forensic_pdf

try:  # reportlab/pypdf possono mancare nel python di sistema (come altri test PDF)
    import reportlab  # noqa: F401
    from pypdf import PdfReader

    HAS_PDF = True
except ImportError:  # pragma: no cover - dipende dall'interprete
    HAS_PDF = False


def _report(target, scanned_at, verdict, score, findings=(), subs=(),
            emails=(), phones=()):
    return {
        "target": target,
        "target_normalized": target,
        "type": "domain",
        "scanned_at": scanned_at,
        "verdict": {"verdict": verdict, "score": score},
        "site_findings": [{"code": code} for code in findings],
        "domain_surface": {"hosts": [{"host": host} for host in subs]},
        "http_fingerprint": {
            "title": "Esempio",
            "emails_found": list(emails),
            "phones_found": list(phones),
        },
    }


def _rich_report():
    report = _report(
        "esempio-<b>.com",
        "2026-12-13T10:00:00+00:00",
        "SOSPETTO",
        42,
        findings=["WEB_ENV_EXPOSED"],
        subs=["www.esempio.com", "dev.esempio.com"],
        emails=["supporto@esempio.com"],
        phones=["+39 06 000000"],
    )
    report["findings"] = [
        {
            "code": "ENT_NO_ENTITY",
            "severity": "high",
            "confidence": "high",
            "detail": "Nessuna società dichiarata <script>alert(1)</script> & verifica € → legale",
            "source": "http_fingerprint",
        }
    ]
    report["site_findings"] = [
        {
            "code": "WEB_ENV_EXPOSED",
            "severity": "critical",
            "confidence": "medium",
            "detail": "File .env raggiungibile & leggibile",
            "source": "exposures",
        }
    ]
    report["verdict"].update(
        {
            "reasons": [
                "sospetto perché: finding critici e opacità legale convergono",
                "dati insufficienti perché: 1 fonte in errore (whois)",
            ],
            "signals": [
                {"code": "findings", "points": 35, "detail": "finding raccolti: WEB_ENV_EXPOSED"},
                {"code": "domain_age", "points": 12, "detail": "dominio giovane"},
            ],
            "clean_checks": ["ofac", "virustotal"],
            "score_breakdown": {
                "punti_rischio": 47,
                "sconto_fiducia": 5,
                "punteggio_finale": 42,
                "segnali_fiducia": [
                    {"code": "ofac_clean", "points": 5, "detail": "OFAC senza corrispondenze"}
                ],
            },
            "coverage": {
                "total": 10,
                "ok": 8,
                "error": 1,
                "skipped": 1,
                "pct_ok": 0.8,
                "decisive_ok": ["http_fingerprint"],
                "decisive_missing": ["whois"],
                "scan_mode": "full",
                "coverage_insufficient": True,
            },
            "insufficient_data": True,
        }
    )
    report["source_status"] = {
        "http_fingerprint": {"status": "ok"},
        "whois": {"status": "error", "reason": "timeout <proxy> & rete"},
        "virustotal": {"status": "ok"},
        "shodan": {"status": "skipped", "reason": "chiave assente"},
    }
    report["errors"] = [{"source": "whois", "message": "timeout dopo 10s & retry esauriti"}]
    report["whois"] = {"creation_date": "2026-06-23", "expiration_date": "2027-06-23"}
    report["timeline"] = [
        {
            "date": "2026-12-01T09:00:00+00:00",
            "label": "Avviso regolatore",
            "source": "regulators",
            "date_confidence": "certa",
        }
    ]
    report["evidence_bundle"] = {
        "bundle_dir": "/tmp/evidenze/esempio",
        "manifest": "/tmp/evidenze/esempio/manifest.json",
        "manifest_sha256": "a" * 64,
        "created_utc": "2026-12-13T10:05:00+00:00",
        "screenshot": "assente: dichiarato, nessuno screenshot finto",
        "files": [
            {
                "file": "homepage.html",
                "kind": "snapshot_html",
                "bytes": 1234,
                "sha256": "b" * 64,
            }
        ],
        "notes": ["HTML homepage conservato come raccolto"],
    }
    report["http_fingerprint"]["homepage_sha256"] = "c" * 64
    return report


class TestCompareCaseScans(unittest.TestCase):
    def test_grouping_first_last_and_consecutive(self):
        scans = [
            _report("esempio.com", "2026-12-03T10:00:00+00:00", "SOSPETTO", 35,
                    ["WEB_ENV_EXPOSED"], ["www.esempio.com", "dev.esempio.com"],
                    ["nuova@esempio.com"], ["+39 06 111"]),
            _report("altro.example", "2026-12-02T10:00:00+00:00", "PULITO", 0,
                    [], ["www.altro.example"]),
            _report("esempio.com", "2026-12-01T10:00:00+00:00", "DA VERIFICARE", 10,
                    [], ["www.esempio.com"], ["vecchia@esempio.com"]),
            _report("esempio.com", "2026-12-02T10:00:00+00:00", "DA VERIFICARE", 18,
                    ["WEB_NOINDEX"], ["www.esempio.com", "api.esempio.com"],
                    ["vecchia@esempio.com"]),
        ]
        result = compare_case_scans(scans)
        json.dumps(result)  # output serializzabile
        self.assertEqual(result["totale_scansioni"], 4)
        self.assertEqual(result["totale_target"], 2)
        by_target = {entry["target"]: entry for entry in result["target"]}
        esempio = by_target["esempio.com"]
        self.assertEqual(esempio["totale_scansioni"], 3)
        # ordinate per data nonostante l'ingresso disordinato
        self.assertEqual(
            [s["punteggio"] for s in esempio["scansioni"]], [10, 18, 35]
        )
        first_last = esempio["prima_ultima"]
        self.assertTrue(first_last["cambiato"])
        self.assertEqual(first_last["verdetto"],
                         {"prima": "DA VERIFICARE", "dopo": "SOSPETTO", "cambiato": True})
        self.assertEqual(first_last["punteggio"]["delta"], 25)
        self.assertEqual(first_last["finding"]["nuovi"], ["WEB_ENV_EXPOSED"])
        self.assertEqual(first_last["sottodomini"]["nuovi"], ["dev.esempio.com"])
        self.assertEqual(first_last["contatti"]["email"]["nuovi"], ["nuova@esempio.com"])
        self.assertEqual(first_last["contatti"]["email"]["scomparsi"],
                         ["vecchia@esempio.com"])
        self.assertEqual(first_last["contatti"]["telefoni"]["nuovi"], ["+39 06 111"])
        self.assertEqual(first_last["severita_massima"], "alta")
        self.assertEqual(len(esempio["coppie_consecutive"]), 2)
        self.assertEqual(
            esempio["coppie_consecutive"][0]["finding"]["nuovi"], ["WEB_NOINDEX"]
        )
        self.assertEqual(
            esempio["coppie_consecutive"][1]["finding"]["scomparsi"], ["WEB_NOINDEX"]
        )
        # il diff grezzo di diff_states resta disponibile
        self.assertTrue(first_last["diff"]["changed"])
        # target con una sola scansione: dichiarato, nessun confronto inventato
        altro = by_target["altro.example"]
        self.assertIsNone(altro["prima_ultima"])
        self.assertEqual(altro["coppie_consecutive"], [])
        self.assertTrue(any("una sola scansione" in n for n in altro["note"]))
        text = render_case_compare(result)
        self.assertIn("CONFRONTO SCANSIONI DEL CASO", text)
        self.assertIn("dev.esempio.com", text)

    def test_case_events_missing_invalid_and_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "scan1.json"
            good.write_text(json.dumps(_report(
                "esempio.com", "2026-12-01T10:00:00+00:00", "DA VERIFICARE", 10)),
                encoding="utf-8")
            broken = root / "rotto.json"
            broken.write_text("{non-json", encoding="utf-8")
            pivot = root / "pivot.json"
            pivot.write_text(json.dumps({"mode": "pivot", "nodes": []}), encoding="utf-8")
            case = {
                "ref": "CASO-1",
                "events": [
                    {"kind": "scansione", "target": "esempio.com", "path": str(good),
                     "created_at": "2026-12-01T10:01:00+00:00",
                     "data": {"verdict": "DA VERIFICARE", "score": 10}},
                    {"kind": "scansione", "target": "esempio.com",
                     "path": str(root / "mancante.json"),
                     "created_at": "2026-12-02T10:01:00+00:00",
                     "data": {"verdict": "SOSPETTO", "score": 40}},
                    {"kind": "scansione", "target": "esempio.com", "path": str(broken),
                     "created_at": "2026-12-03T10:01:00+00:00", "data": {}},
                    {"kind": "scansione", "target": "esempio.com", "path": str(pivot),
                     "created_at": "2026-12-04T10:01:00+00:00", "data": {}},
                    {"kind": "watch", "target": "esempio.com",
                     "path": str(root / "watch.json"),
                     "created_at": "2026-12-05T10:01:00+00:00",
                     "data": {"changed": True}},
                    {"kind": "forensics-email", "target": "x.eml", "path": "x.eml",
                     "created_at": "2026-12-05T11:01:00+00:00", "data": {}},
                    # evento senza file ma con verdetto registrato: confronto limitato
                    {"kind": "scansione", "target": "esempio.com", "path": "",
                     "created_at": "2026-12-06T10:01:00+00:00",
                     "data": {"verdict": "SOSPETTO", "score": 40,
                              "scanned_at": "2026-12-06T10:00:00+00:00"}},
                ],
            }
            result = compare_case_scans(case)
            self.assertEqual(result["totale_scansioni"], 2)
            self.assertEqual(len(result["file_mancanti"]), 1)
            self.assertIn("mancante.json", result["file_mancanti"][0]["percorso"])
            self.assertEqual(len(result["file_non_validi"]), 2)  # rotto + pivot
            self.assertEqual(len(result["eventi_ignorati"]), 2)  # watch + forensics
            entry = result["target"][0]
            self.assertEqual(entry["prima_ultima"]["punteggio"]["delta"], 30)
            self.assertIn("report completo non collegato",
                          entry["scansioni"][-1]["nota"])
            text = render_case_compare(result)
            self.assertIn("FILE MANCANTI", text)
            self.assertIn("mancante.json", text)

    def test_paths_list_single_and_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(_report(
                "esempio.com", "2026-12-01T10:00:00+00:00", "PULITO", 0)),
                encoding="utf-8")
            result = compare_case_scans([path, str(Path(tmp) / "assente.json")])
            self.assertEqual(result["totale_scansioni"], 1)
            self.assertEqual(len(result["file_mancanti"]), 1)
        single = compare_case_scans(
            _report("esempio.com", "2026-12-01T10:00:00+00:00", "PULITO", 0))
        self.assertEqual(single["totale_target"], 1)
        for empty in (None, [], {}):
            result = compare_case_scans(empty)
            self.assertEqual(result["totale_scansioni"], 0)
            self.assertIn("Nessuna scansione utilizzabile", result["riepilogo"])

    def test_unchanged_scans(self):
        report = _report("esempio.com", "2026-12-01T10:00:00+00:00", "PULITO", 0,
                         [], ["www.esempio.com"])
        later = dict(report, scanned_at="2026-12-02T10:00:00+00:00")
        result = compare_case_scans([report, later])
        pair = result["target"][0]["prima_ultima"]
        self.assertFalse(pair["cambiato"])
        self.assertIsNone(pair["severita_massima"])
        self.assertEqual(pair["punteggio"]["delta"], 0)


class TestWatchAlerts(unittest.TestCase):
    def _diff(self):
        old = snapshot_state(_report(
            "esempio.com", "2026-12-01T10:00:00+00:00", "DA VERIFICARE", 10,
            [], ["www.esempio.com"]))
        new = snapshot_state(_report(
            "esempio.com", "2026-12-02T10:00:00+00:00", "SOSPETTO", 35,
            ["WEB_ENV_EXPOSED"], ["www.esempio.com", "dev.esempio.com"]))
        return diff_states(old, new)

    def test_build_alert_severity_and_unchanged(self):
        alert = build_watch_alert(self._diff(), "CASO-1")
        self.assertEqual(alert["severita"], "alta")
        self.assertEqual(alert["severity"], "alta")
        self.assertEqual(alert["case_ref"], "CASO-1")
        self.assertEqual(alert["target"], "esempio.com")
        self.assertEqual(alert["stato"], "nuovo")
        self.assertFalse(alert["acknowledged"])
        self.assertFalse(alert["invio_automatico"])
        self.assertIn("dev.esempio.com", alert["riepilogo"])
        unchanged = diff_states(snapshot_state(_report(
            "esempio.com", "2026-12-01T10:00:00+00:00", "PULITO", 0)),
            snapshot_state(_report(
                "esempio.com", "2026-12-02T10:00:00+00:00", "PULITO", 0)))
        self.assertIsNone(build_watch_alert(unchanged, "CASO-1"))
        forced = build_watch_alert(unchanged, "CASO-1", include_unchanged=True)
        self.assertEqual(forced["severita"], "bassa")
        self.assertIn("nessun cambiamento", forced["titolo"])
        with self.assertRaises(ValueError):
            build_watch_alert("non-un-dict", "CASO-1")  # type: ignore[arg-type]

    def test_save_load_ack_list_atomic_and_env_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sotto" / "watch_alerts.jsonl"
            with mock.patch.dict(os.environ, {"OSINTR_WATCH_ALERTS": str(path)}):
                self.assertEqual(default_watch_alerts_path(), path)
                self.assertEqual(load_watch_alerts(), [])
                # salvare None non crea il file
                self.assertIsNone(save_watch_alert(None))
                self.assertFalse(path.exists())

                first = build_watch_alert(self._diff(), "CASO-1", alert_id="alert-1")
                saved = save_watch_alert(first)
                self.assertEqual(saved["id"], "alert-1")
                second = build_watch_alert(self._diff(), "CASO-2", alert_id="alert-2")
                save_watch_alert(second)
                # stesso id: aggiorna, non duplica
                save_watch_alert(dict(first, riepilogo="aggiornato"))
                alerts = load_watch_alerts()
                self.assertEqual([a["id"] for a in alerts], ["alert-1", "alert-2"])
                self.assertEqual(alerts[0]["riepilogo"], "aggiornato")
                # scrittura atomica: nessun temporaneo residuo, permessi 0600
                self.assertEqual(list(path.parent.glob("*.tmp")), [])
                if os.name == "posix":
                    self.assertEqual(oct(path.stat().st_mode)[-3:], "600")
                # list: piu' recenti prima + filtri
                self.assertEqual([a["id"] for a in list_watch_alerts()],
                                 ["alert-2", "alert-1"])
                self.assertEqual(
                    [a["id"] for a in list_watch_alerts(case_ref="CASO-1")],
                    ["alert-1"])
                self.assertEqual(len(list_watch_alerts(limit=1)), 1)
                # ack + idempotenza + id inesistente
                acked = acknowledge_watch_alert(
                    "alert-1", acknowledged_at="2026-12-13T12:00:00+00:00")
                self.assertTrue(acked["acknowledged"])
                self.assertEqual(acked["stato"], "confermato")
                self.assertEqual(acked["confermato_il"], "2026-12-13T12:00:00+00:00")
                again = acknowledge_watch_alert(
                    "alert-1", acknowledged_at="2026-12-14T12:00:00+00:00")
                self.assertEqual(again["confermato_il"], "2026-12-13T12:00:00+00:00")
                self.assertIsNone(acknowledge_watch_alert("non-esiste"))
                self.assertEqual(
                    [a["id"] for a in load_watch_alerts(only_unacknowledged=True)],
                    ["alert-2"])
                self.assertEqual(
                    [a["id"] for a in list_watch_alerts(acknowledged=True)],
                    ["alert-1"])
                # ack_all con filtro caso
                self.assertEqual(acknowledge_all_watch_alerts(case_ref="CASO-2"), 1)
                self.assertEqual(acknowledge_all_watch_alerts(), 0)

    def test_corrupt_lines_preserved_and_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "watch_alerts.jsonl"
            path.write_text('{"id": "ok", "target": "esempio.com"}\n'
                            "riga corrotta {\n"
                            '["non", "oggetto"]\n',
                            encoding="utf-8")
            alerts = load_watch_alerts(path)
            self.assertEqual([a["id"] for a in alerts], ["ok"])
            save_watch_alert(build_watch_alert(self._diff(), "CASO-1",
                                               alert_id="nuovo"), path)
            raw = path.read_text(encoding="utf-8")
            self.assertIn("riga corrotta {", raw)  # mai cancellata in silenzio
            self.assertEqual([a["id"] for a in load_watch_alerts(path)],
                             ["ok", "nuovo"])


@unittest.skipUnless(HAS_PDF, "reportlab/pypdf non installati")
class TestForensicPdf(unittest.TestCase):
    def _extract(self, path):
        reader = PdfReader(str(path))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
        return reader, re.sub(r"\s+", " ", text)

    def test_render_rich_report_text_pages_and_escaping(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "sotto" / "forense.pdf"
            result = render_forensic_pdf(
                _rich_report(), out, case_ref="CASO-42", analyst="Analista Test")
            self.assertEqual(result, out)
            self.assertTrue(out.is_file())
            self.assertEqual(out.read_bytes()[:4], b"%PDF")
            self.assertEqual(list(out.parent.glob("*.tmp")), [])
            reader, text = self._extract(out)
            self.assertGreaterEqual(len(reader.pages), 3)
            for expected in (
                "RAPPORTO FORENSE",
                "SOSPETTO",
                "CASO-42",
                "Analista Test",
                "Sintesi esecutiva e breakdown del verdetto",
                "Ragioni del verdetto",
                "Segnali e punti (breakdown)",
                "Controlli puliti",
                "Timeline (solo date da evidenze)",
                "Avviso regolatore",
                "Finding",
                "WEB_ENV_EXPOSED",
                "ENT_NO_ENTITY",
                "Superficie e contatti osservati",
                "dev.esempio.com",
                "supporto@esempio.com",
                "Fonti, errori e copertura",
                "whois",
                "Errori",
                "Evidenze e hash",
                "homepage.html",
                "Limiti e metodo",
                "non è un parere legale",
                "Pagina 1 di",
                f"Pagina {len(reader.pages)} di {len(reader.pages)}",
                # escaping: il markup del report resta testo letterale
                "<script>alert(1)</script>",
                "esempio-<b>.com",
            ):
                self.assertIn(expected, text)
            # hash integri (a meno di a-capo di impaginazione)
            compact = text.replace(" ", "")
            self.assertIn("a" * 64, compact)
            self.assertIn("b" * 64, compact)
            self.assertIn("c" * 64, compact)
            self.assertIn("esempio-<b>.com", str(reader.metadata.title))

    def test_render_empty_report_declares_missing_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "vuoto.pdf"
            render_forensic_pdf({}, out)
            reader, text = self._extract(out)
            self.assertGreaterEqual(len(reader.pages), 2)
            self.assertIn("NON DISPONIBILE", text)
            self.assertIn("Verdetto non presente nel report", text)
            self.assertIn("Nessun finding registrato", text)
            self.assertIn("Nessun bundle prove collegato", text)
            self.assertIn("target non dichiarato", text)

    def test_render_many_findings_truncation_declared(self):
        report = _rich_report()
        report["findings"] = [
            {"code": f"FINDING_{i:03d}", "severity": "low",
             "confidence": "low", "detail": f"dettaglio {i}", "source": "test"}
            for i in range(130)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "molti.pdf"
            render_forensic_pdf(report, out)
            _, text = self._extract(out)
            self.assertIn("Finding troncati nel PDF a 120 su 131", text)


class TestForensicPdfErrors(unittest.TestCase):
    def test_missing_reportlab_italian_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "x.pdf"
            with mock.patch.dict(sys.modules, {"reportlab": None}):
                with self.assertRaises(ForensicPdfError) as ctx:
                    render_forensic_pdf(_rich_report(), out)
            self.assertIn("reportlab non è installato", str(ctx.exception))
            self.assertIn("pip install reportlab", str(ctx.exception))
            self.assertFalse(out.exists())

    def test_invalid_inputs_italian_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                render_forensic_pdf("non-un-dict", Path(tmp) / "x.pdf")  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                render_forensic_pdf({}, Path(tmp))


if __name__ == "__main__":
    unittest.main()
