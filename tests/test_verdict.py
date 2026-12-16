"""Test del motore di verdetto (stdlib unittest, nessun network).

Casi sintetici: target pulito, sospetto (segnali deboli), alto rischio
(segnali forti), dati insufficienti -> DA VERIFICARE, persona mai
PULITA, typosquatting del provider, artefatti DNS 198.18.x.x
dell'ambiente di lavoro. Verificano anche che il verdetto non cambi
inventando dati (stesso input -> stesso output; input vuoto ->
DA VERIFICARE, mai PULITO) e che il verdetto arrivi in JSON, TXT,
Markdown e nel caso di rete.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from osintr.analysis.verdict import compute_verdict
from osintr.domain.targets import Target, TargetType
from osintr.persistence.reports import write_report
from osintr.ports.clock import SystemClock
from osintr.presentation.markdown import generate_markdown_report
from osintr.scanners._common import finish_result
from osintr.use_cases.scan_network import NetworkEntry, build_network_case


def _statuses(names, status="ok"):
    return {name: {"status": status} for name in names}


def _report(target="example.com", ttype="domain", **overrides):
    base = {
        "target": target,
        "type": ttype,
        "target_raw": target,
        "target_normalized": target,
        "scanned_at": "2026-12-10T10:00:00+00:00",
        "findings": [],
        "errors": [],
        "source_status": {},
    }
    base.update(overrides)
    return base


def _clean_domain_report():
    """Dominio con controlli decisivi puliti e copertura piena."""
    return _report(
        virustotal={
            "verdetto": "pulito",
            "motori_malevoli": 0,
            "motori_sospetti": 0,
            "totale_motori": 72,
        },
        urlscan_search={"verdict": "pulito", "total": 3, "malicious_count": 0},
        abuseipdb={"abuse_confidence_score": 0, "total_reports": 0},
        otx={"in_pulse": False, "numero_pulse": 0},
        greynoise={"classification": "benign", "seen": True},
        whois={"raw": "domain: example.com\nowner: Example Ltd\ncreated: 2015-01-01"},
        dns={"A": ["93.184.216.34"], "MX": ["mail.example.com"], "TXT": ["v=spf1 -all"]},
        abusech={"malicious": False},
        site_findings=[],
        source_status=_statuses(
            ["virustotal", "urlscan_search", "abuseipdb", "otx", "greynoise",
             "whois", "abusech", "dns", "web_search"]
        ),
    )


class TestVerdictClean(unittest.TestCase):
    def test_clean_domain_is_pulito(self):
        verdict = compute_verdict(_clean_domain_report())
        self.assertEqual(verdict["verdict"], "PULITO")
        self.assertEqual(verdict["score"], 0)
        self.assertFalse(verdict["insufficient_data"])
        self.assertGreaterEqual(len(verdict["clean_checks"]), 2)
        self.assertTrue(
            any("pulito perche'" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )

    def test_one_clean_check_is_not_enough(self):
        # Un solo controllo pulito non basta per PULITO: serve incrocio.
        report = _report(
            virustotal={"verdetto": "pulito", "motori_malevoli": 0,
                        "motori_sospetti": 0, "totale_motori": 70},
            source_status=_statuses(["virustotal", "web_search"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertTrue(verdict["insufficient_data"])

    def test_un_segnale_di_rischio_impedisce_pulito(self):
        # Dominio con controlli puliti MA con varianti typosquat
        # registrate (segnale +4): il verdetto non puo' essere PULITO.
        report = _clean_domain_report()
        report["similar_domains"] = {
            "registered_found": [
                {"domain": f"examp{i}le.com", "resolved_ip": "93.184.216.34"}
                for i in range(3)
            ]
        }
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertTrue(
            any("non e' PULITO" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )

    def test_email_typosquat_non_e_mai_pulita(self):
        # Fixture sintetica QZX: email su dominio a 1 carattere da un provider
        # noto (yahpo vs yahoo, +15) con controlli puliti (breaches
        # assente, holehe con servizi trovati): il punteggio resta sotto
        # soglia SOSPETTO, ma il verdetto deve essere DA VERIFICARE,
        # non PULITO con una ragione di sospetto dentro.
        report = _report(
            target="amministrazione@yahpo.com.br",
            ttype="email",
            modern_checks={"breaches": {"found_in_breaches": False}},
            holehe={"found_count": 1, "not_found_count": 1,
                    "total_modules_checked": 123},
            source_status=_statuses(
                ["holehe", "socialscan", "breaches", "virustotal",
                 "otx", "urlscan_search", "whois", "web_search",
                 "telegram", "gravatar", "github_email", "domain_pivot",
                 "registry_pivot", "gemini_analysis"]
            ),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["score"], 7)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertFalse(
            any("pulito perche'" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )
        self.assertTrue(
            any("typosquatting" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )


class TestVerdictSuspect(unittest.TestCase):
    def test_weak_signals_are_sospetto(self):
        report = _report(
            otx={"in_pulse": True, "numero_pulse": 1},
            similar_domains={
                "registered_found": [
                    {"domain": f"examp{i}le.com", "resolved_ip": "93.184.216.34"}
                    for i in range(12)
                ]
            },
            findings=[
                {"code": "LOW1", "severity": "low", "confidence": "low",
                 "kind": "interpretation", "area": "domain", "basis": "dns",
                 "title": "variante registrata", "detail": ""},
            ],
            source_status=_statuses(["otx", "web_search", "dns"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "SOSPETTO")
        self.assertGreaterEqual(verdict["score"], 30)
        self.assertLess(verdict["score"], 60)
        self.assertTrue(
            any("OTX" in r for r in verdict["reasons"]), verdict["reasons"]
        )

    def test_provider_typo_is_weak_signal(self):
        # yahpo.com dista 1 carattere da yahoo: segnale debole, non prova.
        report = _report(
            "admin@yahpo.com.br", "email",
            source_status={
                "holehe": {"status": "skipped", "reason": "non installato"},
                "socialscan": {"status": "skipped", "reason": "non installato"},
                "breaches": {"status": "error", "error": "timeout"},
                "gravatar": {"status": "error", "error": "timeout"},
                "web_search": {"status": "ok"},
            },
            errors=[
                {"source": "breaches", "message": "timeout"},
                {"source": "gravatar", "message": "timeout"},
            ],
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["score"], 15)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertTrue(verdict["insufficient_data"])
        self.assertTrue(
            any("yahpo.com.br" in r and "yahoo" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )


class TestVerdictHighRisk(unittest.TestCase):
    def test_strong_threat_intel_is_alto_rischio(self):
        report = _report(
            virustotal={"verdetto": "malevolo", "motori_malevoli": 5,
                        "motori_sospetti": 2, "totale_motori": 72},
            abuseipdb={"abuse_confidence_score": 90, "total_reports": 42},
            greynoise={"classification": "malicious", "seen": True},
            source_status=_statuses(
                ["virustotal", "abuseipdb", "greynoise", "web_search"]
            ),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "ALTO RISCHIO")
        self.assertGreaterEqual(verdict["score"], 60)
        self.assertTrue(
            any("VirusTotal" in r and "5 motori malevoli" in r
                for r in verdict["reasons"]),
            verdict["reasons"],
        )

    def test_ofac_match_is_alto_rischio_alone(self):
        report = _report(
            "wallet-target", "wallet_blockchain",
            ofac_matches=["SDN list: EXAMPLE PERSON"],
            source_status=_statuses(["ofac", "web_search"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "ALTO RISCHIO")
        self.assertGreaterEqual(verdict["score"], 60)

    def test_critical_finding_pushes_to_sospetto(self):
        report = _report(
            findings=[
                {"code": "CRIT1", "severity": "critical", "confidence": "high",
                 "kind": "fact", "area": "web", "basis": "virustotal",
                 "title": "dominio malevolo", "detail": "5 motori"},
            ],
            source_status=_statuses(["web_search"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "SOSPETTO")
        self.assertEqual(verdict["score"], 40)


class TestVerdictInsufficientData(unittest.TestCase):
    def test_only_info_findings_is_da_verificare(self):
        # La fixture QZX: tutti i finding sono "info", le fonti decisive in errore.
        report = _report(
            findings=[
                {"code": "SRC_WEB_SEARCH_EVIDENCE", "severity": "info",
                 "confidence": "medium", "kind": "fact", "area": "domain",
                 "basis": "web_search", "title": "Evidenza da web_search",
                 "detail": "La fonte ha restituito dati utilizzabili."},
            ],
            source_status={
                "whois": {"status": "error", "error": "whois non installato"},
                "virustotal": {"status": "error", "error": "timeout"},
                "otx": {"status": "error", "error": "timeout"},
                "greynoise": {"status": "error", "error": "IP non valido"},
                "abuseipdb": {"status": "skipped", "reason": "chiave mancante"},
                "urlscan_search": {"status": "ok"},
                "web_search": {"status": "ok"},
            },
            errors=[
                {"source": "whois", "message": "whois non installato"},
                {"source": "virustotal", "message": "timeout"},
            ],
            urlscan_search={"verdict": "sconosciuto", "total": 0,
                            "malicious_count": 0},
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertEqual(verdict["score"], 0)
        self.assertTrue(verdict["insufficient_data"])
        self.assertTrue(
            any("virustotal" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )

    def test_empty_report_is_da_verificare_not_pulito(self):
        verdict = compute_verdict({})
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertEqual(verdict["score"], 0)
        self.assertTrue(verdict["insufficient_data"])
        self.assertTrue(verdict["reasons"])

    def test_person_is_never_pulito(self):
        report = _report(
            "Mario Rossi", "person",
            findings=[
                {"code": "PERSON_WEB_EVIDENCE", "severity": "info",
                 "confidence": "weak", "kind": "fact", "area": "person",
                 "basis": "web_search", "title": "Risultati web",
                 "detail": "I risultati possono appartenere a omonimi."},
            ],
            source_status=_statuses(["web_search", "telegram"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertTrue(
            any("omonim" in r for r in verdict["reasons"]), verdict["reasons"]
        )

    def test_verdict_is_deterministic_and_invents_nothing(self):
        report = _clean_domain_report()
        first = compute_verdict(report)
        second = compute_verdict(json.loads(json.dumps(report)))
        self.assertEqual(first, second)
        # Stesso input senza evidenze -> stesso verdetto, mai PULITO.
        bare = compute_verdict(_report())
        self.assertEqual(bare["verdict"], "DA VERIFICARE")
        self.assertEqual(bare["score"], 0)


class TestVerdictCompanyPersonCoverage(unittest.TestCase):
    """Flag coverage per societa'/persona (0.18.10).

    Regressione QZX CLUB/QZX LOTTERIA: il verdetto diceva "dati
    insufficienti" ma coverage_insufficient=false e decisive_ok=[]
    perche' company_name/person non avevano fonti decisive e lo
    status "degraded" non contava come mancante.
    """

    def _company(self, statuses):
        return compute_verdict(
            _report(
                "QZX CLUB", "company_name",
                source_status={k: {"status": v} for k, v in statuses.items()},
            )
        )

    def test_company_degraded_web_and_absent_brazil_is_insufficient(self):
        verdict = self._company({"web_search": "degraded", "telegram": "ok"})
        coverage = verdict["coverage"]
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertTrue(verdict["insufficient_data"])
        self.assertTrue(coverage["coverage_insufficient"])
        self.assertEqual(coverage["decisive_ok"], [])
        self.assertEqual(
            coverage["decisive_missing"], ["web_search", "brazil_name_search"]
        )
        self.assertTrue(
            any("web_search (degraded)" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )

    def test_company_brazil_statuses(self):
        # brazil_name_search: ok conta, degraded/error/skipped mancano.
        verdict = self._company(
            {"web_search": "ok", "brazil_name_search": "ok"}
        )
        self.assertEqual(
            verdict["coverage"]["decisive_ok"],
            ["web_search", "brazil_name_search"],
        )
        self.assertEqual(verdict["coverage"]["decisive_missing"], [])
        self.assertFalse(verdict["coverage"]["coverage_insufficient"])
        for status in ("degraded", "error", "skipped"):
            with self.subTest(status=status):
                verdict = self._company(
                    {"web_search": "ok", "brazil_name_search": status}
                )
                self.assertEqual(
                    verdict["coverage"]["decisive_ok"], ["web_search"]
                )
                self.assertEqual(
                    verdict["coverage"]["decisive_missing"],
                    ["brazil_name_search"],
                )
                self.assertTrue(verdict["coverage"]["coverage_insufficient"])
                self.assertNotEqual(verdict["verdict"], "PULITO")

    def test_person_web_search_is_decisive(self):
        verdict = compute_verdict(
            _report(
                "Mario Rossi", "person",
                source_status={"web_search": {"status": "degraded"}},
            )
        )
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertEqual(verdict["coverage"]["decisive_missing"], ["web_search"])
        self.assertTrue(verdict["coverage"]["coverage_insufficient"])
        # Web ok: copertura decisiva presente, ma persona mai PULITA.
        verdict = compute_verdict(
            _report(
                "Mario Rossi", "person",
                source_status=_statuses(["web_search", "telegram"]),
            )
        )
        self.assertEqual(verdict["coverage"]["decisive_ok"], ["web_search"])
        self.assertFalse(verdict["coverage"]["coverage_insufficient"])
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")

    def test_degraded_decisive_source_bars_pulito(self):
        # Dominio altrimenti pulito ma fonte decisiva degraded:
        # niente PULITO, copertura insufficiente dichiarata.
        report = _clean_domain_report()
        report["source_status"]["whois"] = {"status": "degraded"}
        verdict = compute_verdict(report)
        self.assertNotEqual(verdict["verdict"], "PULITO")
        self.assertIn("whois", verdict["coverage"]["decisive_missing"])
        self.assertTrue(verdict["coverage"]["coverage_insufficient"])


class TestVerdictUntrustedDns(unittest.TestCase):
    def test_cgnat_ip_and_typosquats_are_not_evidence(self):
        # Artefatto noto: il DNS del VM risolve tutto in 198.18.x.x.
        report = _report(
            dns={"A": ["198.18.98.252"], "MX": [], "TXT": []},
            similar_domains={
                "registered_found": [
                    {"domain": f"q-zxbank{i}.com.br",
                     "resolved_ip": f"198.18.99.{i}"}
                    for i in range(25)
                ]
            },
            source_status=_statuses(["dns", "web_search"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["score"], 0)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertTrue(
            any("198.18" in r for r in verdict["reasons"]), verdict["reasons"]
        )

    def test_non_global_ip_outside_cgnat_counts(self):
        report = _report(
            dns={"A": ["10.0.0.5"], "MX": [], "TXT": []},
            source_status=_statuses(["dns", "web_search"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["score"], 10)
        self.assertTrue(
            any("non instradabile" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )


class TestVerdictIntegration(unittest.TestCase):
    def test_finish_result_carries_verdict(self):
        target = Target(
            raw="example.com", normalized="example.com",
            target_type=TargetType.DOMAIN,
        )
        result = finish_result(
            target, {}, {}, [], {}, [], SystemClock(),
        )
        self.assertIn("verdict", result)
        self.assertEqual(result["verdict"]["verdict"], "DA VERIFICARE")

    def test_write_report_json_and_txt_carry_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = _clean_domain_report()
            json_path, txt_path = write_report(data, "example.com", tmp)
            saved = json.load(open(json_path, encoding="utf-8"))
            self.assertEqual(saved["verdict"]["verdict"], "PULITO")
            with open(txt_path, encoding="utf-8") as handle:
                txt = handle.read()
            self.assertIn("--- VERDETTO ---", txt)
            self.assertIn("PULITO", txt)

    def test_write_report_computes_verdict_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = _report()  # senza verdetto
            json_path, _ = write_report(data, "example.com", tmp)
            saved = json.load(open(json_path, encoding="utf-8"))
            self.assertEqual(saved["verdict"]["verdict"], "DA VERIFICARE")

    def test_markdown_carries_verdict(self):
        text = generate_markdown_report(_clean_domain_report())
        self.assertIn("## Verdetto", text)
        self.assertIn("**PULITO**", text)

    def test_network_case_carries_verdict(self):
        entries = [
            NetworkEntry("example.com", "domain", _clean_domain_report(), None),
            NetworkEntry("other.com", "domain", _report("other.com"), None),
        ]
        case = build_network_case(entries, [])
        by_target = {t["target"]: t for t in case["targets"]}
        self.assertEqual(by_target["example.com"]["verdict"]["verdict"], "PULITO")
        self.assertEqual(
            by_target["other.com"]["verdict"]["verdict"], "DA VERIFICARE"
        )


def _site_finding(code, severity, confidence, kind="fact"):
    return {
        "code": code,
        "severity": severity,
        "confidence": confidence,
        "kind": kind,
        "area": "web",
        "basis": "Testo del sito",
        "params": {},
        "title": "",
        "detail": "",
        "id": "",
    }


def _qzxbank_site_findings():
    """I 9 site_findings sintetici della riscansione QZX del 10 dicembre 2026
    dal dispositivo di Giorgio (archivio archivio-sintetico.zip)."""
    return [
        _site_finding("ENT_NO_ENTITY", "high", "medium-high"),
        _site_finding("WEB_HEADERS_MISSING", "low", "high"),
        _site_finding("WEB_COOKIES", "low", "high"),
        _site_finding("GEO_ADDRESS_VAGUE", "low", "medium"),
        _site_finding(
            "ENT_LEI_NOT_FOUND", "info", "low", kind="limit"
        ),
        _site_finding("ENT_DOMAIN_BEFORE_INCORP", "medium", "medium-high"),
        _site_finding("INF_SUBDOMAINS", "info", "high"),
        _site_finding("INF_TYPO_REGISTERED", "low", "low"),
        _site_finding("INF_EXPOSED_PORTS", "low", "medium"),
    ]


def _qzxbank_synthetic_report():
    """qzxbank.com.br come nella fixture anonimizzata (solo i campi che il
    verdetto usa): VirusTotal pulito 0/92, OTX senza pulse, WHOIS
    presente, AbuseIPDB 22/100, 5 varianti typosquat registrate."""
    return _report(
        virustotal={
            "verdetto": "pulito",
            "motori_malevoli": 0,
            "motori_sospetti": 0,
            "totale_motori": 92,
        },
        otx={"in_pulse": False, "numero_pulse": 0},
        whois={"raw": "domain: qzxbank.com.br\nowner: MARCO SINTETICO"},
        abuseipdb={"abuse_confidence_score": 22, "total_reports": 16},
        greynoise={"classification": "unknown"},
        urlscan_search={"verdict": "sconosciuto", "total": 0, "malicious_count": 0},
        dns={"A": ["93.184.216.34"], "MX": [], "TXT": []},
        similar_domains={
            "permutations_checked": 25,
            "registered_found": [
                {"domain": f"qzxbank.com-{suffix}.com",
                 "resolved_ip": "93.184.216.35"}
                for suffix in ("app", "login", "secure", "support", "x")
            ],
        },
        site_findings=_qzxbank_site_findings(),
        source_status=_statuses(
            ["virustotal", "urlscan_search", "abuseipdb", "otx",
             "greynoise", "whois", "dns", "web_search"]
        ) | {"additional_scan_engines": {"status": "error"}},
        errors=[{"source": "additional_scan_engines", "message": "timeout"}],
    )


class TestVerdictSiteFindings(unittest.TestCase):
    def test_qzxbank_synthetic_case_scores_site_findings(self):
        # Regressione della fixture anonimizzata: il verdetto salvato nella
        # riscansione era DA VERIFICARE score 0 (solo typosquat) perche'
        # calcolato prima che i finding di sito fossero persistiti.
        # Ricalcolato sui dati completi: finding 41 + typosquat 4
        # (duplicato INF_TYPO rimosso v0.15.1), fiducia -10 -> 35.
        verdict = compute_verdict(_qzxbank_synthetic_report())
        self.assertEqual(verdict["verdict"], "SOSPETTO")
        self.assertEqual(verdict["score"], 35)
        by_code = {s["code"]: s for s in verdict["signals"]}
        self.assertEqual(by_code["findings"]["points"], 41)
        self.assertEqual(by_code["typosquat"]["points"], 4)
        joined = " ".join(verdict["reasons"])
        self.assertIn("ENT_NO_ENTITY", joined)
        self.assertIn("nessun soggetto giuridico dichiarato sul sito", joined)
        self.assertIn("ENT_DOMAIN_BEFORE_INCORP", joined)
        self.assertIn("5 varianti simili", joined)
        self.assertNotIn("copertura insufficiente", joined)

    def test_site_finding_code_points(self):
        # ENT_NO_ENTITY pesa 25 da solo (segnale di opacita' societaria
        # piu' forte tra quelli di sito).
        report = _report(
            site_findings=[_site_finding("ENT_NO_ENTITY", "high", "medium-high")],
            source_status=_statuses(["web_search"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["score"], 25)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertTrue(
            any("ENT_NO_ENTITY" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )
        # Header + cookie mancanti: 3 + 3 = 6 punti.
        report = _report(
            site_findings=[
                _site_finding("WEB_HEADERS_MISSING", "low", "high"),
                _site_finding("WEB_COOKIES", "low", "high"),
            ],
            source_status=_statuses(["web_search"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["score"], 6)
        self.assertEqual(
            {s["code"]: s["points"] for s in verdict["signals"]},
            {"findings": 6},
        )

    def test_missing_site_findings_is_flagged_as_insufficient_coverage(self):
        # Sito non raggiunto / analisi non eseguita: il verdetto lo dice
        # come copertura insufficiente, non come assenza di rischio.
        report = _report(source_status=_statuses(["dns", "web_search"]))
        verdict = compute_verdict(report)
        self.assertTrue(
            any("copertura insufficiente" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )
        self.assertTrue(
            any("finding di sito non sono disponibili" in r
                for r in verdict["reasons"]),
            verdict["reasons"],
        )
        # Lista vuota = analisi eseguita senza finding: nessuna nota.
        report = _report(
            site_findings=[], source_status=_statuses(["dns", "web_search"])
        )
        verdict = compute_verdict(report)
        self.assertFalse(
            any("copertura insufficiente" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )

    def test_write_report_recomputes_stale_verdict(self):
        # Verdetto vecchio (score 0, calcolato prima dei finding di
        # sito) + site_findings: il file salvato porta il verdetto
        # ricalcolato, in JSON e in TXT.
        data = _report(
            site_findings=[_site_finding("ENT_NO_ENTITY", "high", "medium-high")],
            source_status=_statuses(["web_search"]),
        )
        data["verdict"] = {
            "verdict": "DA VERIFICARE",
            "score": 0,
            "reasons": ["vecchio"],
            "signals": [],
            "clean_checks": [],
            "coverage": {},
            "insufficient_data": True,
        }
        with tempfile.TemporaryDirectory() as tmp:
            json_path, txt_path = write_report(data, "example.com", tmp)
            saved = json.load(open(json_path, encoding="utf-8"))
            self.assertEqual(saved["verdict"]["score"], 25)
            self.assertTrue(
                any("ENT_NO_ENTITY" in r
                    for r in saved["verdict"]["reasons"]),
                saved["verdict"]["reasons"],
            )
            with open(txt_path, encoding="utf-8") as handle:
                txt = handle.read()
            self.assertIn("25/100", txt)
            self.assertIn("ENT_NO_ENTITY", txt)

    def test_network_case_recomputes_stale_verdict(self):
        # Il PDF di rete riusava il verdetto salvato: con site_findings
        # arrivati dopo, mostrerebbe il punteggio vecchio.
        data = _qzxbank_synthetic_report()
        data["verdict"] = {
            "verdict": "DA VERIFICARE",
            "score": 0,
            "reasons": ["vecchio"],
            "signals": [{"code": "typosquat", "points": 4, "detail": "x"}],
            "clean_checks": [],
            "coverage": {},
            "insufficient_data": True,
        }
        entries = [NetworkEntry("qzxbank.com.br", "domain", data, None)]
        case = build_network_case(entries, [])
        self.assertEqual(case["targets"][0]["verdict"]["score"], 35)


if __name__ == "__main__":
    unittest.main()
