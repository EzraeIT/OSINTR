"""Persistenza completa dei finding e rigenerazione offline (Parte B).

Regressione del caso banca-esempio (ESEMPIO-CTA-001): i finding visti solo dal vivo
(cookie Wix, analisi JS/economica, header) andavano persi perche' il JSON
del target non li conteneva:
- ``http_fingerprint`` salvava un solo ``set-cookie`` in ``all_headers``
  (la chiave unica collassa i cookie multipli) e un campione HTML di soli
  200 caratteri dell'``<head>``;
- i finding del caso forense live vivevano solo in memoria.

Verifica, con dati sintetici che replicano la forma dei report ESEMPIO:
- il fingerprint persiste tutti i cookie e il testo visibile;
- la ricostruzione offline deriva WEB_COOKIES dai cookie persistiti (e non
  lo inventa quando l'unico cookie persistito e' sicuro, come nel JSON
  legacy di banca-esempio);
- i finding live persistiti in ``site_findings`` sopravvivono a
  salvataggio su disco -> ricarica -> rigenerazione (PDF incluso);
- le porte Shodan sono usate in fallback quando manca ``exposed_ports``.

I test PDF vengono saltati senza reportlab/pypdf (come gli altri test PDF).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from osintr.persistence.json_store import read_result, write_json_atomic
from osintr.persistence.reports import persist_site_findings
from osintr.sources.infrastructure import InfrastructureConfig, InfrastructureSources
from osintr.testing.fakes import FakeHttp
from osintr.use_cases.scan_case import case_from_scan_offline, offline_site_findings
from osintr.use_cases.scan_network import NetworkEntry, build_network_case

try:
    import reportlab  # noqa: F401
    from pypdf import PdfReader

    HAS_PDF = True
except ImportError:  # pragma: no cover
    HAS_PDF = False

WIX_COOKIES = [
    "ssr-caching=abc123; Secure",
    "sec-fetch-unsupported=1; HttpOnly",
    "__cf_bm=xyz; HttpOnly; SameSite=None; Partitioned; Secure",
]
SECURED_COOKIE = ["__cf_bm=xyz; HttpOnly; SameSite=None; Partitioned; Secure"]


def _domain_report(*, cookies=None, visible_text=None, site_findings=None):
    """Dominio sintetico con la forma dei dati di banca-esempio.com.br."""
    http_fp = {
        "status_code": 200,
        "all_headers": {
            "strict-transport-security": "max-age=31536000",
            "x-content-type-options": "nosniff",
            "server": "cloudflare",
            "set-cookie": "; ".join(cookies or SECURED_COOKIE),
        },
        "_html_sample": "<!DOCTYPE html>\n<html lang=\"pt\">\n<head>\n  <meta charset='utf-8'>\n",
        "emails_found": ["cliente@banca-esempio.org"],
        "phones_found": [],
        "crypto_addresses_found": {},
        "company_ids_found": {"cnpj": ["55.666.777/0001-81"]},
    }
    if cookies is not None:
        http_fp["cookies"] = cookies
    if visible_text is not None:
        http_fp["_visible_text"] = visible_text
    report = {
        "target": "banca-esempio.com.br",
        "type": "domain",
        "target_raw": "banca-esempio.com.br",
        "target_normalized": "banca-esempio.com.br",
        "scanned_at": "2026-12-10T15:16:00+00:00",
        "whois": {
            "raw": (
                "domain: banca-esempio.com.br\nowner: TITOLARE ESEMPIO\n"
                "nserver: ns51.domaincontrol.com\nnserver: ns52.domaincontrol.com\n"
                "created: 20240908 #28432449\nexpires: 20340908"
            )
        },
        "http_fingerprint": http_fp,
        "discovered_company_analysis": {
            "cnpj": {
                "55.666.777/0001-81": {
                    "registry": {
                        "razao_social": "ESEMPIO INTERMEDIACAO FINANCEIRA LTDA",
                        "situacao_cadastral": "ATIVA",
                        "data_inicio_atividade": "2024-10-04",
                        "socios": [
                            {
                                "nome": "ANA ESEMPIO LIMA",
                                "qualificacao": "Sócio-Administrador",
                            },
                        ],
                    }
                }
            }
        },
        "ip_info": {
            "resolved_ip": "93.184.216.34",
            "city": "Ashburn",
            "country": "United States",
            "isp": "wix com inc",
        },
        "subdomains": {"count": 5, "subdomains": ["app.banca-esempio.com.br"]},
        "similar_domains": {
            "registered_found": [
                {"domain": "banca-esempio.com-app.com", "resolved_ip": "93.184.215.14"},
            ],
            "permutations_checked": 25,
        },
        "reverse_ip": {"count": 500, "co_hosted_domains": ["a.example"]},
        "abuseipdb": {"abuse_confidence_score": 24, "total_reports": 16},
        "wayback": {"has_any_snapshot": True},
        "source_status": {
            "whois": {"status": "ok"},
            "http_fingerprint": {"status": "ok"},
        },
    }
    if site_findings is not None:
        report["site_findings"] = site_findings
    return report


def _live_finding(code, severity="low", confidence="high"):
    return {
        "code": code,
        "severity": severity,
        "confidence": confidence,
        "kind": "fact",
        "area": "web",
        "basis": "Header HTTP",
        "params": {"cookies": "ssr-caching (Secure, HttpOnly, SameSite)"},
        "title": "",
        "detail": "",
        "id": "",
    }


class TestHttpFingerprintPersistence(unittest.TestCase):
    def test_persists_all_cookies_and_visible_text(self):
        http = FakeHttp()
        body = (
            "<html><head><title>Test</title></head><body>"
            "<p>Benvenuti nella banca online. Nessuna societa' indicata.</p>"
            "</body></html>"
        )
        http.add(
            "https://example.com",
            body,
            headers={"server": "cloudflare"},
            cookies=WIX_COOKIES,
        )
        infra = InfrastructureSources(http, config=InfrastructureConfig())
        result = infra.http_fingerprint("example.com")
        self.assertEqual(result.status.status, "ok")
        data = result.data
        # Tutti i Set-Cookie, non solo quello sopravvissuto in all_headers.
        self.assertEqual(list(data["cookies"]), WIX_COOKIES)
        self.assertIn("Benvenuti nella banca online", data["_visible_text"])
        self.assertNotIn("<p>", data["_visible_text"])
        self.assertEqual(data["_html_sample"], body[:200])


class TestOfflineCookieReconstruction(unittest.TestCase):
    def test_cookie_finding_from_persisted_cookies_list(self):
        findings = offline_site_findings(_domain_report(cookies=WIX_COOKIES))
        codes = {f.code: f for f in findings}
        self.assertIn("WEB_COOKIES", codes)
        self.assertIn("ssr-caching", codes["WEB_COOKIES"].params["cookies"])
        self.assertIn("WEB_HEADERS_MISSING", codes)

    def test_no_cookie_finding_when_only_secured_cookie_persisted(self):
        # Caso legacy banca-esempio: nel JSON sopravvive solo __cf_bm (sicuro).
        # Il finding dei cookie Wix NON va inventato.
        findings = offline_site_findings(_domain_report(cookies=SECURED_COOKIE))
        self.assertNotIn("WEB_COOKIES", [f.code for f in findings])

    def test_no_cookie_finding_without_any_cookie(self):
        report = _domain_report(cookies=[])
        report["http_fingerprint"]["all_headers"].pop("set-cookie", None)
        findings = offline_site_findings(report)
        self.assertNotIn("WEB_COOKIES", [f.code for f in findings])


class TestVisibleTextReconstruction(unittest.TestCase):
    def test_visible_text_with_company_mention_suppresses_ent_no_entity(self):
        report = _domain_report(
            visible_text="Banco ESEMPIO S.A. - CNPJ 55.666.777/0001-81"
        )
        findings = offline_site_findings(report)
        self.assertNotIn("ENT_NO_ENTITY", [f.code for f in findings])

    def test_head_only_sample_still_yields_ent_no_entity(self):
        # Comportamento legacy: col solo campione <head> non si vedono menzioni.
        findings = offline_site_findings(_domain_report())
        self.assertIn("ENT_NO_ENTITY", [f.code for f in findings])


class TestShodanPortsFallback(unittest.TestCase):
    def test_exposed_ports_derived_from_shodan_when_internetdb_missing(self):
        report = _domain_report()
        report["additional_scan_engines"] = {
            "shodan": {"found": True, "open_ports": [80, 445]}
        }
        case = case_from_scan_offline(report, lang="it")
        codes = [f["code"] for f in case["findings"]]
        self.assertIn("INF_EXPOSED_PORTS", codes)


class TestSiteFindingsRoundTrip(unittest.TestCase):
    def test_live_findings_survive_save_reload_and_regeneration(self):
        live = [
            _live_finding("WEB_COOKIES"),
            _live_finding("WEB_LEGAL_THIN", severity="high", confidence="high"),
            # Duplicato di un finding derivato: non deve comparire due volte.
            _live_finding("ENT_NO_ENTITY", severity="high", confidence="medium-high"),
        ]
        report = _domain_report(site_findings=live)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "banca-esempio.com.br_20261210_151600.json")
            write_json_atomic(path, report)
            reloaded = read_result(path)
            self.assertEqual(
                [f["code"] for f in reloaded["site_findings"]],
                ["WEB_COOKIES", "WEB_LEGAL_THIN", "ENT_NO_ENTITY"],
            )
            case = case_from_scan_offline(reloaded, lang="it")
        codes = [f["code"] for f in case["findings"]]
        self.assertIn("WEB_COOKIES", codes)
        self.assertIn("WEB_LEGAL_THIN", codes)
        self.assertEqual(codes.count("ENT_NO_ENTITY"), 1)
        self.assertIn("ENT_DOMAIN_BEFORE_INCORP", codes)
        self.assertIn("WEB_HEADERS_MISSING", codes)

    def test_persist_site_findings_rewrites_same_file_only(self):
        report = _domain_report()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "target_20261210_120000.json")
            other = os.path.join(tmp, "other.json")
            write_json_atomic(path, report)
            write_json_atomic(other, {"keep": True})
            before = json.dumps(read_result(other), sort_keys=True)
            persist_site_findings(path, [_live_finding("WEB_COOKIES")])
            after = read_result(path)
            self.assertEqual(
                [f["code"] for f in after["site_findings"]], ["WEB_COOKIES"]
            )
            self.assertEqual(after["target"], "banca-esempio.com.br")
            self.assertEqual(json.dumps(read_result(other), sort_keys=True), before)

    def test_persist_site_findings_recomputes_verdict(self):
        # Regressione ESEMPIO: il verdetto salvato durante la scansione
        # precede i finding di sito; persist_site_findings deve
        # ricalcolarlo, altrimenti il JSON resta fermo al punteggio
        # senza di loro (banca-esempio: DA VERIFICARE score 0 invece di 28).
        report = _domain_report()
        report["verdict"] = {
            "verdict": "DA VERIFICARE",
            "score": 0,
            "reasons": ["vecchio"],
            "signals": [],
            "clean_checks": [],
            "coverage": {},
            "insufficient_data": True,
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "target_20261210_120000.json")
            txt_path = os.path.join(tmp, "target_20261210_120000.txt")
            write_json_atomic(path, report)
            with open(txt_path, "w", encoding="utf-8") as handle:
                handle.write("--- VERDETTO ---\n\nDA VERIFICARE (punteggio rischio 0/100)\n")
            persist_site_findings(
                path,
                [
                    _live_finding(
                        "ENT_NO_ENTITY", severity="high", confidence="medium-high"
                    ),
                    _live_finding("WEB_COOKIES"),
                ],
            )
            after = read_result(path)
            # ENT_NO_ENTITY 25 + WEB_COOKIES 3 = 28 finding; +4 per la
            # variante typosquat del report sintetico; -3 per il WHOIS
            # presente -> 28 + 2 - 3 = 27 (v0.16 typosquat 1 variante).
            self.assertEqual(after["verdict"]["score"], 27)
            self.assertTrue(
                any("ENT_NO_ENTITY" in r for r in after["verdict"]["reasons"]),
                after["verdict"]["reasons"],
            )
            with open(txt_path, encoding="utf-8") as handle:
                txt = handle.read()
            self.assertIn("27/100", txt)
            self.assertIn("ENT_NO_ENTITY", txt)

    def test_legacy_json_without_site_findings_stays_honest(self):
        # JSON ESEMPIO legacy: niente site_findings, solo __cf_bm sicuro.
        case = case_from_scan_offline(_domain_report(), lang="it")
        codes = [f["code"] for f in case["findings"]]
        self.assertNotIn("WEB_COOKIES", codes)
        self.assertEqual(case["assessment"]["level"], "medium")


@unittest.skipUnless(HAS_PDF, "reportlab/pypdf non installati")
class TestPersistedFindingsInNetworkPdf(unittest.TestCase):
    def test_saved_result_reloaded_and_rendered_keeps_live_findings(self):
        from osintr.presentation.network_pdf import render_network_report

        live = [_live_finding("WEB_COOKIES")]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "banca-esempio.com.br_20261210_151600.json")
            write_json_atomic(path, _domain_report(site_findings=live))
            reloaded = read_result(path)
            case = case_from_scan_offline(reloaded, lang="it")
            entries = [
                NetworkEntry(
                    "banca-esempio.com.br",
                    "domain",
                    reloaded,
                    case,
                    "./report_esempio/banca-esempio.com.br_20261210_151600.json",
                ),
                NetworkEntry(
                    "ce.qzx",
                    "domain",
                    {"target": "ce.qzx", "type": "domain", "source_status": {}},
                    None,
                    "./report_esempio/ce.qzx_20261210_151743.json",
                ),
            ]
            net_case = build_network_case(
                entries, [], analyst="Analista", case_ref="ESEMPIO-CTA-001", lang="it"
            )
            pdf_path = os.path.join(tmp, "rete.pdf")
            render_network_report(net_case, pdf_path, lang="it")
            text = " ".join(
                (page.extract_text() or "") for page in PdfReader(pdf_path).pages
            )
        text = " ".join(text.split())
        self.assertIn("ssr-caching", text)
        self.assertIn("Mappa della rete", text)
        self.assertIn("Indice", text)
        self.assertIn("ESEMPIO-CTA-001", text)
        self.assertIn("Pratica", text)
        self.assertIn("Nessun soggetto giuridico dichiarato", text)


if __name__ == "__main__":
    unittest.main()
