"""Fix del generatore del rapporto di rete (PDF) e della rigenerazione offline.

Verifica, con dati sintetici che replicano la forma dei report QZX:
- lo stato delle fonti deriva dalla presenza effettiva dei dati;
- niente spezzature a meta' parola nei nomi lunghi (wallet, fonti);
- le schede CNPJ mostrano tutti i soci, non solo gli amministratori;
- la discrepanza di ortografia target/registro viene segnalata;
- il finding ENT_NO_ENTITY viene spiegato (sito vs registro);
- gli errori dei provider sono in italiano e i codici interni spariscono;
- la rigenerazione offline ricostruisce i finding di sito dai dati persistiti.

I test PDF vengono saltati senza reportlab/pypdf (come gli altri test PDF).
"""

from __future__ import annotations

import os
import re
import tempfile
import unittest

from osintr.use_cases.scan_case import case_from_scan_offline
from osintr.use_cases.scan_network import (
    NetworkEntry,
    _outcome_summary,
    _source_outcomes,
    build_network_case,
)

try:
    import reportlab  # noqa: F401
    from pypdf import PdfReader

    HAS_PDF = True
except ImportError:  # pragma: no cover
    HAS_PDF = False

WALLET_TRON = "TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj"
CNPJ_369 = "44.555.666/0001-81"
CNPJ_CEARA_SPE = "33.444.555/0001-81"


def _domain_report():
    """Dominio sintetico con la forma dei dati di qzxbank.com.br."""
    return {
        "target": "qzxbank.com.br",
        "type": "domain",
        "target_raw": "qzxbank.com.br",
        "target_normalized": "qzxbank.com.br",
        "scanned_at": "2026-12-10T15:16:00+00:00",
        "whois": {
            "raw": (
                "domain: qzxbank.com.br\nowner: MARCO SINTETICO\n"
                "nserver: ns51.domaincontrol.com\nnserver: ns52.domaincontrol.com\n"
                "created: 20240908 #28432449\nexpires: 20340908"
            )
        },
        "http_fingerprint": {
            "status_code": 200,
            "all_headers": {
                "strict-transport-security": "max-age=31536000",
                "x-content-type-options": "nosniff",
                "server": "cloudflare",
                "set-cookie": "__cf_bm=abc; Secure; HttpOnly; SameSite=None",
            },
            "_html_sample": (
                "<!DOCTYPE html>\n<html lang=\"pt\">\n<head>\n"
                "  <meta charset='utf-8'>\n"
            ),
            "emails_found": ["cliente@qzxbank.example"],
            "phones_found": [],
            "crypto_addresses_found": {},
            "company_ids_found": {"cnpj": ["55.666.777/0001-81"]},
        },
        "additional_pages": {"pages_found": ["https://qzxbank.com.br/privacy-policy"]},
        "discovered_company_analysis": {
            "cnpj": {
                "55.666.777/0001-81": {
                    "registry": {
                        "razao_social": "QZX INTERMEDIACAO FINANCEIRA LTDA",
                        "situacao_cadastral": "ATIVA",
                        "data_inicio_atividade": "2024-10-04",
                        "socios": [
                            {
                                "nome": "ANA SYNTHETICA LIMA SILVA",
                                "qualificacao": "Sócio-Administrador",
                            },
                            {"nome": "MARCO SINTETICO", "qualificacao": "Sócio"},
                        ],
                    }
                }
            }
        },
        "ip_info": {
            "resolved_ip": "203.0.113.10",
            "city": "Ashburn",
            "country": "United States",
            "isp": "wix com inc",
        },
        "subdomains": {
            "count": 5,
            "subdomains": [
                "app.qzxbank.com.br",
                "crypto.qzxbank.com.br",
                "qzxbank.com.br",
                "mt-link.qzxbank.com.br",
                "www.qzxbank.com.br",
            ],
        },
        "similar_domains": {
            "registered_found": [
                {"domain": "qzxbank.com-app.com", "resolved_ip": "203.0.113.11"},
                {"domain": "qzxbank.com-login.com", "resolved_ip": "203.0.113.12"},
                {"domain": "qzxbank.com-secure.com", "resolved_ip": "203.0.113.13"},
                {"domain": "qzxbank.com-support.com", "resolved_ip": "203.0.113.11"},
                {"domain": "qzxbank.com.com", "resolved_ip": "203.0.113.14"},
            ],
            "permutations_checked": 25,
        },
        "reverse_ip": {"count": 500, "co_hosted_domains": ["a.example", "b.example"]},
        "abuseipdb": {"abuse_confidence_score": 24, "total_reports": 16},
        "exposed_ports": {"open_ports": [80, 443, 445]},
        "wayback": {"has_any_snapshot": True},
        "additional_scan_engines": {
            "censys": {
                "error": "censys status 403 - risposta del servizio: "
                "Censys Legacy Search was decommissioned on September 30, 2026."
            },
            "netlas": {
                "error": "netlas status 429 - risposta del servizio: quota exceeded"
            },
            "shodan": {"found": True, "open_ports": [80, 443, 445]},
        },
        "gemini_analysis": {"analysis": "sintesi di prova"},
        "source_status": {
            "whois": {"status": "ok"},
            "dns": {"status": "ok"},
            "certificate_transparency": {"status": "ok"},
            "wayback": {"status": "ok"},
            "ip_info": {"status": "ok"},
            "abuseipdb": {"status": "ok"},
            "additional_scan_engines": {
                "status": "error",
                "error": "censys: censys status 403 - risposta del servizio: "
                "Censys Legacy Search was decommissioned on September 30, 2026.; "
                "netlas: netlas status 429 - risposta del servizio: quota exceeded",
            },
            "discovered_contacts_analysis": {"status": "ok"},
            "discovered_company_analysis": {"status": "ok"},
            "gemini_analysis": {"status": "ok"},
        },
        "dns": {"A": ["203.0.113.10"], "NS": ["ns51.domaincontrol.com."]},
        "errors": [],
        "findings": [],
    }


def _cnpj_report(cnpj, company, socios):
    return {
        "target": cnpj,
        "type": "cnpj",
        "target_raw": cnpj,
        "company_registry": {
            "found": True,
            "name": company,
            "razao_social": company,
            "situacao_cadastral": "ATIVA",
            "socios": [
                {"nome": name, "qualificacao": role} for name, role in socios
            ],
        },
        "raw_sources": {"brasilapi_cnpj": {"ddd_telefone_1": "8540000001"}},
        "source_status": {
            "brasilapi_cnpj": {"status": "ok"},
            "sanctions_screening": {"status": "ok"},
            "gemini_analysis": {"status": "ok"},
        },
        "gemini_analysis": {"analysis": "sintesi di prova"},
        "sanctions_screening": {"match_count": 0, "matches": []},
        "errors": [],
        "findings": [],
    }


def _fake_report(target, type_):
    return {
        "target": target,
        "type": type_,
        "target_raw": target,
        "source_status": {"scanner": {"status": "ok"}},
        "errors": [],
        "findings": [],
    }


class TestSourceOutcomes(unittest.TestCase):
    def test_outcome_follows_actual_data(self):
        data = _domain_report()
        by_source = {r["source"]: r["outcome"] for r in _source_outcomes(data)}
        # WHOIS e registro hanno dati, anche se il vecchio flag li segnava vuoti.
        self.assertEqual(by_source["whois"], "found")
        self.assertEqual(by_source["dns"], "found")
        self.assertEqual(by_source["ip_info"], "found")
        self.assertEqual(by_source["abuseipdb"], "found")
        self.assertEqual(by_source["wayback"], "found")
        self.assertEqual(by_source["discovered_company_analysis"], "found")
        self.assertEqual(by_source["gemini_analysis"], "found")
        self.assertEqual(by_source["certificate_transparency"], "not_found")
        self.assertEqual(by_source["discovered_contacts_analysis"], "not_found")
        # Errore con dati parziali (shodan) non e' piu' un errore secco.
        self.assertEqual(by_source["additional_scan_engines"], "found")

    def test_brasilapi_cnpj_found_from_company_registry(self):
        data = _cnpj_report(
            CNPJ_369,
            "123 EXEMPLO PARTICIPACOES LTDA",
            [("ANA SYNTHETICA LIMA SILVA", "Sócio-Administrador")],
        )
        by_source = {r["source"]: r["outcome"] for r in _source_outcomes(data)}
        self.assertEqual(by_source["brasilapi_cnpj"], "found")
        self.assertEqual(by_source["sanctions_screening"], "not_found")

    def test_error_without_data_stays_error(self):
        data = _domain_report()
        data["source_status"]["tls"] = {"status": "error", "error": "timeout"}
        by_source = {r["source"]: r["outcome"] for r in _source_outcomes(data)}
        self.assertEqual(by_source["tls"], "error")

    def test_error_fields_are_not_content(self):
        # Un fingerprint con solo messaggi di errore non e' "dati trovati".
        data = {
            "http_fingerprint": {
                "https_error": "security: DNS non riuscito",
                "http_error": "security: DNS non riuscito",
            },
            "source_status": {
                "http_fingerprint": {"status": "error", "error": "DNS non riuscito"}
            },
        }
        by_source = {r["source"]: r["outcome"] for r in _source_outcomes(data)}
        self.assertEqual(by_source["http_fingerprint"], "error")

    def test_outcome_summary_singular(self):
        rows = [{"source": "iban", "outcome": "skipped", "detail": ""}]
        self.assertEqual(
            _outcome_summary(rows, "it"),
            "1 fonte: 0 con dati, 0 nessun risultato, 0 errore, 1 non eseguite",
        )


class TestNetworkCaseFixes(unittest.TestCase):
    def test_all_partners_listed_not_only_admins(self):
        entries = [
            NetworkEntry(
                CNPJ_369,
                "cnpj",
                _cnpj_report(
                    CNPJ_369,
                    "123 EXEMPLO PARTICIPACOES LTDA",
                    [
                        ("ANA SYNTHETICA LIMA SILVA", "Sócio-Administrador"),
                        ("SOCIO SINTETICO UM", "Sócio Pessoa Física Residente no Exterior"),
                        ("SOCIO SINTETICO DOIS", "Sócio"),
                    ],
                ),
            )
        ]
        case = build_network_case(entries, [], lang="it")
        partners = case["targets"][0]["overview"]["partners"]
        self.assertEqual(len(partners), 3)
        self.assertIn("SOCIO SINTETICO UM (Sócio Pessoa Física Residente no Exterior)", partners)
        self.assertIn("SOCIO SINTETICO DOIS (Sócio)", partners)
        # Gli amministratori restano solo quelli con ruolo dirigenziale.
        self.assertEqual(
            case["targets"][0]["overview"]["admins"], ["ANA SYNTHETICA LIMA SILVA"]
        )

    def test_spelling_note_detected(self):
        # Il nominativo del registro diventa soggetto solo se condiviso da
        # almeno 2 target (come nella fixture: 3 CNPJ + dominio).
        entries = [
            NetworkEntry("Ana Sintetica Lima Silva", "person", _fake_report("Ana Sintetica Lima Silva", "person")),
            NetworkEntry(
                CNPJ_369,
                "cnpj",
                _cnpj_report(
                    CNPJ_369,
                    "123 EXEMPLO PARTICIPACOES LTDA",
                    [("ANA SYNTHETICA LIMA SILVA", "Sócio-Administrador")],
                ),
            ),
            NetworkEntry(
                CNPJ_CEARA_SPE,
                "cnpj",
                _cnpj_report(
                    CNPJ_CEARA_SPE,
                    "QZX LOTTERIA EXEMPLO SPE LTDA",
                    [("ANA SYNTHETICA LIMA SILVA", "Sócio-Administrador")],
                ),
            ),
        ]
        from osintr.analysis.correlation import find_correlations

        reports = {e.target: dict(e.data) for e in entries}
        case = build_network_case(
            entries, find_correlations(reports), lang="it"
        )
        self.assertEqual(
            case["spelling_notes"],
            [{"target": "Ana Sintetica Lima Silva", "registry": "ANA SYNTHETICA LIMA SILVA"}],
        )

    def test_bare_cnpj_note_is_formatted(self):
        case = {
            "assessment": {"level": "low"},
            "entity": {"query": {"vat": "55666777000181"}},
            "findings": [],
        }
        built = build_network_case(
            [NetworkEntry("qzxbank.com.br", "domain", _domain_report(), case)],
            [],
            lang="it",
        )
        self.assertEqual(built["targets"][0]["note"], "CNPJ 55.666.777/0001-81")

    def test_isp_display_name_normalized(self):
        built = build_network_case(
            [NetworkEntry("qzxbank.com.br", "domain", _domain_report())],
            [],
            lang="it",
        )
        self.assertEqual(built["targets"][0]["overview"]["isp"], "Wix.com Inc.")


class TestOfflineCaseReconstruction(unittest.TestCase):
    def test_reconstructs_site_and_incorporation_findings(self):
        case = case_from_scan_offline(_domain_report(), lang="it")
        codes = [f["code"] for f in case["findings"]]
        self.assertIn("ENT_NO_ENTITY", codes)
        self.assertIn("WEB_HEADERS_MISSING", codes)
        self.assertIn("ENT_DOMAIN_BEFORE_INCORP", codes)
        # Il cookie live (Wix) non e' nei dati persistiti: quel finding cade.
        self.assertNotIn("WEB_COOKIES", codes)
        self.assertEqual(
            case["entity"]["name"], "QZX INTERMEDIACAO FINANCEIRA LTDA"
        )
        # Punteggio 5.9 -> medium (l'HIGH originale dipendeva da finding
        # live non persistiti: analisi JS/economica e cookie visti dal vivo).
        self.assertEqual(case["assessment"]["level"], "medium")

    def test_unreachable_domain_has_no_site_findings(self):
        data = _domain_report()
        data["http_fingerprint"] = {}
        case = case_from_scan_offline(data, lang="it")
        codes = [f["code"] for f in case["findings"]]
        self.assertNotIn("ENT_NO_ENTITY", codes)
        self.assertNotIn("WEB_HEADERS_MISSING", codes)


@unittest.skipUnless(HAS_PDF, "reportlab/pypdf non installati")
class TestNetworkPdfRendering(unittest.TestCase):
    def _render_text(self):
        from osintr.presentation.network_pdf import render_network_report
        from osintr.analysis.correlation import find_correlations

        domain = _domain_report()
        case = case_from_scan_offline(domain, lang="it")
        iban = _fake_report("PT50000000000000000000001", "iban")
        iban["source_status"] = {
            "scanner": {
                "status": "skipped",
                "reason": "IBAN riconosciuto; nessun controllo di rete previsto da T19",
            }
        }
        entries = [
            NetworkEntry("qzxbank.com.br", "domain", domain, case, "./report_caso/qzxbank.json"),
            NetworkEntry(WALLET_TRON, "wallet_tron", _fake_report(WALLET_TRON, "wallet_tron")),
            NetworkEntry("Ana Sintetica Lima Silva", "person", _fake_report("Ana Sintetica Lima Silva", "person")),
            NetworkEntry(
                CNPJ_369,
                "cnpj",
                _cnpj_report(
                    CNPJ_369,
                    "123 EXEMPLO PARTICIPACOES LTDA",
                    [
                        ("ANA SYNTHETICA LIMA SILVA", "Sócio-Administrador"),
                        ("SOCIO SINTETICO UM", "Sócio Pessoa Física Residente no Exterior"),
                        ("SOCIO SINTETICO DOIS", "Sócio"),
                    ],
                ),
            ),
            NetworkEntry("PT50000000000000000000001", "iban", iban),
        ]
        reports = {e.target: dict(e.data) for e in entries}
        net_case = build_network_case(
            entries,
            find_correlations(reports),
            analyst="Analista",
            case_ref="CASO-CTA-001",
            lang="it",
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "rete.pdf")
            render_network_report(net_case, path, lang="it")
            text = "\n".join(
                (page.extract_text() or "") for page in PdfReader(path).pages
            )
        return " ".join(text.split())

    def test_no_midword_splits_in_long_names(self):
        text = self._render_text()
        # Wallet troncato con ellissi, mai spezzato a meta' parola.
        self.assertIn("TA4Y62o6YC2Zsc...Q7X9zTnj", text)  # short(14,8) grafo
        self.assertNotIn("TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zT nj", text)
        # Nome di fonte lungo intero, mai spezzato.
        self.assertIn("discovered_contacts_analysis", text)
        self.assertNotIn("discovered_contacts_analysi s", text)

    def test_footer_page_number_not_glued(self):
        text = self._render_text()
        self.assertIn("Pagina 1", text)
        self.assertNotRegex(text, r"certa\.\d")
        self.assertIn("1 fonte", text)

    def test_all_partners_and_clarifications_in_pdf(self):
        text = self._render_text()
        self.assertIn("SOCIO SINTETICO UM", text)
        self.assertIn("SOCIO SINTETICO DOIS", text)
        self.assertIn("Società", text)
        self.assertNotIn("Societa'", text)
        # Finding HIGH spiegato: sito vs registro.
        self.assertIn("registro pubblico, non dal sito", text)
        # Discrepanza di ortografia segnalata.
        self.assertIn("Attenzione all'ortografia", text)
        self.assertIn("Ana Sintetica Lima Silva", text)
        # Errori provider in italiano, codici interni tolti.
        self.assertIn("quota esaurita", text)
        self.assertIn("dismesso il 30 settembre 2026", text)
        self.assertNotIn("quota exceeded", text)
        self.assertNotIn("T19", text)


class TestProvenanceEdges(unittest.TestCase):
    """Archi di provenienza cascata (0.18.10): societa'/username
    scoperti dal pivot non devono risultare isolati nella mappa."""

    def _entries(self):
        return [
            NetworkEntry(
                "qzxlotteria.com", "domain",
                _fake_report("qzxlotteria.com", "domain"),
            ),
            NetworkEntry(
                "QZX CLUB", "company_name",
                _fake_report("QZX CLUB", "company_name"),
            ),
            NetworkEntry(
                "QZX LOTTERIA", "company_name",
                _fake_report("QZX LOTTERIA", "company_name"),
            ),
            NetworkEntry(
                "qzxclub", "username", _fake_report("qzxclub", "username")
            ),
        ]

    def _provenance(self):
        # Forma entities_discovered del pivot + forma from/to, un arco
        # verso nodo mai scansionato e un duplicato esatto.
        return [
            {
                "from_target": "qzxlotteria.com",
                "value": "QZX CLUB",
                "type": "company_name",
                "source": "domain_pivot",
                "reason": "marchio dichiarato sul sito",
            },
            {
                "from": "qzxlotteria.com",
                "to": "QZX LOTTERIA",
                "source": "web_search",
                "reason": "nome nel footer del sito",
            },
            {
                "from_target": "QZX CLUB",
                "value": "@qzxclub",
                "type": "username",
                "source": "telegram",
                "reason": "username citato nei dati della societa'",
            },
            {
                "from_target": "qzxlotteria.com",
                "value": "MAI SCANSIONATO",
                "source": "web_search",
                "reason": "non deve entrare nella mappa",
            },
            {
                "from_target": "qzxlotteria.com",
                "value": "QZX CLUB",
                "source": "domain_pivot",
                "reason": "marchio dichiarato sul sito",
            },
        ]

    def test_build_network_case_normalizes_provenance(self):
        case = build_network_case(
            self._entries(), [], lang="it",
            provenance_edges=self._provenance(),
        )
        self.assertEqual(
            case["provenance_edges"],
            [
                {
                    "from": "qzxlotteria.com",
                    "to": "QZX CLUB",
                    "source": "domain_pivot",
                    "reason": "marchio dichiarato sul sito",
                },
                {
                    "from": "qzxlotteria.com",
                    "to": "QZX LOTTERIA",
                    "source": "web_search",
                    "reason": "nome nel footer del sito",
                },
                {
                    "from": "QZX CLUB",
                    "to": "qzxclub",
                    "source": "telegram",
                    "reason": "username citato nei dati della societa'",
                },
            ],
        )
        # Nessun nodo isolato: ogni target e' estremo di un arco.
        linked = set()
        for edge in case["provenance_edges"]:
            linked.update((edge["from"], edge["to"]))
        self.assertEqual(
            linked,
            {"qzxlotteria.com", "QZX CLUB", "QZX LOTTERIA", "qzxclub"},
        )

    def test_no_provenance_by_default(self):
        case = build_network_case(self._entries(), [], lang="it")
        self.assertEqual(case["provenance_edges"], [])


@unittest.skipUnless(HAS_PDF, "reportlab/pypdf non installati")
class TestProvenancePdfRendering(TestProvenanceEdges):
    def _render(self, lang):
        from osintr.presentation.network_pdf import render_network_report

        case = build_network_case(
            self._entries(), [], lang=lang,
            provenance_edges=self._provenance(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, f"rete_{lang}.pdf")
            render_network_report(case, path, lang=lang)
            text = "\n".join(
                (page.extract_text() or "") for page in PdfReader(path).pages
            )
        return case, " ".join(text.split())

    def test_map_draws_blue_dotted_provenance_lines(self):
        from osintr.presentation.network_pdf import (
            PROVENANCE_COLOR,
            _network_map,
        )

        case, _ = self._render("it")
        drawing = _network_map(
            case["targets"], [], case["provenance_edges"]
        )
        lines = [
            shape for shape in drawing.contents
            if shape.__class__.__name__ == "Line"
        ]
        # Solo provenienza (nessuna correlazione): 3 archi blu puntinati.
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertEqual(line.strokeColor, PROVENANCE_COLOR)
            self.assertEqual(line.strokeDashArray, [0.6, 2.4])

    def test_pdf_text_legend_and_list_it(self):
        _, text = self._render("it")
        self.assertIn("Arco blu puntinato: provenienza nella cascata", text)
        self.assertIn("Non e' una correlazione", text)
        self.assertIn("Provenienza nella cascata (da -> a):", text)
        self.assertIn("qzxlotteria.com -> QZX CLUB", text)
        self.assertIn("qzxlotteria.com -> QZX LOTTERIA", text)
        self.assertIn("QZX CLUB -> qzxclub", text)
        self.assertIn("fonte: domain_pivot", text)
        self.assertIn("motivo: marchio dichiarato sul sito", text)
        self.assertNotIn("MAI SCANSIONATO", text)
        self.assertNotIn("nodi isolati", text)

    def test_pdf_text_legend_and_list_en(self):
        _, text = self._render("en")
        self.assertIn("Dotted blue edge: provenance in the pivot cascade", text)
        self.assertIn("Cascade provenance (from -> to):", text)
        self.assertIn("qzxlotteria.com -> QZX CLUB", text)
        self.assertIn("source: domain_pivot", text)
        self.assertIn("reason: marchio dichiarato sul sito", text)
        self.assertNotIn("isolated nodes", text)

    def test_map_none_reports_actual_node_count(self):
        from osintr.presentation.network_pdf import render_network_report

        case = build_network_case(self._entries()[:3], [], lang="it")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "rete.pdf")
            render_network_report(case, path, lang="it")
            text = " ".join(
                " ".join(
                    (page.extract_text() or "")
                    for page in PdfReader(path).pages
                ).split()
            )
        self.assertIn("la mappa mostra 3 nodi isolati", text)
        self.assertNotIn("17 nodi isolati", text)


if __name__ == "__main__":
    unittest.main()
