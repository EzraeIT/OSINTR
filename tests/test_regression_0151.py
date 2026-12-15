import unittest

from osintr.analysis.content import extract_company_ids
from osintr.analysis.correlation import find_correlations
from osintr.analysis.verdict import compute_verdict
from osintr.domain.targets import classify_target
from osintr.scanners._common import collect_source
from osintr.domain.targets import Target, TargetType
from osintr.sources._common import error_result
from osintr.sources.archived_homepage import archived_homepage
from osintr.sources.web_content import WebContentSources


ESEMPIO_CNPJS = [
    "11222333000181",
    "55666777000181",
    "66777888000181",
    "22333444000181",
    "44555666000181",
    "33444555000181",
]


class FakeResponse:
    def __init__(self, status=0, text="", error=""):
        self.status_code = status
        self.text = text
        self.body = text.encode()
        self.error = error
        self.headers = {}
        self.url = ""


class FakeHttp:
    def __init__(self, response):
        self.response = response

    def get(self, *args, **kwargs):
        return self.response


class TestRegression0151(unittest.TestCase):
    def test_cnpj_non_formattati_prima_telefono(self):
        for cnpj in ESEMPIO_CNPJS:
            self.assertEqual(classify_target(cnpj), "cnpj", cnpj)
        self.assertEqual(classify_target("11.222.333/0001-81"), "cnpj")
        self.assertEqual(classify_target("+393330000000"), "phone")
        self.assertEqual(
            extract_company_ids("CNPJ 55666777000181 falso 12345678901234"),
            {"cnpj": ["55666777000181"]},
        )

    def test_correlazioni_caso_con_provenienza(self):
        reports = {
            "11222333000181": {
                "type": "cnpj",
                "company_registry": {
                    "found": True,
                    "cnpj": "11222333000181",
                    "razao_social": "LOTTERIA ESEMPIO LTDA",
                    "ddd_telefone_1": "8530000001",
                    "email": "contato@example.br",
                    "endereco": "Rua Exemplo, 1000, Fortaleza, CE, 60000000",
                    "socios": [{"nome": "Mario Esempio", "qualificacao": "Socio"}],
                },
            },
            "33444555000181": {
                "type": "cnpj",
                "company_registry": {
                    "found": True,
                    "cnpj": "33444555000181",
                    "razao_social": "LOTTERIA ESEMPIO EXEMPLO SPE LTDA",
                    "ddd_telefone_1": "(85) 3000-0001",
                    "endereco": "Rua Exemplo 1000 Fortaleza CE 60000000",
                    "socios": [{"nome": "Mario Esempio", "qualificacao": "Socio"}],
                },
            },
            "banca-esempio.com.br": {
                "type": "domain",
                "http_fingerprint": {
                    "final_url": "https://www.banca-esempio.com.br/",
                    "company_ids_found": {"cnpj": ["55.666.777/0001-81"]},
                    "emails_found": ["contato@example.br"],
                },
                "discovered_company_analysis": {
                    "cnpj": {
                        "55.666.777/0001-81": {
                            "registry": {
                                "cnpj": "55666777000181",
                                "razao_social": "ESEMPIO INTERMEDIACAO FINANCEIRA LTDA",
                                "ddd_telefone_1": "8530000001",
                                "socios": [
                                    {
                                        "nome_socio": "Mario Esempio",
                                        "qualificacao_socio": "Administrador",
                                    }
                                ],
                            }
                        }
                    }
                },
            },
            "55666777000181": {
                "type": "cnpj",
                "company_registry": {
                    "found": True,
                    "cnpj": "55666777000181",
                    "razao_social": "ESEMPIO INTERMEDIACAO FINANCEIRA LTDA",
                    "ddd_telefone_1": "8530000001",
                    "socios": [
                        {"nome": "Mario Esempio", "qualificacao": "Administrador"}
                    ],
                },
            },
        }
        correlations = find_correlations(reports)
        by_type = {}
        for item in correlations:
            by_type.setdefault(item["type"], []).append(item)
        self.assertIn("Telefono", by_type)
        self.assertEqual(
            set(by_type["Telefono"][0]["targets"]),
            set(reports),
        )
        self.assertIn("CNPJ", by_type)
        self.assertIn("Socio societario", by_type)
        self.assertIn("Indirizzo societario", by_type)
        self.assertTrue(all(item.get("provenance") for item in correlations))
        self.assertTrue(all(item.get("reason") for item in correlations))

    def test_calibrazione_lotteria_esempio_e_cripto_esempio(self):
        base = {
            "type": "domain",
            "source_status": {
                name: {"status": "ok"}
                for name in (
                    "virustotal",
                    "urlscan_search",
                    "abuseipdb",
                    "otx",
                    "greynoise",
                    "whois",
                    "abusech",
                    "http_fingerprint",
                )
            },
            "virustotal": {"verdetto": "pulito", "motori_malevoli": 0, "totale_motori": 92},
            "otx": {"in_pulse": False, "numero_pulse": 0},
            "abusech": {"malicious": False},
            "whois": {"raw": "Domain Name: EXAMPLE.COM"},
            "http_fingerprint": {"final_url": "https://example.com"},
        }
        qzx = dict(
            base,
            target="lotteria-esempio.com",
            site_findings=[
                {"code": "ENT_NO_ENTITY", "severity": "high", "confidence": "medium-high"},
                {"code": "WEB_LEGAL_THIN", "severity": "high", "confidence": "high"},
                {"code": "WEB_NOINDEX", "severity": "medium", "confidence": "high"},
                {"code": "WEB_ADMIN_PANEL", "severity": "low", "confidence": "high"},
                {"code": "INF_ABUSE_IP", "severity": "medium", "confidence": "medium"},
                {"code": "INF_DARKWEB_HITS", "severity": "low", "confidence": "low"},
            ],
            abuseipdb={"abuse_confidence_score": 29, "isp": "Squarespace, Inc."},
            ip_info={"isp": "Squarespace, Inc.", "org": "Squarespace, Inc."},
            darkweb={
                "count": 6,
                "results": [
                    {"bucket": "dns"},
                    {"bucket": "dns"},
                    {"bucket": "dns"},
                    {"bucket": "whois"},
                    {"bucket": "whois"},
                    {"bucket": "leaks.logs"},
                ],
            },
            similar_domains={"registered_found": [{"domain": "lotteria-esempio.net"}]},
        )
        verdict = compute_verdict(qzx)
        self.assertEqual(verdict["verdict"], "SOSPETTO")
        self.assertEqual(verdict["score"], 39) # v0.16: 1 variante typosquat +2
        signals = {item["code"]: item["points"] for item in verdict["signals"]}
        self.assertEqual(signals["findings"], 36)
        self.assertEqual(signals["abuseipdb"], 5)
        self.assertEqual(signals["darkweb"], 6)

        word = dict(
            base,
            target="cripto-esempio.com",
            abuseipdb={"abuse_confidence_score": 0, "isp": "Cloudflare"},
            darkweb={"count": 1, "results": [{"bucket": "whois"}]},
            similar_domains={"registered_found": [{"domain": "cripto-esempio.net"}]},
        )
        verdict = compute_verdict(word)
        self.assertEqual(verdict["verdict"], "DA VERIFICARE")
        self.assertEqual(
            {item["code"]: item["points"] for item in verdict["signals"]}["darkweb"],
            2,
        )

    def test_errori_unici_italiani(self):
        target = Target("example.com", "example.com", TargetType.DOMAIN)
        data, statuses, errors, raw = {}, {}, [], {}
        result = error_result("hackertarget", "Quota giornaliera gratuita HackerTarget esaurita")
        collect_source(target, data, statuses, errors, raw, result)
        collect_source(target, data, statuses, errors, raw, result)
        self.assertEqual(len(errors), 1)

        http = FakeHttp(
            FakeResponse(
                error="Il servizio il servizio non è raggiungibile (errore DNS: il nome del servizio non si risolve)"
            )
        )
        result = WebContentSources(http).crawl_additional_pages("example.com")
        self.assertEqual(result.status.status, "error")
        self.assertEqual(result.status.error.count("non è raggiungibile"), 1)
        self.assertNotIn("Il servizio il servizio", result.status.error)

        result = archived_homepage(http, "example.com")
        self.assertEqual(result.status.status, "error")
        self.assertLessEqual(result.status.error.count("nessuno snapshot Wayback"), 1)
        self.assertIn("Homepage archiviata non disponibile", result.status.error)


if __name__ == "__main__":
    unittest.main()
