"""Prove concrete (v0.6.0): registri regolatori, registro PT, red flag.

Casi negativi inclusi: sito normale con login clienti non deve
esplodere il punteggio; assenza CASP senza servizi ai clienti non
viene punita; telefono spagnolo resta telefono.
"""

from __future__ import annotations

import unittest

from osintr.analysis.redflags import analyze_content_red_flags
from osintr.analysis.verdict import compute_verdict
from osintr.domain.targets import classify_target, is_pt_nif_target
from osintr.sources.portugal_registry import (
    parse_einforma_page,
    valid_pt_nif,
)
from osintr.sources.regulators import RegulatorsSource
from osintr.use_cases.scan_case import scan_findings

CASPS_CSV = (
    "ae_competentAuthority,ae_homeMemberState,ae_lei_name,ae_lei,"
    "ae_lei_cou_code,ae_commercial_name,ae_address,ae_website,"
    "ae_website_platform,ac_authorisationNotificationDate,"
    "ac_authorisationEndDate,ac_serviceCode,ac_serviceCode_cou,"
    "ac_comments,ac_lastupdate,ac_legal_basis\n"
    '"Banco de Portugal",PT,"Banco Exemplo, S.A.",549300EXEMPLO0000001,PT,'
    '"Banco Exemplo","Lisboa",https://bancoexemplo.example/,,19/05/2026,,'
    '"a. custody",PT,,2026-12-01,MiCA\n'
)
NCASP_CSV = (
    "ae_competentAuthority,ae_homeMemberState,ae_lei_name,ae_lei,"
    "ae_lei_cou_code,ae_commercial_name,ae_website,ae_infrigment,"
    "ae_reason,ae_decision_date,ae_comments,ae_lastupdate\n"
    '"Commissione Nazionale per le Societa e la Borsa (CONSOB)",IT,'
    '"Truffa Cripto S.r.l.",,IT,"TruffaCripto",'
    "https://truffacripto.example|https://truffacripto2.example,"
    '"unauthorized",,2026-11-01,,2026-12-01\n'
)

EINFORMA_HTML = """
<html><head><title>CRIPTO ESEMPIO, UNIPESSOAL, LDA</title></head><body>
<p>CRIPTO ESEMPIO, UNIPESSOAL, LDA Esta empresa foi consultada 5 vezes
nos últimos 12 meses, a última vez a 15 de julho de 2026 .
NIF: 519... DUNS: 348...
Denominação: CRIPTO ESEMPIO, UNIPESSOAL, LDA CRIPTO ESEMPIO, UNIPESSOAL, LDA
Morada: RUA EXEMPLO SINTETICA, 10
Código Postal: 1000-001 LISBOA Portugal
Atividade (CAE): 62100 - Atividades de programação informática
Antiguidade: 0 ano(s) Balanço disponível: NÃO
Últimas alterações a esta empresa 2026-07-14 : Poderes de decisão
Empresas próximas 0 Km | OUTRA, LDA</p></body></html>
"""

CRIPTOESEMPIO_HTML = """
<html><head><meta name="robots" content="noindex, nofollow"></head>
<body><h1>Cripto Esempio</h1>
<p>Atua no mercado de arbitragem de criptomoedas.</p>
<a href="/area-clientes">Área de clientes</a>
<p>Aceda à sua conta através da plataforma.</p></body></html>
"""

NORMAL_HTML = """
<html><head><title>Banca Esempio</title></head><body>
<h1>Banca Esempio</h1><a href="/login">Area clienti</a>
<p>Conti correnti e carte. P.IVA IT01234567890.</p></body></html>
"""


class FakeResponse:
    def __init__(self, text: str, status: int = 200) -> None:
        self.text = text
        self.body = text.encode()
        self.status = status
        self.headers: dict[str, str] = {}
        self.error = ""
        self.url = ""


class FakeHttp:
    def __init__(self, pages: dict[str, str]) -> None:
        self.pages = pages

    def get(self, url: str, headers=None) -> FakeResponse:
        for fragment, text in self.pages.items():
            if fragment in url:
                return FakeResponse(text)
        return FakeResponse("not found", 404)


class RegulatorsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = RegulatorsSource(
            FakeHttp({"CASPS.csv": CASPS_CSV, "NCASP.csv": NCASP_CSV})
        )

    def test_authorized_by_domain(self) -> None:
        result = self.source.search("bancoexemplo.example")
        self.assertTrue(result.ok)
        self.assertEqual(result.data["authorized_count"], 1)
        self.assertEqual(result.data["non_compliant_count"], 0)

    def test_consob_warning_by_domain(self) -> None:
        result = self.source.search("truffacripto2.example")
        self.assertEqual(result.data["non_compliant_count"], 1)
        self.assertEqual(len(result.data["consob_warnings"]), 1)

    def test_absent_everywhere(self) -> None:
        result = self.source.search("cripto-esempio.com")
        self.assertEqual(result.data["authorized_count"], 0)
        self.assertEqual(result.data["non_compliant_count"], 0)
        self.assertIn("non prova un illecito", result.data["_note"])

    def test_name_search_no_single_word_false_positive(self) -> None:
        result = self.source.search("bank")
        self.assertEqual(result.data["authorized_count"], 0)


class PortugalRegistryTests(unittest.TestCase):
    def test_nif_checksum(self) -> None:
        self.assertTrue(valid_pt_nif("500000000"))
        self.assertFalse(valid_pt_nif("500000001"))

    def test_parse_einforma(self) -> None:
        parsed = parse_einforma_page(EINFORMA_HTML, "500000000")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["name"], "CRIPTO ESEMPIO, UNIPESSOAL, LDA")
        self.assertEqual(parsed["postal_code"], "1000-001")
        self.assertEqual(parsed["cae"], "62100")
        self.assertEqual(parsed["age_years"], 0)
        self.assertEqual(
            parsed["recent_changes"],
            [{"date": "2026-07-14", "change": "Poderes de decisão"}],
        )
        # Campi non gratuiti: dichiarati vuoti, mai inventati.
        self.assertEqual(parsed["managers"], [])
        self.assertIsNone(parsed["capital"])

    def test_parse_not_found(self) -> None:
        self.assertIsNone(
            parse_einforma_page("<html>eInforma</html>", "599999999")
        )


class TargetRecognitionTests(unittest.TestCase):
    def test_pt_nif_not_phone(self) -> None:
        self.assertEqual(classify_target("500000000"), "nif_pt")
        self.assertTrue(is_pt_nif_target("500000000"))

    def test_spanish_phone_stays_phone(self) -> None:
        self.assertEqual(classify_target("612345678"), "phone")
        self.assertEqual(classify_target("+393330000000"), "phone")

    def test_bad_checksum_not_nif(self) -> None:
        self.assertFalse(is_pt_nif_target("500000001"))


class RedFlagTests(unittest.TestCase):
    def test_cripto_esempio_combination(self) -> None:
        flags = analyze_content_red_flags(CRIPTOESEMPIO_HTML)
        self.assertTrue(flags["noindex"])
        self.assertTrue(flags["nofollow"])
        self.assertTrue(flags["client_area"])
        self.assertTrue(flags["crypto_arbitrage"])
        self.assertTrue(flags["crypto_services_mentioned"])

    def test_normal_site_login_only(self) -> None:
        flags = analyze_content_red_flags(NORMAL_HTML)
        self.assertFalse(flags["noindex"])
        self.assertTrue(flags["client_area"])
        self.assertFalse(flags["crypto_arbitrage"])
        self.assertFalse(flags["return_promise"])

    def test_return_promise_languages(self) -> None:
        for text in (
            "Rendimenti garantiti ogni mese",
            "Guaranteed returns with crypto",
            "Retornos garantidos mensais",
            "Rendimientos garantizados",
        ):
            flags = analyze_content_red_flags(f"<p>{text}</p>")
            self.assertTrue(flags["return_promise"], text)

    def test_no_false_arbitrage_without_crypto(self) -> None:
        flags = analyze_content_red_flags(
            "<p>Arbitraggio calcistico e regolamento sportivo.</p>"
        )
        self.assertFalse(flags["crypto_arbitrage"])


def _domain_report(flags: dict, regulators: dict) -> dict:
    return {
        "target": "cripto-esempio.com",
        "type": "domain",
        "http_fingerprint": {"content_red_flags": flags},
        "regulators": regulators,
        "site_findings": [
            f.to_dict()
            for f in scan_findings(
                {
                    "http_fingerprint": {"content_red_flags": flags},
                }
            )
        ],
    }


class VerdictConcreteProofTests(unittest.TestCase):
    def test_cripto_esempio_combination_scores(self) -> None:
        flags = analyze_content_red_flags(CRIPTOESEMPIO_HTML)
        report = _domain_report(
            flags,
            {"authorized_casp": [], "non_compliant": []},
        )
        verdict = compute_verdict(report)
        # v0.16 cap regolatorio: noindex 8 + gruppo crypto/CASP cap 30 = 38
        self.assertEqual(verdict["score"], 38)
        self.assertIn(verdict["verdict"], ("SOSPETTO", "ALTO RISCHIO"))
        reasons = " ".join(verdict["reasons"])
        self.assertIn("CASP", reasons)

    def test_normal_login_site_does_not_explode(self) -> None:
        flags = analyze_content_red_flags(NORMAL_HTML)
        report = _domain_report(
            flags,
            {"authorized_casp": [], "non_compliant": []},
        )
        verdict = compute_verdict(report)
        self.assertLessEqual(verdict["score"], 5)

    def test_regulator_warning_strong(self) -> None:
        flags = analyze_content_red_flags(NORMAL_HTML)
        report = _domain_report(
            flags,
            {
                "authorized_casp": [],
                "non_compliant": [
                    {
                        "authority": "CONSOB",
                        "decision_date": "2026-11-01",
                    }
                ],
            },
        )
        verdict = compute_verdict(report)
        self.assertGreaterEqual(verdict["score"], 40)

    def test_casp_authorized_trust(self) -> None:
        flags = analyze_content_red_flags(CRIPTOESEMPIO_HTML)
        report = _domain_report(
            flags,
            {
                "authorized_casp": [{"authority": "Banco de Portugal"}],
                "non_compliant": [],
            },
        )
        verdict = compute_verdict(report)
        reasons = " ".join(verdict.get("reasons", []))
        self.assertNotIn("assenza", reasons.lower())


if __name__ == "__main__":
    unittest.main()
