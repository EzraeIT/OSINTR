"""Pivot dai registri per telefono / email / persona (punto C).

I collegamenti telefono -> società e nome -> socio esistono solo nei dati
di registro *già raccolti* in precedenza: non esiste un lookup inverso
pubblico telefono -> CNPJ, email -> CNPJ o nome -> società, quindi lo
scanner non interroga mai i registri e confronta il target con i report
salvati nella stessa cartella di output.

Dati ESEMPIO reali già noti e pubblici nell'indagine (usati come fixture, senza
nuove scansioni di rete): il telefono +558530000001 è il numero registrato
(``ddd_telefone_1`` = "8530000001") di 123 EXEMPLO PARTICIPACOES LTDA
(CNPJ 44.555.666/0001-81) e di LOTTERIA ESEMPIO EXEMPLO SPE LTDA
(CNPJ 33.444.555/0001-81). Il resto dei dati è sintetico.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from osintr.domain.targets import acquire_targets, classify
from osintr.scanners._common import ScannerServices
from osintr.scanners.email import EmailScanner
from osintr.scanners.person import PersonScanner
from osintr.scanners.phone import PhoneScanner
from osintr.scanners.registry_pivot import (
    attach_registry_pivot,
    domain_links,
    load_prior_reports,
    registry_links_for_target,
    whois_organization,
)
from osintr.sources._common import ok_result
from osintr.validation.phone import (
    analyze_number_type,
    parse_phone_number,
)

PHONE = "+558530000001"
CNPJ_369 = "44.555.666/0001-81"
CNPJ_CEARA_SPE = "33.444.555/0001-81"
CNPJ_SPE = "22.333.444/0001-81"
EMAIL = "amministrazione@yahpo.com.br"
DOMAIN = "yahpo.com.br"
ADMIN = "ANA ESEMPIO LIMA"


def _cnpj_report(cnpj, company, phone=None, socios=()):
    registry = {
        "found": True,
        "name": company,
        "razao_social": company,
        "situacao_cadastral": "ATIVA",
        "socios": [
            {"nome": name, "qualificacao": role} for name, role in socios
        ],
    }
    raw = {}
    if phone is not None:
        raw["brasilapi_cnpj"] = {"ddd_telefone_1": phone}
    return {
        "target": cnpj,
        "type": "cnpj",
        "target_raw": cnpj,
        "target_normalized": cnpj,
        "scanned_at": "2026-12-10T10:00:00+00:00",
        "company_registry": registry,
        "raw_sources": raw,
        "source_status": {"brasilapi_cnpj": {"status": "ok"}},
        "errors": [],
        "findings": [],
    }


def _domain_report(domain, emails=()):
    return {
        "target": domain,
        "type": "domain",
        "target_raw": domain,
        "target_normalized": domain,
        "scanned_at": "2026-12-10T10:05:00+00:00",
        "http_fingerprint": {"emails_found": list(emails)},
        "source_status": {"http_fingerprint": {"status": "ok"}},
        "errors": [],
        "findings": [],
    }


def _phone_report(phone):
    return {
        "target": phone,
        "type": "phone",
        "target_raw": phone,
        "target_normalized": phone,
        "scanned_at": "2026-12-10T09:00:00+00:00",
        "source_status": {"phone_analysis": {"status": "ok"}},
        "errors": [],
        "findings": [],
    }


def _target(raw):
    return classify(acquire_targets(raw)[0])


class _FixtureDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name, report):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False)
        return path

    def _write_caso_registry(self):
        self._write(
            "44555666000181_20261210_100000.json",
            _cnpj_report(
                CNPJ_369,
                "123 EXEMPLO PARTICIPACOES LTDA",
                "8530000001",
                [(ADMIN, "Sócio-Administrador")],
            ),
        )
        self._write(
            "33444555000181_20261210_100100.json",
            _cnpj_report(
                CNPJ_CEARA_SPE,
                "LOTTERIA ESEMPIO EXEMPLO SPE LTDA",
                "8530000001",
                [(ADMIN, "Sócio-Administrador")],
            ),
        )
        self._write(
            "22333444000181_20261210_100200.json",
            _cnpj_report(
                CNPJ_SPE, "LOTTERIA ESEMPIO SPE LTDA", "000000000000",
                [(ADMIN, "Sócio-Administrador")],
            ),
        )


class TestLoadPriorReports(_FixtureDir):
    def test_empty_dir_means_no_archive(self):
        self.assertEqual(load_prior_reports(self.dir), {})
        self.assertEqual(load_prior_reports("/cartella/che/non/esiste"), {})
        self.assertEqual(load_prior_reports(None), {})

    def test_loads_latest_report_per_target(self):
        self._write_caso_registry()
        reports = load_prior_reports(self.dir)
        self.assertEqual(
            sorted(reports),
            sorted([CNPJ_369, CNPJ_CEARA_SPE, CNPJ_SPE]),
        )
        self.assertEqual(
            reports[CNPJ_369]["company_registry"]["razao_social"],
            "123 EXEMPLO PARTICIPACOES LTDA",
        )


class TestRegistryLinksPhone(_FixtureDir):
    def test_caso_phone_links_both_companies_strong(self):
        self._write_caso_registry()
        prior = load_prior_reports(self.dir)
        links = registry_links_for_target(_target(PHONE), prior)
        self.assertEqual(len(links), 1)
        link = links[0]
        self.assertEqual(link["type"], "Telefono")
        self.assertEqual(link["value"], "558530000001")
        self.assertEqual(link["strength"], "strong")
        self.assertEqual(
            link["linked_targets"], sorted([CNPJ_369, CNPJ_CEARA_SPE])
        )
        companies = sorted({e["company"] for e in link["linked"]})
        self.assertEqual(
            companies,
            [
                "123 EXEMPLO PARTICIPACOES LTDA",
                "LOTTERIA ESEMPIO EXEMPLO SPE LTDA",
            ],
        )
        # Ogni collegamento cita il file del report precedente.
        self.assertTrue(
            all(e["source_file"].endswith(".json") for e in link["linked"])
        )

    def test_placeholder_phone_never_links(self):
        self._write_caso_registry()
        prior = load_prior_reports(self.dir)
        # Il segnaposto "000000000000" del terzo CNPJ non genera collegamenti.
        self.assertEqual(
            registry_links_for_target(_target("+550000000000"), prior), []
        )

    def test_self_rescan_does_not_link_to_itself(self):
        self._write_caso_registry()
        self._write("_558530000001_20261210_090000.json", _phone_report(PHONE))
        prior = load_prior_reports(self.dir)
        links = registry_links_for_target(_target(PHONE), prior)
        self.assertEqual(len(links), 1)
        self.assertNotIn(PHONE, links[0]["linked_targets"])

    def test_no_registry_data_means_no_link(self):
        self._write("yahpo.com.br_20261210_100500.json", _domain_report(DOMAIN))
        prior = load_prior_reports(self.dir)
        self.assertEqual(registry_links_for_target(_target(PHONE), prior), [])

    def test_unknown_phone_has_no_link(self):
        self._write_caso_registry()
        prior = load_prior_reports(self.dir)
        self.assertEqual(
            registry_links_for_target(_target("+5585990000002"), prior), []
        )


class TestRegistryLinksEmailPerson(_FixtureDir):
    def test_email_found_on_prior_domain_links_strong(self):
        self._write("yahpo.com.br_20261210_100500.json",
                    _domain_report(DOMAIN, [EMAIL]))
        prior = load_prior_reports(self.dir)
        links = registry_links_for_target(_target(EMAIL), prior)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["strength"], "strong")
        self.assertEqual(links[0]["linked_targets"], [DOMAIN])

    def test_domain_links_match_prior_domain_report(self):
        self._write("yahpo.com.br_20261210_100500.json",
                    _domain_report(DOMAIN, [EMAIL]))
        prior = load_prior_reports(self.dir)
        matches = domain_links(DOMAIN, prior)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["linked_target"], DOMAIN)

    def test_person_name_matches_company_admin_weak(self):
        self._write_caso_registry()
        prior = load_prior_reports(self.dir)
        links = registry_links_for_target(_target("Ana Esempio Lima"), prior)
        self.assertEqual(len(links), 1)
        link = links[0]
        self.assertEqual(link["type"], "Nome persona")
        self.assertEqual(link["strength"], "weak")
        self.assertEqual(
            link["linked_targets"], sorted([CNPJ_369, CNPJ_CEARA_SPE, CNPJ_SPE])
        )

    def test_unknown_person_has_no_link(self):
        self._write_caso_registry()
        prior = load_prior_reports(self.dir)
        self.assertEqual(
            registry_links_for_target(_target("Mario Esempio"), prior), []
        )


class TestWhoisOrganization(unittest.TestCase):
    def test_parses_registrant_organization(self):
        self.assertEqual(
            whois_organization(
                {"raw": "Domain Name: YAHPO.COM.BR\nRegistrant Organization: YAHPO LTDA\n"}
            ),
            "YAHPO LTDA",
        )

    def test_ignores_privacy_redaction(self):
        self.assertIsNone(
            whois_organization({"raw": "Registrant Organization: REDACTED FOR PRIVACY\n"})
        )

    def test_missing_raw_returns_none(self):
        self.assertIsNone(whois_organization(None))
        self.assertIsNone(whois_organization({}))


class TestBrazilPhoneValidation(unittest.TestCase):
    def test_brazil_number_parses_e164(self):
        parsed = parse_phone_number(PHONE)
        self.assertEqual(parsed.e164, "+558530000001")
        self.assertEqual(parsed.country_code, "55")
        self.assertEqual(parsed.country, "Brasile")

    def test_brazil_fixed_line_type(self):
        # DDD 85 + 8 cifre: linea fissa.
        self.assertEqual(
            analyze_number_type(parse_phone_number(PHONE))["type"], "fisso"
        )

    def test_brazil_mobile_type(self):
        # DDD 11 + 9 cifre con 9 iniziale: mobile.
        self.assertEqual(
            analyze_number_type(parse_phone_number("+5511987654321"))["type"],
            "mobile",
        )


class _FakeInfra:
    """Infrastruttura finta: WHOIS + reputazione senza rete."""

    def whois(self, domain):
        return ok_result(
            "whois",
            {"raw": f"Domain Name: {domain.upper()}\nRegistrant Organization: YAHPO LTDA\n"},
        )

    def virustotal(self, target):
        return ok_result("virustotal", {"malicious": 0, "harmless": 70})

    def otx(self, target):
        return ok_result("otx", {"pulse_count": 0})

    def urlscan_search(self, domain):
        return ok_result("urlscan_search", {"results": []})


class TestScannerIntegration(_FixtureDir):
    def test_phone_scanner_finds_caso_link_from_prior_registry(self):
        self._write_caso_registry()
        services = ScannerServices(prior_reports_dir=self.dir)
        result = PhoneScanner(services).scan(_target(PHONE))
        pivot = result["registry_pivot"]
        self.assertEqual(pivot["prior_reports_checked"], 3)
        self.assertEqual(len(pivot["links"]), 1)
        self.assertEqual(pivot["links"][0]["strength"], "strong")
        self.assertEqual(
            pivot["links"][0]["linked_targets"],
            sorted([CNPJ_369, CNPJ_CEARA_SPE]),
        )
        self.assertEqual(result["source_status"]["registry_pivot"]["status"], "ok")
        codes = [f["code"] for f in result["findings"]]
        self.assertIn("REGISTRY_PIVOT_LINK", codes)
        finding = next(
            f for f in result["findings"] if f["code"] == "REGISTRY_PIVOT_LINK"
        )
        self.assertIn("123 EXEMPLO PARTICIPACOES LTDA", finding["detail"])
        self.assertIn("LOTTERIA ESEMPIO EXEMPLO SPE LTDA", finding["detail"])

    def test_phone_scanner_without_prior_dir_skips_pivot_explicitly(self):
        result = PhoneScanner(ScannerServices()).scan(_target(PHONE))
        pivot = result["registry_pivot"]
        self.assertEqual(pivot["links"], [])
        self.assertIn("non nota allo scanner", pivot["_note"])
        self.assertEqual(
            result["source_status"]["registry_pivot"]["status"], "skipped"
        )

    def test_phone_scanner_empty_archive_reports_no_registry_data(self):
        services = ScannerServices(prior_reports_dir=self.dir)
        result = PhoneScanner(services).scan(_target(PHONE))
        self.assertEqual(result["registry_pivot"]["links"], [])
        self.assertIn("nessun report precedente", result["registry_pivot"]["_note"])

    def test_phone_validation_fallback_when_phonenumbers_missing(self):
        # In questo ambiente 'phonenumbers' non è installata: la validazione
        # stdlib deve comunque validare il numero brasiliano.
        try:
            import phonenumbers  # noqa: F401
        except ImportError:
            services = ScannerServices(prior_reports_dir=self.dir)
            result = PhoneScanner(services).scan(_target(PHONE))
            self.assertEqual(
                result["source_status"]["phone_analysis"]["status"], "error"
            )
            validation = result["phone_validation"]
            self.assertEqual(validation["e164"], "+558530000001")
            self.assertEqual(validation["country"], "Brasile")
            self.assertEqual(
                result["source_status"]["phone_validation"]["status"], "ok"
            )
        else:
            self.skipTest("phonenumbers installata: fallback non attivo")

    def test_email_scanner_domain_pivot_declares_company(self):
        services = ScannerServices(
            infrastructure=_FakeInfra(), prior_reports_dir=self.dir
        )
        result = EmailScanner(services).scan(_target(EMAIL))
        pivot = result["domain_pivot"]
        self.assertEqual(pivot["domain"], DOMAIN)
        self.assertEqual(pivot["declares_company"], "YAHPO LTDA")
        self.assertEqual(result["source_status"]["domain_pivot"]["status"], "ok")
        self.assertEqual(
            result["domain_whois"]["raw"].splitlines()[1],
            "Registrant Organization: YAHPO LTDA",
        )
        self.assertEqual(result["domain_virustotal"]["malicious"], 0)

    def test_email_scanner_domain_pivot_without_infra(self):
        services = ScannerServices(prior_reports_dir=self.dir)
        result = EmailScanner(services).scan(_target(EMAIL))
        self.assertEqual(result["domain_pivot"]["domain"], DOMAIN)
        self.assertIsNone(result["domain_pivot"]["declares_company"])
        # Lo stato è indicizzato per source_id ("whois"), i dati per chiave.
        self.assertEqual(result["source_status"]["whois"]["status"], "skipped")
        self.assertIn("domain_whois", result)

    def test_person_scanner_finds_weak_admin_link(self):
        self._write_caso_registry()
        services = ScannerServices(prior_reports_dir=self.dir)
        result = PersonScanner(services).scan(_target("Ana Esempio Lima"))
        links = result["registry_pivot"]["links"]
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["strength"], "weak")
        finding = next(
            f for f in result["findings"] if f["code"] == "REGISTRY_PIVOT_LINK"
        )
        self.assertEqual(finding["confidence"], "weak")
        self.assertIn("omonimo", finding["detail"])

    def test_attach_pivot_direct_call(self):
        self._write_caso_registry()
        prior = load_prior_reports(self.dir)
        data: dict = {}
        statuses: dict = {}
        errors: list = []
        findings: list = []
        attach_registry_pivot(
            _target(PHONE),
            data,
            statuses,
            errors,
            findings,
            ScannerServices(prior_reports_dir=self.dir),
        )
        self.assertEqual(len(data["registry_pivot"]["links"]), 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(statuses["registry_pivot"]["status"], "ok")


if __name__ == "__main__":
    unittest.main()
