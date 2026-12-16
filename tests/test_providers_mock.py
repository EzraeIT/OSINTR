"""Test dei connettori esterni con mock HTTP (nessuna rete, nessuna chiave).

Verifica Fase 3 (2026-12-10): ogni connettore a pagamento / con chiave
viene testato in due stati — senza chiave deve restituire ``skipped``,
con chiave fittizia + ``FakeHttp`` deve parsare una risposta simulata.
Le chiavi usate qui sono stringhe fittizie ("TEST-KEY") e non valgono
contro i servizi reali: nessun connettore è testabile contro il servizio
reale finché Giorgio non inserisce le sue chiavi (vedi PROVIDER_KEYS.md).
"""

from __future__ import annotations

import unittest

from osintr.config import Config
from osintr.sources.gemini import GeminiSource
from osintr.sources.infrastructure import (
    InfrastructureConfig,
    InfrastructureSources,
)
from osintr.sources.public_web import PublicWebConfig, PublicWebSources
from osintr.sources.registries import RegistrySources
from osintr.sources.web_content import WebContentConfig, WebContentSources
from osintr.testing.fakes import FakeHttp, hermetic_infrastructure_kwargs

FAKE_KEY = "TEST-KEY-NON-REALE"


def _infra(http: FakeHttp, **kwargs) -> InfrastructureSources:
    return InfrastructureSources(
        http, config=InfrastructureConfig(**kwargs),
        **hermetic_infrastructure_kwargs(),
    )


class TestKeyedConnectorsSkippedWithoutKey(unittest.TestCase):
    """Senza chiave ogni connettore a pagamento deve saltare, non fallire."""

    def setUp(self):
        self.http = FakeHttp()
        self.infra = _infra(self.http)

    def test_abuseipdb_skipped(self):
        res = self.infra.reputation("8.8.8.8")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("ABUSEIPDB_API_KEY", res.status.reason or "")

    def test_shodan_skipped(self):
        res = self.infra.shodan("8.8.8.8")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("SHODAN_API_KEY", res.status.reason or "")

    def test_censys_skipped(self):
        res = self.infra.censys("8.8.8.8")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("CENSYS_API_TOKEN", res.status.reason or "")

    def test_netlas_skipped(self):
        res = self.infra.netlas("8.8.8.8")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("NETLAS_API_KEY", res.status.reason or "")

    def test_intelx_skipped(self):
        res = PublicWebSources(self.http).intelligence_x("example.com")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("INTELX_API_KEY", res.status.reason or "")

    def test_trade_gov_skipped(self):
        res = WebContentSources(self.http).sanctions_screening("Example Ltd")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("TRADE_GOV_API_KEY", res.status.reason or "")

    def test_gemini_skipped(self):
        res = GeminiSource(self.http, None).analyze({"a": 1}, "example.com")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("GOOGLE_API_KEY", res.status.reason or "")

    def test_registries_skipped(self):
        reg = RegistrySources(self.http)
        self.assertEqual(reg.opencorporates("Example", None).status.status, "skipped")
        self.assertEqual(reg.companies_house("Example", None).status.status, "skipped")
        self.assertEqual(reg.opensanctions("Example", None).status.status, "skipped")

    def test_no_key_no_http_call(self):
        """Senza chiave non deve partire alcuna richiesta di rete."""
        self.infra.reputation("8.8.8.8")
        self.infra.shodan("8.8.8.8")
        self.infra.censys("8.8.8.8")
        self.infra.netlas("8.8.8.8")
        self.assertEqual(self.http.calls, [])


class TestAbuseIPDBMock(unittest.TestCase):
    def test_ok_parses_score(self):
        http = FakeHttp()
        http.add(
            "https://api.abuseipdb.com/api/v2/check",
            {"data": {"abuseConfidenceScore": 85, "totalReports": 12,
                      "isWhitelisted": False, "isp": "Google LLC",
                      "countryCode": "US",
                      "lastReportedAt": "2026-12-01T00:00:00+00:00"}},
            exact=False,
        )
        res = _infra(http, abuseipdb_api_key=FAKE_KEY).reputation("8.8.8.8")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["abuse_confidence_score"], 85)
        self.assertEqual(res.data["total_reports"], 12)
        self.assertTrue(any("abuseipdb" in c for c in http.calls))

    def test_unauthorized_is_error(self):
        http = FakeHttp()
        http.add("https://api.abuseipdb.com/api/v2/check",
                 {"errors": [{"detail": "Authentication failed"}]},
                 status=401, exact=False)
        res = _infra(http, abuseipdb_api_key=FAKE_KEY).reputation("8.8.8.8")
        self.assertEqual(res.status.status, "error")


class TestShodanMock(unittest.TestCase):
    def test_ok_parses_ports_and_vulns(self):
        http = FakeHttp()
        http.add(
            "https://api.shodan.io/shodan/host/8.8.8.8",
            {"ports": [443, 80], "hostnames": ["dns.google"], "org": "Google LLC",
             "isp": "Google LLC", "country_name": "United States", "os": None,
             "tags": [], "vulns": ["CVE-2021-1234"], "data": [],
             "last_update": "2026-12-01"},
            exact=False,
        )
        res = _infra(http, shodan_api_key=FAKE_KEY).shodan("8.8.8.8")
        self.assertTrue(res.ok)
        self.assertTrue(res.data["found"])
        self.assertEqual(res.data["open_ports"], [80, 443])
        self.assertEqual(res.data["known_vulnerabilities"], ["CVE-2021-1234"])

    def test_404_means_not_found_not_error(self):
        http = FakeHttp()
        http.add("https://api.shodan.io/shodan/host/8.8.8.8", {},
                 status=404, exact=False)
        res = _infra(http, shodan_api_key=FAKE_KEY).shodan("8.8.8.8")
        self.assertTrue(res.ok)
        self.assertFalse(res.data["found"])

    def test_401_is_error(self):
        http = FakeHttp()
        http.add("https://api.shodan.io/shodan/host/8.8.8.8",
                 {"error": "Invalid API key"}, status=401, exact=False)
        res = _infra(http, shodan_api_key=FAKE_KEY).shodan("8.8.8.8")
        self.assertEqual(res.status.status, "error")

    def test_internetdb_needs_no_key(self):
        http = FakeHttp()
        http.add("https://internetdb.shodan.io/8.8.8.8",
                 {"ports": [53], "hostnames": ["dns.google"], "cpes": [],
                  "vulns": [], "tags": ["dns"]})
        res = _infra(http).shodan_internetdb("8.8.8.8")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["open_ports"], [53])


class TestCensysNetlasMock(unittest.TestCase):
    def test_censys_ok(self):
        http = FakeHttp()
        http.add(
            "https://search.censys.io/api/v2/hosts/8.8.8.8",
            {"result": {"services": [{"port": 443, "service_name": "https"}],
                       "location": {"country": "US"},
                       "autonomous_system": {"name": "Google LLC"}}},
        )
        res = _infra(http, censys_api_token=FAKE_KEY).censys("8.8.8.8")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["open_ports"], [443])
        self.assertEqual(res.data["location"], "US")

    def test_netlas_ok(self):
        http = FakeHttp()
        http.add(
            "https://app.netlas.io/api/host/8.8.8.8/",
            {"ip": "8.8.8.8", "organization": "Google LLC",
             "ports": [{"port": 53, "protocol": "dns_udp"}],
             "domains_count": 69375,
             "privacy": {"is_vpn": False, "is_proxy": False, "is_tor": False}},
        )
        res = _infra(http, netlas_api_key="TEST-KEY-NON-REALE").netlas("8.8.8.8")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["organization"], "Google LLC")
        self.assertEqual(res.data["ports_services"], [{"port": 53, "service": "dns_udp"}])

    def test_netlas_401_is_error(self):
        http = FakeHttp()
        http.add("https://app.netlas.io/api/host/8.8.8.8/",
                 {"detail": "unauthorized"}, status=401)
        res = _infra(http, netlas_api_key="TEST-KEY-NON-REALE").netlas("8.8.8.8")
        self.assertEqual(res.status.status, "error")


class TestIntelXAndTradeGovMock(unittest.TestCase):
    def test_intelx_ok(self):
        http = FakeHttp()
        http.add("https://free.intelx.io/intelligent/search",
                 {"id": "search-1", "status": 0})
        http.add(
            "https://free.intelx.io/intelligent/search/result",
            {"status": 0, "records": [
                {"name": "leak.txt", "date": "2026-01-01",
                 "bucket": "leaks", "media": 0}]},
            exact=False,
        )
        res = PublicWebSources(
            http, PublicWebConfig(intelx_api_key=FAKE_KEY)
        ).intelligence_x("example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["count"], 1)
        self.assertEqual(res.data["results"][0]["name"], "leak.txt")

    def test_trade_gov_ok(self):
        http = FakeHttp()
        http.add(
            "https://data.trade.gov/consolidated_screening_list/v1/search",
            {"results": [{"name": "Example Ltd", "source": "OFAC",
                          "programs": ["SDN"], "type": "Entity",
                          "countries": ["RU"]}]},
            exact=False,
        )
        res = WebContentSources(
            http, WebContentConfig(trade_gov_api_key=FAKE_KEY)
        ).sanctions_screening("Example Ltd")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["match_count"], 1)
        self.assertEqual(res.data["matches"][0]["source"], "OFAC")


class TestGeminiAndRegistriesMock(unittest.TestCase):
    def test_gemini_ok_first_model(self):
        http = FakeHttp()
        http.add(
            "https://generativelanguage.googleapis.com/v1beta/models/",
            {"candidates": [{"content": {"parts": [{"text": "ANALISI MOCK"}]}}]},
            exact=False,
        )
        res = GeminiSource(http, FAKE_KEY, models=("gemini-test",)).analyze(
            {"a": 1}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["analysis"], "ANALISI MOCK")
        self.assertEqual(res.data["model_used"], "gemini-test")

    def test_opencorporates_ok(self):
        http = FakeHttp()
        http.add(
            "https://api.opencorporates.com/v0.4/companies/search",
            {"results": {"companies": [
                {"company": {"name": "Example Ltd", "company_number": "123",
                             "jurisdiction_code": "gb",
                             "incorporation_date": "2020-01-01",
                             "current_status": "Active"}}]}},
            exact=False,
        )
        res = RegistrySources(http).opencorporates("Example", FAKE_KEY)
        self.assertTrue(res.ok)
        self.assertEqual(res.data[0]["name"], "Example Ltd")

    def test_companies_house_ok(self):
        http = FakeHttp()
        http.add(
            "https://api.company-information.service.gov.uk/search/companies",
            {"items": [{"title": "EXAMPLE LTD", "company_number": "123",
                        "company_status": "active",
                        "date_of_creation": "2020-01-01"}]},
            exact=False,
        )
        res = RegistrySources(http).companies_house("Example", FAKE_KEY)
        self.assertTrue(res.ok)
        self.assertEqual(res.data[0]["name"], "EXAMPLE LTD")

    def test_opensanctions_ok(self):
        http = FakeHttp()
        http.add(
            "https://api.opensanctions.org/match/default",
            {"responses": {"q1": {"results": [
                {"caption": "Example Ltd", "score": 0.9,
                 "datasets": ["ofac"], "match": True}]}}},
        )
        res = RegistrySources(http).opensanctions("Example", FAKE_KEY)
        self.assertTrue(res.ok)
        self.assertEqual(res.data["matches"][0]["name"], "Example Ltd")


class TestNoKeyServicesMock(unittest.TestCase):
    """Servizi senza chiave: NVD e ip-api devono funzionare con mock."""

    def test_nvd_by_cpe_ok(self):
        # La severità è popolata solo per le query CPE (non per keyword).
        http = FakeHttp()
        http.add(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            {"vulnerabilities": [
                {"cve": {"id": "CVE-2024-0001", "published": "2024-01-01",
                         "descriptions": [{"lang": "en", "value": "Test CVE"}],
                         "metrics": {"cvssMetricV31": [
                             {"cvssData": {"baseSeverity": "HIGH"}}]}}}]},
            exact=False,
        )
        res = _infra(http).nvd_by_cpe("cpe:/a:wordpress:wordpress:6.0")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["cve_count"], 1)
        self.assertEqual(res.data["cves"][0]["id"], "CVE-2024-0001")
        self.assertEqual(res.data["cves"][0]["severity"], "HIGH")

    def test_ip_info_ok(self):
        http = FakeHttp()
        http.add("http://ip-api.com/json/8.8.8.8",
                 {"status": "success", "country": "United States",
                  "city": "Mountain View", "isp": "Google LLC",
                  "org": "Google LLC", "as": "AS15169 Google LLC",
                  "query": "8.8.8.8"},
                 exact=False)
        res = _infra(http).ip_info("8.8.8.8")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["country"], "United States")


class TestConfigKeyLookup(unittest.TestCase):
    """Config: env prima del file, nomi chiave attesi, nessun valore reale."""

    def test_config_keys_cover_all_keyed_connectors(self):
        from osintr.config import CONFIG_KEYS
        configured = {name for name, _, _ in CONFIG_KEYS}
        for expected in ("GOOGLE_API_KEY", "ABUSEIPDB_API_KEY", "INTELX_API_KEY",
                         "ETHERSCAN_API_KEY", "TRADE_GOV_API_KEY",
                         "CENSYS_API_TOKEN", "NETLAS_API_KEY", "SHODAN_API_KEY",
                         "COMPANIES_HOUSE_KEY", "OPENSANCTIONS_API_KEY",
                         "OPENCORPORATES_API_KEY", "INSTAGRAM_SESSION_ID"):
            self.assertIn(expected, configured)

    def test_api_key_prefers_env_over_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={"SHODAN_API_KEY": "ENV-KEY"})
            cfg.save({"SHODAN_API_KEY": "FILE-KEY"})
            self.assertEqual(cfg.api_key("SHODAN_API_KEY"), "ENV-KEY")
            cfg2 = Config(directory=tmp, environ={})
            self.assertEqual(cfg2.api_key("SHODAN_API_KEY"), "FILE-KEY")
            self.assertIsNone(cfg2.api_key("ABUSEIPDB_API_KEY"))


if __name__ == "__main__":
    unittest.main()
