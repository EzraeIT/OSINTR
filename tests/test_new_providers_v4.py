"""Test del secondo giro INT da dati pubblici (12 dicembre 2026, v0.5.0).

OpenSky (voli ADS-B), AIS Open Waters (navi), OpenCelliD (celle,
dormiente senza chiave gratuita), CISA KEV + EPSS, SEC EDGAR,
Eurostat/INE e ampliamento TECHINT. Provider verificati dal vivo dal
VM prima dell'integrazione (OpenCelliD solo fino al 401 senza chiave:
la chiave gratuita la crea l'utente); qui solo HTTP fittizio, nessuna
rete, nessuna chiave reale (solo "TEST-KEY-NON-REALE").
"""

from __future__ import annotations

import argparse
import unittest

from osintr.analysis.content import detect_technologies
from osintr.analysis.verdict import compute_verdict
from osintr.cli_new import build_new_parser
from osintr.config import ACTIVE_CONFIG_KEYS, CONFIG_KEYS
from osintr.domain.targets import Target, TargetType
from osintr.infrastructure.network import fingerprint_website
from osintr.scanners._common import ScannerServices
from osintr.scanners.company import CompanyScanner
from osintr.sources.ais import AisSource
from osintr.sources.edgar import EdgarSource
from osintr.sources.http_client import PROXY_ALLOWLIST
from osintr.sources.infrastructure import (
    InfrastructureConfig,
    InfrastructureSources,
)
from osintr.sources.kev_epss import KevEpssSource
from osintr.sources.opencellid import OpenCellIdConfig, OpenCellIdSource
from osintr.sources.opensky import OpenSkySource
from osintr.sources.statistics import StatisticsSource
from osintr.testing.fakes import FakeHttp, hermetic_infrastructure_kwargs

FAKE_KEY = "TEST-KEY-NON-REALE"


def _infra(http: FakeHttp, **kwargs) -> InfrastructureSources:
    return InfrastructureSources(
        http, config=InfrastructureConfig(**kwargs),
        **hermetic_infrastructure_kwargs(),
    )


class TestOpenSky(unittest.TestCase):
    def test_volo_per_icao24(self):
        http = FakeHttp()
        http.add(
            "https://opensky-network.org/api/states/all?icao24=4ca242",
            {
                "time": 1797081695,
                "states": [[
                    "4ca242", "RYR55PV ", "Ireland", 1797081695,
                    1797081695, 12.4429, 42.1562, 1920.24, False,
                    129.67, 169.72, -1.95, None, 1973.58, "1000",
                    False, 0,
                ]],
            },
        )
        result = OpenSkySource(http).by_icao24("4CA242")
        self.assertTrue(result.ok)
        flight = result.data["flights"][0]
        self.assertEqual(flight["callsign"], "RYR55PV")
        self.assertEqual(flight["origin_country"], "Ireland")
        self.assertEqual(result.data["count"], 1)

    def test_icao24_non_valido(self):
        result = OpenSkySource(FakeHttp()).by_icao24("xyz")
        self.assertFalse(result.ok)
        self.assertIn("ICAO24", result.status.error)

    def test_bbox_e_filtro_callsign(self):
        http = FakeHttp()
        http.add(
            "https://opensky-network.org/api/states/all",
            {
                "time": 1,
                "states": [
                    ["aaaaaa", "ABC123", "Italy"] + [None] * 14,
                    ["bbbbbb", "XYZ999", "Spain"] + [None] * 14,
                ],
            },
            exact=False,
        )
        result = OpenSkySource(http).by_bbox(
            41.0, 12.0, 42.0, 13.0, callsign="abc123"
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.data["count"], 1)
        self.assertEqual(result.data["total_before_callsign_filter"], 2)

    def test_bbox_non_valido(self):
        result = OpenSkySource(FakeHttp()).by_bbox(42.0, 12.0, 41.0, 13.0)
        self.assertFalse(result.ok)


class TestAis(unittest.TestCase):
    def _http(self) -> FakeHttp:
        http = FakeHttp()
        http.add(
            "https://ais.openwaters.io/v1/vessels",
            {
                "type": "FeatureCollection",
                "attribution": {"aishub": "Open Waters AIS. AISHub"},
                "features": [{
                    "type": "Feature",
                    "id": 224583000,
                    "geometry": {
                        "type": "Point",
                        "coordinates": [-0.978, 37.596],
                    },
                    "properties": {
                        "mmsi": 224583000,
                        "name": "CLARA CAMPOAMOR",
                        "flag": "ES",
                        "imo": 9338022,
                        "sog": 0,
                        "seen": "2026-12-12T13:16:15Z",
                        "source": "aishub",
                    },
                }],
            },
            exact=False,
        )
        return http

    def test_nave_per_mmsi(self):
        result = AisSource(self._http()).by_mmsi("224583000")
        self.assertTrue(result.ok)
        vessel = result.data["vessels"][0]
        self.assertEqual(vessel["name"], "CLARA CAMPOAMOR")
        self.assertAlmostEqual(vessel["latitude"], 37.596)

    def test_mmsi_non_valido(self):
        result = AisSource(FakeHttp()).by_mmsi("123")
        self.assertFalse(result.ok)
        self.assertIn("MMSI", result.status.error)

    def test_bbox_troppo_grande_anonimo(self):
        result = AisSource(FakeHttp()).by_bbox(30.0, -10.0, 50.0, 20.0)
        self.assertFalse(result.ok)
        self.assertIn("100", result.status.error)

    def test_ricerca_nome(self):
        result = AisSource(self._http()).search_name("CLARA")
        self.assertTrue(result.ok)
        self.assertEqual(result.data["count"], 1)


class TestOpenCellId(unittest.TestCase):
    def test_dormiente_senza_chiave(self):
        result = OpenCellIdSource(FakeHttp()).cell(222, 1, 100, 200)
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("OPENCELLID_API_KEY", result.status.reason)

    def test_cella_con_chiave_fittizia(self):
        http = FakeHttp()
        http.add(
            "https://opencellid.org/cell/get",
            {
                "lat": 41.9028, "lon": 12.4964, "range": 1000,
                "samples": 42, "radio": "LTE", "cellid": 200,
                "lac": 100, "mcc": 222, "mnc": 1,
            },
            exact=False,
        )
        result = OpenCellIdSource(
            http, OpenCellIdConfig(api_key=FAKE_KEY)
        ).cell(222, 1, 100, 200)
        self.assertTrue(result.ok)
        self.assertTrue(result.data["found"])
        self.assertEqual(result.data["cell"]["samples"], 42)
        self.assertIn(FAKE_KEY, http.calls[0])

    def test_cella_assente_non_errore(self):
        http = FakeHttp()
        http.add(
            "https://opencellid.org/cell/get",
            {"error": "Cell not found", "code": 1},
            exact=False,
        )
        result = OpenCellIdSource(
            http, OpenCellIdConfig(api_key=FAKE_KEY)
        ).cell(222, 1, 100, 999)
        self.assertTrue(result.ok)
        self.assertFalse(result.data["found"])

    def test_area(self):
        http = FakeHttp()
        http.add(
            "https://opencellid.org/cell/getInArea",
            {
                "count": 1,
                "cells": [{
                    "lat": 41.9, "lon": 12.5, "radio": "GSM",
                    "cellid": 1, "lac": 2, "mcc": 222, "mnc": 1,
                }],
            },
            exact=False,
        )
        result = OpenCellIdSource(
            http, OpenCellIdConfig(api_key=FAKE_KEY)
        ).in_area(41.8, 12.4, 42.0, 12.6)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["count"], 1)


class TestKevEpss(unittest.TestCase):
    def _http(self) -> FakeHttp:
        http = FakeHttp()
        http.add(
            "https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json",
            {
                "catalogVersion": "2026.12.11",
                "count": 1,
                "vulnerabilities": [{
                    "cveID": "CVE-2021-44228",
                    "vendorProject": "Apache",
                    "product": "Log4j2",
                    "vulnerabilityName": "Apache Log4j2 RCE",
                    "dateAdded": "2021-12-10",
                    "dueDate": "2021-12-24",
                    "knownRansomwareCampaignUse": "Known",
                    "shortDescription": "RCE via JNDI.",
                }],
            },
        )
        http.add(
            "https://api.first.org/data/v1/epss",
            {
                "status": "OK",
                "data": [{
                    "cve": "CVE-2021-44228",
                    "epss": "0.99999",
                    "percentile": "1.0",
                    "date": "2026-12-11",
                }],
            },
            exact=False,
        )
        return http

    def test_cve_in_kev_con_epss(self):
        result = KevEpssSource(self._http()).lookup("cve-2021-44228")
        self.assertTrue(result.ok)
        self.assertEqual(result.data["count"], 1)
        hit = result.data["known_exploited"][0]
        self.assertEqual(hit["vendor"], "Apache")
        self.assertAlmostEqual(hit["epss"], 0.99999)

    def test_cve_non_in_kev(self):
        result = KevEpssSource(self._http()).lookup("CVE-2099-0001")
        self.assertTrue(result.ok)
        self.assertEqual(result.data["count"], 0)

    def test_cve_non_valida(self):
        result = KevEpssSource(FakeHttp()).lookup("non-una-cve")
        self.assertFalse(result.ok)

    def test_check_lista_vuota_non_scarica_catalogo(self):
        http = FakeHttp()
        result = KevEpssSource(http).check([])
        self.assertTrue(result.ok)
        self.assertEqual(http.calls, [])

    def test_verdetto_kev_piu_15_una_volta(self):
        report = {
            "target": "example.com",
            "target_type": "domain",
            "source_status": {},
            "kev": {
                "known_exploited": [
                    {"cve": "CVE-2021-44228"},
                    {"cve": "CVE-2021-45046"},
                ]
            },
        }
        verdict = compute_verdict(report)
        self.assertEqual(verdict["score"], 15)
        self.assertTrue(
            any("KEV" in reason for reason in verdict["reasons"])
        )


class TestEdgar(unittest.TestCase):
    ATOM = """<?xml version="1.0" encoding="ISO-8859-1" ?>
<feed xmlns="http://www.w3.org/2005/Atom">
<entry><content type="text/xml"><company-info>
<name>APPLE INC</name><cik>0000320193</cik><sic>3571</sic>
<state>CA</state><state-of-incorporation>CA</state-of-incorporation>
</company-info></content></entry></feed>"""

    def test_ricerca_per_nome(self):
        http = FakeHttp()
        http.add(
            "https://www.sec.gov/cgi-bin/browse-edgar",
            self.ATOM,
            exact=False,
        )
        result = EdgarSource(http).search("Apple")
        self.assertTrue(result.ok)
        company = result.data["companies"][0]
        self.assertEqual(company["name"], "APPLE INC")
        self.assertEqual(company["cik"], 320193)

    def test_submissions(self):
        http = FakeHttp()
        http.add(
            "https://data.sec.gov/submissions/CIK0000320193.json",
            {
                "name": "Apple Inc.",
                "tickers": ["AAPL"],
                "exchanges": ["Nasdaq"],
                "sic": "3571",
                "sicDescription": "Electronic Computers",
                "stateOfIncorporation": "CA",
                "addresses": {
                    "business": {"city": "CUPERTINO",
                                 "stateOrCountry": "CA"}
                },
                "formerNames": [{"name": "APPLE COMPUTER INC"}],
                "filings": {"recent": {
                    "form": ["10-K", "10-Q"],
                    "filingDate": ["2026-10-30", "2026-07-31"],
                    "primaryDocument": ["aapl-20260926.htm", "q.htm"],
                    "accessionNumber": ["0000320193-26-000001", "x"],
                }},
            },
        )
        result = EdgarSource(http).submissions(320193)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["tickers"], ["AAPL"])
        self.assertEqual(result.data["recent_filings"][0]["form"], "10-K")

    def test_cik_non_valido(self):
        result = EdgarSource(FakeHttp()).submissions("abc")
        self.assertFalse(result.ok)


class TestStatistics(unittest.TestCase):
    def test_eurostat_indicatori(self):
        http = FakeHttp()
        for dataset, value in (
            ("demo_pjan", 410328297),
            ("une_rt_a", 11.4),
            ("tour_occ_ninat", 505166012),
        ):
            http.add(
                "https://ec.europa.eu/eurostat/api/dissemination/"
                f"statistics/1.0/data/{dataset}",
                {
                    "value": {"0": value},
                    "dimension": {
                        "time": {"category": {"index": {"2024": 0}}}
                    },
                },
                exact=False,
            )
        result = StatisticsSource(http).eurostat("es")
        self.assertTrue(result.ok)
        self.assertEqual(result.data["count"], 3)
        self.assertEqual(result.data["indicators"][0]["value"], 410328297)
        self.assertEqual(result.data["indicators"][0]["year"], "2024")

    def test_geo_non_valido(self):
        result = StatisticsSource(FakeHttp()).eurostat("Spagna!")
        self.assertFalse(result.ok)

    def test_ine_serie(self):
        http = FakeHttp()
        http.add(
            "https://servicios.ine.es/wstempus/js/ES/DATOS_SERIE/IPC206449",
            {
                "COD": "IPC206449",
                "Nombre": "Nacional. Indice general. ",
                "Data": [{"Anyo": 2021, "FK_Periodo": 12, "Valor": 1.2}],
            },
            exact=False,
        )
        result = StatisticsSource(http).ine_series("IPC206449")
        self.assertTrue(result.ok)
        self.assertEqual(result.data["points"][0]["value"], 1.2)


class TestTechint(unittest.TestCase):
    def test_nuove_firme_content(self):
        found = detect_technologies(
            {"Server": "LiteSpeed", "X-Powered-By": "Express"},
            ["laravel_session=abc"],
            '<script src="https://js.stripe.com/v3"></script>'
            '<script src="https://client.crisp.chat/l.js"></script>'
            '<link href="https://fonts.googleapis.com/css2">'
            "<div id=\"__NEXT_DATA__\"></div>",
        )
        for tech in (
            "LiteSpeed", "Express", "Laravel", "Stripe", "Crisp",
            "Google Fonts", "Next.js",
        ):
            self.assertIn(tech, found)

    def test_nuove_firme_fingerprint(self):
        fp = fingerprint_website(
            {"CF-Ray": "abc", "Server": "openresty"},
            '<script src="https://plausible.io/js/script.js"></script>'
            '<script src="https://hcaptcha.com/1/api.js"></script>',
        )
        names = fp.names()
        for tech in ("Cloudflare", "OpenResty", "Plausible", "hCaptcha"):
            self.assertIn(tech, names)

    def test_nessun_falso_positivo_generico(self):
        found = detect_technologies(
            {"Server": "custom"}, [], "<html><body>ciao</body></html>"
        )
        self.assertEqual(found, [])


class TestWiring(unittest.TestCase):
    def test_societa_edgar_nello_scanner(self):
        http = FakeHttp()
        services = ScannerServices(infrastructure=_infra(http))
        target = Target(
            "11.222.333/0001-81", "11222333000181", TargetType.CNPJ
        )
        result = CompanyScanner(services).scan(target)
        self.assertIn("edgar", result["source_status"])

    def test_infra_metodi_nuovi(self):
        infra = _infra(FakeHttp())
        for method in (
            "opensky_icao24", "ais_mmsi", "opencellid", "kev_check",
            "edgar", "statistics",
        ):
            self.assertTrue(callable(getattr(infra, method)), method)
        # OpenCelliD dormiente senza chiave anche via infrastructure.
        self.assertEqual(
            infra.opencellid(222, 1, 1, 1).status.status, "skipped"
        )


class TestConfigCliAllowlist(unittest.TestCase):
    def test_ventiquattro_chiavi_ventitre_attive(self):
        self.assertEqual(len(CONFIG_KEYS), 24)
        self.assertEqual(len(ACTIVE_CONFIG_KEYS), 23)
        names = [name for name, _, _ in CONFIG_KEYS]
        self.assertIn("OPENCELLID_API_KEY", names)

    def test_allowlist_proxy_nuovi_host(self):
        for host in (
            "opensky-network.org",
            "ais.openwaters.io",
            "opencellid.org",
            "www.cisa.gov",
            "api.first.org",
            "www.sec.gov",
            "data.sec.gov",
            "efts.sec.gov",
            "servicios.ine.es",
            "ec.europa.eu",
        ):
            self.assertIn(host, PROXY_ALLOWLIST, host)

    def test_cli_74_sottocomandi(self):
        parser = build_new_parser()
        groups: dict[str, set[str]] = {}
        total = 0
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                for name, sub in action.choices.items():
                    subs = [
                        a
                        for a in sub._actions
                        if isinstance(a, argparse._SubParsersAction)
                    ]
                    names = set(subs[0].choices) if subs else set()
                    groups[name] = names
                    total += len(names)
        self.assertEqual(total, 143)  # 90 + geo insar (0.14.0)
        for cmd in ("flight", "vessel", "stats"):
            self.assertIn(cmd, groups["geo"], cmd)
        self.assertIn("opencellid", groups["radio"])
        for cmd in ("cve", "edgar"):
            self.assertIn(cmd, groups["threat"], cmd)


if __name__ == "__main__":
    unittest.main()
