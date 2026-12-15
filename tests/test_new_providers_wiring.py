"""Test di cablaggio dei nuovi provider (lista A/B, 10 dicembre 2026).

Verifica che VirusTotal, OTX, urlscan.io, GreyNoise e favicon siano
davvero collegati allo scanner di dominio e ai comandi, e che il meteo
Open-Meteo si agganci ai geotag. Solo HTTP fittizio, nessuna rete,
nessuna chiave reale (solo "TEST-KEY-NON-REALE").
"""

from __future__ import annotations

import unittest

from osintr.cli_new import build_new_parser
from osintr.config import ACTIVE_CONFIG_KEYS, CONFIG_KEYS
from osintr.doctor import NETWORK_HOSTS
from osintr.domain.targets import Target, TargetType
from osintr.geospatial.geotags import geotags_to_records
from osintr.infrastructure.favicon import favicon_hash
from osintr.scanners._common import ScannerServices
from osintr.scanners.domain import DomainScanner
from osintr.sources.infrastructure import (
    InfrastructureConfig,
    InfrastructureSources,
)
from osintr.testing.fakes import FakeHttp, hermetic_infrastructure_kwargs

FAKE_KEY = "TEST-KEY-NON-REALE"


def _infra(http: FakeHttp, **kwargs) -> InfrastructureSources:
    return InfrastructureSources(
        http, config=InfrastructureConfig(**kwargs),
        **hermetic_infrastructure_kwargs(),
    )


def _parser_subcommands(parser):
    """Mappa gruppo -> sottocomandi del parser CLI dei nuovi moduli."""
    found: dict[str, set[str]] = {}
    for action in parser._actions:
        choices = getattr(action, "choices", None)
        if not choices:
            continue
        for name, sub in choices.items():
            subs: set[str] = set()
            for sub_action in sub._actions:
                sub_choices = getattr(sub_action, "choices", None)
                if sub_choices:
                    subs.update(sub_choices)
            found[name] = subs
    return found


class TestNuoveChiaviConfig(unittest.TestCase):
    def test_ventitre_chiavi_totali_ventidue_attive(self):
        self.assertEqual(len(CONFIG_KEYS), 24)
        self.assertEqual(len(ACTIVE_CONFIG_KEYS), 23)

    def test_nuove_chiavi_presenti_con_url(self):
        by_name = {name: (desc, url) for name, desc, url in CONFIG_KEYS}
        for name, host in (
            ("VIRUSTOTAL_API_KEY", "virustotal.com"),
            ("OTX_API_KEY", "otx.alienvault.com"),
            ("URLSCAN_API_KEY", "urlscan.io"),
            ("GREYNOISE_API_KEY", "viz.greynoise.io"),
        ):
            self.assertIn(name, by_name)
            self.assertIn(host, by_name[name][1])

    def test_doctor_controlla_anche_i_nuovi_host(self):
        for host in (
            "api.virustotal.com",
            "otx.alienvault.com",
            "urlscan.io",
            "api.greynoise.io",
        ):
            self.assertIn(host, NETWORK_HOSTS)


class TestNuoviProviderDisabilitatiSenzaChiave(unittest.TestCase):
    def setUp(self):
        self.http = FakeHttp()
        self.infra = _infra(self.http)

    def test_provider_chiave_skipped_senza_chiave_e_senza_chiamate(self):
        # urlscan_search e greynoise sono keyless (funzionano anche senza
        # chiave) e non rientrano in questo test: urlscan è coperto da
        # test_urlscan_search_keyless_ok, greynoise da test_greynoise_keyless_ok.
        for method, arg in (
            ("virustotal", "example.com"),
            ("otx", "example.com"),
        ):
            result = getattr(self.infra, method)(arg)
            self.assertEqual(result.status.status, "skipped", method)
        self.assertEqual(self.http.calls, [])

    def test_favicon_404_non_e_un_errore(self):
        self.http.add("https://example.com/favicon.ico", b"", status=404)
        result = self.infra.favicon("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertFalse(result.data["found"])


class TestNuoviProviderConChiaveFittizia(unittest.TestCase):
    def setUp(self):
        self.http = FakeHttp()

    def test_virustotal_ok_con_chiave(self):
        self.http.add(
            "https://www.virustotal.com/api/v3/domains/example.com",
            {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "harmless": 70,
                            "malicious": 0,
                            "suspicious": 0,
                            "undetected": 10,
                            "timeout": 0,
                        },
                        "last_analysis_date": 1700000000,
                        "categories": {"Web": "test"},
                        "reputation": 0,
                    }
                }
            },
        )
        infra = _infra(self.http, virustotal_api_key=FAKE_KEY)
        result = infra.virustotal("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["verdetto"], "pulito")

    def test_otx_ok_con_chiave(self):
        self.http.add(
            "https://otx.alienvault.com/api/v1/indicators/domain/example.com/general",
            {"pulse_info": {"pulses": []}},
        )
        self.http.add(
            "https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns",
            {"passive_dns": []},
        )
        infra = _infra(self.http, otx_api_key=FAKE_KEY)
        result = infra.otx("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["numero_pulse"], 0)

    def test_urlscan_search_keyless_ok(self):
        self.http.add_dynamic(
            "https://urlscan.io/api/v1/search/",
            lambda url: {"total": 1, "results": [{"_id": "x", "task": {"uuid": "u1", "url": "https://example.com", "domain": "example.com", "time": "2026-12-01T00:00:00Z"}, "page": {"domain": "example.com", "ip": "93.184.216.34", "country": "US", "server": "ECS", "asn": "AS15133"}, "verdicts": {"overall": {"malicious": False, "score": 0, "categories": [], "tags": []}}, "screenshot": "https://urlscan.io/screenshots/u1.png"}]},
        )
        infra = _infra(self.http)
        result = infra.urlscan_search("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["total"], 1)

    def test_greynoise_keyless_ok(self):
        self.http.add(
            "https://api.greynoise.io/v3/community/8.8.8.8",
            {
                "ip": "8.8.8.8",
                "noise": False,
                "riot": True,
                "classification": "benign",
                "name": "Google Public DNS",
                "link": "https://viz.greynoise.io/riot/8.8.8.8",
                "last_seen": "2026-12-01",
                "message": "Success",
            },
        )
        infra = _infra(self.http)
        result = infra.greynoise("8.8.8.8")
        self.assertEqual(result.status.status, "ok")
        self.assertTrue(result.data["riot"])

    def test_favicon_hash_ok(self):
        raw = b"FAKE-FAVICON-BYTES-1234567890"
        self.http.add("https://example.com/favicon.ico", raw)
        infra = _infra(self.http)
        result = infra.favicon("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["favicon_hash"], favicon_hash(raw))


class TestScannerDominioIncludeNuoviProvider(unittest.TestCase):
    def test_source_status_contiene_i_nuovi_provider(self):
        http = FakeHttp()
        services = ScannerServices(infrastructure=_infra(http))
        target = Target(
            raw="example.com",
            normalized="example.com",
            target_type=TargetType.DOMAIN,
        )
        result = DomainScanner(services).scan(target)
        statuses = result["source_status"]
        for source_id in (
            "virustotal",
            "otx",
            "urlscan_search",
            "favicon",
            "greynoise",
        ):
            self.assertIn(source_id, statuses, source_id)
        # Senza chiavi i provider a pagamento risultano skipped, non errori.
        # GreyNoise e' keyless, ma qui il resolver e' ermetico (nessun IP,
        # mai DNS di sistema): skipped deterministico in locale e in CI.
        # Senza mock, in CI example.com risolve su IP globale, GreyNoise
        # riceve il 404 del FakeHttp (IP non osservato) e risulta "ok".
        self.assertEqual(statuses["virustotal"]["status"], "skipped")
        self.assertEqual(statuses["otx"]["status"], "skipped")
        self.assertEqual(statuses["greynoise"]["status"], "skipped")
        self.assertFalse(
            any("api.greynoise.io" in call for call in http.calls),
            http.calls,
        )


class TestCliNuoviSottocomandi(unittest.TestCase):
    def test_media_exif_e_satellite_stac_search_esistono(self):
        groups = _parser_subcommands(build_new_parser())
        self.assertIn("exif", groups.get("media", set()))
        self.assertIn("stac-search", groups.get("satellite", set()))

    def test_movement_from_geotags_ha_flag_weather(self):
        parser = build_new_parser()
        for action in parser._actions:
            choices = getattr(action, "choices", None)
            if not choices or "movement" not in choices:
                continue
            movement = choices["movement"]
            for sub_action in movement._actions:
                sub_choices = getattr(sub_action, "choices", None)
                if sub_choices and "from-geotags" in sub_choices:
                    geotags = sub_choices["from-geotags"]
                    flags = {
                        a.dest
                        for a in geotags._actions
                        if hasattr(a, "dest")
                    }
                    self.assertIn("weather", flags)
                    return
        self.fail("sottocomando movement from-geotags non trovato")


class TestGeotagMeteo(unittest.TestCase):
    def test_meteo_allegato_ai_geotag(self):
        http = FakeHttp()
        http.add_dynamic(
            "https://archive-api.open-meteo.com/v1/archive",
            lambda url: {
                "latitude": 45.464,
                "longitude": 9.19,
                "elevation": 138.0,
                "hourly": {
                    "time": [f"2026-12-01T{h:02d}:00" for h in range(24)],
                    "temperature_2m": [5.0] * 24,
                    "precipitation": [0.0] * 24,
                    "wind_speed_10m": [9.0] * 24,
                },
            },
        )
        _records, report = geotags_to_records(
            [{"city": "Milano", "timestamp": "2026-12-01T12:00:00"}],
            weather_http=http,
        )
        self.assertEqual(len(report["records"]), 1)
        meteo = report["records"][0].get("meteo")
        self.assertIsNotNone(meteo)
        self.assertEqual(meteo.get("elevation_m"), 138.0)


if __name__ == "__main__":
    unittest.main()
