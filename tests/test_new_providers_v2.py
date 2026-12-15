"""Test dei nuovi provider (dicembre 2026): crt.sh, BrasilAPI (gia'
cablata, qui verificata con mock), Overpass, InternetDB, abuse.ch,
SecurityTrails, BscScan, Tronscan, Mapillary, Maigret, Sherlock,
theHarvester, Copernicus.

Solo HTTP/processi fittizi, nessuna rete, nessuna chiave reale (solo
"TEST-KEY-NON-REALE"). I test live sono in test_live.py e richiedono
OSINTR_LIVE_TESTS=1.
"""

from __future__ import annotations

import importlib.util
import os
import unittest

from osintr.analysis.verdict import DECISIVE_SOURCES, compute_verdict
from osintr.cli_new import build_new_parser
from osintr.config import ACTIVE_CONFIG_KEYS, CONFIG_KEYS
from osintr.doctor import EXTERNAL_TOOLS, NETWORK_HOSTS
from osintr.domain.targets import Target, TargetType
from osintr.ports.processes import ProcessResult
from osintr.satellite.copernicus import (
    _DownloadError,
    _stream_download,
    copernicus_search,
    raster_crop,
)
from osintr.scanners._common import ScannerServices
from osintr.scanners.domain import DomainScanner, _parse_theharvester
from osintr.scanners.username import UsernameScanner
from osintr.scanners.wallet import WalletScanner
from osintr.sources.blockchain import BlockchainSources
from osintr.sources.crtsh import CrtShSource
from osintr.sources.abusech import AbuseChConfig, AbuseChSource
from osintr.sources.explorers import (
    BscScanConfig,
    BscScanSource,
    TronScanConfig,
    TronScanSource,
)
from osintr.sources.geoint import (
    MapillaryConfig,
    MapillarySource,
    OverpassSource,
)
from osintr.sources.infrastructure import (
    InfrastructureConfig,
    InfrastructureSources,
)
from osintr.sources.securitytrails import (
    SecurityTrailsConfig,
    SecurityTrailsSource,
)
from osintr.testing.fakes import (
    FakeHttp,
    FakeRunner,
    hermetic_infrastructure_kwargs,
)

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


class TestVentitreChiaviVentidueAttive(unittest.TestCase):
    def test_conteggi(self):
        self.assertEqual(len(CONFIG_KEYS), 24)
        self.assertEqual(len(ACTIVE_CONFIG_KEYS), 23)

    def test_nuove_chiavi_presenti_con_url(self):
        by_name = {name: (desc, url) for name, desc, url in CONFIG_KEYS}
        for name, host in (
            ("ABUSECH_API_KEY", "abuse.ch"),
            ("SECURITYTRAILS_API_KEY", "securitytrails.com"),
            ("TRONSCAN_API_KEY", "tronscan.org"),
            ("MAPILLARY_API_KEY", "mapillary.com"),
        ):
            self.assertIn(name, by_name)
            self.assertIn(host, by_name[name][1])
        # BscScan usa l'API unificata Etherscan V2 (chainid=56): nessuno
        # slot chiave separato, si riusa ETHERSCAN_API_KEY.
        self.assertNotIn("BSCSCAN_API_KEY", by_name)
        self.assertIn("ETHERSCAN_API_KEY", by_name)

    def test_doctor_controlla_anche_i_nuovi_host(self):
        for host in (
            "urlhaus-api.abuse.ch",
            "api.securitytrails.com",
            "api.etherscan.io",
            "apilist.tronscanapi.com",
            "graph.mapillary.com",
            "catalogue.dataspace.copernicus.eu",
            "overpass-api.de",
        ):
            self.assertIn(host, NETWORK_HOSTS)
        self.assertNotIn("api.bscscan.com", NETWORK_HOSTS)

    def test_doctor_controlla_i_nuovi_strumenti(self):
        tools = {key for key, _desc, _rimedio in EXTERNAL_TOOLS}
        for tool in ("maigret", "sherlock", "theHarvester"):
            self.assertIn(tool, tools)


class TestCrtSh(unittest.TestCase):
    def test_sottodomini_parsati(self):
        http = FakeHttp()
        http.add(
            "https://crt.sh/?q=%25.example.com&output=json",
            [
                {
                    "common_name": "example.com",
                    "name_value": "example.com\nwww.example.com",
                },
                {
                    "common_name": "*.example.com",
                    "name_value": "*.example.com\nmail.example.com",
                },
            ],
        )
        result = CrtShSource(http).subdomains("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(
            result.data["subdomains"],
            ["example.com", "mail.example.com", "www.example.com"],
        )
        self.assertEqual(result.data["count"], 3)

    def test_ricerca_organizzazione(self):
        http = FakeHttp()
        http.add(
            "https://crt.sh/?q=LOTTERIA+ESEMPIO+LTDA&output=json",
            [
                {
                    "common_name": "banca-esempio.com.br",
                    "issuer_name": "C=US, O=GoDaddy",
                    "name_value": "banca-esempio.com.br\nwww.banca-esempio.com.br",
                    "not_before": "2024-09-08T00:00:00",
                    "not_after": "2025-09-08T00:00:00",
                }
            ],
        )
        result = CrtShSource(http).organization_search("LOTTERIA ESEMPIO LTDA")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["certificate_count"], 1)
        self.assertIn("banca-esempio.com.br", result.data["names"])
        self.assertEqual(
            result.data["certificates"][0]["issuer_name"], "C=US, O=GoDaddy"
        )


class TestAbuseCh(unittest.TestCase):
    def setUp(self):
        self.http = FakeHttp()

    def test_skipped_senza_chiave_e_senza_chiamate(self):
        result = AbuseChSource(self.http).lookup("example.com")
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("ABUSECH_API_KEY", result.status.reason or "")
        self.assertEqual(self.http.calls, [])

    def test_lookup_pulito_urlhaus_no_results_threatfox_no_result(self):
        self.http.add(
            "https://urlhaus-api.abuse.ch/v1/host/",
            {"query_status": "no_results"},
        )
        self.http.add(
            "https://threatfox-api.abuse.ch/api/v1/",
            {"query_status": "no_result", "data": []},
        )
        result = AbuseChSource(
            self.http, AbuseChConfig(api_key=FAKE_KEY)
        ).lookup("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertFalse(result.data["malicious"])
        self.assertEqual(
            result.data["servizi_controllati"], ["urlhaus", "threatfox"]
        )

    def test_lookup_malevolo_urlhaus_ok(self):
        self.http.add(
            "https://urlhaus-api.abuse.ch/v1/host/",
            {
                "query_status": "ok",
                "host": "evil.example",
                "url_count": "1",
                "urls": [
                    {
                        "url": "http://evil.example/mal.exe",
                        "url_status": "online",
                        "threat": "malware_download",
                    }
                ],
            },
        )
        self.http.add(
            "https://threatfox-api.abuse.ch/api/v1/",
            {"query_status": "no_result", "data": []},
        )
        result = AbuseChSource(
            self.http, AbuseChConfig(api_key=FAKE_KEY)
        ).lookup("evil.example")
        self.assertEqual(result.status.status, "ok")
        self.assertTrue(result.data["malicious"])
        self.assertEqual(result.data["servizi_con_riscontro"], ["urlhaus"])
        self.assertEqual(result.data["urlhaus"]["url_online"], 1)

    def test_urlhaus_solo_offline_non_e_malevolo_ma_storico(self):
        # Caso reale: example.com compare in URLhaus per URL di test di
        # honeypot (offline). Non deve risultare "noto malevolo".
        self.http.add(
            "https://urlhaus-api.abuse.ch/v1/host/",
            {
                "query_status": "ok",
                "host": "example.com",
                "firstseen": "2023-03-28 11:35:11 UTC",
                "url_count": "6",
                "urls": [
                    {
                        "url": "http://example.com/test_drop_check",
                        "url_status": "offline",
                        "threat": "malware_download",
                        "tags": ["automated", "cowrie", "honeypot"],
                    }
                ],
            },
        )
        self.http.add(
            "https://threatfox-api.abuse.ch/api/v1/",
            {"query_status": "no_result", "data": []},
        )
        result = AbuseChSource(
            self.http, AbuseChConfig(api_key=FAKE_KEY)
        ).lookup("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertFalse(result.data["malicious"])
        self.assertTrue(result.data["urlhaus"]["presente_in_db"])
        self.assertTrue(result.data["urlhaus"]["storico"])
        self.assertEqual(result.data["urlhaus"]["url_offline"], 1)
        self.assertEqual(result.data["urlhaus"]["url_online"], 0)

    def test_lookup_hash_usa_malwarebazaar(self):
        sha = "a" * 64
        self.http.add(
            "https://mb-api.abuse.ch/api/v1/",
            {
                "query_status": "ok",
                "data": [
                    {
                        "file_name": "mal.exe",
                        "file_type": "exe",
                        "signature": "Emotet",
                        "tags": ["emotet"],
                        "first_seen": "2026-01-01 00:00:00",
                    }
                ],
            },
        )
        self.http.add(
            "https://threatfox-api.abuse.ch/api/v1/",
            {"query_status": "no_result", "data": []},
        )
        result = AbuseChSource(
            self.http, AbuseChConfig(api_key=FAKE_KEY)
        ).lookup(sha)
        self.assertEqual(result.status.status, "ok")
        self.assertTrue(result.data["malicious"])
        self.assertEqual(result.data["malwarebazaar"]["firma"], "Emotet")

    def test_chiave_non_valida_401_in_italiano(self):
        self.http.add(
            "https://urlhaus-api.abuse.ch/v1/host/",
            {"query_status": "error"},
            status=401,
        )
        result = AbuseChSource(
            self.http, AbuseChConfig(api_key=FAKE_KEY)
        ).lookup("example.com")
        self.assertEqual(result.status.status, "error")
        self.assertIn("401", result.status.error or "")


class TestSecurityTrails(unittest.TestCase):
    def setUp(self):
        self.http = FakeHttp()

    def test_skipped_senza_chiave_e_senza_chiamate(self):
        result = SecurityTrailsSource(self.http).lookup("example.com")
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("SECURITYTRAILS_API_KEY", result.status.reason or "")
        self.assertEqual(self.http.calls, [])

    def test_lookup_sottodomini_e_storia_dns(self):
        self.http.add(
            "https://api.securitytrails.com/v1/domain/example.com/subdomains",
            {"subdomains": ["www", "mail", "api"]},
        )
        self.http.add(
            "https://api.securitytrails.com/v1/history/example.com/dns/a",
            {
                "records": [
                    {
                        "first_seen": "2020-01-01",
                        "last_seen": "2024-01-01",
                        "organizations": ["Example Inc"],
                        "values": [{"ip": "93.184.216.34"}],
                    }
                ]
            },
        )
        result = SecurityTrailsSource(
            self.http, SecurityTrailsConfig(api_key=FAKE_KEY)
        ).lookup("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["subdomain_count"], 3)
        self.assertIn("www.example.com", result.data["subdomains"])
        self.assertEqual(result.data["dns_history_count"], 1)
        self.assertEqual(result.data["api_queries_used"], 2)

    def test_whois_history_separata(self):
        self.http.add(
            "https://api.securitytrails.com/v1/history/example.com/whois",
            {
                "result": [
                    {
                        "date": "2020-01-01",
                        "registrarName": "Example Registrar",
                        "contactEmail": "owner@example.com",
                        "nameServers": ["ns1.example.com"],
                    }
                ]
            },
        )
        result = SecurityTrailsSource(
            self.http, SecurityTrailsConfig(api_key=FAKE_KEY)
        ).whois_history("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["record_count"], 1)
        self.assertEqual(
            result.data["history"][0]["registrar"], "Example Registrar"
        )


class TestExplorers(unittest.TestCase):
    def setUp(self):
        self.http = FakeHttp()

    def test_bscscan_skipped_senza_chiave(self):
        result = BscScanSource(self.http).account(
            "0x" + "00" * 20
        )
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("ETHERSCAN_API_KEY", result.status.reason or "")
        self.assertNotIn("BSCSCAN_API_KEY", result.status.reason or "")

    def test_bscscan_saldo_e_token(self):
        self.http.add(
            "https://api.etherscan.io/v2/api",
            {
                "status": "1",
                "message": "OK",
                "result": "1000000000000000000",
            },
            exact=False,
        )
        # La seconda chiamata (tokentx) riusa lo stesso prefisso: il
        # fake risponde con lo stesso payload (result stringa -> nessun
        # trasferimento parsato). Per testare i trasferimenti si usa
        # add_dynamic qui sotto in un secondo test.
        result = BscScanSource(
            self.http, BscScanConfig(api_key=FAKE_KEY)
        ).account("0x55d398326f99059fF775485246999027B3197955")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["balance_bnb"], 1.0)
        self.assertEqual(result.data["chain"], "bsc")
        # Endpoint unificato Etherscan V2, BNB Chain = chainid 56.
        self.assertTrue(self.http.calls)
        for call in self.http.calls:
            self.assertIn("api.etherscan.io/v2/api", call)
            self.assertIn("chainid=56", call)
            self.assertNotIn("api.bscscan.com", call)

    def test_bscscan_trasferimenti_token(self):
        def _handler(url: str):
            if "action=tokentx" in url:
                return {
                    "status": "1",
                    "message": "OK",
                    "result": [
                        {
                            "tokenSymbol": "USDT",
                            "tokenName": "Tether USD",
                            "tokenDecimal": "6",
                            "value": "2500000",
                            "from": "0x" + "11" * 20,
                            "to": "0x" + "22" * 20,
                            "timeStamp": "1700000000",
                            "hash": "0x" + "ab" * 32,
                        }
                    ],
                }
            return {"status": "1", "message": "OK", "result": "0"}

        self.http.add_dynamic("https://api.etherscan.io/v2/api", _handler)
        result = BscScanSource(
            self.http, BscScanConfig(api_key=FAKE_KEY)
        ).account("0x55d398326f99059fF775485246999027B3197955")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["token_transfer_count"], 1)
        self.assertEqual(result.data["token_transfers"][0]["token"], "USDT")
        self.assertEqual(result.data["token_transfers"][0]["value"], 2.5)

    def test_bscscan_piano_gratuito_non_copre_bnb(self):
        # Risposta reale Etherscan V2 chainid=56 con chiave gratuita
        # (verificata live senza chiave il 12 dicembre 2026).
        self.http.add(
            "https://api.etherscan.io/v2/api",
            {
                "status": "0",
                "message": "NOTOK",
                "result": (
                    "Free API access is not supported for this chain. "
                    "Please upgrade your api plan for full chain "
                    "coverage. https://etherscan.io/apis"
                ),
            },
            exact=False,
        )
        result = BscScanSource(
            self.http, BscScanConfig(api_key=FAKE_KEY)
        ).account("0x" + "00" * 20)
        self.assertEqual(result.status.status, "error")
        self.assertIn("piano gratuito", result.status.error or "")
        self.assertIn("chainid=56", result.status.error or "")

    def test_tronscan_skipped_senza_chiave(self):
        result = TronScanSource(self.http).account(
            "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
        )
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("TRONSCAN_API_KEY", result.status.reason or "")

    def test_tronscan_saldo_e_trc20(self):
        self.http.add(
            "https://apilist.tronscanapi.com/api/account",
            {
                "balance": 5000000,
                "trc20token_balances": [
                    {
                        "tokenAbbr": "USDT",
                        "tokenId": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
                        "tokenDecimal": 6,
                        "balance": "123456789",
                    }
                ],
            },
            exact=False,
        )
        self.http.add(
            "https://apilist.tronscanapi.com/api/token_trc20/transfers",
            {"token_transfers": []},
            exact=False,
        )
        result = TronScanSource(
            self.http, TronScanConfig(api_key=FAKE_KEY)
        ).account("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["balance_trx"], 5.0)
        self.assertEqual(result.data["trc20_balances"][0]["token"], "USDT")
        self.assertAlmostEqual(
            result.data["trc20_balances"][0]["balance"], 123.456789
        )


class TestGeoint(unittest.TestCase):
    def test_overpass_poi_parsati(self):
        http = FakeHttp()
        http.add(
            "https://overpass-api.de/api/interpreter",
            {
                "elements": [
                    {
                        "type": "node",
                        "id": 1,
                        "lat": 41.9028,
                        "lon": 12.4964,
                        "tags": {"amenity": "cafe", "name": "Bar Roma"},
                    },
                    {
                        "type": "way",
                        "id": 2,
                        "center": {"lat": 41.9030, "lon": 12.4960},
                        "tags": {"shop": "supermarket", "name": "Market"},
                    },
                ]
            },
            exact=False,
        )
        result = OverpassSource(http).pois(41.9028, 12.4964, 500.0)
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["count"], 2)
        self.assertEqual(result.data["poi"][0]["name"], "Bar Roma")
        self.assertEqual(result.data["categories"], {"amenity": 1, "shop": 1})

    def test_overpass_coordinate_non_valide(self):
        result = OverpassSource(FakeHttp()).pois(100.0, 200.0, 500.0)
        self.assertEqual(result.status.status, "error")

    def test_mapillary_skipped_senza_chiave(self):
        result = MapillarySource(FakeHttp()).images(41.9028, 12.4964, 500.0)
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("MAPILLARY_API_KEY", result.status.reason or "")

    def test_mapillary_immagini_parsate(self):
        http = FakeHttp()
        http.add_dynamic(
            "https://graph.mapillary.com/images",
            lambda url: {
                "data": [
                    {
                        "id": "123",
                        "computed_geometry": {
                            "type": "Point",
                            "coordinates": [12.4964, 41.9028],
                        },
                        "captured_at": 1700000000000,
                        "creator": {"username": "mapper1"},
                        "thumb_256_url": "https://example.com/thumb.jpg",
                        "compass_angle": 90,
                    }
                ]
            },
        )
        result = MapillarySource(
            http, MapillaryConfig(api_key=FAKE_KEY)
        ).images(41.9028, 12.4964, 500.0)
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["count"], 1)
        self.assertEqual(result.data["images"][0]["creator"], "mapper1")
        self.assertIn("pKey=123", result.data["images"][0]["link"])


class TestCopernicus(unittest.TestCase):
    def test_ricerca_prodotti_senza_chiave(self):
        http = FakeHttp()
        http.add_dynamic(
            "https://catalogue.dataspace.copernicus.eu/odata/v1/Products",
            lambda url: {
                "value": [
                    {
                        "Id": "abc-123",
                        "Name": "S2A_MSIL2A_20260101T000000_N0001_R000_T32TQR_20260101T000000.SAFE",
                        "ContentDate": "2026-01-01T10:00:00.000Z",
                        "ContentLength": 123456789,
                        "Attributes": [
                            {"Name": "cloudCover", "Value": 12.5}
                        ],
                    }
                ]
            },
        )
        result = copernicus_search(
            (12.4, 41.8, 12.6, 42.0), "2026-01-01", "2026-01-31", http
        )
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["count"], 1)
        self.assertEqual(result.data["products"][0]["cloud_cover_pct"], 12.5)
        self.assertIn("$value", result.data["products"][0]["download_url"])

    def test_download_rifiuta_host_non_consentito(self):
        http = FakeHttp()
        with self.assertRaises(_DownloadError):
            _stream_download(
                "https://evil.example.com/file.zip", "/tmp/nope.zip", http
            )

    def test_raster_crop_senza_rasterio(self):
        if importlib.util.find_spec("rasterio") is not None:
            self.skipTest("rasterio installato: il degrado non si applica")
        result = raster_crop(
            "https://example.com/B04.tif",
            (12.4, 41.8, 12.6, 42.0),
            "/tmp/nope.tif",
        )
        self.assertFalse(result["ok"])
        self.assertIn("rasterio", result["reason"])


class TestScannerDominioNuoviProvider(unittest.TestCase):
    def test_stati_contengono_i_nuovi_provider(self):
        http = FakeHttp()
        services = ScannerServices(infrastructure=_infra(http))
        target = Target(
            raw="example.com",
            normalized="example.com",
            target_type=TargetType.DOMAIN,
        )
        result = DomainScanner(services).scan(target)
        statuses = result["source_status"]
        for source_id in ("abusech", "securitytrails", "theharvester"):
            self.assertIn(source_id, statuses, source_id)
            self.assertEqual(statuses[source_id]["status"], "skipped")

    def test_theharvester_scarta_le_email_di_altri_domini(self):
        # Verificato live 2026-12-11: theHarvester stampa nel banner
        # l'email dell'autore (autore@altro-dominio.example) per
        # qualsiasi dominio: non e' un riscontro per il dominio cercato.
        parsed = _parse_theharvester(
            {
                "raw_output": (
                    "* theHarvester 4.10.1\n"
                    "* autore@altro-dominio.example\n"
                    "[*] No emails found.\n"
                    "info@example.com\n"
                    "admin@sub.example.com\n"
                    "altro@evil-example.com\n"
                )
            },
            "example.com",
        )
        self.assertEqual(
            parsed["emails"], ["admin@sub.example.com", "info@example.com"]
        )
        self.assertEqual(parsed["email_count"], 2)

    def test_abusech_pulito_nel_report_dominio(self):
        http = FakeHttp()
        http.add(
            "https://urlhaus-api.abuse.ch/v1/host/",
            {"query_status": "no_results"},
        )
        http.add(
            "https://threatfox-api.abuse.ch/api/v1/",
            {"query_status": "no_result", "data": []},
        )
        http.add(
            "https://api.securitytrails.com/v1/domain/example.com/subdomains",
            {"subdomains": ["www"]},
        )
        http.add(
            "https://api.securitytrails.com/v1/history/example.com/dns/a",
            {"records": []},
        )
        services = ScannerServices(
            infrastructure=_infra(
                http,
                abusech_api_key=FAKE_KEY,
                securitytrails_api_key=FAKE_KEY,
            )
        )
        target = Target(
            raw="example.com",
            normalized="example.com",
            target_type=TargetType.DOMAIN,
        )
        result = DomainScanner(services).scan(target)
        self.assertFalse(result["abusech"]["malicious"])
        self.assertEqual(result["securitytrails"]["subdomain_count"], 1)
        self.assertEqual(result["source_status"]["abusech"]["status"], "ok")


class TestScannerUsernameMaigret(unittest.TestCase):
    def test_footprint_include_maigret(self):
        runner = FakeRunner(
            {
                "sherlock": ProcessResult(
                    ("sherlock", "testuser"), 0, "[+] GitHub: https://github.com/testuser\n"
                ),
                "maigret": ProcessResult(
                    ("maigret", "testuser"),
                    0,
                    "[+] Twitter: https://twitter.com/testuser\n[+] GitHub: https://github.com/testuser\n",
                ),
                "socialscan": ProcessResult(
                    ("socialscan", "testuser"), 0, ""
                ),
            }
        )
        services = ScannerServices(process_runner=runner)
        target = Target(
            raw="testuser",
            normalized="testuser",
            target_type=TargetType.USERNAME,
        )
        data: dict = {}
        statuses: dict = {}
        errors: list = []
        raw_sources: dict = {}
        findings: list = []
        footprint = UsernameScanner(services).footprint(
            target, "testuser", data, statuses, errors, raw_sources, findings
        )
        self.assertEqual(footprint["maigret"]["found_count"], 2)
        self.assertIn("maigret", footprint["engine"])
        self.assertEqual(statuses["maigret"]["status"], "ok")

    def test_maigret_ignora_le_righe_di_servizio(self):
        # Verificato live 2026-12-11: Maigret stampa righe "[+]" di
        # servizio (auto-update del DB, versione, percorso del DB) che
        # non sono riscontri: si contano solo le righe con un URL.
        runner = FakeRunner(
            {
                "sherlock": ProcessResult(
                    ("sherlock", "testuser"), 0, ""
                ),
                "maigret": ProcessResult(
                    ("maigret", "testuser"),
                    0,
                    "[+] DB auto-update: database updated successfully (18117 sites)\n"
                    "[+] MAIGRET 0.6.7 - collect a dossier by username from thousands of sites\n"
                    "[+] Using sites database: /home/hatch/.maigret/data.json (18117 sites)\n"
                    "[+] GitHub: https://github.com/testuser\n",
                ),
                "socialscan": ProcessResult(
                    ("socialscan", "testuser"), 0, ""
                ),
            }
        )
        services = ScannerServices(process_runner=runner)
        target = Target(
            raw="testuser",
            normalized="testuser",
            target_type=TargetType.USERNAME,
        )
        footprint = UsernameScanner(services).footprint(
            target, "testuser", {}, {}, [], {}, []
        )
        self.assertEqual(footprint["maigret"]["found_count"], 1)
        self.assertEqual(
            footprint["maigret"]["found_on"],
            ["GitHub: https://github.com/testuser"],
        )

    def test_maigret_mancante_salta_senza_rompere_gli_altri(self):
        runner = FakeRunner(
            {
                "sherlock": ProcessResult(
                    ("sherlock", "testuser"), 0, "[+] GitHub: https://github.com/testuser\n"
                ),
            }
        )
        services = ScannerServices(process_runner=runner)
        target = Target(
            raw="testuser",
            normalized="testuser",
            target_type=TargetType.USERNAME,
        )
        data: dict = {}
        statuses: dict = {}
        errors: list = []
        raw_sources: dict = {}
        findings: list = []
        footprint = UsernameScanner(services).footprint(
            target, "testuser", data, statuses, errors, raw_sources, findings
        )
        self.assertEqual(statuses["maigret"]["status"], "skipped")
        self.assertEqual(footprint["sherlock"]["found_count"], 1)


class TestScannerWalletExplorer(unittest.TestCase):
    def test_bscscan_nello_snapshot_wallet(self):
        http = FakeHttp()

        def _rpc(method: str, params):
            if method == "eth_getCode":
                return "0x"
            if method in ("eth_getTransactionCount", "eth_getBalance", "eth_blockNumber"):
                return "0x1"
            if method == "eth_call":
                return "0x" + "0" * 64
            return "0x0"

        for prefix in (
            "https://bsc-dataseed.binance.org",
            "https://bsc-rpc.publicnode.com",
            "https://ethereum-rpc.publicnode.com",
            "https://polygon-bor-rpc.publicnode.com",
            "https://arbitrum-one-rpc.publicnode.com",
            "https://avalanche-c-chain-rpc.publicnode.com",
            "https://base-rpc.publicnode.com",
            "https://optimism-rpc.publicnode.com",
        ):
            http.add_rpc(prefix, _rpc)
        http.add(
            "https://api.etherscan.io/v2/api",
            {"status": "1", "message": "OK", "result": "2000000000000000000"},
            exact=False,
        )
        address = "0x55d398326f99059fF775485246999027B3197955"
        services = ScannerServices(
            blockchain=BlockchainSources(http),
            infrastructure=_infra(http, etherscan_api_key=FAKE_KEY),
        )
        target = Target(
            raw=address, normalized=address, target_type=TargetType.WALLET_BLOCKCHAIN
        )
        result = WalletScanner(services).scan(target)
        snapshots = result["wallet_snapshots"]
        bsc = [s for s in snapshots if s.get("chain") == "bsc" and "balance_bnb" in s]
        self.assertEqual(len(bsc), 1)
        self.assertEqual(bsc[0]["balance_bnb"], 2.0)


class TestVerdettoAbuseCh(unittest.TestCase):
    def test_abusech_malevolo_da_solo_e_sospetto(self):
        report = _report(
            abusech={
                "malicious": True,
                "servizi_con_riscontro": ["urlhaus", "threatfox"],
            },
            source_status=_statuses(["abusech"]),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "SOSPETTO")
        self.assertEqual(verdict["score"], 40)
        self.assertTrue(
            any("abuse.ch" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )

    def test_abusech_pulito_non_cancella_rischio_forte(self):
        report = _report(
            virustotal={
                "verdetto": "malevolo",
                "motori_malevoli": 5,
                "motori_sospetti": 0,
                "totale_motori": 70,
            },
            abusech={"malicious": False},
            source_status=_statuses(["virustotal", "abusech"]),
        )
        verdict = compute_verdict(report)
        self.assertNotEqual(verdict["verdict"], "PULITO")
        self.assertGreaterEqual(verdict["score"], 35)

    def test_abusech_pulito_conta_come_controllo_pulito(self):
        report = _report(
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
            whois={"raw": "domain: example.com"},
            abusech={"malicious": False},
            site_findings=[],
            source_status=_statuses(
                ["virustotal", "urlscan_search", "abuseipdb", "otx",
                 "greynoise", "whois", "abusech"]
            ),
        )
        verdict = compute_verdict(report)
        self.assertEqual(verdict["verdict"], "PULITO")
        self.assertIn("abuse.ch", verdict["clean_checks"])

    def test_fonti_decisive_aggiornate(self):
        self.assertIn("abusech", DECISIVE_SOURCES["domain"])
        self.assertIn("sherlock", DECISIVE_SOURCES["username"])
        self.assertIn("maigret", DECISIVE_SOURCES["username"])


class TestNuoviSottocomandiCli(unittest.TestCase):
    def test_nuovi_sottocomandi_presenti(self):
        groups = _parser_subcommands(build_new_parser())
        self.assertIn("overpass", groups["geo"])
        self.assertIn("mapillary", groups["geo"])
        self.assertIn("download", groups["satellite"])
        for name in ("abusech", "securitytrails", "crtsh", "harvester"):
            self.assertIn(name, groups["threat"], name)
        for name in ("maigret", "sherlock"):
            self.assertIn(name, groups["social"], name)


class TestInstallShNuoviStrumenti(unittest.TestCase):
    def test_install_sh_installa_i_nuovi_strumenti(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "install.sh"), encoding="utf-8") as handle:
            text = handle.read()
        for line in (
            'install_pip_tool maigret maigret ',
            'install_pip_tool sherlock_project sherlock-project ',
            'install_theharvester',
        ):
            self.assertIn(line, text)
        self.assertIn("OSINTR_SKIP_TOOLS=1", text)


if __name__ == "__main__":
    unittest.main()
