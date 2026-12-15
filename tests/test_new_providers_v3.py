"""Test delle 10 nuove fonti gratuite (12 dicembre 2026, v0.4.0).

Bitcoin (mempool.space), GLEIF LEI, ICIJ Offshore Leaks, RIPEstat,
HackerTarget, LeakCheck, Hudson Rock, Hunter.io, Arctic Shift e
metadati PDF locali. Tutti i provider sono stati verificati dal vivo
dal VM prima dell'integrazione (Hunter.io solo fino al 401 senza
chiave: la chiave gratuita la crea l'utente); qui solo HTTP fittizio,
nessuna rete, nessuna chiave reale (solo "TEST-KEY-NON-REALE").
"""

from __future__ import annotations

import argparse
import unittest

from osintr.analysis.verdict import compute_verdict
from osintr.cli_new import build_new_parser
from osintr.config import ACTIVE_CONFIG_KEYS, CONFIG_KEYS
from osintr.domain.targets import (
    Target,
    TargetType,
    classify_target_details,
    is_btc_wallet_target,
)
from osintr.media.pdf_metadata import (
    extract_pdf_metadata_from_bytes,
    extract_pdf_metadata_from_file,
)
from osintr.scanners._common import ScannerServices
from osintr.scanners.company import CompanyScanner
from osintr.scanners.domain import DomainScanner
from osintr.scanners.email import EmailScanner
from osintr.scanners.person import PersonScanner
from osintr.scanners.username import UsernameScanner
from osintr.sources.arcticshift import ArcticShiftSource
from osintr.sources.bitcoin import BitcoinSource
from osintr.sources.breach import LeakCheckSource
from osintr.sources.gleif import GleifSource
from osintr.sources.hackertarget import HackerTargetSource
from osintr.sources.http_client import PROXY_ALLOWLIST
from osintr.sources.hudsonrock import HudsonRockSource
from osintr.sources.hunter import HunterConfig, HunterSource
from osintr.sources.icij import IcijSource
from osintr.sources.infrastructure import (
    InfrastructureConfig,
    InfrastructureSources,
)
from osintr.sources.ripestat import RipeStatSource
from osintr.testing.fakes import FakeHttp, hermetic_infrastructure_kwargs

FAKE_KEY = "TEST-KEY-NON-REALE"
GENESIS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
BECH32 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"


def _infra(http: FakeHttp, **kwargs) -> InfrastructureSources:
    return InfrastructureSources(
        http, config=InfrastructureConfig(**kwargs),
        **hermetic_infrastructure_kwargs(),
    )


class TestBitcoin(unittest.TestCase):
    def test_saldo_e_transazioni(self):
        http = FakeHttp()
        http.add(
            f"https://mempool.space/api/address/{GENESIS}",
            {
                "address": GENESIS,
                "chain_stats": {
                    "funded_txo_sum": 5000000000,
                    "spent_txo_sum": 0,
                    "tx_count": 1,
                },
                "mempool_stats": {
                    "funded_txo_sum": 0,
                    "spent_txo_sum": 0,
                    "tx_count": 0,
                },
            },
        )
        http.add(
            f"https://mempool.space/api/address/{GENESIS}/txs",
            [
                {
                    "txid": "abc123",
                    "fee": 0,
                    "status": {"confirmed": True, "block_time": 1231006505},
                }
            ],
        )
        result = BitcoinSource(http).address(GENESIS)
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["balance_btc"], 50.0)
        self.assertEqual(result.data["tx_count"], 1)
        self.assertEqual(result.data["recent_txs"][0]["txid"], "abc123")

    def test_indirizzo_rifiutato_400(self):
        http = FakeHttp()
        http.add(
            "https://mempool.space/api/address/non-valido",
            "Invalid Bitcoin address",
            status=400,
        )
        result = BitcoinSource(http).address("non-valido")
        self.assertEqual(result.status.status, "error")
        self.assertIn("400", result.status.error)


class TestRiconoscimentoBtc(unittest.TestCase):
    def test_legacy_e_bech32(self):
        self.assertTrue(is_btc_wallet_target(GENESIS))
        self.assertTrue(is_btc_wallet_target(BECH32))
        self.assertEqual(
            classify_target_details(GENESIS)["type"],
            TargetType.WALLET_BLOCKCHAIN.value,
        )
        self.assertEqual(
            classify_target_details(BECH32)["type"],
            TargetType.WALLET_BLOCKCHAIN.value,
        )

    def test_checksum_sbagliato_non_e_wallet(self):
        # Ultimo carattere cambiato: checksum base58check invalido.
        self.assertFalse(is_btc_wallet_target(GENESIS[:-1] + "b"))
        self.assertFalse(is_btc_wallet_target(BECH32[:-1] + "p"))


class TestGleif(unittest.TestCase):
    def test_ricerca_per_nome(self):
        http = FakeHttp()
        http.add(
            "https://api.gleif.org/api/v1/lei-records",
            {
                "data": [
                    {
                        "id": "5493006KMX84FGWLAW96",
                        "attributes": {
                            "lei": "5493006KMX84FGWLAW96",
                            "entity": {
                                "legalName": {"name": "Google LLC"},
                                "status": "ACTIVE",
                                "jurisdiction": "US-DE",
                                "legalForm": {"id": "XTIQ"},
                                "legalAddress": {
                                    "city": "Wilmington",
                                    "country": "US",
                                },
                            },
                            "registration": {
                                "initialRegistrationDate": "2017-01-01T00:00:00Z"
                            },
                        },
                    }
                ],
                "meta": {"pagination": {"total": 1}},
            },
            exact=False,
        )
        result = GleifSource(http).search("Google")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["count"], 1)
        record = result.data["records"][0]
        self.assertEqual(record["legal_name"], "Google LLC")
        self.assertEqual(record["status"], "ACTIVE")
        self.assertEqual(record["country"], "US")


class TestIcij(unittest.TestCase):
    def test_match_forte_e_debole(self):
        http = FakeHttp()
        http.add(
            "https://offshoreleaks.icij.org/api/v1/reconcile",
            {
                "q0": {
                    "result": [
                        {
                            "id": "123",
                            "name": "SOCIETA SINTETICA & CO.",
                            "description": "Panama Papers",
                            "score": 98.0,
                            "match": True,
                            "types": [{"name": "Entity"}],
                        },
                        {
                            "id": "456",
                            "name": "Altra Something Else",
                            "description": "Pandora Papers",
                            "score": 55.0,
                            "match": False,
                            "types": [{"name": "Officer"}],
                        },
                    ]
                }
            },
        )
        result = IcijSource(http).search("Societa Sintetica")
        self.assertEqual(result.status.status, "ok")
        self.assertTrue(result.data["strong_match"])
        self.assertEqual(result.data["strong_count"], 1)
        self.assertIn("omonim", result.data["_note"].lower())


class TestRipeStat(unittest.TestCase):
    def test_asn_prefisso_abuse(self):
        http = FakeHttp()
        http.add(
            "https://stat.ripe.net/data/network-info/data.json",
            {"data": {"asns": ["15169"], "prefix": "8.8.8.0/24"}},
            exact=False,
        )
        http.add(
            "https://stat.ripe.net/data/abuse-contact-finder/data.json",
            {"data": {"abuse_contacts": ["network-abuse@google.com"]}},
            exact=False,
        )
        http.add(
            "https://stat.ripe.net/data/as-overview/data.json",
            {"data": {"holder": "GOOGLE - Google LLC"}},
            exact=False,
        )
        result = RipeStatSource(http).lookup("8.8.8.8")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["asn"], "15169")
        self.assertEqual(result.data["prefix"], "8.8.8.0/24")
        self.assertIn("GOOGLE", result.data["asn_holder"])
        self.assertEqual(
            result.data["abuse_contacts"], ["network-abuse@google.com"]
        )


class TestHackerTarget(unittest.TestCase):
    def test_reverse_ip(self):
        http = FakeHttp()
        http.add(
            "https://api.hackertarget.com/reverseiplookup/",
            "example.com\nexample.org\n",
            exact=False,
        )
        result = HackerTargetSource(http).reverse_ip("8.8.8.8")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["count"], 2)
        self.assertIn("example.com", result.data["domains"])

    def test_host_search(self):
        http = FakeHttp()
        http.add(
            "https://api.hackertarget.com/hostsearch/",
            "www.example.com,93.184.215.14\nmail.example.com,93.184.215.15\n",
            exact=False,
        )
        result = HackerTargetSource(http).host_search("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["hosts"][0]["hostname"], "www.example.com")
        self.assertEqual(result.data["hosts"][0]["ip"], "93.184.215.14")

    def test_quota_esaurita_errore_italiano(self):
        http = FakeHttp()
        http.add(
            "https://api.hackertarget.com/reverseiplookup/",
            "API count exceeded - Increase Quota with Membership",
            exact=False,
        )
        result = HackerTargetSource(http).reverse_ip("8.8.8.8")
        self.assertEqual(result.status.status, "error")
        self.assertIn("quota", result.status.error.lower())


class TestLeakCheck(unittest.TestCase):
    def test_breach_trovati(self):
        http = FakeHttp()
        http.add(
            "https://leakcheck.io/api/public",
            {
                "success": True,
                "found": 2,
                "fields": ["email", "password"],
                "sources": [
                    {"name": "ExampleBreach", "date": "2020-01"},
                    {"name": "OtherBreach", "date": "2021-05"},
                ],
            },
            exact=False,
        )
        result = LeakCheckSource(http).lookup("utente@example.org")
        self.assertEqual(result.status.status, "ok")
        self.assertTrue(result.data["found_in_breaches"])
        self.assertEqual(result.data["found_count"], 2)
        self.assertIn("password", result.data["exposed_fields"])


class TestHudsonRock(unittest.TestCase):
    def test_email_in_log_infostealer(self):
        http = FakeHttp()
        http.add(
            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email",
            {
                "stealers": [{"date_compromised": "2024-01-01"}],
                "total_corporate_services": 3,
                "total_user_services": 5,
            },
            exact=False,
        )
        result = HudsonRockSource(http).email("utente@example.org")
        self.assertEqual(result.status.status, "ok")
        self.assertTrue(result.data["in_stealer_logs"])
        self.assertEqual(result.data["stealers_count"], 1)

    def test_dominio_400_limite_servizio(self):
        http = FakeHttp()
        http.add(
            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain",
            {"error": "reserved"},
            status=400,
            exact=False,
        )
        result = HudsonRockSource(http).domain("example.com")
        self.assertEqual(result.status.status, "error")
        self.assertIn("limite del servizio", result.status.error)

    def test_dominio_dipendenti_infetti(self):
        http = FakeHttp()
        http.add(
            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain",
            {
                "total": 10,
                "employees": 4,
                "users": 6,
                "third_parties": 1,
            },
            exact=False,
        )
        result = HudsonRockSource(http).domain("icij.org")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["employees_infected"], 4)


class TestHunter(unittest.TestCase):
    def test_dormiente_senza_chiave(self):
        result = HunterSource(FakeHttp()).domain_search("example.com")
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("HUNTER_API_KEY", result.status.reason)

    def test_con_chiave_fittizia(self):
        http = FakeHttp()
        http.add(
            "https://api.hunter.io/v2/domain-search",
            {
                "data": {
                    "domain": "example.com",
                    "pattern": "{first}.{last}",
                    "organization": "Example Inc",
                    "emails": [
                        {
                            "value": "mario.rossi@example.com",
                            "type": "personal",
                            "confidence": 95,
                            "first_name": "Mario",
                            "last_name": "Rossi",
                            "position": "Manager",
                        }
                    ],
                }
            },
            exact=False,
        )
        result = HunterSource(
            http, HunterConfig(api_key=FAKE_KEY)
        ).domain_search("example.com")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["count"], 1)
        self.assertEqual(
            result.data["emails"][0]["value"], "mario.rossi@example.com"
        )


class TestArcticShift(unittest.TestCase):
    def test_post_e_commenti(self):
        http = FakeHttp()
        http.add(
            "https://arctic-shift.photon-reddit.com/api/posts/search",
            {
                "data": [
                    {
                        "id": "p1",
                        "subreddit": "python",
                        "title": "Ciao",
                        "created_utc": 1700000000,
                        "score": 10,
                        "permalink": "/r/python/comments/p1",
                    }
                ]
            },
            exact=False,
        )
        http.add(
            "https://arctic-shift.photon-reddit.com/api/comments/search",
            {"data": [{"id": "c1", "subreddit": "italy"}]},
            exact=False,
        )
        result = ArcticShiftSource(http).lookup("utente_reddit")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["posts_count"], 1)
        self.assertEqual(result.data["comments_count"], 1)
        self.assertIn("python", result.data["subreddits"])


class TestPdfMetadata(unittest.TestCase):
    PDF = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R >> endobj\n"
        b"4 0 obj << /Title (Documento di prova) /Author (Mario Rossi) "
        b"/Producer (TestProducer 1.0) /Creator (TestCreator) "
        b"/CreationDate (D:20260101120000+01'00') "
        b"/ModDate (D:20260102120000+01'00') >> endobj\n"
        b"trailer << /Root 1 0 R /Info 4 0 R >>\n%%EOF\n"
    )

    def test_metadati_da_bytes(self):
        data = extract_pdf_metadata_from_bytes(self.PDF)
        metadata = data["metadata"]
        self.assertEqual(metadata["author"], "Mario Rossi")
        self.assertEqual(metadata["title"], "Documento di prova")
        self.assertEqual(metadata["producer"], "TestProducer 1.0")
        self.assertIn("2026-01-01", str(metadata["creation_date"]))

    def test_file_mancante_errore_italiano(self):
        with self.assertRaises(ValueError) as ctx:
            extract_pdf_metadata_from_file("/tmp/non-esiste-osintr.pdf")
        self.assertIn("non trovato", str(ctx.exception).lower())


class TestVerdettoNuoviSegnali(unittest.TestCase):
    def _report(self, **extra):
        report = {
            "target": "utente@example.org",
            "target_type": "email",
            "source_status": {},
            "findings": [],
        }
        report.update(extra)
        return report

    def test_breach_nessun_doppio_conteggio(self):
        report = self._report(
            modern_checks={
                "breaches": {"found_in_breaches": True, "breach_count": 3},
                "leakcheck": {"found_in_breaches": True, "found_count": 2},
            }
        )
        verdict = compute_verdict(report)
        breach_reasons = [
            r for r in verdict["reasons"] if "violazioni di dati" in r
        ]
        self.assertEqual(len(breach_reasons), 1)
        self.assertIn("XposedOrNot", breach_reasons[0])
        self.assertIn("LeakCheck", breach_reasons[0])

    def test_hudsonrock_email_punti(self):
        report = self._report(
            modern_checks={"hudsonrock": {"in_stealer_logs": True}}
        )
        verdict = compute_verdict(report)
        self.assertTrue(
            any("infostealer" in r for r in verdict["reasons"]),
            verdict["reasons"],
        )
        self.assertGreaterEqual(verdict["score"], 20)

    def test_icij_match_forte_e_debole(self):
        strong = compute_verdict(
            self._report(icij={"strong_match": True, "count": 1,
                               "query": "Societa Sintetica Exemplo",
                               "matches": [{"name": "Societa Sintetica Exemplo LTDA",
                                            "type": "Entity", "score": 95.0,
                                            "match": True}]})
        )
        self.assertTrue(
            any("Offshore Leaks" in r for r in strong["reasons"]),
            strong["reasons"],
        )
        weak = compute_verdict(
            self._report(icij={"strong_match": False, "count": 3})
        )
        self.assertFalse(
            any("Offshore Leaks" in r for r in weak["reasons"]),
            weak["reasons"],
        )


class TestWiringScanner(unittest.TestCase):
    def test_dominio_include_nuove_fonti(self):
        http = FakeHttp()
        services = ScannerServices(infrastructure=_infra(http))
        target = Target("example.com", "example.com", TargetType.DOMAIN)
        result = DomainScanner(services).scan(target)
        statuses = result["source_status"]
        for source_id in ("hudsonrock", "hunter"):
            self.assertIn(source_id, statuses, source_id)
        # Hunter dormiente senza chiave: skipped, non errore.
        self.assertEqual(statuses["hunter"]["status"], "skipped")

    def test_email_modern_checks(self):
        http = FakeHttp()
        services = ScannerServices(infrastructure=_infra(http))
        target = Target(
            "utente@example.org", "utente@example.org", TargetType.EMAIL
        )
        result = EmailScanner(services).scan(target)
        modern = result["modern_checks"]
        self.assertIn("leakcheck", modern)
        self.assertIn("hudsonrock", modern)

    def test_username_include_arcticshift_e_hudsonrock(self):
        http = FakeHttp()
        services = ScannerServices(infrastructure=_infra(http))
        target = Target("utente_reddit", "utente_reddit", TargetType.USERNAME)
        result = UsernameScanner(services).scan(target)
        statuses = result["source_status"]
        self.assertIn("arcticshift", statuses)
        self.assertIn("hudsonrock", statuses)

    def test_persona_include_icij(self):
        http = FakeHttp()
        services = ScannerServices(infrastructure=_infra(http))
        target = Target("Mario Rossi", "Mario Rossi", TargetType.PERSON)
        result = PersonScanner(services).scan(target)
        self.assertIn("icij", result["source_status"])

    def test_societa_senza_nome_gleif_icij_saltati(self):
        http = FakeHttp()
        services = ScannerServices(infrastructure=_infra(http))
        target = Target(
            "11.222.333/0001-81", "11222333000181", TargetType.CNPJ
        )
        result = CompanyScanner(services).scan(target)
        statuses = result["source_status"]
        self.assertIn("gleif", statuses)
        self.assertIn("icij", statuses)


class TestConfigCliAllowlist(unittest.TestCase):
    def test_ventitre_chiavi_ventidue_attive(self):
        self.assertEqual(len(CONFIG_KEYS), 24)
        self.assertEqual(len(ACTIVE_CONFIG_KEYS), 23)
        names = [name for name, _, _ in CONFIG_KEYS]
        self.assertIn("HUNTER_API_KEY", names)

    def test_allowlist_proxy_nuovi_host(self):
        for host in (
            "mempool.space",
            "api.gleif.org",
            "offshoreleaks.icij.org",
            "stat.ripe.net",
            "api.hackertarget.com",
            "leakcheck.io",
            "cavalier.hudsonrock.com",
            "api.hunter.io",
            "arctic-shift.photon-reddit.com",
        ):
            self.assertIn(host, PROXY_ALLOWLIST, host)

    def test_cli_68_sottocomandi(self):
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
        self.assertEqual(total, 135)  # 90 + geo insar (0.14.0)
        for cmd in (
            "bitcoin",
            "gleif",
            "icij",
            "ripestat",
            "hackertarget",
            "breach",
            "hudsonrock",
            "hunter",
        ):
            self.assertIn(cmd, groups["threat"], cmd)
        self.assertIn("arcticshift", groups["social"])
        self.assertIn("pdf", groups["media"])


if __name__ == "__main__":
    unittest.main()
