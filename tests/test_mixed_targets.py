"""Target misti in un solo comando: classificazione, correlazione,
rapporto di rete combinato (PDF) e parsing del comando unico.

Tutto offline: scanner finti e dati di prova locali, nessuna richiesta di rete.
I valori di classificazione usati sono quelli dell'indagine ESEMPIO (domini, nomi,
email, telefoni, CNPJ, IBAN, wallet): la classificazione è pura e non tocca la
rete, quindi verificarla qui non è una scansione reale dei target.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from osintr.analysis.correlation import extract_fingerprints, find_correlations
from osintr.cli import build_parser, run_network_scan
from osintr.domain.targets import classify_target
from osintr.scanners._common import ScannerServices
from osintr.use_cases.scan_network import (
    NetworkEntry,
    build_network_case,
    run_network_scan as run_network_case,
)
from osintr.use_cases.scan_target import ScanDispatcher

try:
    import reportlab  # noqa: F401

    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False

# Tutti i target dell'indagine ESEMPIO, con il tipo atteso (classificazione pura).
MIXED_TARGETS = [
    ("banca-esempio.com.br", "domain"),
    ("ce.qzx", "domain"),
    ("lotteria.example", "domain"),
    ("lotto-esempio.com.br", "domain"),
    ("Tiago Esempio", "person"),
    ("Ana Esempio Lima", "person"),
    ("amministrazione@yahpo.com.br", "email"),
    ("+558530000001", "phone"),
    ("Mario Esempio", "person"),
    ("22.333.444/0001-81", "cnpj"),
    ("33.444.555/0001-81", "cnpj"),
    ("44.555.666/0001-81", "cnpj"),
    ("PT46000700000000000000001", "iban"),
    ("TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj", "wallet_tron"),
    ("0x1111111111111111111111111111111111111111", "wallet_blockchain"),
    ("0x2222222222222222222222222222222222222222", "wallet_blockchain"),
    ("+5585990000002", "phone"),
]

WALLET_EVM = "0x1111111111111111111111111111111111111111"
WALLET_TRON = "TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj"
CNPJ = "22.333.444/0001-81"


def _fake_report(target: str, type_: str, **extra):
    """Report finto con la shape minima dei report reali (target/type/fonti)."""
    data = {
        "target": target,
        "type": type_,
        "target_raw": target,
        "target_normalized": target,
        "source_status": {"scanner": {"status": "ok"}},
        "errors": [],
        "findings": [],
    }
    data.update(extra)
    return data


class TestMixedClassification(unittest.TestCase):
    def test_all_mixed_types(self):
        for value, expected in MIXED_TARGETS:
            with self.subTest(value=value):
                self.assertEqual(classify_target(value), expected)

    def test_person_names_are_not_domains_or_usernames(self):
        for name in ("Tiago Esempio", "Ana Esempio Lima", "Mario Esempio"):
            self.assertEqual(classify_target(name), "person")


class TestMixedCorrelation(unittest.TestCase):
    def test_wallet_target_correlates_with_domain_listing_it(self):
        domain = _fake_report(
            "banca-esempio.com.br",
            "domain",
            http_fingerprint={
                "crypto_addresses_found": {"evm": [WALLET_EVM]},
                "emails_found": [],
                "phones_found": [],
            },
            wallets=[{"family": "evm", "addresses": [WALLET_EVM]}],
        )
        wallet = _fake_report(
            WALLET_EVM,
            "wallet_blockchain",
            ofac_matches=[],
            wallet_snapshots=[{"address": WALLET_EVM, "family": "evm"}],
        )
        correlations = find_correlations(
            {"banca-esempio.com.br": domain, WALLET_EVM: wallet}, min_shared=2
        )
        kinds = {(c["type"], c["value"]) for c in correlations}
        self.assertIn(("Wallet evm", WALLET_EVM), kinds)

    def test_iban_target_is_strong_fingerprint(self):
        # L'IBAN come target è un fingerprint forte anche senza campo dedicato:
        iban = _fake_report(
            "PT46000700000000000000001", "iban", ofac_matches=[]
        )
        strong, _ = extract_fingerprints("PT46000700000000000000001", iban)
        self.assertIn(("IBAN target", "PT46000700000000000000001"), strong)

    def test_person_target_is_weak_only(self):
        report = _fake_report("Tiago Esempio", "person")
        strong, weak = extract_fingerprints("Tiago Esempio", report)
        # I nominativi sono normalizzati in maiuscolo e restano deboli (omonimia).
        self.assertNotIn(("Persona target", "TIAGO ESEMPIO"), strong)
        self.assertIn(("Persona target", "TIAGO ESEMPIO"), weak)

    def test_cnpj_target_is_strong(self):
        report = _fake_report(CNPJ, "cnpj")
        strong, _ = extract_fingerprints(CNPJ, report)
        self.assertIn(("CNPJ", "22333444000181"), strong)


class TestMixedNetworkCase(unittest.TestCase):
    def _entries(self):
        return [
            NetworkEntry(
                "banca-esempio.com.br",
                "domain",
                _fake_report(
                    "banca-esempio.com.br",
                    "domain",
                    http_fingerprint={
                        "crypto_addresses_found": {"evm": [WALLET_EVM]},
                        "emails_found": ["amministrazione@yahpo.com.br"],
                        "phones_found": ["+558530000001"],
                    },
                    wallets=[{"family": "evm", "addresses": [WALLET_EVM]}],
                ),
                None,
                "report_banca-esempio.json",
            ),
            NetworkEntry(
                "Tiago Esempio",
                "person",
                _fake_report("Tiago Esempio", "person"),
                None,
                "report_tiago.json",
            ),
            NetworkEntry(
                WALLET_EVM,
                "wallet_blockchain",
                _fake_report(
                    WALLET_EVM,
                    "wallet_blockchain",
                    ofac_matches=[],
                    wallet_snapshots=[{"address": WALLET_EVM, "family": "evm"}],
                    source_status={"ofac": {"status": "ok"}},
                ),
                None,
                "report_wallet.json",
            ),
            NetworkEntry(
                CNPJ,
                "cnpj",
                _fake_report(
                    CNPJ,
                    "cnpj",
                    company_registry={
                        "razao_social": "Societa di prova LTDA",
                        "situacao_cadastral": "ATIVA",
                    },
                ),
                None,
                "report_cnpj.json",
            ),
            NetworkEntry(
                "PT46000700000000000000001",
                "iban",
                _fake_report("PT46000700000000000000001", "iban"),
                None,
                "report_iban.json",
            ),
        ]

    def test_case_ref_and_mixed_identities(self):
        entries = self._entries()
        case = run_network_case(
            entries, analyst="Analista", case_ref="ESEMPIO-CTA-001", lang="it"
        )
        self.assertEqual(case["meta"]["analyst"], "Analista")
        self.assertEqual(case["meta"]["case_ref"], "ESEMPIO-CTA-001")
        by_target = {t["target"]: t for t in case["targets"]}
        self.assertEqual(len(case["targets"]), 5)
        # I target non-dominio sono nodi del rapporto, con identità e limiti.
        person = by_target["Tiago Esempio"]
        self.assertEqual(person["type"], "person")
        self.assertIn("Nominativo", person["identity"]["label"])
        self.assertIn("omonimia", person["identity"]["caveat"])
        wallet = by_target[WALLET_EVM]
        self.assertEqual(wallet["identity"]["label"], "Wallet EVM (target)")
        self.assertTrue(wallet["identity"]["ofac_checked"])
        self.assertEqual(wallet["ofac_matches"], [])
        cnpj = by_target[CNPJ]
        self.assertEqual(
            cnpj["identity"]["registered_name"], "Societa di prova LTDA"
        )
        iban = by_target["PT46000700000000000000001"]
        self.assertEqual(iban["type"], "iban")
        self.assertEqual(iban["identity"]["label"], "IBAN (target)")
        domain = by_target["banca-esempio.com.br"]
        self.assertIsNone(domain["identity"])

    def test_shared_identifiers_include_wallet(self):
        case = run_network_case(self._entries(), analyst="Analista", lang="it")
        kinds = {(s["kind"], s["value"]) for s in case["shared"]}
        self.assertIn(("Wallet evm", WALLET_EVM), kinds)

    def test_backward_compat_domains_only(self):
        entries = [
            NetworkEntry("a.example", "domain", _fake_report("a.example", "domain")),
            NetworkEntry("b.example", "domain", _fake_report("b.example", "domain")),
        ]
        case = build_network_case(entries, [], analyst="", lang="it")
        self.assertEqual(case["meta"]["case_ref"], "")
        self.assertEqual(len(case["targets"]), 2)
        self.assertTrue(all(t["identity"] is None for t in case["targets"]))


@unittest.skipUnless(HAS_REPORTLAB, "reportlab non installato")
class TestMixedNetworkPdf(unittest.TestCase):
    def test_render_mixed_case_produces_valid_pdf(self):
        from osintr.presentation.network_pdf import render_network_report

        entries = [
            NetworkEntry(
                "banca-esempio.com.br",
                "domain",
                _fake_report("banca-esempio.com.br", "domain"),
                None,
                "report_banca-esempio.json",
            ),
            NetworkEntry(
                "Tiago Esempio",
                "person",
                _fake_report("Tiago Esempio", "person"),
                None,
                "report_tiago.json",
            ),
            NetworkEntry(
                WALLET_EVM,
                "wallet_blockchain",
                _fake_report(
                    WALLET_EVM,
                    "wallet_blockchain",
                    ofac_matches=["OFAC SDN"],
                    source_status={"ofac": {"status": "ok"}},
                ),
                None,
                "report_wallet.json",
            ),
        ]
        case = run_network_case(
            entries, analyst="Analista", case_ref="ESEMPIO-CTA-001", lang="it"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "rete.pdf")
            render_network_report(case, path, lang="it")
            with open(path, "rb") as handle:
                head = handle.read(5)
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - 64))
                tail = handle.read()
            self.assertEqual(head, b"%PDF-")
            self.assertIn(b"%%EOF", tail)
            self.assertGreater(size, 1000)


class TestSingleCommandParsing(unittest.TestCase):
    def test_single_command_parses(self):
        parser = build_parser()
        argv = [
            "--targets",
            "banca-esempio.com.br",
            "ce.qzx",
            "lotteria.example",
            "lotto-esempio.com.br",
            "Tiago Esempio",
            "Ana Esempio Lima",
            "amministrazione@yahpo.com.br",
            "+558530000001",
            "Mario Esempio",
            "22.333.444/0001-81",
            "33.444.555/0001-81",
            "44.555.666/0001-81",
            "PT46000700000000000000001",
            "TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj",
            "0x1111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222",
            "+5585990000002",
            "--pdf-network",
            "rete_esempio.pdf",
            "--pdf-ofac",
            "--analyst",
            "Analista",
            "--case-ref",
            "ESEMPIO-CTA-001",
        ]
        args = parser.parse_args(argv)
        self.assertEqual(len(args.targets), 17)
        self.assertEqual(args.pdf_network, "rete_esempio.pdf")
        self.assertTrue(args.pdf_ofac)
        self.assertEqual(args.analyst, "Analista")
        self.assertEqual(args.case_ref, "ESEMPIO-CTA-001")
        self.assertEqual(
            [classify_target(v) for v in args.targets],
            [expected for _, expected in MIXED_TARGETS],
        )


class _FakeScanner:
    """Scanner finto: costruisce il payload dal target ricevuto, senza rete."""

    def __init__(self, build):
        self.build = build

    def scan(self, target, do_analyze=False):
        return self.build(target)


@unittest.skipUnless(HAS_REPORTLAB, "reportlab non installato")
class TestRunNetworkScanMixed(unittest.TestCase):
    def test_end_to_end_mixed_without_network(self):
        from osintr.domain.targets import Target, TargetType, acquire_targets, classify

        def fake_payload(target):
            base = _fake_report(target.normalized, target.type)
            if target.type == "domain":
                base["http_fingerprint"] = {
                    "crypto_addresses_found": {"evm": [WALLET_EVM]},
                    "emails_found": [],
                    "phones_found": [],
                }
                base["wallets"] = [{"family": "evm", "addresses": [WALLET_EVM]}]
            if target.type == "wallet_blockchain":
                base["ofac_matches"] = []
                base["wallet_snapshots"] = [
                    {"address": target.normalized, "family": "evm"}
                ]
                base["source_status"] = {"ofac": {"status": "ok"}}
            if target.type == "wallet_tron":
                base["ofac_matches"] = []
                base["wallet_snapshots"] = [
                    {"address": target.normalized, "family": "tron"}
                ]
                base["source_status"] = {"ofac": {"status": "ok"}}
            return base

        # Un solo scanner finto per tipo: la mappa è per tipo, non per valore.
        types = sorted({type_ for _, type_ in MIXED_TARGETS})
        scanners = {type_: _FakeScanner(fake_payload) for type_ in types}
        dispatcher = ScanDispatcher(
            scanners=scanners, services=ScannerServices()
        )
        fake_rt = SimpleNamespace(
            dispatcher=lambda sanctions=None: dispatcher,
            load_sanctions=lambda: SimpleNamespace(
                source_status={"ofac": {"status": "verified"}}
            ),
            forensic_case=lambda sanctions=None: None,
            api_key=lambda name: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            pdf_path = os.path.join(tmp, "rete_esempio.pdf")
            args = argparse.Namespace(
                no_analyze=True,
                pdf_ofac=False,
                pdf_lang="it",
                pdf_no_discover=False,
                pdf_no_redact=False,
                analyst="Analista",
                case_ref="ESEMPIO-CTA-001",
                output=tmp,
                min_shared=2,
            )
            with mock.patch(
                "osintr.use_cases.scan_case.case_from_scan", return_value={}
            ):
                result = run_network_scan(
                    fake_rt,
                    [value for value, _ in MIXED_TARGETS],
                    pdf_path,
                    args,
                )
            self.assertEqual(result, pdf_path)
            self.assertTrue(os.path.exists(pdf_path))
            self.assertGreater(os.path.getsize(pdf_path), 1000)
            corr_path = os.path.join(tmp, "rete_esempio_correlazioni.json")
            self.assertTrue(os.path.exists(corr_path))
            with open(corr_path, encoding="utf-8") as handle:
                corr = json.load(handle)
            self.assertEqual(len(corr["targets"]), 17)
            kinds = {(c["type"], c["value"]) for c in corr["correlations"]}
            self.assertIn(("Wallet evm", WALLET_EVM), kinds)
            saved = [f for f in os.listdir(tmp) if f.endswith(".json")]
            self.assertGreaterEqual(len(saved), 17)


if __name__ == "__main__":
    unittest.main()
