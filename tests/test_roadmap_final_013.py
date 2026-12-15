"""Integrazione 0.13.0: preset CLI, tool esterni, crypto, verdetto, pivot."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from types import SimpleNamespace

from osintr.analysis.verdict import compute_verdict
from osintr.cli import build_parser, requested_external_tools
from osintr.use_cases.pivot import extract_entities


def _fake_subfinder(directory: str) -> str:
    path = os.path.join(directory, "subfinder")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "if '-version' in sys.argv or '--version' in sys.argv:\n"
            "    print('subfinder v2.6.0')\n"
            "else:\n"
            "    print('api.esempio.com')\n"
            "    print('dev.esempio.com')\n"
        )
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return directory


class TestCliFlags013(unittest.TestCase):
    def test_preset_and_external_flags_parse(self) -> None:
        args = build_parser().parse_args(
            [
                "--preset",
                "scam-domain",
                "esempio.com",
                "--external-tools",
                "subfinder,nuclei",
                "--authorized-active",
            ]
        )
        self.assertEqual(args.preset, "scam-domain")
        self.assertTrue(args.authorized_active)
        self.assertEqual(requested_external_tools(args), ["subfinder", "nuclei"])

    def test_external_preset_passive_expands(self) -> None:
        args = build_parser().parse_args(
            ["esempio.com", "--external-preset", "passive"]
        )
        tools = requested_external_tools(args)
        self.assertIn("subfinder", tools)
        self.assertNotIn("nuclei", tools)

    def test_no_external_by_default(self) -> None:
        args = build_parser().parse_args(["esempio.com"])
        self.assertEqual(requested_external_tools(args), [])
        self.assertIsNone(args.preset)


class TestVerdict013(unittest.TestCase):
    def test_crypto_and_external_findings_weighted(self) -> None:
        report = {
            "target": "0xabc",
            "type": "wallet_blockchain",
            "crypto_heuristic": {
                "findings": [
                    {
                        "code": "CRYPTO_SANCTIONED_COUNTERPARTY",
                        "severity": "critical",
                        "confidence": "high",
                    }
                ]
            },
            "external_tools": {
                "findings": [
                    {
                        "code": "EXT_VULN_HIGH",
                        "severity": "high",
                        "confidence": "medium",
                    }
                ]
            },
        }
        verdict = compute_verdict(report)
        self.assertGreaterEqual(verdict["score"], 50)
        self.assertIn(verdict["verdict"], {"SOSPETTO", "ALTO RISCHIO"})


class TestPivot013(unittest.TestCase):
    def test_counterparties_all_extracted_and_external_entities(self) -> None:
        counterparties = [
            {
                "address": f"0x{i:040x}",
                "direction": "out",
                "tx_count": 5,
                "total_in": 0,
                "total_out": 100 - i,
                "confidence": "alta",
                "labels": [],
            }
            for i in range(1, 9)
        ]
        data = {
            "crypto_heuristic": {"counterparties": counterparties},
            "external_tools": {
                "entities": [
                    {
                        "type": "domain",
                        "value": "api.esempio.com",
                        "confidence": "media",
                        "source": "subfinder",
                    },
                    {
                        "type": "email",
                        "value": "info@esempio.com",
                        "confidence": "media",
                        "source": "theharvester",
                    },
                ]
            },
        }
        entities = extract_entities(data, "0x" + "f" * 40, "wallet_blockchain")
        wallets = [e for e in entities if e.type.startswith("wallet")]
        # 0.18.7: nessuna controparte nascosta da un tetto interno
        # all'estrazione; decide la coda (cap/max/budget) con motivi.
        self.assertEqual(len(wallets), 8)
        self.assertTrue(any(e.value == "api.esempio.com" for e in entities))
        self.assertTrue(any(e.value == "info@esempio.com" for e in entities))


class TestAttachExternal(unittest.TestCase):
    def test_attach_with_fake_tool(self) -> None:
        from osintr.cli import attach_external_tools
        from osintr.domain.targets import acquire_targets, classify

        with tempfile.TemporaryDirectory() as tmp:
            _fake_subfinder(tmp)
            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = tmp + os.pathsep + old_path
            try:
                args = SimpleNamespace(
                    external_tools="subfinder",
                    external_preset=None,
                    authorized_active=False,
                    external_timeout=10.0,
                )
                target = classify(acquire_targets("esempio.com")[0])
                data: dict = {"target": "esempio.com", "type": "domain"}
                section = attach_external_tools(args, target, data)
            finally:
                os.environ["PATH"] = old_path
        self.assertIsNotNone(section)
        assert section is not None
        self.assertEqual(section["tools"][0]["status"], "ok")
        values = {e["value"] for e in section["entities"]}
        self.assertIn("api.esempio.com", values)
        json.dumps(data)  # serializzabile, nessun segreto


if __name__ == "__main__":
    unittest.main()
