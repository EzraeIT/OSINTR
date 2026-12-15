"""Regressione 0.18.3: CI export pubblico sanitizzato.

Fixture sintetiche coerenti: NIF societario PT con checksum valido,
test install offline, versione unica tra pacchetto e pyproject.
Nessun dato reale, nessuna rete.
"""

import re
import unittest
from pathlib import Path

import osintr
from osintr.domain.targets import classify_target, is_pt_nif_target

ROOT = Path(__file__).resolve().parent.parent


class Regression0183GithubCi(unittest.TestCase):
    def test_nif_sintetico_valido_non_telefono(self):
        self.assertTrue(is_pt_nif_target("500000000"))
        self.assertEqual(classify_target("500000000"), "nif_pt")
        self.assertFalse(is_pt_nif_target("500000001"))
        self.assertEqual(classify_target("612345678"), "phone")

    def test_versione_coerente_pyproject(self):
        py = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version = "([^"]+)"', py, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), osintr.__version__)

    def test_install_test_offline_senza_pip_reale_libs(self):
        text = (ROOT / "tests" / "test_install.py").read_text(encoding="utf-8")
        self.assertIn('"OSINTR_SKIP_LIBS": "1"', text)
        self.assertIn('"OSINTR_SKIP_LIBS": None', text)


if __name__ == "__main__":
    unittest.main()
