import subprocess
import unittest
from pathlib import Path

from osintr.analysis.correlation import find_correlations
from osintr.optional_libs import OPTIONAL_LIBRARIES

ROOT = Path(__file__).resolve().parents[1]


class TestRegression0154(unittest.TestCase):
    def test_install_crea_tmp_prima_dei_log_pip(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('mkdir -p "$TMPDIR"', script)
        self.assertLess(script.index("ensure_tmpdir\n"), script.index("Creo l'ambiente virtuale"))
        self.assertLess(script.index("ensure_tmpdir\n"), script.index('mktemp "$TMPDIR/osintr-pip.XXXXXX"'))
        self.assertNotIn('echo "/tmp/osintr-pip-$$.log"', script)
        self.assertIn('tail -n 12 "$_log"', script)
        self.assertIn("Non sono riuscito a installare $_label: pip ha fallito (codice $_pip_status)", script)
        # Tool e librerie opzionali condividono il percorso con errore reale.
        self.assertGreaterEqual(script.count("run_pip_install"), 5)
        self.assertIn('install_optional_lib networkx networkx', script)
        subprocess.run(["sh", "-n", str(ROOT / "install.sh")], check=True)

    def test_soupsieve_con_beautifulsoup_solo_mancanti(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('import soupsieve', script)
        self.assertIn('_missing="$_missing soupsieve>=2.6,<3"', script)
        self.assertIn('gia\' presente: $_desc', script)
        bs4 = next(lib for lib in OPTIONAL_LIBRARIES if lib["key"] == "beautifulsoup4")
        self.assertEqual(bs4["modules"], ("bs4", "soupsieve"))
        self.assertEqual(bs4["pip"], "beautifulsoup4 'soupsieve>=2.6,<3' 'python-dateutil>=2.8.1,<4'")
        self.assertIn('"soupsieve>=2.6,<3"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    def test_correlazioni_socio_nome_persona_deduplicate(self):
        reports = {
            "111": {
                "type": "cnpj",
                "company_registry": {
                    "found": True,
                    "socios": [
                        {"nome": "Ana Synthetica Lima Silva", "qualificacao": "Administrador"},
                        {"nome": "Mario Sintetico", "qualificacao": "Socio"},
                    ],
                },
            },
            "222": {
                "type": "cnpj",
                "company_registry": {
                    "found": True,
                    "socios": [
                        {"nome": "ANA SYNTHETICA LIMA SILVA", "qualificacao": "Administrador"},
                        {"nome": "MARIO SINTETICO", "qualificacao": "Socio"},
                    ],
                },
                "raw_sources": {
                    "brasilapi_cnpj": {
                        "socios": [{"nome_socio": "Mario Sintetico", "qualificacao_socio": "Socio"}]
                    }
                },
            },
        }
        correlations = find_correlations(reports)
        people = [c for c in correlations if c["value"] in {"ANA SYNTHETICA LIMA SILVA", "MARIO SINTETICO"}]
        self.assertEqual(len(people), 2)
        by_value = {c["value"]: c for c in people}
        self.assertEqual(by_value["ANA SYNTHETICA LIMA SILVA"]["type"], "Amministratore societario")
        self.assertEqual(by_value["MARIO SINTETICO"]["type"], "Socio societario")
        self.assertNotIn("Nome persona", {c["type"] for c in people})
        self.assertIn("registro societario (dati grezzi)", by_value["MARIO SINTETICO"]["sources"])
        self.assertTrue(all(c["provenance"] for c in people))

    def test_docs_version(self):
        self.assertIn("0.15.4", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        comandi = (ROOT / "COMANDI.md").read_text(encoding="utf-8")
        self.assertIn("beautifulsoup4+soupsieve", comandi)
        self.assertIn("nessun auto-update", comandi)


if __name__ == "__main__":
    unittest.main()
