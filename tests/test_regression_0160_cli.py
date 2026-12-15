import json, os, tempfile, unittest
from pathlib import Path
from unittest import mock
from osintr.cli import build_parser
from osintr.cli_new import main_new

class Cli0160(unittest.TestCase):
    def test_flags(self):
        a=build_parser().parse_args(["esempio.com","--watch-alerts","--forensic-pdf","x.pdf","--plugins","keyword-offline","--plugin-dir","examples/plugins"])
        self.assertTrue(a.watch_alerts); self.assertEqual(a.forensic_pdf,"x.pdf")
    def test_subcommands_offline(self):
        with tempfile.TemporaryDirectory() as td:
            env={"OSINTR_CASES_DB":str(Path(td)/"cases.db"),"OSINTR_WATCH_ALERTS":str(Path(td)/"alerts.jsonl"),"OSINTR_CRYPTO_DATASET":str(Path(td)/"ds.json"),"HOME":td}
            with mock.patch.dict(os.environ,env):
                self.assertEqual(main_new(["crypto-labels","sources"]),0)
                self.assertEqual(main_new(["plugins","list","--plugin-dir","examples/plugins"]),0)
                self.assertEqual(main_new(["watch","alerts"]),0)
    def test_version(self):
        import osintr, re; self.assertRegex(osintr.__version__, r"^\d+\.\d+\.\d+$")
if __name__=="__main__": unittest.main()
