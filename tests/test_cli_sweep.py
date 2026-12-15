"""Regression test del giro di prova CLI (sweep 10 dicembre 2026).

Copre i comandi che lo sweep ha trovato con output incoerente o
validazione mancante, più i sottocomandi movement non coperti da
test_cli_new.py (from-geotags, crosscheck). Solo stdlib, nessun network,
dati sintetici in cartella temporanea.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from osintr.cli_new import main_new

AUTH = ["--authorized", "--case-ref", "CASE-TEST-001", "--provenance", "dataset autorizzato"]


class CliSweepTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, name: str, data) -> str:
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            if isinstance(data, str):
                handle.write(data)
            else:
                json.dump(data, handle)
        return path

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main_new(list(argv))
        return code, out.getvalue(), err.getvalue()

    # --- movement from-geotags: stdout deve essere un unico JSON ---
    def test_from_geotags_stdout_is_pure_json(self):
        geotags = self.write("geotags.json", [
            {"city": "Milano", "timestamp": "2026-12-10T10:00:00Z"},
            {"city": "Roma", "timestamp": "2026-12-10T11:00:00Z"},
        ])
        out_path = os.path.join(self.dir, "posizioni.json")
        code, out, err = self.run_cli(
            "movement", "from-geotags", "--file", geotags, "--output", out_path
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        # Prima della correzione lo stdout iniziava con "Salvato in: ..."
        # e non era parsabile come JSON.
        summary = json.loads(out)
        self.assertEqual(summary["converted"], 2)
        self.assertEqual(summary["output"], out_path)
        with open(out_path, encoding="utf-8") as handle:
            records = json.load(handle)
        self.assertEqual(len(records), 2)
        self.assertAlmostEqual(records[0]["latitude"], 45.4642)
        self.assertAlmostEqual(records[1]["latitude"], 41.9028)

    def test_from_geotags_csv_and_unknown_city(self):
        csv_path = self.write(
            "geotags.csv",
            "city,timestamp\nMilano,2026-12-10T10:00:00Z\nRoma,2026-12-10T11:00:00Z\n",
        )
        out_path = os.path.join(self.dir, "pos_csv.json")
        code, out, err = self.run_cli(
            "movement", "from-geotags", "--file", csv_path, "--output", out_path
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["converted"], 2)
        unknown = self.write("sconosciuti.json", [
            {"city": "CittàInesistenteXYZ", "timestamp": "2026-12-10T10:00:00Z"},
        ])
        code, _, err = self.run_cli(
            "movement", "from-geotags", "--file", unknown,
            "--output", os.path.join(self.dir, "mai.json"),
        )
        self.assertEqual(code, 2)
        self.assertIn("CittàInesistenteXYZ", err)

    def test_movement_crosscheck(self):
        events = self.write("cross.json", [
            {"city": "Milano", "timestamp": "2026-12-10T10:00:00Z",
             "timezone": "Europe/Rome", "language": "it", "country": "IT"},
            {"city": "Roma", "timestamp": "2026-12-10T11:00:00Z",
             "timezone": "America/New_York", "language": "en", "country": "US"},
        ])
        code, out, err = self.run_cli("movement", "crosscheck", "--file", events)
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["events"], 2)
        self.assertGreaterEqual(data["total_findings"], 1)

    # --- timeline: finestra negativa rifiutata ---
    def test_timeline_negative_window_rejected(self):
        events = self.write("eventi.json", [
            {"event_id": "1", "timestamp": "2026-01-01T10:00:00Z", "title": "Primo"},
        ])
        code, _, err = self.run_cli(
            "timeline", "build", "--file", events, "--window-seconds", "-5",
        )
        self.assertEqual(code, 2)
        self.assertIn("--window-seconds", err)
        code, out, err = self.run_cli(
            "timeline", "build", "--file", events, "--window-seconds", "0",
        )
        self.assertEqual(code, 0, err)
        self.assertIn("Primo", out)


if __name__ == "__main__":
    unittest.main()
