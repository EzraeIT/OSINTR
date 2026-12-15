"""Test della demo offline (osintr --demo): niente rete, niente chiavi."""

import io
import unittest
from contextlib import redirect_stdout

from osintr.demo import DEMO_CASE, demo_verdict, run_demo


class DemoTest(unittest.TestCase):
    def test_verdetto_sospetto_con_ragioni(self):
        label, score = demo_verdict()
        self.assertEqual(label, "SOSPETTO")
        self.assertGreaterEqual(score, 30)
        self.assertLess(score, 60)

    def test_output_italiano_senza_dati_reali(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run_demo()
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("VERDETTO: SOSPETTO", out)
        self.assertIn("fittizi", out)
        # Nessun identificatore reale nel caso campione.
        self.assertNotIn("+39", out)
        self.assertNotIn("@gmail", out)

    def test_cli_demo(self):
        from osintr.cli import main

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo"])
        self.assertEqual(rc, 0)
        self.assertIn("DEMO OFFLINE", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
