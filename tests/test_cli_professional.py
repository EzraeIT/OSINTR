"""Test di professionalizzazione CLI: --version, --doctor, gestione errori.

Niente rete, nessuna chiave vera, nessun traceback grezzo atteso.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from osintr import VERSION
from osintr.cli import build_parser, main
from osintr.config import Config


class _FakeAIChain:
    providers = {}
    def configured(self):
        return []


class _FakeRuntime:
    """Runtime minimo per --doctor e --check-keys senza rete."""

    def __init__(self, keys=None):
        self._keys = keys or {}
        self.ai_provider = "auto"
        self.config = Config(directory=tempfile.mkdtemp())

    def api_key(self, name):
        return self._keys.get(name)

    def ai_sources(self):
        return _FakeAIChain()


class TestVersionFlag(unittest.TestCase):
    def test_version_prints_version_and_exits_zero(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(f"osintr {VERSION}", out.getvalue())

    def test_version_constant_is_single_source(self):
        from osintr import __version__

        self.assertEqual(__version__, VERSION)
        self.assertRegex(VERSION, r"^\d+\.\d+\.\d+$")


class TestDoctorFlag(unittest.TestCase):
    def test_doctor_runs_and_returns_int(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with mock.patch("osintr.doctor.default_probe", return_value=True):
                rc = main(
                    ["--doctor", "--output", tempfile.mkdtemp()],
                    runtime=_FakeRuntime(),
                )
        self.assertIn(rc, (0, 1))
        text = out.getvalue()
        self.assertIn("CONTROLLO PRE-SCANSIONE", text)
        self.assertIn("Riepilogo:", text)
        # Mai valori di chiavi nell'output (il fake non ne ha, ma il formato
        # non deve prevederli: nessun "sk-" / "gsk_" / "AQ." deve comparire).
        self.assertNotIn("gsk_", text)
        self.assertNotIn("sk-or-", text)

    def test_doctor_flag_parsed(self):
        args = build_parser().parse_args(["--doctor"])
        self.assertTrue(args.doctor)


class TestMainErrorHandling(unittest.TestCase):
    def test_unexpected_error_is_italian_without_traceback(self):
        class BoomRuntime(_FakeRuntime):
            pass

        err = io.StringIO()
        with redirect_stderr(err):
            with mock.patch(
                "osintr.cli.run_check_keys", side_effect=RuntimeError("boom grezzo")
            ):
                rc = main(["--check-keys"], runtime=BoomRuntime())
        self.assertEqual(rc, 1)
        text = err.getvalue()
        self.assertIn("errore imprevisto", text.lower())
        self.assertNotIn("Traceback", text)
        self.assertNotIn("boom grezzo", text)

    def test_verbose_shows_traceback(self):
        err = io.StringIO()
        with redirect_stderr(err):
            with mock.patch(
                "osintr.cli.run_check_keys", side_effect=RuntimeError("boom grezzo")
            ):
                rc = main(["--check-keys", "--verbose"], runtime=_FakeRuntime())
        self.assertEqual(rc, 1)
        self.assertIn("Traceback", err.getvalue())

    def test_keyboard_interrupt_is_clean(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with mock.patch(
                "osintr.cli.run_check_keys", side_effect=KeyboardInterrupt
            ):
                rc = main(["--check-keys"], runtime=_FakeRuntime())
        self.assertEqual(rc, 130)
        self.assertIn("Interrotto", out.getvalue())


class TestReportReadErrors(unittest.TestCase):
    def test_report_missing_file_is_italian(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(["--report", "/nonexistent/percorso.json"])
        self.assertEqual(rc, 1)
        self.assertIn("File non trovato", out.getvalue())

    def test_report_invalid_json_is_italian(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as handle:
            handle.write("{ non json")
            path = handle.name
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main(["--report", path])
            self.assertEqual(rc, 1)
            self.assertIn("non è un JSON valido", out.getvalue())
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
