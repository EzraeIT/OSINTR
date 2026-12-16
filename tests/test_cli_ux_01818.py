import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from osintr.cli import build_parser, main  # noqa: E402
from osintr.cli_new import build_new_parser  # noqa: E402
from osintr.doctor import _check_ai_models, _check_disk, _check_network  # noqa: E402


def parse_error(parser, argv):
    err = io.StringIO()
    with redirect_stderr(err), unittest.TestCase().assertRaises(SystemExit) as cm:
        parser.parse_args(argv)
    assert cm.exception.code == 2
    return err.getvalue()


class CliUxTests(unittest.TestCase):
    def test_unknown_flag_short_italian_with_suggestion(self):
        text = parse_error(build_parser(), ["--pivto", "esempio.example"])
        self.assertIn("forse intendevi --pivot", text)
        self.assertNotIn("usage:", text)
        self.assertLess(len(text), 200)

    def test_negative_and_zero_values_rejected_not_clamped(self):
        for argv in (
            ["--depth", "-1", "--pivot", "esempio.example"],
            ["--workers", "0", "esempio.example"],
            ["--workers", "99", "esempio.example"],
            ["--budget-seconds", "0", "--pivot", "esempio.example"],
            ["--budget-seconds", "nan", "--pivot", "esempio.example"],
            ["--min-shared", "1", "--correlate"],
        ):
            with self.subTest(argv=argv):
                self.assertIn("[ERRORE]", parse_error(build_parser(), argv))

    def test_conflicting_flags_clear(self):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit):
            main(["--fast", "--full", "esempio.example"])
        self.assertIn("scegli solo uno", err.getvalue())

    def test_subcommand_error_italian(self):
        text = parse_error(build_new_parser(), ["geo"])
        self.assertIn("mancano argomenti obbligatori", text)

    def test_help_headings_italian(self):
        text = build_parser().format_help()
        self.assertIn("Uso: osintr", text)
        self.assertIn("\nOpzioni:\n", text)

    def test_doctor_output_file_is_error(self):
        with tempfile.NamedTemporaryFile() as handle:
            check = _check_disk(handle.name, 10**12)
        self.assertEqual(check.esito, "ERRORE")

    def test_doctor_network_parallel_order(self):
        import time

        def slow(host):
            time.sleep(0.05)
            return host == "crt.sh"

        start = time.monotonic()
        check = _check_network(slow)
        self.assertLess(time.monotonic() - start, 1.0)
        self.assertIn("1/28", check.dettaglio)

    def test_doctor_ai_missing_sources_no_crash(self):
        runtime = SimpleNamespace(
            ai_sources=mock.Mock(side_effect=RuntimeError("sintetico")),
            api_key=lambda name: "",
        )
        self.assertEqual(_check_ai_models(runtime).esito, "AVVISO")

    def test_install_final_example_valid_and_quoting(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertNotIn("osintr <target> --pdf --ofac", text)
        self.assertIn("shell_quote", text)
        self.assertIn("osintr --doctor", text)
        subprocess.run(["sh", "-n", str(ROOT / "install.sh")], check=True)


if __name__ == "__main__":
    unittest.main()
