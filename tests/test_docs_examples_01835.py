"""Verifica automatica documentazione/esempi sintetici (0.18.35).

Le docs devono restare eseguibili: esempi Python lanciati offline in
HOME temporanea, JSON parsato, shell con sintassi valida, comandi
``osintr`` parsati dai parser reali, link interni esistenti, tabelle
Markdown non rotte da pipe non escapati, versione/conteggio
sottocomandi allineati al codice. Solo dati sintetici.
"""
import argparse
import contextlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from osintr import __version__
from osintr.cli import build_ext_parser, build_parser
from osintr.cli_new import build_new_parser

ROOT = Path(__file__).resolve().parents[1]
DOCS = (
    "README.md",
    "GUIDA.md",
    "COMANDI.md",
    "VERDICT_RULES.md",
    "LIMITS.md",
    "examples/plugins/README.md",
)
FENCE_RE = re.compile(r"```(\w*)\n(.*?)```", re.S)
INLINE_RE = re.compile(r"`([^`\n]+)`")
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")

FLAG_VALUES = {
    "--preset": "scam-domain",
    "--ai-provider": "auto",
    "--export-format": "json",
    "--csv-section": "entities",
    "--tlp": "TLP:CLEAR",
    "--tx-chain": "eth",
    "--pdf-lang": "it",
    "--lang": "it",
    "--reporter-country": "IT",
    "--pdf-country": "IT",
    "--country": "IT",
    "--pdf-vat": "IT02117980405",
    "--pdf-incorporated": "2020-01-01",
    "--start": "2026-01-01",
    "--end": "2026-01-31",
    "--bbox": "9,45,10,46",
    "--coordinate": "41.9028,12.4964",
    "--from": "41.9028,12.4964",
    "--to": "45.4642,9.1900",
    "--format": "text",
    "--interval": "daily",
    "--time": "08:41",
    "--platform": "ish",
    "--status": "in-corso",
    "--sha256": "0" * 64,
    "--expected-manifest-sha256": "0" * 64,
    "--tx": "0x" + "0" * 64,
    "--min-shared": "2",
    "--depth": "1",
    "--max-depth": "1",
    "--max-leads": "3",
    "--max-targets": "8",
    "--budget-seconds": "60",
    "--target-timeout": "60",
    "--workers": "2",
}
PLACEHOLDERS = {
    "TARGET": "esempio.com",
    "T1": "esempio.com",
    "T2": "nome@esempio.com",
    "dominio": "esempio.com",
    "FILE": "esempio.json",
    "file": "esempio.json",
    "JSON": "esempio.json",
    "DIR": "report_caso",
    "HASH": "0" * 64,
    "REF": "CASO-001",
    "NOME": "keyword-offline",
    "LISTA": "sherlock",
    "FMT": "json",
    "TLP": "TLP:CLEAR",
    "CHAIN": "eth",
    "CC": "IT",
    "VAT": "IT02117980405",
    "N": "1",
    "S": "60",
    "AAAA-MM-GG": "2026-01-01",
    "minlon,minlat,maxlon,maxlat": "9,45,10,46",
    "TOOL1,TOOL2": "sherlock",
    "NOME1,NOME2": "keyword-offline",
}


def _groups():
    groups = {}
    for action in build_new_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, parser in action.choices.items():
                groups[name] = {}
                for sub in parser._actions:
                    if isinstance(sub, argparse._SubParsersAction):
                        groups[name] = sub.choices
    return groups


def _commands():
    found = []
    for rel in DOCS:
        text = (ROOT / rel).read_text(encoding="utf-8")
        for lang, block in FENCE_RE.findall(text):
            if lang in ("sh", "bash", "shell", ""):
                for line in block.splitlines():
                    line = line.strip()
                    if re.match(r"^(osintr|osintr_ext|python3 -m osintr)\b", line):
                        found.append((rel, line))
        for span in INLINE_RE.findall(text):
            span = span.strip()
            if re.match(r"^(osintr|osintr_ext|python3 -m osintr)\b", span):
                found.append((rel, span))
    return found


def _normalize(parts):
    out = []
    previous = ""
    for raw in parts:
        token = raw.replace("\\|", "|")
        if token in ("&&", "||", ";"):
            break
        if token == "|":
            break
        if token in ("[flag]", "[flag", "PDF]"):
            continue
        if token == "...":
            token = "esempio.com"
        # Gruppi opzionali: [--flag valore], [FILE], [TARGET]
        token = token.strip("[]")
        if not token:
            continue
        if "|" in token and not token.startswith("--"):
            token = token.split("|")[0]
        if "<" in token and ">" in token:
            token = re.sub(r"<[^>]+>", "esempio", token)
            if token == "esempio":
                token = "esempio.com"
        if previous in FLAG_VALUES and (
            token in PLACEHOLDERS or token.isupper() or token in ("file", "dominio")
        ):
            token = FLAG_VALUES[previous]
        elif token in PLACEHOLDERS:
            token = PLACEHOLDERS[token]
        elif token in ("CASE_REF", "PROVENANCE", "ACTOR", "QUERY", "NAME", "TITLE", "LABEL"):
            token = "esempio"
        out.append(token)
        previous = token
    return out


class TestDocsExamples(unittest.TestCase):
    def test_python_and_json_fences_execute_or_parse(self):
        for rel in DOCS:
            text = (ROOT / rel).read_text(encoding="utf-8")
            for index, (lang, block) in enumerate(FENCE_RE.findall(text)):
                with self.subTest(doc=rel, fence=index, lang=lang):
                    if lang == "json":
                        json.loads(block)
                    elif lang == "python":
                        with tempfile.TemporaryDirectory() as tmp:
                            env = dict(os.environ)
                            env["HOME"] = tmp
                            env["PYTHONPATH"] = str(ROOT)
                            # L'esempio plugin usa un percorso relativo al repo.
                            proc = subprocess.run(
                                [sys.executable, "-c", block],
                                cwd=ROOT,
                                env=env,
                                text=True,
                                capture_output=True,
                                timeout=30,
                            )
                        self.assertEqual(proc.returncode, 0, proc.stderr[-1000:])

    def test_shell_fences_have_valid_syntax(self):
        shell = shutil.which("sh")
        if not shell:
            self.skipTest("sh non disponibile")
        for rel in DOCS:
            text = (ROOT / rel).read_text(encoding="utf-8")
            for index, (lang, block) in enumerate(FENCE_RE.findall(text)):
                if lang not in ("sh", "bash", "shell"):
                    continue
                with self.subTest(doc=rel, fence=index):
                    proc = subprocess.run(
                        [shell, "-n"], input=block, text=True, capture_output=True
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_documented_osintr_commands_parse_with_real_parsers(self):
        groups = _groups()
        main = build_parser()
        failures = []
        checked = 0
        for rel, command in _commands():
            try:
                parts = shlex.split(command.replace("\\|", "|"), comments=True)
            except ValueError as exc:
                failures.append(f"{rel}: {command!r} shlex: {exc}")
                continue
            if parts[:3] == ["python3", "-m", "osintr"]:
                parts = ["osintr"] + parts[3:]
            if not parts or parts[0] not in ("osintr", "osintr_ext"):
                continue
            args = _normalize(parts[1:])
            if not args:
                continue
            checked += 1
            parser = main
            if parts[0] == "osintr_ext":
                ext_choices = {}
                for action in build_ext_parser()._actions:
                    if isinstance(action, argparse._SubParsersAction):
                        ext_choices = action.choices
                if not args or args[0] not in ext_choices:
                    failures.append(f"{rel}: sottocomando ext ignoto in {command!r}")
                    continue
                parser = ext_choices[args[0]]
                args = args[1:]
            elif args[0] in groups and len(args) == 2 and args[1] in ("-h", "--help"):
                continue
            elif args[0] in groups:
                if len(args) < 2 or args[1] not in groups[args[0]]:
                    failures.append(f"{rel}: sottocomando ignoto in {command!r}")
                    continue
                parser = groups[args[0]][args[1]]
                args = args[2:]
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                    io.StringIO()
                ):
                    parser.parse_args(args)
            except SystemExit as exc:
                if exc.code not in (0, None):
                    failures.append(f"{rel}: {command!r} -> parse exit {exc.code}")
        self.assertGreater(checked, 300)
        self.assertEqual(failures, [])

    def test_internal_links_and_markdown_tables(self):
        for rel in DOCS:
            path = ROOT / rel
            text = path.read_text(encoding="utf-8")
            for url in LINK_RE.findall(text):
                if url.startswith(("http://", "https://", "#", "mailto:")):
                    continue
                target = (path.parent / url.split("#")[0]).resolve()
                self.assertTrue(target.exists(), f"{rel}: link rotto {url}")
            in_fence = False
            expected_pipes = None
            for number, line in enumerate(text.splitlines(), 1):
                if line.startswith("```"):
                    in_fence = not in_fence
                    expected_pipes = None
                    continue
                if in_fence or not line.startswith("|"):
                    expected_pipes = None
                    continue
                pipes = len(re.findall(r"(?<!\\)\|", line))
                if expected_pipes is None:
                    expected_pipes = pipes
                else:
                    self.assertEqual(
                        pipes,
                        expected_pipes,
                        f"{rel}:{number} tabella con pipe non escapati",
                    )

    def test_version_and_counts_match_code(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{__version__}"', pyproject)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, rf"(?m)^## {re.escape(__version__)} — ")
        guida = (ROOT / "GUIDA.md").read_text(encoding="utf-8")
        self.assertIn(f"Versione del progetto: **{__version__}**", guida)
        for rel in ("README.md", "GUIDA.md", "COMANDI.md"):
            self.assertIn(
                f"v{__version__}:",
                (ROOT / rel).read_text(encoding="utf-8"),
                rel,
            )
        total = sum(len(choices) for choices in _groups().values())
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        match = re.search(r"\*\*(\d+) sottocomandi, core", readme)
        self.assertIsNotNone(match)
        self.assertEqual(int(match.group(1)), total)
        # Conteggi suite storici non devono sembrare attuali.
        self.assertNotIn("1088 test", readme)
        self.assertNotIn("1151 test, 14 saltati, 0 fallimenti** con il venv", guida)

    def test_example_emails_use_reserved_or_synthetic_domains(self):
        allowed_suffixes = (".example", ".invalid", ".test")
        allowed = {"esempio.com", "example.com"}
        for rel in DOCS:
            text = (ROOT / rel).read_text(encoding="utf-8")
            for email in re.findall(
                r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", text
            ):
                self.assertTrue(
                    email in allowed or email.endswith(allowed_suffixes),
                    f"{rel}: email esempio non sintetica {email}",
                )


if __name__ == "__main__":
    unittest.main()
