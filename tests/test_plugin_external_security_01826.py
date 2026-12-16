"""Sicurezza plugin/tool esterni (v0.18.26), solo fixture sintetiche."""

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from osintr.analysis.verdict import compute_verdict
from osintr.plugins import PluginError, discover_plugins, run_plugin, run_plugins
from osintr.sources.external_tools import (
    build_command,
    detect_external_tools,
    run_external_tools,
)
from osintr.sources.process_runner import SubprocessRunner, sanitized_subprocess_env

FAKE = "valore-sintetico-non-reale"


def fake_tool(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(f"#!{sys.executable}\nimport sys\n{body}\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


def write_plugin(base, name, code, **overrides):
    directory = Path(base) / name
    directory.mkdir(parents=True)
    manifest = {
        "name": name, "version": "1.0.0", "entrypoint": "plugin.py",
        "permissions": [], "timeout_seconds": 5, "target_types": ["domain"],
    }
    manifest.update(overrides)
    (directory / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    (directory / "plugin.py").write_text(code, encoding="utf-8")
    return directory


class EnvTests(unittest.TestCase):
    def test_env_senza_segreti_ne_iniezione(self):
        with mock.patch.dict(os.environ, {
            "PATH": "/usr/bin", "HOME": "/home/sintetico",
            "SHODAN_API_KEY": FAKE, "OSINTR_BACKUP_PASSPHRASE": FAKE,
            "QUALCOSA_TOKEN": FAKE, "LD_PRELOAD": "/tmp/x.so",
            "PYTHONPATH": "/tmp/x",
        }, clear=True):
            env = sanitized_subprocess_env()
        self.assertEqual(env["PATH"], "/usr/bin")
        for name in ("SHODAN_API_KEY", "OSINTR_BACKUP_PASSPHRASE",
                     "QUALCOSA_TOKEN", "LD_PRELOAD", "PYTHONPATH"):
            self.assertNotIn(name, env)

    def test_runner_output_limitato_e_timeout_finito(self):
        runner = SubprocessRunner()
        result = runner.run(
            [sys.executable, "-c", "print('x' * 10000000)"], timeout=10
        )
        self.assertLessEqual(len(result.stdout), 4 * 1024 * 1024)
        with self.assertRaises(ValueError):
            runner.run([sys.executable, "-c", "pass"], timeout=float("inf"))


class ExternalToolTests(unittest.TestCase):
    def test_detect_attivo_non_eseguito_senza_autorizzazione(self):
        with tempfile.TemporaryDirectory() as tmp:
            sentinel = os.path.join(tmp, "sentinella.txt")
            fake_tool(tmp, "nuclei",
                      f"open({sentinel!r}, 'w').write('x')\nprint('v1.2.3')\n")
            detected = {d["key"]: d for d in detect_external_tools(path_env=tmp)}
            self.assertTrue(detected["nuclei"]["present"])
            self.assertIsNone(detected["nuclei"]["version"])
            self.assertFalse(os.path.exists(sentinel))
            detected = {d["key"]: d for d in detect_external_tools(
                path_env=tmp, authorized_active=True)}
            self.assertTrue(os.path.exists(sentinel))

    def test_path_relativo_mai_usato(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_tool(tmp, "subfinder", "print('www.example.com')\n")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                detected = {d["key"]: d for d in detect_external_tools(path_env=".")}
            finally:
                os.chdir(cwd)
            self.assertFalse(detected["subfinder"]["present"])

    def test_target_privato_solo_attivo_autorizzato(self):
        cmd, skip = build_command("httpx", "https://127.0.0.1/", "url")
        self.assertIsNone(cmd)
        self.assertTrue(skip)
        cmd, skip = build_command("nmap", "host.local", "domain")
        self.assertIsNone(cmd)
        cmd, skip = build_command(
            "nmap", "host.local", "domain", allow_private=True)
        self.assertIsNotNone(cmd)

    def test_timeout_infinito_non_blocca(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_tool(tmp, "subfinder",
                      "print('tool 1.2.3') if '-version' in sys.argv "
                      "else print('www.example.com')\n")
            section = run_external_tools(
                "example.com", "domain", ["subfinder"],
                timeout=float("inf"), path_env=tmp)
            self.assertEqual(section["tools"][0]["status"], "ok")

    def test_env_tool_senza_segreti_e_cwd_temporanea(self):
        with tempfile.TemporaryDirectory() as tmp:
            body = (
                "import os\n"
                "if '-version' in sys.argv:\n    print('tool 1.2.3')\n"
                "else:\n"
                "    print('www.example.com')\n"
                "    open('lasciato.txt', 'w').write('x')\n"
                f"    print(os.environ.get('SHODAN_API_KEY', 'assente'))\n"
            )
            fake_tool(tmp, "subfinder", body)
            cwd = os.getcwd()
            with mock.patch.dict(os.environ, {"SHODAN_API_KEY": FAKE}):
                section = run_external_tools(
                    "example.com", "domain", ["subfinder"], path_env=tmp)
            self.assertNotIn(FAKE, json.dumps(section))
            self.assertFalse(os.path.exists(os.path.join(cwd, "lasciato.txt")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "lasciato.txt")))


class PluginTests(unittest.TestCase):
    def _plugin(self, tmp, name, code, **overrides):
        write_plugin(tmp, name, code, **overrides)
        found = discover_plugins([tmp], enabled=[name], include_default_dir=False)
        self.assertEqual(found.errors, ())
        return found.plugins[0]

    def test_report_valori_segreti_redatti(self):
        code = (
            "import json, sys\n"
            "payload = json.load(sys.stdin)\n"
            "print(json.dumps({'findings': [{'code': 'echo', 'title': 'echo',"
            " 'detail': json.dumps(payload)}]}))\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            plugin = self._plugin(tmp, "reader-x", code,
                                  permissions=["read_report"])
            result = run_plugin(plugin, {
                "target_type": "domain", "target": "example.com",
                "nota": f"Authorization: Bearer {FAKE}-123456789012",
                "url": f"https://utente:{FAKE}@example.com/",
            }, enabled=["reader-x"])
            self.assertNotIn(FAKE, result.findings[0].detail)

    def test_kill_e_listdir_fuori_bloccati(self):
        for name, code in (
            ("kill-x", "import os, signal\nos.kill(os.getppid(), signal.SIGTERM)\n"),
            ("list-x", "import os\nprint(os.listdir('/'))\n"),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                plugin = self._plugin(tmp, name, code)
                with self.assertRaises(PluginError) as ctx:
                    run_plugin(plugin, {"target_type": "domain",
                                        "target": "example.com"},
                               enabled=[name])
                self.assertIn("permesso negato", str(ctx.exception))

    def test_stderr_oltre_limite_interrotto(self):
        code = "import sys\nsys.stderr.write('x' * 1000000)\n"
        with tempfile.TemporaryDirectory() as tmp:
            plugin = self._plugin(tmp, "noisy-x", code, timeout_seconds=10)
            with self.assertRaises(PluginError) as ctx:
                run_plugin(plugin, {"target_type": "domain",
                                    "target": "example.com"},
                           enabled=["noisy-x"])
            self.assertIn("stderr", str(ctx.exception))

    def test_timeout_totale_serie(self):
        code = "import select\nselect.select([], [], [], 30)\n"
        with tempfile.TemporaryDirectory() as tmp:
            plugins = [
                self._plugin(tmp, f"slow-{i}", code, timeout_seconds=30)
                for i in range(2)
            ]
            report = run_plugins(
                plugins, {"target_type": "domain", "target": "example.com"},
                enabled=[p.name for p in plugins], total_timeout=0.6)
            self.assertEqual(len(report.errors), 2)
            self.assertIn("timeout", report.errors[0]["error"])

    def test_verdetto_plugin_limitato(self):
        verdict = compute_verdict({
            "target": "example.com", "target_type": "domain",
            "findings": [
                {"code": f"plugin:x:f{i}", "severity": "critical",
                 "confidence": "high", "kind": "interpretation",
                 "title": f"segnale {i}"}
                for i in range(10)
            ],
        })
        self.assertLessEqual(verdict["score"], 15)


if __name__ == "__main__":
    unittest.main()
