"""Strumenti esterni (osintr/sources/external_tools.py), tutto offline.

Ogni tool e' un eseguibile Python finto in una tmpdir usata come PATH:
nessuna rete, nessun tool reale richiesto. I segreti finti non devono
mai comparire in risultati serializzati, e gli strumenti attivi senza
autorizzazione non devono essere invocati in alcun modo (file
sentinella).
"""

import json
import os
import stat
import sys
import tempfile
import time
import unittest

from osintr.sources.external_tools import (
    ACTIVE_TOOLS,
    ACTIVE_WARNING,
    EXTERNAL_TOOL_SPECS,
    PASSIVE_PRESET_TOOLS,
    SPECS_BY_KEY,
    build_command,
    detect_external_tools,
    parse_external_output,
    redact_text,
    run_external_tools,
)

FAKE_SECRET = "FAKE-SEGRETISSIMO-NON-REALE-1234567890"


def _fake_tool(directory, name, body):
    """Crea un eseguibile finto ``name`` in directory e ne da' il path."""
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(f"#!{sys.executable}\nimport sys\n{body}\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


def _version_or(body, version="tool versione 1.2.3"):
    """Script finto: stampa la versione per i flag di versione."""
    return (
        "if any(a in sys.argv for a in ('-version', '--version', 'version', '-V', '-ver')):\n"
        f"    print({version!r})\n"
        "    raise SystemExit(0)\n"
        + body
    )


class ExternalToolsTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.bindir = self._tmp.name

    def tool_entry(self, section, key):
        for entry in section["tools"]:
            if entry["tool"] == key:
                return entry
        self.fail(f"nessuna voce per {key} in {section['tools']}")


class TestSpecs(ExternalToolsTestCase):
    def test_venti_tool_categorie_e_preset(self):
        self.assertEqual(len(EXTERNAL_TOOL_SPECS), 20)
        self.assertEqual(
            ACTIVE_TOOLS,
            frozenset({"katana", "nuclei", "nmap", "ffuf", "gobuster", "wpscan"}),
        )
        self.assertEqual(
            PASSIVE_PRESET_TOOLS,
            ("subfinder", "httpx", "dnsx", "amass",
             "bbot", "wafw00f", "whatweb", "theharvester"),
        )
        for key in PASSIVE_PRESET_TOOLS:
            self.assertEqual(SPECS_BY_KEY[key].category, "passivo")
            self.assertIn("domain", SPECS_BY_KEY[key].targets)
        self.assertEqual(SPECS_BY_KEY["theharvester"].binary, "theHarvester")
        self.assertIn("autorizzazione", ACTIVE_WARNING)


class TestBuildCommand(ExternalToolsTestCase):
    def test_comandi_prudenti_dominio(self):
        cmd, skip = build_command(SPECS_BY_KEY["subfinder"], "Example.COM", "domain")
        self.assertIsNone(skip)
        self.assertEqual(cmd, ["subfinder", "-d", "example.com", "-silent"])

        cmd, _ = build_command("nuclei", "example.com", "domain")
        self.assertIn("medium,high,critical", cmd)
        self.assertIn("10", cmd)  # rate limit

        cmd, _ = build_command("nmap", "example.com", "domain")
        self.assertEqual(
            cmd,
            ["nmap", "-Pn", "-T3", "--top-ports", "100", "-oX", "-", "example.com"],
        )

    def test_maigret_senza_print_found_sherlock_con(self):
        cmd, _ = build_command("maigret", "utente.test", "username")
        self.assertNotIn("--print-found", cmd)
        cmd, _ = build_command("sherlock", "utente.test", "username")
        self.assertIn("--print-found", cmd)

    def test_target_non_validi_saltati(self):
        for spec, target, tipo in (
            ("subfinder", "example.com; rm -rf /", "domain"),
            ("subfinder", "-example.com", "domain"),
            ("subfinder", "https://example.com", "domain"),
            ("sherlock", "-rf", "username"),
            ("sherlock", "utente con spazi", "username"),
            ("httpx", "https://utente:password@example.com/", "url"),
            ("trufflehog", "https://gitlab.com/owner/repo", "repo"),
            ("trufflehog", "example.com", "domain"),
            ("exiftool", "/percorso/inesistente.jpg", "file"),
            ("gitleaks", "/percorso/inesistente", "file"),
        ):
            cmd, skip = build_command(spec, target, tipo)
            self.assertIsNone(cmd, (spec, target))
            self.assertTrue(skip, (spec, target))

    def test_trufflehog_senza_verifica_live(self):
        cmd, skip = build_command(
            "trufflehog", "https://github.com/owner/repo", "repo"
        )
        self.assertIsNone(skip)
        self.assertIn("--no-verification", cmd)
        self.assertIn("--json", cmd)

    def test_gitleaks_ed_exiftool_locali(self):
        cmd, skip = build_command("gitleaks", self.bindir, "file")
        self.assertIsNone(skip)
        self.assertIn("--no-git", cmd)
        self.assertIn("/dev/stdout", cmd)

        sample = os.path.join(self.bindir, "foto.jpg")
        with open(sample, "wb") as handle:
            handle.write(b"\xff\xd8\xff")
        cmd, skip = build_command("exiftool", sample, "file")
        self.assertIsNone(skip)
        self.assertEqual(cmd[1], "-json")

    def test_ffuf_senza_wordlist_nota_saltato(self):
        cmd, skip = build_command("ffuf", "example.com", "domain")
        if cmd is None:
            self.assertIn("wordlist", skip)
        else:  # la macchina di test ha una wordlist nota
            self.assertTrue(any("common.txt" in arg for arg in cmd))


class TestDetect(ExternalToolsTestCase):
    def test_detect_con_path_env_tmp(self):
        _fake_tool(
            self.bindir, "subfinder",
            _version_or("print('www.example.com')",
                        version="[INF] Current Version: 2.6.0"),
        )
        detected = {d["key"]: d for d in detect_external_tools(path_env=self.bindir)}
        self.assertEqual(len(detected), 20)
        sub = detected["subfinder"]
        self.assertTrue(sub["present"])
        self.assertTrue(sub["path"].startswith(self.bindir))
        self.assertIn("2.6.0", sub["version"])
        self.assertFalse(detected["nuclei"]["present"])
        self.assertIsNone(detected["nuclei"]["path"])

    def test_httpx_python_non_e_projectdiscovery(self):
        _fake_tool(
            self.bindir, "httpx",
            "if '--help' in sys.argv:\n"
            "    print('httpx command line client - pip install httpx')\n"
            "else:\n"
            "    print('Usage: httpx [OPTIONS] URL')\n",
        )
        detected = {d["key"]: d for d in detect_external_tools(path_env=self.bindir)}
        self.assertFalse(detected["httpx"]["present"])
        self.assertIn("Python", detected["httpx"]["note"])
        self.assertIn("ProjectDiscovery", detected["httpx"]["note"])

    def test_httpx_projectdiscovery_riconosciuto(self):
        _fake_tool(
            self.bindir, "httpx",
            _version_or("print('{}')",
                        version="[INF] Current Version: 1.6.0"),
        )
        detected = {d["key"]: d for d in detect_external_tools(path_env=self.bindir)}
        self.assertTrue(detected["httpx"]["present"])
        self.assertIn("1.6.0", detected["httpx"]["version"])

    def test_httpx_ambiguo_considerato_assente(self):
        _fake_tool(self.bindir, "httpx", "print('qualcosa 3.4.5')\n")
        detected = {d["key"]: d for d in detect_external_tools(path_env=self.bindir)}
        self.assertFalse(detected["httpx"]["present"])
        self.assertTrue(detected["httpx"]["note"])


class TestRun(ExternalToolsTestCase):
    def test_subfinder_ok_e_dedup_entita(self):
        _fake_tool(
            self.bindir, "subfinder",
            _version_or(
                "print('www.example.com')\n"
                "print('API.example.com')\n"
                "print('www.example.com')\n"
                "print('riga non valida!!')\n"
            ),
        )
        _fake_tool(
            self.bindir, "amass",
            _version_or("print('www.EXAMPLE.com')\nprint('mail.example.com')\n"),
        )
        section = run_external_tools(
            "example.com", "domain", ["subfinder", "amass"],
            path_env=self.bindir,
        )
        entry = self.tool_entry(section, "subfinder")
        self.assertEqual(entry["status"], "ok")
        self.assertEqual(entry["records"], 3)
        values = [e["value"] for e in section["entities"]]
        self.assertEqual(values.count("www.example.com"), 1)
        self.assertIn("api.example.com", values)
        self.assertIn("mail.example.com", values)
        self.assertEqual(section["findings"], [])

    def test_attivo_senza_autorizzazione_mai_eseguito(self):
        sentinel = os.path.join(self.bindir, "sentinella.txt")
        _fake_tool(
            self.bindir, "nuclei",
            f"open({sentinel!r}, 'w').write('eseguito')\n"
            "print('{}')\n",
        )
        section = run_external_tools(
            "example.com", "domain", ["nuclei"],
            authorized_active=False, path_env=self.bindir,
        )
        entry = self.tool_entry(section, "nuclei")
        self.assertEqual(entry["status"], "saltato_attivo")
        self.assertIn("AVVERTENZA LEGALE", entry["note"])
        self.assertFalse(os.path.exists(sentinel))

        # Con autorizzazione esplicita lo stesso tool viene eseguito.
        section = run_external_tools(
            "example.com", "domain", ["nuclei"],
            authorized_active=True, path_env=self.bindir,
        )
        self.assertTrue(os.path.exists(sentinel))

    def test_nuclei_autorizzato_finding_high(self):
        payload = json.dumps({
            "template-id": "fake-template",
            "info": {"name": "Fake vuln", "severity": "high"},
            "matched-at": "https://example.com/vuln",
        })
        info_payload = json.dumps({
            "template-id": "fake-info",
            "info": {"name": "Info", "severity": "info"},
            "matched-at": "https://example.com/",
        })
        _fake_tool(
            self.bindir, "nuclei",
            _version_or(f"print({payload!r})\nprint({info_payload!r})\n"),
        )
        section = run_external_tools(
            "example.com", "domain", ["nuclei"],
            authorized_active=True, path_env=self.bindir,
        )
        entry = self.tool_entry(section, "nuclei")
        self.assertEqual(entry["status"], "ok")
        self.assertEqual(entry["records"], 2)
        codes = [f["code"] for f in section["findings"]]
        self.assertEqual(codes, ["EXT_VULN_HIGH"])
        finding = section["findings"][0]
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["params"]["template_id"], "fake-template")

    def test_assente_e_sconosciuto(self):
        section = run_external_tools(
            "example.com", "domain", ["subfinder", "toolinesistente"],
            path_env=self.bindir,
        )
        absent = self.tool_entry(section, "subfinder")
        self.assertEqual(absent["status"], "assente")
        self.assertIn("Installazione:", absent["note"])
        self.assertIn("subfinder", absent["note"])
        unknown = self.tool_entry(section, "toolinesistente")
        self.assertEqual(unknown["status"], "errore")
        self.assertIn("sconosciuto", unknown["summary"])

    def test_non_applicabile(self):
        section = run_external_tools(
            "utente.test", "username", ["subfinder"], path_env=self.bindir
        )
        entry = self.tool_entry(section, "subfinder")
        self.assertEqual(entry["status"], "non_applicabile")

    def test_timeout_uccide_il_processo(self):
        _fake_tool(
            self.bindir, "dnsx",
            _version_or("import time\ntime.sleep(30)\n"),
        )
        start = time.monotonic()
        section = run_external_tools(
            "example.com", "domain", ["dnsx"],
            timeout=0.5, path_env=self.bindir,
        )
        elapsed = time.monotonic() - start
        entry = self.tool_entry(section, "dnsx")
        self.assertEqual(entry["status"], "timeout")
        self.assertLess(elapsed, 10)

    def test_output_malformato_nessun_crash(self):
        _fake_tool(
            self.bindir, "httpx",
            _version_or(
                "print('questo non e json {{{')\nprint('][[')\n",
                version="[INF] Current Version: 1.6.0",
            ),
        )
        section = run_external_tools(
            "example.com", "domain", ["httpx"], path_env=self.bindir
        )
        entry = self.tool_entry(section, "httpx")
        self.assertEqual(entry["status"], "ok")
        self.assertEqual(entry["records"], 0)
        self.assertEqual(entry["entities"], [])

    def test_preset_passivo_con_soli_assenti_e_uno_presente(self):
        _fake_tool(
            self.bindir, "subfinder",
            _version_or("print('www.example.com')\n"),
        )
        section = run_external_tools(
            "example.com", "domain", PASSIVE_PRESET_TOOLS,
            path_env=self.bindir,
        )
        statuses = {e["tool"]: e["status"] for e in section["tools"]}
        self.assertEqual(statuses["subfinder"], "ok")
        for key in PASSIVE_PRESET_TOOLS:
            if key != "subfinder":
                self.assertEqual(statuses[key], "assente", key)

    def test_trufflehog_segreto_mai_nell_output(self):
        payload = json.dumps({
            "DetectorName": "FakeDetector",
            "Raw": FAKE_SECRET,
            "Redacted": FAKE_SECRET[:8],
            "Verified": False,
            "SourceMetadata": {"Data": {"Git": {"file": "config.py"}}},
        })
        _fake_tool(
            self.bindir, "trufflehog",
            _version_or(f"print({payload!r})\n"),
        )
        section = run_external_tools(
            "https://github.com/owner/repo", "repo", ["trufflehog"],
            path_env=self.bindir,
        )
        entry = self.tool_entry(section, "trufflehog")
        self.assertEqual(entry["status"], "ok")
        self.assertNotIn(FAKE_SECRET, json.dumps(section))
        self.assertNotIn(FAKE_SECRET[:8], json.dumps(section["findings"]))
        finding = section["findings"][0]
        self.assertEqual(finding["code"], "EXT_SECRET_FOUND")
        self.assertEqual(finding["params"]["detector"], "FakeDetector")
        self.assertEqual(finding["params"]["file"], "config.py")


class TestParse(ExternalToolsTestCase):
    def test_parse_malformato_records_zero(self):
        for key in ("nuclei", "httpx", "katana", "wpscan", "nmap", "gitleaks"):
            parsed = parse_external_output(key, "non valido {{{", "example.com")
            self.assertEqual(parsed["records"], 0, key)
            self.assertEqual(parsed["findings"], [], key)

    def test_parse_nmap_porta_rischiosa(self):
        xml = (
            '<?xml version="1.0"?><nmaprun><host>'
            "<hostnames><hostname name=\"example.com\"/></hostnames>"
            "<ports>"
            '<port protocol="tcp" portid="23"><state state="open"/>'
            '<service name="telnet"/></port>'
            '<port protocol="tcp" portid="443"><state state="open"/>'
            '<service name="https"/></port>'
            '<port protocol="tcp" portid="3306"><state state="closed"/>'
            '<service name="mysql"/></port>'
            "</ports></host></nmaprun>"
        )
        parsed = parse_external_output("nmap", xml, "example.com")
        self.assertEqual(parsed["records"], 2)
        self.assertEqual(len(parsed["findings"]), 1)
        finding = parsed["findings"][0]
        self.assertEqual(finding["code"], "EXT_OPEN_RISKY_PORT")
        self.assertEqual(finding["params"]["port"], 23)

    def test_parse_wpscan_e_gitleaks_senza_segreti(self):
        wpscan = json.dumps({
            "version": {"vulnerabilities": [{"title": "Fake WP vuln"}]},
            "plugins": {"akismet": {"vulnerabilities": []}},
        })
        parsed = parse_external_output("wpscan", wpscan, "example.com")
        self.assertEqual(
            [f["code"] for f in parsed["findings"]], ["EXT_WPSCAN_VULN"]
        )

        gitleaks = json.dumps([{
            "RuleID": "fake-rule", "File": "app.py", "StartLine": 7,
            "Secret": FAKE_SECRET, "Match": f"key = {FAKE_SECRET}",
        }])
        parsed = parse_external_output("gitleaks", gitleaks, "/tmp/repo")
        self.assertNotIn(FAKE_SECRET, json.dumps(parsed))
        self.assertEqual(parsed["findings"][0]["params"]["detector"], "fake-rule")

    def test_parse_sherlock_profili(self):
        output = (
            "[*] Checking username utente.test on:\n"
            "[+] GitHub: https://github.com/utente.test\n"
            "[-] Reddit: Not Found!\n"
        )
        parsed = parse_external_output("sherlock", output, "utente.test")
        self.assertEqual(parsed["records"], 1)
        kinds = {(e["type"], e["value"]) for e in parsed["entities"]}
        self.assertIn(("url", "https://github.com/utente.test"), kinds)
        self.assertIn(("username", "utente.test"), kinds)
        self.assertEqual(parsed["findings"], [])

    def test_parse_theharvester_email_e_host(self):
        output = (
            "[*] Hosts found: 1\nwww.example.com:93.184.216.34\n"
            "[*] Emails found: 1\ninfo@example.com\n"
            "banner github.com da ignorare\n"
        )
        parsed = parse_external_output("theharvester", output, "example.com")
        values = {(e["type"], e["value"]) for e in parsed["entities"]}
        self.assertIn(("domain", "www.example.com"), values)
        self.assertIn(("email", "info@example.com"), values)
        self.assertNotIn(("domain", "github.com"), values)

    def test_redact_text(self):
        text = redact_text(
            f"password={FAKE_SECRET} token: abcdefghij "
            "https://utente:segreta@example.com/ Bearer abcdefghijklmnop"
        )
        self.assertNotIn(FAKE_SECRET, text)
        self.assertNotIn("segreta", text)
        self.assertNotIn("abcdefghijklmnop", text)
        self.assertIn("[redatto]", text)


if __name__ == "__main__":
    unittest.main()
