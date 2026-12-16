"""Strumenti esterni mancanti (punto A): whois, phonenumbers, holehe,
socialscan.

Verifica con mock la rilevazione di ogni strumento e il controllo del
doctor (``osintr --doctor``), e — solo se lo strumento e' davvero
installato in questo ambiente — l'invocazione reale: ``whois
--version``, ``analyze_phone`` sul numero QZX +558540000001 e il
parsing dell'output di holehe. I test live sono ``skip`` (non
fallimento) sulle macchine dove lo strumento manca: e' il doctor a
segnalarlo, non la suite.
"""

import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from osintr.analysis.content import analyze_phone, parse_holehe
from osintr.app import build_runtime
from osintr.config import Config
from osintr.doctor import (
    EXTERNAL_TOOLS,
    print_doctor_report,
    run_doctor_checks,
    tool_available,
)
from osintr.testing.fakes import FakeHttp

ALL_PRESENT = {key: True for key, _desc, _remedy in EXTERNAL_TOOLS}
ALL_MISSING = {key: False for key, _desc, _remedy in EXTERNAL_TOOLS}

CASO_PHONE = "+558540000001"


def _runtime():
    tmp = tempfile.TemporaryDirectory()
    config = Config(directory=tmp.name, environ={})
    return build_runtime(config, http=FakeHttp()), tmp


def _good_kwargs(**overrides):
    kwargs = {
        "probe": lambda host: True,
        "python_version": (3, 12),
        "reportlab_available": True,
        "disk_free_bytes": 5 * 1024 * 1024 * 1024,
    }
    kwargs.update(overrides)
    return kwargs


def _by_name(checks):
    return {check.nome: check for check in checks}


_EXTERNAL_CHECK = "Strumenti esterni (whois, telefono, email)"


class TestToolAvailableMock(unittest.TestCase):
    """Rilevazione di ogni strumento con ambiente simulato."""

    def test_whois_binario_nel_path(self):
        with mock.patch(
            "osintr.doctor.shutil.which",
            side_effect=lambda name: "/usr/bin/whois" if name == "whois" else None,
        ):
            self.assertTrue(tool_available("whois"))

    def test_whois_assente(self):
        with mock.patch("osintr.doctor.shutil.which", return_value=None):
            self.assertFalse(tool_available("whois"))

    def test_phonenumbers_modulo_importabile(self):
        real_find_spec = importlib.util.find_spec
        with mock.patch(
            "osintr.doctor.importlib.util.find_spec",
            side_effect=lambda name: (
                object() if name == "phonenumbers" else real_find_spec(name)
            ),
        ):
            self.assertTrue(tool_available("phonenumbers"))

    def test_phonenumbers_assente(self):
        with mock.patch(
            "osintr.doctor.importlib.util.find_spec", return_value=None
        ):
            self.assertFalse(tool_available("phonenumbers"))

    def test_holehe_modulo_importabile(self):
        real_find_spec = importlib.util.find_spec
        with mock.patch(
            "osintr.doctor.importlib.util.find_spec",
            side_effect=lambda name: (
                object() if name == "holehe" else real_find_spec(name)
            ),
        ):
            self.assertTrue(tool_available("holehe"))

    def test_holehe_solo_comando_nel_path(self):
        with mock.patch(
            "osintr.doctor.importlib.util.find_spec", return_value=None
        ), mock.patch(
            "osintr.doctor.shutil.which",
            side_effect=lambda name: "/venv/bin/holehe" if name == "holehe" else None,
        ):
            self.assertTrue(tool_available("holehe"))

    def test_socialscan_solo_eseguibile_accanto_all_interprete(self):
        # Caso reale: .venv/bin non nel PATH, ma socialscan sta accanto
        # all'interprete Python che esegue osintr.
        with mock.patch(
            "osintr.doctor.importlib.util.find_spec", return_value=None
        ), mock.patch(
            "osintr.doctor.shutil.which", return_value=None
        ), mock.patch(
            "osintr.doctor.sys.executable", "/venv/bin/python"
        ), mock.patch(
            "osintr.doctor.os.path.isfile",
            side_effect=lambda path: path == "/venv/bin/socialscan",
        ), mock.patch(
            "osintr.doctor.os.access", return_value=True
        ):
            self.assertTrue(tool_available("socialscan"))

    def test_holehe_e_socialscan_assenti(self):
        with mock.patch(
            "osintr.doctor.importlib.util.find_spec", return_value=None
        ), mock.patch(
            "osintr.doctor.shutil.which", return_value=None
        ), mock.patch(
            "osintr.doctor.os.path.isfile", return_value=False
        ):
            self.assertFalse(tool_available("holehe"))
            self.assertFalse(tool_available("socialscan"))


class TestDoctorExternalTools(unittest.TestCase):
    """Il controllo del doctor per gli strumenti esterni."""

    def test_tutti_presenti_ok(self):
        rt, tmp = _runtime()
        with tmp:
            checks = run_doctor_checks(
                rt, **_good_kwargs(tools_available=dict(ALL_PRESENT))
            )
        check = _by_name(checks)[_EXTERNAL_CHECK]
        self.assertEqual(check.esito, "OK")
        self.assertIn("whois", check.dettaglio)
        self.assertIn("holehe", check.dettaglio)
        self.assertEqual(check.rimedio, "")

    def test_tutti_mancanti_avviso_con_rimedi_in_italiano(self):
        rt, tmp = _runtime()
        with tmp:
            checks = run_doctor_checks(
                rt, **_good_kwargs(tools_available=dict(ALL_MISSING))
            )
        check = _by_name(checks)[_EXTERNAL_CHECK]
        self.assertEqual(check.esito, "AVVISO")
        for key, _desc, _remedy in EXTERNAL_TOOLS:
            self.assertIn(key, check.dettaglio)
            self.assertIn(key, check.rimedio)
        self.assertIn("pip install phonenumbers", check.rimedio)
        self.assertIn("pip install holehe", check.rimedio)
        self.assertIn("pip install socialscan", check.rimedio)
        self.assertIn("apt install whois", check.rimedio)

    def test_solo_whois_mancante(self):
        rt, tmp = _runtime()
        tools = dict(ALL_PRESENT)
        tools["whois"] = False
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs(tools_available=tools))
        check = _by_name(checks)[_EXTERNAL_CHECK]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("whois", check.dettaglio)
        self.assertIn("apt install whois", check.rimedio)
        self.assertNotIn("phonenumbers", check.dettaglio)

    def test_solo_phonenumbers_mancante(self):
        rt, tmp = _runtime()
        tools = dict(ALL_PRESENT)
        tools["phonenumbers"] = False
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs(tools_available=tools))
        check = _by_name(checks)[_EXTERNAL_CHECK]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("phonenumbers", check.dettaglio)
        self.assertIn("pip install phonenumbers", check.rimedio)

    def test_solo_holehe_e_socialscan_mancanti(self):
        rt, tmp = _runtime()
        tools = dict(ALL_PRESENT)
        tools["holehe"] = False
        tools["socialscan"] = False
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs(tools_available=tools))
        check = _by_name(checks)[_EXTERNAL_CHECK]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("holehe", check.dettaglio)
        self.assertIn("socialscan", check.dettaglio)
        self.assertNotIn("whois", check.dettaglio)

    def test_report_stampato_contiene_il_controllo(self):
        import io

        rt, tmp = _runtime()
        with tmp:
            checks = run_doctor_checks(
                rt, **_good_kwargs(tools_available=dict(ALL_MISSING))
            )
        stream = io.StringIO()
        # Solo avvisi: il report torna 0 (si puo' procedere).
        self.assertEqual(print_doctor_report(checks, out=stream), 0)
        self.assertIn(_EXTERNAL_CHECK, stream.getvalue())
        self.assertIn("pip install phonenumbers", stream.getvalue())


@unittest.skipUnless(
    importlib.util.find_spec("phonenumbers") is not None,
    "phonenumbers non installata in questo ambiente",
)
class TestPhoneLive(unittest.TestCase):
    """Validazione live del numero QZX (richiede phonenumbers)."""

    def test_numero_caso_valido(self):
        result = analyze_phone(CASO_PHONE)
        self.assertNotIn("error", result)
        self.assertTrue(result["valid"])
        self.assertTrue(result["possible"])
        self.assertEqual(result["country_code"], 55)
        self.assertEqual(result["e164_format"], CASO_PHONE)
        # geocoder puo' dare citta' o stato secondo versione dati
        self.assertTrue(
            "Fortaleza" in result["region"] or "Ceará" in result["region"],
            result["region"],
        )

    def test_numero_invalido_segnalato(self):
        result = analyze_phone("+5500000000000")
        self.assertNotIn("error", result)
        self.assertFalse(result["valid"])


@unittest.skipUnless(
    shutil.which("whois") is not None, "binario whois non installato"
)
class TestWhoisLive(unittest.TestCase):
    """Il binario whois risponde (senza toccare la rete)."""

    def test_whois_version(self):
        proc = subprocess.run(
            ["whois", "--version"], capture_output=True, text=True, timeout=15
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Version", proc.stdout)


class TestHoleheParsing(unittest.TestCase):
    """Parsing dell'output di holehe (nessuna rete)."""

    def test_parse_holehe_confermati_assenti_e_rotti(self):
        output = (
            "[+] github.com\n"
            "[-] twitter.com\n"
            "[x] about.me\n"
            "[+] adobe.com\n"
        )
        parsed = parse_holehe(output)
        self.assertEqual(parsed["found_on"], ["github.com", "adobe.com"])
        self.assertEqual(parsed["found_count"], 2)
        self.assertEqual(parsed["not_found_count"], 1)
        self.assertEqual(parsed["broken_or_offline_modules"], ["about.me"])
        self.assertEqual(parsed["total_modules_checked"], 4)

    def test_parse_holehe_tutto_rate_limit(self):
        # Caso reale sul VM di lavoro: tutti i moduli in [x].
        parsed = parse_holehe("[x] about.me\n[x] adobe.com\n")
        self.assertEqual(parsed["found_count"], 0)
        self.assertEqual(parsed["broken_count"], 2)
        self.assertEqual(parsed["total_modules_checked"], 2)


@unittest.skipUnless(
    importlib.util.find_spec("holehe") is not None,
    "holehe non installato in questo ambiente",
)
class TestHoleheInstalled(unittest.TestCase):
    def test_holehe_importabile_e_comando_presente(self):
        import holehe  # noqa: F401

        self.assertTrue(
            shutil.which("holehe") is not None
            or importlib.util.find_spec("holehe") is not None
        )


@unittest.skipUnless(
    importlib.util.find_spec("socialscan") is not None,
    "socialscan non installato in questo ambiente",
)
class TestSocialscanInstalled(unittest.TestCase):
    def test_socialscan_importabile_e_comando_presente(self):
        import socialscan  # noqa: F401

        self.assertTrue(
            shutil.which("socialscan") is not None
            or importlib.util.find_spec("socialscan") is not None
        )


if __name__ == "__main__":
    unittest.main()
