"""Controllo pre-scansione ``osintr --doctor`` (osintr/doctor.py).

Ogni voce viene testata con probe/fake iniettati: nessuna rete vera,
nessuna chiave vera. I valori finti delle chiavi non devono mai
comparire in dettagli, rimedi o output stampato.
"""

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from osintr.app import build_runtime
from osintr.config import CONFIG_KEYS, Config
from osintr.doctor import (
    NETWORK_HOSTS,
    Check,
    print_doctor_report,
    run_doctor_checks,
    tool_available,
)
from osintr.sources.ai_chain import AIChain
from osintr.testing.fakes import FakeHttp

FAKE_KEY = "FAKE-KEY-NON-REALE-12345"
FAKE_KEY_2 = "FAKE-ALTRA-CHIAVE-67890"

ALL_KEYS = {name: FAKE_KEY for name, _desc, _url in CONFIG_KEYS}
AI_KEYS = {
    "GOOGLE_API_KEY": FAKE_KEY,
    "GROQ_API_KEY": FAKE_KEY,
    "OPENROUTER_API_KEY": FAKE_KEY,
}


def _runtime(environ):
    tmp = tempfile.TemporaryDirectory()
    config = Config(directory=tmp.name, environ=dict(environ))
    rt = build_runtime(config, http=FakeHttp())
    return rt, tmp


def _good_kwargs(**overrides):
    """Controlli con tutto a posto: probe OK, disco abbondante."""
    kwargs = {
        "probe": lambda host: True,
        "python_version": (3, 12),
        "reportlab_available": True,
        "disk_free_bytes": 5 * 1024 * 1024 * 1024,
        "libraries_available": {
            "dnspython": True,
            "tldextract": True,
            "phonenumbers": True,
            "beautifulsoup4": True,
            "rapidfuzz": True,
            "networkx": True,
        },
    }
    kwargs.update(overrides)
    return kwargs


def _by_name(checks):
    return {check.nome: check for check in checks}


class _NoModelSource:
    """Sorgente AI finta senza modelli noti (per il caso AVVISO)."""

    models = ()


class TestDoctorPython(unittest.TestCase):
    def test_python_ok_con_reportlab(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Python e dipendenze"]
        self.assertEqual(check.esito, "OK")
        self.assertIn("3.12", check.dettaglio)
        self.assertEqual(check.rimedio, "")

    def test_reportlab_mancante_avviso_con_rimedio(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs(reportlab_available=False))
        check = _by_name(checks)["Python e dipendenze"]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("i PDF non saranno disponibili", check.dettaglio)
        self.assertIn("pip install reportlab", check.rimedio)

    def test_python_vecchio_errore(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs(python_version=(3, 9)))
        check = _by_name(checks)["Python e dipendenze"]
        self.assertEqual(check.esito, "ERRORE")
        self.assertIn("3.9", check.dettaglio)
        self.assertIn("3.10", check.dettaglio)
        self.assertIn("Aggiorna Python", check.rimedio)


class TestDoctorKeys(unittest.TestCase):
    def test_tutte_le_chiavi_ok(self):
        rt, tmp = _runtime(ALL_KEYS)
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Chiavi API configurate"]
        self.assertEqual(check.esito, "OK")
        self.assertIn("23", check.dettaglio)
        self.assertEqual(check.rimedio, "")

    def test_nessuna_chiave_avviso_con_elenco_mancanti(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Chiavi API configurate"]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("0/23", check.dettaglio)
        self.assertIn("GOOGLE_API_KEY", check.dettaglio)
        self.assertIn("ABUSEIPDB_API_KEY", check.dettaglio)
        self.assertIn("la sintesi AI sara' saltata", check.dettaglio)
        self.assertIn("osintr --setup", check.rimedio)
        self.assertNotIn(FAKE_KEY, check.dettaglio + check.rimedio)
        # Instagram non è una chiave mancante: è disabilitato per scelta.
        self.assertNotIn("INSTAGRAM_SESSION_ID", check.dettaglio)
        self.assertIn("disabilitato per scelta", check.dettaglio)

    def test_solo_chiavi_ai_mancanti_avviso_sintesi(self):
        environ = {
            name: FAKE_KEY_2
            for name, _d, _u in CONFIG_KEYS
            if name not in AI_KEYS
        }
        rt, tmp = _runtime(environ)
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Chiavi API configurate"]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("20/23", check.dettaglio)
        self.assertIn("GOOGLE_API_KEY", check.dettaglio)
        self.assertIn("GROQ_API_KEY", check.dettaglio)
        self.assertIn("OPENROUTER_API_KEY", check.dettaglio)
        self.assertIn("la sintesi AI sara' saltata", check.dettaglio)
        self.assertNotIn(FAKE_KEY_2, check.dettaglio + check.rimedio)

    def test_manca_solo_una_chiave_non_ai(self):
        environ = {k: v for k, v in ALL_KEYS.items() if k != "SHODAN_API_KEY"}
        rt, tmp = _runtime(environ)
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Chiavi API configurate"]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("22/23", check.dettaglio)
        self.assertIn("SHODAN_API_KEY", check.dettaglio)
        self.assertNotIn("la sintesi AI sara' saltata", check.dettaglio)
        self.assertIn("osintr --setup", check.rimedio)

    def test_instagram_disabilitato_per_scelta_mai_mancante(self):
        # Anche con tutte le chiavi impostate (incluso un eventuale
        # vecchio valore Instagram nell'ambiente), Instagram non conta
        # come chiave e non compare tra le mancanti.
        rt, tmp = _runtime(ALL_KEYS)
        with tmp:
            self.assertIsNone(rt.api_key("INSTAGRAM_SESSION_ID"))
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Chiavi API configurate"]
        self.assertEqual(check.esito, "OK")
        self.assertNotIn("INSTAGRAM_SESSION_ID", check.dettaglio)
        self.assertIn("disabilitato per scelta", check.dettaglio)

    def test_mai_valori_di_chiavi_nei_risultati(self):
        rt, tmp = _runtime(ALL_KEYS)
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        blob = "".join(c.nome + c.dettaglio + c.rimedio for c in checks)
        self.assertNotIn(FAKE_KEY, blob)


class TestDoctorNetwork(unittest.TestCase):
    def test_tutti_i_provider_raggiungibili_ok(self):
        rt, tmp = _runtime({})
        seen = []
        with tmp:
            checks = run_doctor_checks(
                rt, **_good_kwargs(probe=lambda h: seen.append(h) or True)
            )
        check = _by_name(checks)["Rete e provider"]
        self.assertEqual(check.esito, "OK")
        self.assertEqual(seen, list(NETWORK_HOSTS))
        self.assertIn("generativelanguage.googleapis.com", NETWORK_HOSTS)
        self.assertIn("api.groq.com", NETWORK_HOSTS)
        self.assertIn("openrouter.ai", NETWORK_HOSTS)
        self.assertTrue(
            "brasilapi.com.br" in NETWORK_HOSTS or "crt.sh" in NETWORK_HOSTS
        )

    def test_rete_assente_errore(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs(probe=lambda h: False))
        check = _by_name(checks)["Rete e provider"]
        self.assertEqual(check.esito, "ERRORE")
        self.assertIn("rete sembra assente", check.dettaglio)
        self.assertIn("connessione", check.rimedio.lower())

    def test_solo_alcuni_provider_avviso(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(
                rt,
                **_good_kwargs(probe=lambda h: h != "api.groq.com"),
            )
        check = _by_name(checks)["Rete e provider"]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("api.groq.com", check.dettaglio)
        self.assertIn(f"{len(NETWORK_HOSTS)-1}/{len(NETWORK_HOSTS)}", check.dettaglio)
        self.assertIn("Riprova", check.rimedio)


class TestDoctorAiModels(unittest.TestCase):
    def test_nessuna_chiave_ai_sintesi_disabilitata(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Modelli AI"]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("sintesi AI disabilitata", check.dettaglio)
        self.assertIn("osintr --setup", check.rimedio)

    def test_provider_configurati_elencano_i_modelli(self):
        rt, tmp = _runtime(AI_KEYS)
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Modelli AI"]
        self.assertEqual(check.esito, "OK")
        self.assertIn("gemini-3.5-flash-lite", check.dettaglio)
        self.assertIn("openai/gpt-oss-120b", check.dettaglio)
        self.assertIn("openrouter/free", check.dettaglio)

    def test_provider_configurato_senza_modelli_avviso(self):
        rt, tmp = _runtime({"GOOGLE_API_KEY": FAKE_KEY})
        rt.ai_sources = lambda: AIChain(
            providers=[("gemini", _NoModelSource())]
        )
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Modelli AI"]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("nessun modello noto", check.dettaglio)
        self.assertIn("GEMINI_MODELS", check.rimedio)


class TestDoctorDisk(unittest.TestCase):
    def test_disco_abbondante_ok(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        check = _by_name(checks)["Spazio disco"]
        self.assertEqual(check.esito, "OK")
        self.assertIn("5.0 GB", check.dettaglio)

    def test_disco_basso_avviso(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(
                rt, **_good_kwargs(disk_free_bytes=500 * 1024 * 1024)
            )
        check = _by_name(checks)["Spazio disco"]
        self.assertEqual(check.esito, "AVVISO")
        self.assertIn("500 MB", check.dettaglio)
        self.assertIn("--output", check.rimedio)

    def test_disco_quasi_pieno_errore(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(
                rt, **_good_kwargs(disk_free_bytes=50 * 1024 * 1024)
            )
        check = _by_name(checks)["Spazio disco"]
        self.assertEqual(check.esito, "ERRORE")
        self.assertIn("50 MB", check.dettaglio)
        self.assertIn("Libera spazio", check.rimedio)
        self.assertIn("--output", check.rimedio)

    def test_disco_reale_senza_iniezione(self):
        # Senza disk_free_bytes usa lo spazio reale: esito valido, mai crash.
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(
                rt,
                probe=lambda h: True,
                python_version=(3, 12),
                reportlab_available=True,
                output_dir=tmp.name,
            )
        check = _by_name(checks)["Spazio disco"]
        self.assertIn(check.esito, ("OK", "AVVISO", "ERRORE"))


class TestDoctorReport(unittest.TestCase):
    def test_run_non_stampa_nulla(self):
        rt, tmp = _runtime(ALL_KEYS)
        out = io.StringIO()
        with tmp, redirect_stdout(out):
            run_doctor_checks(rt, **_good_kwargs())
        self.assertEqual(out.getvalue(), "")

    def test_tutto_ok_codice_zero_e_riepilogo(self):
        rt, tmp = _runtime(ALL_KEYS)
        detected = [{"key": "subfinder", "present": True, "version": "v2",
                     "path": "/usr/bin/subfinder", "category": "passivo"}]
        with tmp, mock.patch(
            "osintr.sources.external_tools.detect_external_tools",
            return_value=detected,
        ):
            checks = run_doctor_checks(
                rt,
                **_good_kwargs(
                    tools_available={
                        "whois": True,
                        "phonenumbers": True,
                        "holehe": True,
                        "socialscan": True,
                        "maigret": True,
                        "sherlock": True,
                        "theHarvester": True,
                    }
                ),
            )
        out = io.StringIO()
        code = print_doctor_report(checks, out=out)
        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("CONTROLLO PRE-SCANSIONE", text)
        self.assertIn("Riepilogo: 9 OK, 0 avvisi, 0 errori.", text)
        self.assertIn("Tutto pronto", text)
        self.assertNotIn(FAKE_KEY, text)

    def test_con_errori_codice_uno_e_riepilogo(self):
        checks = [
            Check("Python e dipendenze", "OK", "Python 3.12: OK."),
            Check("Chiavi API configurate", "AVVISO", "13/14 chiavi impostate.",
                  "Imposta le chiavi mancanti con: osintr --setup"),
            Check("Rete e provider", "ERRORE", "Nessun provider raggiungibile.",
                  "Verifica la connessione a Internet."),
            Check("Modelli AI", "OK", "Gemini: gemini-3.5-flash-lite."),
            Check("Spazio disco", "AVVISO", "Spazio libero: 500 MB.",
                  "Libera spazio su disco."),
        ]
        out = io.StringIO()
        code = print_doctor_report(checks, out=out)
        text = out.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("Riepilogo: 2 OK, 2 avvisi, 1 errori.", text)
        self.assertIn("[X] Rete e provider: ERRORE", text)
        self.assertIn("Rimedio: Verifica la connessione", text)
        self.assertIn("risolvi gli errori", text)

    def test_solo_avvisi_codice_zero(self):
        checks = [
            Check("Python e dipendenze", "AVVISO",
                  "reportlab non e' installato: i PDF non saranno disponibili.",
                  "Installa reportlab con: pip install reportlab"),
        ]
        out = io.StringIO()
        code = print_doctor_report(checks, out=out)
        self.assertEqual(code, 0)
        self.assertIn("Puoi procedere", out.getvalue())

    def test_sette_voci_presenti(self):
        rt, tmp = _runtime({})
        with tmp:
            checks = run_doctor_checks(rt, **_good_kwargs())
        self.assertEqual(len(checks), 9)
        self.assertEqual(
            [c.nome for c in checks],
            [
                "Python e dipendenze",
                "Chiavi API configurate",
                "Rete e provider",
                "Modelli AI",
                "Spazio disco",
                "Strumenti esterni (whois, telefono, email)",
                "Tool esterni orchestrazione (opt-in)",
                "Librerie opzionali",
                "Cache locale",
            ],
        )
        for check in checks:
            self.assertIn(check.esito, ("OK", "AVVISO", "ERRORE"))
            self.assertTrue(check.dettaglio)


class ToolAvailableTest(unittest.TestCase):
    def test_sherlock_usa_il_modulo_sherlock_project(self):
        # sherlock-project 0.16.2: il modulo importabile e'
        # "sherlock_project" (non "sherlock"); il comando resta
        # "sherlock". Verificato live 2026-12-11.
        with (
            mock.patch(
                "osintr.doctor.importlib.util.find_spec",
                side_effect=lambda name: object()
                if name == "sherlock_project"
                else None,
            ),
            mock.patch("osintr.doctor.shutil.which", return_value=None),
            mock.patch("osintr.doctor.os.path.isfile", return_value=False),
        ):
            self.assertTrue(tool_available("sherlock"))
        with (
            mock.patch(
                "osintr.doctor.importlib.util.find_spec", return_value=None
            ),
            mock.patch("osintr.doctor.shutil.which", return_value=None),
            mock.patch("osintr.doctor.os.path.isfile", return_value=False),
        ):
            self.assertFalse(tool_available("sherlock"))

    def test_theharvester_via_comando(self):
        with (
            mock.patch(
                "osintr.doctor.importlib.util.find_spec", return_value=None
            ),
            mock.patch(
                "osintr.doctor.shutil.which",
                side_effect=lambda name: "/usr/bin/theHarvester"
                if name == "theHarvester"
                else None,
            ),
            mock.patch("osintr.doctor.os.path.isfile", return_value=False),
        ):
            self.assertTrue(tool_available("theHarvester"))


if __name__ == "__main__":
    unittest.main()
