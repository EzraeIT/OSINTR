"""Wizard --setup e controllo chiavi: nuove chiavi, INVIO che mantiene,
nessun valore in chiaro, check Gemini allineato a GOOGLE_API_KEY.

Tutti i valori usati qui sono fittizi (TEST-KEY-NON-REALE-*): nessuna
chiave reale, nessuna rete.
"""

import contextlib
import io
import os
import stat
import tempfile
import unittest

from osintr.cli import run_check_keys
from osintr.config import ACTIVE_CONFIG_KEYS, CONFIG_KEYS, Config

FAKE = "TEST-KEY-NON-REALE"


class _Status:
    def __init__(self, status="ok", error=None, reason=None):
        self.status, self.error, self.reason = status, error, reason


class _Result:
    def __init__(self, status="ok"):
        self.status = _Status(status)


class _Infra:
    def reputation(self, ip):
        return _Result()

    def shodan(self, ip):
        return _Result()

    def netlas(self, ip):
        return _Result()

    def censys(self, ip):
        return _Result()

    def virustotal(self, target):
        return _Result()

    def otx(self, target):
        return _Result()

    def greynoise(self, ip):
        return _Result()

    def urlscan_search(self, domain):
        return _Result()

    def abusech(self, target):
        return _Result()

    def securitytrails(self, domain):
        return _Result()

    def bscscan(self, address):
        return _Result()

    def tronscan(self, address):
        return _Result()

    def mapillary(self, coords):
        return _Result()

    def hunter(self, domain):
        return _Result()


class _Services:
    infrastructure = _Infra()


class _StubRuntime:
    """Runtime minimo per run_check_keys: solo api_key() e services()."""

    def __init__(self, keys):
        self._keys = keys

    def api_key(self, name):
        return self._keys.get(name)

    def services(self):
        return _Services()


def _ask_from(answers):
    """Simula input: per ogni chiave ritorna il valore dato, altrimenti INVIO."""

    def ask(prompt):
        if "Codice ISO" in prompt:
            return ""
        for name, value in answers.items():
            if name in prompt:
                return value
        return ""

    return ask


class TestWizardKeys(unittest.TestCase):
    def test_wizard_asks_twentythree_keys_including_new(self):
        names = [name for name, _, _ in CONFIG_KEYS]
        self.assertEqual(len(names), 24)
        self.assertEqual(len(ACTIVE_CONFIG_KEYS), 23)
        for expected in (
            "COMPANIES_HOUSE_KEY",
            "OPENSANCTIONS_API_KEY",
            "OPENCORPORATES_API_KEY",
            "GROQ_API_KEY",
            "OPENROUTER_API_KEY",
            "VIRUSTOTAL_API_KEY",
            "OTX_API_KEY",
            "URLSCAN_API_KEY",
            "GREYNOISE_API_KEY",
        ):
            self.assertIn(expected, names)

    def test_wizard_new_keys_have_signup_urls(self):
        by_name = {name: (desc, url) for name, desc, url in CONFIG_KEYS}
        self.assertIn(
            "developer.company-information.service.gov.uk",
            by_name["COMPANIES_HOUSE_KEY"][1],
        )
        self.assertIn("opensanctions.org", by_name["OPENSANCTIONS_API_KEY"][1])
        desc, url = by_name["OPENCORPORATES_API_KEY"]
        self.assertIn("opencorporates.com", url)
        self.assertIn("pagamento", desc.lower())
        self.assertIn("console.groq.com", by_name["GROQ_API_KEY"][1])
        self.assertIn("gratis", by_name["GROQ_API_KEY"][0].lower())
        self.assertIn("openrouter.ai/keys", by_name["OPENROUTER_API_KEY"][1])
        self.assertIn("gratis", by_name["OPENROUTER_API_KEY"][0].lower())
        self.assertIn("virustotal.com", by_name["VIRUSTOTAL_API_KEY"][1])
        self.assertIn("gratis", by_name["VIRUSTOTAL_API_KEY"][0].lower())
        self.assertIn("otx.alienvault.com", by_name["OTX_API_KEY"][1])
        self.assertIn("gratis", by_name["OTX_API_KEY"][0].lower())
        self.assertIn("urlscan.io", by_name["URLSCAN_API_KEY"][1])
        self.assertIn("viz.greynoise.io", by_name["GREYNOISE_API_KEY"][1])

    def test_wizard_saves_new_keys_and_keeps_existing_on_enter(self):
        new = {
            "COMPANIES_HOUSE_KEY": f"{FAKE}-CH",
            "OPENSANCTIONS_API_KEY": f"{FAKE}-OS",
            "OPENCORPORATES_API_KEY": f"{FAKE}-OC",
        }
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            cfg.save(
                {
                    "SHODAN_API_KEY": f"{FAKE}-SHODAN",
                    "GOOGLE_API_KEY": f"{FAKE}-GOOGLE",
                }
            )
            out = io.StringIO()
            result = cfg.run_setup_wizard(ask=_ask_from(new), out=out)
            for key, value in new.items():
                self.assertEqual(result[key], value)
            # INVIO mantiene le chiavi già impostate
            self.assertEqual(result["SHODAN_API_KEY"], f"{FAKE}-SHODAN")
            self.assertEqual(result["GOOGLE_API_KEY"], f"{FAKE}-GOOGLE")
            self.assertIn("Chiavi attive: 5/23", out.getvalue())
            self.assertEqual(stat.S_IMODE(os.stat(cfg.path).st_mode), 0o600)

    def test_wizard_never_prints_key_values(self):
        new = {
            "COMPANIES_HOUSE_KEY": f"{FAKE}-CH",
            "OPENSANCTIONS_API_KEY": f"{FAKE}-OS",
            "OPENCORPORATES_API_KEY": f"{FAKE}-OC",
            "SHODAN_API_KEY": f"{FAKE}-SHODAN",
        }
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            out = io.StringIO()
            cfg.run_setup_wizard(ask=_ask_from(new), out=out)
            text = out.getvalue()
            for value in new.values():
                self.assertNotIn(value, text)
            # I nomi delle chiavi invece compaiono (sono etichette, non segreti)
            for name in new:
                self.assertIn(name, text)

    def test_wizard_empty_input_saves_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            out = io.StringIO()
            result = cfg.run_setup_wizard(ask=_ask_from({}), out=out)
            for name, _, _ in CONFIG_KEYS:
                self.assertNotIn(name, result)
            self.assertIn("Chiavi attive: 0/23", out.getvalue())

    def test_wizard_non_chiede_instagram_disabilitato_per_scelta(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            out = io.StringIO()
            asked = []

            def ask_recording(prompt):
                asked.append(prompt)
                return _ask_from({})(prompt)

            result = cfg.run_setup_wizard(ask=ask_recording, out=out)
            self.assertNotIn("INSTAGRAM_SESSION_ID", result)
            self.assertNotIn(
                "INSTAGRAM_SESSION_ID", "\n".join(asked)
            )
            self.assertIn("disabilitato per scelta", out.getvalue())


class TestWizardRemoveKey(unittest.TestCase):
    """Rimozione esplicita di una chiave con «rimuovi» (10 dicembre 2026).

    INVIO mantiene la chiave esistente, «rimuovi» la cancella, un valore
    nuovo la sostituisce. La cancellazione avviene solo se l'utente digita
    «rimuovi» esplicitamente, mai da sola. Valori fittizi, nessuna rete.
    """

    def test_invito_mantiene_chiave_netlas(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            cfg.save({"NETLAS_API_KEY": f"{FAKE}-NETLAS"})
            out = io.StringIO()
            result = cfg.run_setup_wizard(ask=_ask_from({}), out=out)
            self.assertEqual(result["NETLAS_API_KEY"], f"{FAKE}-NETLAS")
            self.assertEqual(cfg.load()["NETLAS_API_KEY"], f"{FAKE}-NETLAS")

    def test_rimuovi_cancella_chiave_netlas(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            cfg.save(
                {
                    "NETLAS_API_KEY": f"{FAKE}-NETLAS",
                    "SHODAN_API_KEY": f"{FAKE}-SHODAN",
                }
            )
            out = io.StringIO()
            result = cfg.run_setup_wizard(
                ask=_ask_from({"NETLAS_API_KEY": "rimuovi"}), out=out
            )
            self.assertNotIn("NETLAS_API_KEY", result)
            self.assertNotIn("NETLAS_API_KEY", cfg.load())
            # Le altre chiavi non vengono toccate.
            self.assertEqual(result["SHODAN_API_KEY"], f"{FAKE}-SHODAN")
            self.assertIn("rimossa", out.getvalue())

    def test_rimuovi_maiuscolo_cancella(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            cfg.save({"NETLAS_API_KEY": f"{FAKE}-NETLAS"})
            out = io.StringIO()
            result = cfg.run_setup_wizard(
                ask=_ask_from({"NETLAS_API_KEY": "RIMUOVI"}), out=out
            )
            self.assertNotIn("NETLAS_API_KEY", result)
            self.assertNotIn("NETLAS_API_KEY", cfg.load())

    def test_rimuovi_su_chiave_non_impostata_non_fa_nulla(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            out = io.StringIO()
            result = cfg.run_setup_wizard(
                ask=_ask_from({"NETLAS_API_KEY": "rimuovi"}), out=out
            )
            self.assertNotIn("NETLAS_API_KEY", result)
            self.assertIn("niente da rimuovere", out.getvalue())

    def test_valore_nuovo_sostituisce_chiave(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            cfg.save({"NETLAS_API_KEY": f"{FAKE}-NETLAS-VECCHIA"})
            out = io.StringIO()
            result = cfg.run_setup_wizard(
                ask=_ask_from({"NETLAS_API_KEY": f"{FAKE}-NETLAS-NUOVA"}),
                out=out,
            )
            self.assertEqual(result["NETLAS_API_KEY"], f"{FAKE}-NETLAS-NUOVA")
            self.assertEqual(cfg.load()["NETLAS_API_KEY"], f"{FAKE}-NETLAS-NUOVA")

    def test_rimuovi_non_viene_mai_salvato_come_valore(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            cfg.save({"NETLAS_API_KEY": f"{FAKE}-NETLAS"})
            out = io.StringIO()
            result = cfg.run_setup_wizard(
                ask=_ask_from({"NETLAS_API_KEY": "rimuovi"}), out=out
            )
            for value in result.values():
                self.assertNotEqual(str(value).lower(), "rimuovi")

    def test_wizard_spiega_come_rimuovere(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(directory=tmp, environ={})
            out = io.StringIO()
            cfg.run_setup_wizard(ask=_ask_from({}), out=out)
            text = out.getvalue()
            self.assertIn("rimuovi", text)
            self.assertIn("mai da sola", text)


class TestCheckKeysGeminiAlignment(unittest.TestCase):
    def test_check_keys_reports_google_key_as_gemini_present(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run_check_keys(_StubRuntime({"GOOGLE_API_KEY": f"{FAKE}-GOOGLE"}))
        out = buf.getvalue()
        self.assertIn("Gemini: chiave presente", out)
        self.assertNotIn("GEMINI_API_KEY", out)
        self.assertNotIn(f"{FAKE}-GOOGLE", out)

    def test_check_keys_reports_ai_fallback_keys_presence(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run_check_keys(
                _StubRuntime(
                    {
                        "GROQ_API_KEY": f"{FAKE}-GROQ",
                        "OPENROUTER_API_KEY": f"{FAKE}-OR",
                    }
                )
            )
        out = buf.getvalue()
        self.assertIn("Groq: chiave presente", out)
        self.assertIn("OpenRouter: chiave presente", out)
        self.assertNotIn(f"{FAKE}-GROQ", out)
        self.assertNotIn(f"{FAKE}-OR", out)

    def test_check_keys_reports_missing_ai_keys_by_right_name(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run_check_keys(_StubRuntime({}))
        out = buf.getvalue()
        self.assertIn("Groq: chiave non impostata (GROQ_API_KEY)", out)
        self.assertIn("OpenRouter: chiave non impostata (OPENROUTER_API_KEY)", out)

    def test_check_keys_reports_missing_google_key_by_right_name(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run_check_keys(_StubRuntime({}))
        out = buf.getvalue()
        self.assertIn("Gemini: chiave non impostata (GOOGLE_API_KEY)", out)
        self.assertNotIn("GEMINI_API_KEY", out)


if __name__ == "__main__":
    unittest.main()
