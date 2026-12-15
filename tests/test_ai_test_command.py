"""Comando ``osintr --ai-test`` (10 dicembre 2026).

Prova live di tutti i provider AI configurati (Gemini, Groq, OpenRouter)
con un'analisi minima (nessun dato reale): per ciascuno stampa provider,
modello usato, latenza ed esito in italiano; i provider senza chiave
vengono segnalati come non impostati. Tutto con mock: nessuna rete,
nessuna chiave vera.
"""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from osintr.app import Runtime, build_runtime
from osintr.cli import run_ai_test
from osintr.config import Config
from osintr.sources._common import error_result, ok_result, skipped_result
from osintr.sources.ai_chain import AIChain

FAKE_KEY = "TEST-KEY-NON-REALE"


class _StubAI:
    def __init__(self, outcome, provider="stub", model="m-stub"):
        self.outcome = outcome
        self.provider = provider
        self.model = model
        self.calls = 0

    def analyze(self, data, target):
        self.calls += 1
        if self.outcome == "ok":
            return ok_result(
                "gemini_analysis",
                {
                    "analysis": "ANALISI MOCK",
                    "model_used": self.model,
                    "provider": self.provider,
                },
            )
        if self.outcome == "skipped":
            return skipped_result("gemini_analysis", "chiave non impostata")
        return error_result("gemini_analysis", "errore finto del provider")


def _chain(outcomes):
    return AIChain(
        providers=[(name, _StubAI(outcome, provider=name)) for name, outcome in outcomes]
    )


class _StubRuntime:
    """Runtime minimo per run_ai_test: solo api_key()."""

    def __init__(self, keys):
        self._keys = keys

    def api_key(self, name):
        return self._keys.get(name)


class TestAiTestCommand(unittest.TestCase):
    def _run(self, rt, chain):
        out = io.StringIO()
        with redirect_stdout(out):
            code = run_ai_test(rt, chain=chain)
        return code, out.getvalue()

    def test_nessuna_chiave_spiega_come_inserirle(self):
        rt = _StubRuntime({})
        code, out = self._run(rt, _chain([("gemini", "skipped"), ("groq", "skipped")]))
        self.assertEqual(code, 0)
        self.assertIn("Gemini: chiave non impostata (GOOGLE_API_KEY)", out)
        self.assertIn("Groq: chiave non impostata (GROQ_API_KEY)", out)
        self.assertIn("Nessuna chiave AI impostata", out)
        self.assertIn("osintr --setup", out)
        self.assertNotIn("Traceback", out)

    def test_successo_stampa_provider_modello_latenza(self):
        rt = _StubRuntime({"GOOGLE_API_KEY": FAKE_KEY, "GROQ_API_KEY": FAKE_KEY})
        code, out = self._run(
            rt,
            _chain([("gemini", "ok"), ("groq", "ok"), ("openrouter", "skipped")]),
        )
        self.assertEqual(code, 0)
        self.assertIn("Gemini: OK", out)
        self.assertIn("modello usato: m-stub", out)
        self.assertIn("Groq: OK", out)
        self.assertIn("OpenRouter: chiave non impostata (OPENROUTER_API_KEY)", out)
        self.assertIn("latenza:", out)
        self.assertIn("esito: analisi ricevuta", out)

    def test_tutti_falliti_codice_1_con_errori_in_italiano(self):
        rt = _StubRuntime({"GOOGLE_API_KEY": FAKE_KEY, "GROQ_API_KEY": FAKE_KEY})
        code, out = self._run(rt, _chain([("gemini", "error"), ("groq", "error")]))
        self.assertEqual(code, 1)
        self.assertIn("Gemini: ERRORE", out)
        self.assertIn("Groq: ERRORE", out)
        self.assertIn("latenza:", out)

    def test_uno_ok_basta_anche_se_un_altro_fallisce(self):
        rt = _StubRuntime({"GOOGLE_API_KEY": FAKE_KEY, "GROQ_API_KEY": FAKE_KEY})
        code, out = self._run(rt, _chain([("gemini", "error"), ("groq", "ok")]))
        self.assertEqual(code, 0)
        self.assertIn("Gemini: ERRORE", out)
        self.assertIn("Groq: OK", out)

    def test_chain_reale_da_runtime_con_chiavi(self):
        # La catena costruita da build_runtime usa le chiavi d'ambiente:
        # con chiavi fittizie i provider risultano configurati (le chiamate
        # reali restano fuori da questo test: qui si verifica solo che la
        # catena contenga i tre provider in ordine).
        old = dict(os.environ)
        try:
            os.environ["GOOGLE_API_KEY"] = FAKE_KEY
            os.environ["GROQ_API_KEY"] = FAKE_KEY
            os.environ["OPENROUTER_API_KEY"] = FAKE_KEY
            with tempfile.TemporaryDirectory() as tmp:
                rt = build_runtime(Config(directory=tmp))
                chain = rt.ai_sources()
            self.assertEqual(
                chain.configured(), ["gemini", "groq", "openrouter"]
            )
        finally:
            os.environ.clear()
            os.environ.update(old)


if __name__ == "__main__":
    unittest.main()
