"""Comando ``osintr --gemini-test`` (10 dicembre 2026).

Verifica live di Gemini con un'analisi minima (nessun dato reale): con
chiave presente stampa modello usato, latenza ed esito; senza chiave
spiega in italiano come inserirla, senza errori grezzi. Tutto con mock:
nessuna rete, nessuna chiave vera.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from osintr.app import Runtime, build_runtime
from osintr.cli import run_gemini_test
from osintr.config import Config
from osintr.sources.gemini import GeminiSource
from osintr.testing.fakes import FakeHttp, FakeResponse

FAKE_KEY = "TEST-KEY-NON-REALE"

_OK_BODY = {"candidates": [{"content": {"parts": [{"text": "ANALISI MOCK"}]}}]}


class SequencedHttp:
    """Stub HttpClient: per ogni modello, una coda FIFO di risposte."""

    def __init__(self, script):
        self.script = {model: list(queue) for model, queue in script.items()}
        self.calls = []

    def post(self, url, data=None, headers=None):
        model = url.split("/models/")[1].split(":")[0]
        self.calls.append(model)
        queue = self.script.get(model, [])
        if queue:
            status, body = queue.pop(0)
        else:
            status, body = 404, {}
        return FakeResponse(url, status, {}, json.dumps(body).encode())


def _runtime_with_key(config_dir: str) -> Runtime:
    os.environ["GOOGLE_API_KEY"] = FAKE_KEY
    return build_runtime(Config(directory=config_dir), http=FakeHttp())


class TestGeminiTestCommand(unittest.TestCase):
    def setUp(self):
        self._old_key = os.environ.pop("GOOGLE_API_KEY", None)
        # Directory di config vuota: il test non deve dipendere dalla
        # config reale del VM (~/.osintr/config.json puo' contenere la
        # chiave vera di Analista).
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.config = Config(directory=self._tmp.name)

    def tearDown(self):
        if self._old_key is None:
            os.environ.pop("GOOGLE_API_KEY", None)
        else:
            os.environ["GOOGLE_API_KEY"] = self._old_key

    def _run(self, rt, gemini=None):
        out = io.StringIO()
        with redirect_stdout(out):
            code = run_gemini_test(rt, gemini=gemini)
        return code, out.getvalue()

    def test_senza_chiave_spiega_come_inserirla(self):
        rt = build_runtime(self.config, http=FakeHttp())
        code, out = self._run(rt)
        self.assertEqual(code, 0)
        self.assertIn("chiave Google non impostata", out)
        self.assertIn("osintr --setup", out)
        self.assertNotIn("Traceback", out)
        self.assertNotIn("GOOGLE_API_KEY non impostata (usa", out)

    def test_401_stop_immediato_messaggio_chiaro(self):
        rt = _runtime_with_key(self._tmp.name)
        http = SequencedHttp({"m-a": [(401, {})], "m-b": [(200, _OK_BODY)]})
        source = GeminiSource(
            http, FAKE_KEY, models=("m-a", "m-b"), sleeper=lambda s: None
        )
        code, out = self._run(rt, gemini=source)
        self.assertEqual(code, 1)
        self.assertEqual(http.calls, ["m-a"])  # nessun retry con chiave errata
        self.assertIn("ERRORE", out)
        self.assertIn("Chiave API non valida", out)
        self.assertIn("latenza:", out)

    def test_503_retry_poi_fallimento_pulito(self):
        rt = _runtime_with_key(self._tmp.name)
        sleeps: list[float] = []
        http = SequencedHttp({"m-a": [(503, {}), (503, {})]})
        source = GeminiSource(
            http, FAKE_KEY, models=("m-a",), sleeper=sleeps.append
        )
        code, out = self._run(rt, gemini=source)
        self.assertEqual(code, 1)
        self.assertEqual(http.calls, ["m-a", "m-a"])  # retry eseguito
        self.assertIn("ERRORE", out)
        self.assertIn("Sovraccarico", out)
        self.assertIn("latenza:", out)

    def test_errore_di_rete_non_e_sovraccarico(self):
        # Errore di rete puro (status 0, es. DNS/proxy): il messaggio deve
        # dirlo chiaramente, non parlare di sovraccarico di Google.
        rt = _runtime_with_key(self._tmp.name)
        http = SequencedHttp({"m-a": [(0, {}), (0, {})]})
        source = GeminiSource(
            http, FAKE_KEY, models=("m-a",), sleeper=lambda s: None
        )
        code, out = self._run(rt, gemini=source)
        self.assertEqual(code, 1)
        self.assertIn("Errore di rete", out)
        self.assertIn("non è stato raggiunto", out)
        self.assertNotIn("Sovraccarico", out)

    def test_successo_stampa_modello_e_latenza(self):
        rt = _runtime_with_key(self._tmp.name)
        http = SequencedHttp({"m-a": [(200, _OK_BODY)]})
        source = GeminiSource(
            http, FAKE_KEY, models=("m-a",), sleeper=lambda s: None
        )
        code, out = self._run(rt, gemini=source)
        self.assertEqual(code, 0)
        self.assertIn("OK", out)
        self.assertIn("modello usato: m-a", out)
        self.assertIn("latenza:", out)
        self.assertIn("esito: analisi ricevuta", out)


if __name__ == "__main__":
    unittest.main()
