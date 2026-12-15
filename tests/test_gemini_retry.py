"""Retry e backoff dell'analisi Gemini (10 dicembre 2026).

Nella scansione ESEMPIO del 10 dicembre 2026 l'analisi è fallita in 2
scansioni su 13, sempre con 503 su tutti i modelli e senza alcun retry.
Questi test verificano la nuova politica: primo giro su tutti i modelli
con breve attesa, secondo giro dopo attesa più lunga solo per i
fallimenti transitori (429/500/502/503/504, errore di rete); 401 ferma
tutto senza retry, 404 passa al modello successivo.
"""

import json
import unittest

from osintr.sources.gemini import FALLBACK_MODELS, GeminiSource
from osintr.testing.fakes import FakeResponse

FAKE_KEY = "TEST-KEY-NON-REALE"

_OK_BODY = {"candidates": [{"content": {"parts": [{"text": "ANALISI MOCK"}]}}]}


def _ok(status: int = 200):
    return (status, _OK_BODY)


class SequencedHttp:
    """Stub HttpClient: per ogni modello, una coda FIFO di risposte.

    Restituisce 404 quando la coda di un modello è esaurita. Registra i
    modelli chiamati in ordine.
    """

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


def _analyze(script, models=("m-a", "m-b"), **kwargs):
    http = SequencedHttp(script)
    sleeps: list[float] = []
    source = GeminiSource(
        http, FAKE_KEY, models=models, sleeper=sleeps.append, **kwargs
    )
    result = source.analyze({"a": 1}, "example.com")
    return result, http, sleeps


class TestGeminiFallbackModels(unittest.TestCase):
    def test_first_model_is_the_one_google_recommends(self):
        # gemini-3.5-flash-lite è il primo: è il modello che Google stessa
        # raccomanda al posto di gemini-2.5-flash (404 per le chiavi nuove).
        # Tutti i nomi sono verificati con models.list del 10 dicembre 2026.
        self.assertEqual(FALLBACK_MODELS[0], "gemini-3.5-flash-lite")
        self.assertNotIn("gemini-2.5-flash", FALLBACK_MODELS)
        self.assertIn("gemini-3.5-flash", FALLBACK_MODELS)


class TestGeminiRetry(unittest.TestCase):
    def test_503_then_ok_second_round(self):
        res, http, sleeps = _analyze(
            {"m-a": [(503, {}), _ok()], "m-b": [(503, {})]}
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.data["model_used"], "m-a")
        self.assertEqual(res.data["analysis"], "ANALISI MOCK")
        self.assertEqual(http.calls, ["m-a", "m-b", "m-a"])
        # 1.0 s tra i modelli del giro 1, 5.0 s prima del giro 2.
        self.assertEqual(sleeps, [1.0, 5.0])

    def test_429_retry_then_ok(self):
        res, http, sleeps = _analyze(
            {"m-a": [(429, {}), _ok()]}, models=("m-a",)
        )
        self.assertTrue(res.ok)
        self.assertEqual(http.calls, ["m-a", "m-a"])
        self.assertEqual(sleeps, [5.0])

    def test_500_retry_then_ok(self):
        res, http, sleeps = _analyze(
            {"m-a": [(500, {}), _ok()], "m-b": [(500, {}), _ok()]}
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.data["model_used"], "m-a")
        self.assertEqual(sleeps, [1.0, 5.0])

    def test_network_error_retried(self):
        # Status 0 (errore di rete) è transitorio: viene ritentato.
        http = SequencedHttp({"m-a": [(0, {}), _ok()]})
        sleeps: list[float] = []
        source = GeminiSource(http, FAKE_KEY, models=("m-a",), sleeper=sleeps.append)
        res = source.analyze({"a": 1}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(http.calls, ["m-a", "m-a"])

    def test_401_no_retry_and_key_message(self):
        res, http, sleeps = _analyze({"m-a": [(401, {})], "m-b": [(200, _OK_BODY)]})
        self.assertFalse(res.ok)
        # Un solo tentativo: la chiave non valida ferma tutto subito.
        self.assertEqual(http.calls, ["m-a"])
        self.assertEqual(sleeps, [])
        self.assertIn("Chiave API non valida", res.status.error)
        self.assertIn("GOOGLE_API_KEY", res.status.error)

    def test_404_next_model_ok_without_retry(self):
        res, http, sleeps = _analyze({"m-a": [(404, {})], "m-b": [_ok()]})
        self.assertTrue(res.ok)
        self.assertEqual(res.data["model_used"], "m-b")
        self.assertEqual(http.calls, ["m-a", "m-b"])
        self.assertEqual(sleeps, [])

    def test_all_503_both_rounds_temporary_overload_message(self):
        res, http, sleeps = _analyze(
            {"m-a": [(503, {}), (503, {})], "m-b": [(503, {}), (503, {})]}
        )
        self.assertFalse(res.ok)
        self.assertEqual(http.calls, ["m-a", "m-b", "m-a", "m-b"])
        # Giro 1: 1.0 s tra i modelli; giro 2: 5.0 s prima, 2.0 s tra i modelli.
        self.assertEqual(sleeps, [1.0, 5.0, 2.0])
        self.assertIn("Sovraccarico", res.status.error)
        self.assertIn("riprova tra qualche minuto", res.status.error)
        self.assertIn("503", res.status.error)

    def test_all_404_model_unavailable_message(self):
        res, http, sleeps = _analyze({"m-a": [(404, {})], "m-b": [(404, {})]})
        self.assertFalse(res.ok)
        self.assertEqual(http.calls, ["m-a", "m-b"])
        self.assertEqual(sleeps, [])
        self.assertIn("non è disponibile", res.status.error)
        self.assertIn("GEMINI_MODELS", res.status.error)

    def test_first_model_ok_no_sleep(self):
        res, http, sleeps = _analyze({"m-a": [_ok()]})
        self.assertTrue(res.ok)
        self.assertEqual(http.calls, ["m-a"])
        self.assertEqual(sleeps, [])


if __name__ == "__main__":
    unittest.main()
