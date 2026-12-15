"""Provider AI Groq e OpenRouter + catena di fallback (10 dicembre 2026).

Fanno lo stesso lavoro di Gemini (stesso prompt, stessa sintesi in
italiano in tre sezioni, stessa politica di retry/backoff): cambia solo
il trasporto (chat completions compatibile OpenAI). Tutto con HTTP
fittizio: nessuna rete, nessuna chiave vera.
"""

import json
import unittest

from osintr.sources.ai_chain import AIChain
from osintr.sources.gemini import GeminiSource
from osintr.sources.openai_chat import (
    GROQ_FALLBACK_MODELS,
    OPENROUTER_FALLBACK_MODELS,
    GroqSource,
    OpenRouterSource,
)
from osintr.sources._common import error_result, ok_result, skipped_result
from osintr.testing.fakes import FakeResponse

FAKE_KEY = "TEST-KEY-NON-REALE"

_OK_CHAT = {"choices": [{"message": {"content": "ANALISI MOCK"}}]}
_OK_GEMINI = {"candidates": [{"content": {"parts": [{"text": "ANALISI MOCK"}]}}]}


class SequencedChatHttp:
    """Stub HttpClient per chat completions: coda FIFO per (host, modello).

    Registra URL, header Authorization e corpo inviato.
    """

    def __init__(self, script):
        self.script = {key: list(queue) for key, queue in script.items()}
        self.calls = []
        self.headers_seen = []
        self.bodies_seen = []

    def post(self, url, data=None, headers=None):
        try:
            body = json.loads(data or b"{}")
        except ValueError:
            body = {}
        model = body.get("model", "?")
        self.calls.append((url, model))
        self.headers_seen.append(dict(headers or {}))
        self.bodies_seen.append(body)
        host = "groq" if "api.groq.com" in url else "openrouter"
        queue = self.script.get((host, model), [])
        if queue:
            status, payload = queue.pop(0)
        else:
            status, payload = 404, {}
        return FakeResponse(url, status, {}, json.dumps(payload).encode())


class _StubAI:
    """Sorgente AI finta per i test della catena."""

    def __init__(self, outcome, provider="stub"):
        self.outcome = outcome
        self.provider = provider
        self.calls = 0

    def analyze(self, data, target):
        self.calls += 1
        if self.outcome == "ok":
            return ok_result(
                "gemini_analysis",
                {"analysis": "ANALISI MOCK", "model_used": "m-stub", "provider": self.provider},
            )
        if self.outcome == "skipped":
            return skipped_result("gemini_analysis", "chiave non impostata")
        return error_result("gemini_analysis", "errore finto del provider")


class TestGroqDefaults(unittest.TestCase):
    def test_default_models_and_endpoint(self):
        self.assertEqual(GROQ_FALLBACK_MODELS[0], "openai/gpt-oss-120b")
        self.assertIn("openai/gpt-oss-20b", GROQ_FALLBACK_MODELS)
        src = GroqSource(SequencedChatHttp({}), FAKE_KEY)
        self.assertEqual(src.provider, "groq")
        self.assertEqual(src.base_url, "https://api.groq.com/openai/v1")
        self.assertEqual(src.key_env, "GROQ_API_KEY")

    def test_openrouter_default_is_free_router(self):
        self.assertEqual(OPENROUTER_FALLBACK_MODELS, ("openrouter/free",))
        src = OpenRouterSource(SequencedChatHttp({}), FAKE_KEY)
        self.assertEqual(src.provider, "openrouter")
        self.assertEqual(src.base_url, "https://openrouter.ai/api/v1")
        self.assertEqual(src.key_env, "OPENROUTER_API_KEY")


class TestGroqAnalyze(unittest.TestCase):
    def test_success_posts_chat_completions_with_bearer_and_same_prompt(self):
        http = SequencedChatHttp(
            {("groq", "openai/gpt-oss-120b"): [(200, _OK_CHAT)]}
        )
        src = GroqSource(http, FAKE_KEY, sleeper=lambda s: None)
        res = src.analyze({"dominio": "example.com"}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["analysis"], "ANALISI MOCK")
        self.assertEqual(res.data["model_used"], "openai/gpt-oss-120b")
        self.assertEqual(res.data["provider"], "groq")
        url, model = http.calls[0]
        self.assertIn("api.groq.com/openai/v1/chat/completions", url)
        self.assertEqual(http.headers_seen[0]["Authorization"], f"Bearer {FAKE_KEY}")
        # Stesso prompt di Gemini: tre sezioni in italiano, stesso target.
        content = http.bodies_seen[0]["messages"][0]["content"]
        self.assertIn("FATTI VERIFICATI", content)
        self.assertIn("COLLEGAMENTI PROBABILI", content)
        self.assertIn("OSSERVAZIONI ANALITICHE", content)
        self.assertIn("example.com", content)

    def test_401_no_retry_and_italian_key_message(self):
        http = SequencedChatHttp(
            {("groq", "openai/gpt-oss-120b"): [(401, {})]}
        )
        src = GroqSource(http, FAKE_KEY, sleeper=lambda s: None)
        res = src.analyze({"a": 1}, "example.com")
        self.assertFalse(res.ok)
        self.assertEqual(len(http.calls), 1)
        self.assertIn("Chiave API non valida", res.status.error)
        self.assertIn("GROQ_API_KEY", res.status.error)

    def test_429_retry_then_ok_second_round(self):
        http = SequencedChatHttp(
            {
                ("groq", "openai/gpt-oss-120b"): [(429, {}), (200, _OK_CHAT)],
            }
        )
        sleeps: list[float] = []
        src = GroqSource(
            http, FAKE_KEY, models=("openai/gpt-oss-120b",), sleeper=sleeps.append
        )
        res = src.analyze({"a": 1}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(len(http.calls), 2)
        self.assertEqual(sleeps, [5.0])  # solo il secondo giro, un modello solo

    def test_404_next_model_ok_without_retry(self):
        http = SequencedChatHttp(
            {
                ("groq", "openai/gpt-oss-120b"): [(404, {})],
                ("groq", "openai/gpt-oss-20b"): [(200, _OK_CHAT)],
            }
        )
        src = GroqSource(http, FAKE_KEY, sleeper=lambda s: None)
        res = src.analyze({"a": 1}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["model_used"], "openai/gpt-oss-20b")
        self.assertEqual(
            [model for _, model in http.calls],
            ["openai/gpt-oss-120b", "openai/gpt-oss-20b"],
        )

    def test_no_key_skips_without_http(self):
        http = SequencedChatHttp({})
        src = GroqSource(http, None)
        res = src.analyze({"a": 1}, "example.com")
        self.assertEqual(res.status.status, "skipped")
        self.assertEqual(http.calls, [])
        self.assertIn("GROQ_API_KEY", res.status.reason)


class TestOpenRouterAnalyze(unittest.TestCase):
    def test_success_uses_free_router_and_referer_headers(self):
        http = SequencedChatHttp({("openrouter", "openrouter/free"): [(200, _OK_CHAT)]})
        src = OpenRouterSource(http, FAKE_KEY, sleeper=lambda s: None)
        res = src.analyze({"a": 1}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["model_used"], "openrouter/free")
        self.assertEqual(res.data["provider"], "openrouter")
        url, _ = http.calls[0]
        self.assertIn("openrouter.ai/api/v1/chat/completions", url)
        self.assertIn("HTTP-Referer", http.headers_seen[0])
        self.assertIn("X-Title", http.headers_seen[0])

    def test_all_fail_italian_message(self):
        http = SequencedChatHttp({("openrouter", "openrouter/free"): [(503, {}), (503, {})]})
        src = OpenRouterSource(http, FAKE_KEY, sleeper=lambda s: None)
        res = src.analyze({"a": 1}, "example.com")
        self.assertFalse(res.ok)
        self.assertIn("Tutti i modelli OpenRouter hanno fallito", res.status.error)
        self.assertIn("OpenRouter", res.status.error)
        self.assertIn("Sovraccarico", res.status.error)
        self.assertIn("riprova tra qualche minuto", res.status.error)
        self.assertNotIn("high demand", res.status.error)


class TestAIChain(unittest.TestCase):
    def _chain(self, outcomes, preferred="auto"):
        providers = [
            (name, _StubAI(outcome, provider=name))
            for name, outcome in outcomes
        ]
        return AIChain(providers=providers, preferred=preferred), providers

    def test_order_gemini_then_groq_then_openrouter(self):
        chain, providers = self._chain(
            [("groq", "ok"), ("openrouter", "ok"), ("gemini", "error")]
        )
        res = chain.analyze({"a": 1}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["provider"], "groq")
        # Gemini provata per prima (fallita), poi Groq (ok), OpenRouter mai chiamata.
        self.assertEqual(providers[2][1].calls, 1)  # gemini
        self.assertEqual(providers[0][1].calls, 1)  # groq
        self.assertEqual(providers[1][1].calls, 0)  # openrouter

    def test_skips_unconfigured_providers(self):
        chain, providers = self._chain(
            [("gemini", "skipped"), ("groq", "skipped"), ("openrouter", "ok")]
        )
        res = chain.analyze({"a": 1}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["provider"], "openrouter")

    def test_all_skipped_is_skipped_not_error(self):
        chain, _ = self._chain(
            [("gemini", "skipped"), ("groq", "skipped"), ("openrouter", "skipped")]
        )
        res = chain.analyze({"a": 1}, "example.com")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("Nessuna chiave AI", res.status.reason)
        self.assertIn("osintr --setup", res.status.reason)

    def test_all_failed_lists_each_provider_in_italian(self):
        chain, _ = self._chain(
            [("gemini", "error"), ("groq", "error"), ("openrouter", "error")]
        )
        res = chain.analyze({"a": 1}, "example.com")
        self.assertFalse(res.ok)
        self.assertIn("Tutti i provider AI hanno fallito", res.status.error)
        self.assertIn("Gemini", res.status.error)
        self.assertIn("Groq", res.status.error)
        self.assertIn("OpenRouter", res.status.error)

    def test_preferred_provider_only(self):
        chain, providers = self._chain(
            [("gemini", "ok"), ("groq", "ok"), ("openrouter", "ok")],
            preferred="groq",
        )
        res = chain.analyze({"a": 1}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["provider"], "groq")
        self.assertEqual(providers[0][1].calls, 0)  # gemini non chiamata
        self.assertEqual(providers[2][1].calls, 0)  # openrouter non chiamata

    def test_chain_with_real_gemini_source_falls_through_to_groq(self):
        # Gemini con chiave errata (401) -> Groq ok. Stesso prompt, stessa forma.
        from osintr.testing.fakes import FakeResponse as _FR

        class _MixedHttp:
            def __init__(self):
                self.calls = []

            def post(self, url, data=None, headers=None):
                self.calls.append(url)
                if "generativelanguage" in url:
                    return _FR(url, 401, {}, b"{}")
                return _FR(url, 200, {}, json.dumps(_OK_CHAT).encode())

        http = _MixedHttp()
        gemini = GeminiSource(http, FAKE_KEY, models=("m-g",), sleeper=lambda s: None)
        groq = GroqSource(http, FAKE_KEY, sleeper=lambda s: None)
        chain = AIChain(providers=[("gemini", gemini), ("groq", groq)])
        res = chain.analyze({"a": 1}, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["provider"], "groq")
        self.assertEqual(res.data["model_used"], "openai/gpt-oss-120b")


class TestAIProvenance(unittest.TestCase):
    def test_markdown_shows_provider_and_model(self):
        from osintr.presentation.markdown import generate_markdown_report

        text = generate_markdown_report(
            {
                "target": "example.com",
                "type": "domain",
                "gemini_analysis": {
                    "analysis": "ANALISI MOCK",
                    "provider": "groq",
                    "model_used": "openai/gpt-oss-120b",
                },
            }
        )
        self.assertIn("## Sintesi AI", text)
        self.assertIn("groq", text)
        self.assertIn("openai/gpt-oss-120b", text)

    def test_network_case_carries_ai_provenance(self):
        from osintr.use_cases.scan_network import NetworkEntry, build_network_case

        case = build_network_case(
            [
                NetworkEntry(
                    "example.com",
                    "domain",
                    {
                        "gemini_analysis": {
                            "analysis": "ANALISI MOCK",
                            "provider": "openrouter",
                            "model_used": "openrouter/free",
                        },
                        "source_status": {},
                    },
                )
            ],
            [],
        )
        target = case["targets"][0]
        self.assertEqual(
            target["ai_provenance"],
            {"provider": "openrouter", "model": "openrouter/free"},
        )


if __name__ == "__main__":
    unittest.main()
