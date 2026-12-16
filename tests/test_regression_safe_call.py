"""Regressione v0.13.1: safe_call kwargs + catena AI.

Bug dispositivo 2026-12-13: pivot alfacripto.com fallito con
``TypeError: safe_call() got an unexpected keyword argument
'otx_api_key'`` (0 entita', verdetto rete DA VERIFICARE 0) e
--ai-explain fallito con TypeError. Causa: ``safe_call`` non
accettava ``**kwargs`` ma lo scanner dominio li passava a
historical_urls/js_analysis/domain_surface/exposures; la suite
non lo catturava perche' i test dominio non impostavano
``services.http`` (ramo historical saltato). Inoltre un provider
AI che solleva TypeError abortiva l'intera catena invece di
passare al provider successivo.
"""

from __future__ import annotations

import unittest
from typing import Any

from osintr.analysis.ai_insights import explain_verdict
from osintr.domain.targets import Target, TargetType
from osintr.scanners._common import ScannerServices, safe_call
from osintr.scanners.domain import DomainScanner
from osintr.sources._common import SourceResult, ok_result
from osintr.sources.ai_chain import AIChain
from osintr.sources.infrastructure import InfrastructureConfig, InfrastructureSources
from osintr.testing.fakes import hermetic_infrastructure_kwargs


class FakeResponse:
    status = 404
    ok = False
    text = ""
    content = b""
    headers: dict[str, str] = {}
    error = "not found"

    def json(self) -> Any:
        raise ValueError("no json")


class FakeHttp:
    """HTTP finto: tutto 404, nessuna rete."""

    def get(self, url: str, headers: Any = None, params: Any = None) -> FakeResponse:
        return FakeResponse()

    def post(self, url: str, data: Any = None, headers: Any = None) -> FakeResponse:
        return FakeResponse()


class SafeCallKwargsTests(unittest.TestCase):
    def test_safe_call_inoltra_kwargs(self) -> None:
        def callback(http: Any, domain: str, *, otx_api_key: str | None = None,
                     workers: int = 1) -> SourceResult[dict[str, Any]]:
            return ok_result("historical_urls", {"domain": domain, "workers": workers})

        result = safe_call(
            "historical_urls", callback, object(), "example.com",
            otx_api_key="chiave-finta", workers=4,
        )
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data, {"domain": "example.com", "workers": 4})

    def test_scansione_dominio_con_http_non_esplode(self) -> None:
        http = FakeHttp()
        services = ScannerServices(
            infrastructure=InfrastructureSources(
                http=http,  # type: ignore[arg-type]
                config=InfrastructureConfig(otx_api_key="finta", urlscan_api_key="finta"),
                **hermetic_infrastructure_kwargs(),
            ),
            http=http,  # type: ignore[arg-type]
        )
        target = Target(
            raw="example.com", normalized="example.com",
            target_type=TargetType.DOMAIN,
        )
        result = DomainScanner(services).scan(target)
        statuses = result["source_status"]
        for source_id in ("historical_urls", "js_analysis", "domain_surface", "exposures"):
            self.assertIn(source_id, statuses, source_id)
            error = str(statuses[source_id].get("error") or "")
            self.assertNotIn("safe_call", error, source_id)
            self.assertNotIn("unexpected keyword", error, source_id)


class _BoomProvider:
    def analyze(self, data: Any, target: str) -> Any:
        raise TypeError("boom analyze")

    def complete(self, prompt: str, source_id: str = "ai") -> Any:
        raise TypeError("boom complete")


class _OkProvider:
    def analyze(self, data: Any, target: str) -> Any:
        return ok_result("gemini_analysis", {"analysis": "ok", "provider": "groq"})

    def complete(self, prompt: str, source_id: str = "ai") -> Any:
        return ok_result(source_id, {"analysis": '{"affermazioni": [{"testo": "Target example.com analizzato.", "citazioni": ["target:example.com"]}]}', "provider": "groq",
                                     "model_used": "modello-finto"})


class AiChainTypeErrorTests(unittest.TestCase):
    def test_provider_che_solleva_non_aborta_la_catena(self) -> None:
        chain = AIChain(providers=[("gemini", _BoomProvider()), ("groq", _OkProvider())])  # type: ignore[list-item]
        result = chain.complete("prompt", "ai_explain")
        self.assertTrue(result.ok)
        self.assertIn("affermazioni", result.data["analysis"])

    def test_ai_explain_mock_senza_typeerror(self) -> None:
        chain = AIChain(providers=[("gemini", _BoomProvider()), ("groq", _OkProvider())])  # type: ignore[list-item]
        outcome = explain_verdict(chain, {"target": "example.com", "verdict": {}, "findings": []})
        self.assertEqual(outcome["status"], "ok")
        self.assertIn("example.com", outcome["text"])


if __name__ == "__main__":
    unittest.main()
