"""Sintesi AI via API chat completions compatibili OpenAI (Groq, OpenRouter).

Fanno esattamente lo stesso lavoro di Gemini (``osintr.sources.gemini``):
stesso prompt (``osintr.sources.ai_common.PROMPT``), stessa sintesi in
italiano in tre sezioni, stessa politica di retry/backoff. Cambia solo il
trasporto: ``POST {base_url}/chat/completions`` con header
``Authorization: Bearer <chiave>`` e corpo ``{"model", "messages"}``.

Limiti gratuiti verificati il 10 dicembre 2026 (documentazione Groq):
- Groq: i modelli Llama (`llama-3.3-70b-versatile`, `llama-3.1-8b-instant`)
  sono stati dismessi per i piani gratuiti il 16 agosto 2026; i sostituti
  ufficiali sono `openai/gpt-oss-120b` e `openai/gpt-oss-20b` (30 richieste
  al minuto, 1.000 al giorno, 8.000 token al minuto, 200.000 token al
  giorno ciascuno). Verificato live il 10 dicembre 2026: la chiave
  risponde 404 `model_not_found` sui nomi Llama e 200 su gpt-oss-120b.
- OpenRouter (modelli ``:free``): 50 richieste/giorno senza crediti
  acquistati, 1.000/giorno dopo 10$ di crediti. I modelli gratuiti
  ruotano: il default e' ``openrouter/free`` (il router sceglie da solo
  tra quelli gratuiti), sovrascrivibile con ``OPENROUTER_MODELS``.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from ..ports.http import HttpClient
from ._common import SourceResult, error_result, ok_result, skipped_result
from .ai_common import (
    PROMPT,
    bounded_prompt_data,
    _classify,
    _explain,
    compose_failure_hint,
    run_model_attempts,
)

GROQ_FALLBACK_MODELS = (
    "openai/gpt-oss-120b",
    "openai/gpt-oss-20b",
)

OPENROUTER_FALLBACK_MODELS = (
    "openrouter/free",
)


@dataclass
class OpenAIChatSource:
    """Sorgente AI generica su endpoint chat completions compatibile OpenAI."""

    http: HttpClient
    api_key: str | None = None
    models: tuple[str, ...] = GROQ_FALLBACK_MODELS
    base_url: str = "https://api.groq.com/openai/v1"
    provider: str = "groq"
    label: str = "Groq"
    key_env: str = "GROQ_API_KEY"
    models_env: str = "GROQ_MODELS"
    extra_headers: Mapping[str, str] = field(default_factory=dict)
    max_chars: int = 15000
    base_delay: float = 1.0
    second_round_delay: float = 5.0
    sleeper: Callable[[float], None] | None = None
    _attempts: list[str] = field(default_factory=list, repr=False)

    def _sleep(self, seconds: float) -> None:
        if seconds > 0:
            (self.sleeper or time.sleep)(seconds)

    def _try_model(
        self, model: str, body: bytes, api_key: str
    ) -> tuple[str, str, str | None]:
        """Un tentativo su un modello. Restituisce (descrizione, classe,
        testo dell'analisi oppure None). La classe è quella di `_classify`:
        'ok', 'key', 'retryable' o 'next'."""
        url = f"{self.base_url.rstrip('/')}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        }
        headers.update(self.extra_headers)
        response = self.http.post(url, body, headers)
        status = int(getattr(response, "status", 0) or 0)
        if status == 200:
            try:
                payload = response.json()
                text = payload["choices"][0]["message"]["content"]  # type: ignore[index]
            except (KeyError, IndexError, TypeError, ValueError) as exc:
                # Risposta 200 malformata: transitoria, ritentabile.
                return (f"{model}: risposta non valida ({exc})", "retryable", None)
            return (f"{model}: ok", "ok", text)
        if status:
            from .provider_health import parse_retry_after

            return (f"{model}: status {status}", _classify(status), None,
                    parse_retry_after(getattr(response, "headers", None)))
        # Nessuno status: errore di rete, transitorio.
        return (
            f"{model}: {getattr(response, 'error', 'errore di rete')}",
            "retryable",
            None,
        )

    def analyze(
        self, data: Mapping[str, Any], target: str
    ) -> SourceResult[dict[str, Any]]:
        prompt = PROMPT.format(
            target=target,
            data=bounded_prompt_data(data, self.max_chars),
        )
        return self.complete(prompt)

    def complete(
        self, prompt: str, source_id: str = "gemini_analysis"
    ) -> SourceResult[dict[str, Any]]:
        """Prompt generico (entita'/verdetto/pivot AI): stessa catena retry."""
        if not self.api_key:
            return skipped_result(
                source_id,
                f"{self.key_env} non impostata (usa --setup o l'ambiente)",
            )
        api_key = "".join(self.api_key.split())
        if len(prompt) > self.max_chars + 4000:
            return error_result(
                source_id,
                "Prompt AI oltre il budget: non troncato in silenzio, "
                "riduci le evidenze o usa la spiegazione citata.",
            )
        run = run_model_attempts(
            self.models,
            lambda model: self._try_model(
                model,
                json.dumps(
                    {
                        "model": model,
                        "messages": [{"role": "user", "content": prompt}],
                    }
                ).encode(),
                api_key,
            ),
            base_delay=self.base_delay,
            second_round_delay=self.second_round_delay,
            sleeper=self.sleeper,
        )
        self._attempts = run.attempts
        if run.text is not None and run.model_used is not None:
            return ok_result(
                source_id,
                {
                    "analysis": run.text,
                    "model_used": run.model_used,
                    "provider": self.provider,
                    "attempts": run.attempts,
                },
            )
        hint = compose_failure_hint(
            run, label=self.label, key_env=self.key_env, models_env=self.models_env
        )
        return error_result(
            source_id,
            f"Tutti i modelli {self.label} hanno fallito. Dettagli: "
            + "; ".join(_explain(item, self.label) for item in run.attempts)
            + " " + hint,
        )


class GroqSource(OpenAIChatSource):
    """Sintesi AI via Groq (gpt-oss-120b, riserva gpt-oss-20b)."""

    def __init__(self, http: HttpClient, api_key: str | None = None, **kwargs: Any):
        kwargs.setdefault("models", GROQ_FALLBACK_MODELS)
        kwargs.setdefault("base_url", "https://api.groq.com/openai/v1")
        kwargs.setdefault("provider", "groq")
        kwargs.setdefault("label", "Groq")
        kwargs.setdefault("key_env", "GROQ_API_KEY")
        kwargs.setdefault("models_env", "GROQ_MODELS")
        super().__init__(http, api_key, **kwargs)


class OpenRouterSource(OpenAIChatSource):
    """Sintesi AI via OpenRouter (default: router gratuito ``openrouter/free``)."""

    def __init__(self, http: HttpClient, api_key: str | None = None, **kwargs: Any):
        kwargs.setdefault("models", OPENROUTER_FALLBACK_MODELS)
        kwargs.setdefault("base_url", "https://openrouter.ai/api/v1")
        kwargs.setdefault("provider", "openrouter")
        kwargs.setdefault("label", "OpenRouter")
        kwargs.setdefault("key_env", "OPENROUTER_API_KEY")
        kwargs.setdefault("models_env", "OPENROUTER_MODELS")
        # OpenRouter raccomanda questi header (facoltativi): identificano
        # l'applicazione che chiama. Nessun dato personale.
        kwargs.setdefault(
            "extra_headers",
            {
                "HTTP-Referer": "https://github.com/EzraeIT/OSINTR",
                "X-Title": "OSINTR",
            },
        )
        super().__init__(http, api_key, **kwargs)
