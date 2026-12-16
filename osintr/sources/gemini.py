"""Optional Gemini synthesis of collected data (the only non-passive-OSINT step).

Politica di retry (10 dicembre 2026): nella scansione QZX l'analisi è
fallita in 2 scansioni su 13, sempre con 503 su tutti i modelli e senza
alcun retry. Ora ogni modello viene ritentato: un primo giro su tutti i
modelli con breve attesa tra un modello e l'altro, poi — solo se almeno
un fallimento è transitorio (429/500/502/503/504 o errore di rete) — un
secondo giro dopo un'attesa più lunga, con backoff esponenziale. Gli
errori deterministici non vengono ritentati: 401 (chiave non valida)
ferma tutto subito, 400/403/404 passano al modello successivo senza
secondo giro. La lista dei modelli si sovrascrive con la variabile
d'ambiente GEMINI_MODELS (nomi separati da virgola).

La logica di retry e' condivisa con gli altri provider AI
(``osintr.sources.ai_common``): Groq e OpenRouter fanno lo stesso lavoro
con lo stesso prompt e la stessa politica.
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
    RETRYABLE_STATUSES,
    _classify,
    _explain,
    compose_failure_hint,
    run_model_attempts,
)

# Re-esportato per i chiamanti storici (il prompt e' unico per tutti i
# provider AI: vedi osintr/sources/ai_common.py).
__all__ = ["PROMPT", "FALLBACK_MODELS", "RETRYABLE_STATUSES", "GeminiSource"]

# Modelli provati in ordine. Verificati il 10 dicembre 2026 con la lista
# modelli reale dell'API (models.list): tutti esistono e supportano
# generateContent. gemini-3.5-flash-lite è il primo: è il modello che
# Google stessa raccomanda al posto di gemini-2.5-flash, che per le chiavi
# nuove risponde 404 ("no longer available to new users"). gemini-2.5-flash
# è quindi fuori dai default; lo si può rimettere con GEMINI_MODELS (env).
FALLBACK_MODELS = (
    "gemini-3.5-flash-lite",
    "gemini-3.5-flash",
    "gemini-3.7-flash",
    "gemini-3.8-flash",
    "gemini-3.6-flash",
)

PROVIDER = "gemini"
LABEL = "Gemini"
KEY_ENV = "GOOGLE_API_KEY"
MODELS_ENV = "GEMINI_MODELS"


@dataclass
class GeminiSource:
    http: HttpClient
    api_key: str | None = None
    models: tuple[str, ...] = FALLBACK_MODELS
    max_chars: int = 15000
    # Attese del retry (secondi): breve tra i modelli del primo giro,
    # più lunga prima del secondo giro, raddoppiata tra i modelli del
    # secondo giro (backoff esponenziale).
    base_delay: float = 1.0
    second_round_delay: float = 5.0
    # Iniettabile per i test (default: time.sleep). Nessun retry se 0.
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
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"{model}:generateContent"
        )
        response = self.http.post(
            url,
            body,
            {"Content-Type": "application/json", "x-goog-api-key": api_key},
        )
        status = int(getattr(response, "status", 0) or 0)
        if status == 200:
            try:
                payload = response.json()
                text = payload["candidates"][0]["content"]["parts"][0]["text"]  # type: ignore[index]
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
                source_id, "GOOGLE_API_KEY non impostata (usa --setup o l'ambiente)"
            )
        api_key = "".join(self.api_key.split())
        if len(prompt) > self.max_chars + 4000:
            return error_result(
                source_id,
                "Prompt AI oltre il budget: non troncato in silenzio, "
                "riduci le evidenze o usa la spiegazione citata.",
            )
        body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode()
        run = run_model_attempts(
            self.models,
            lambda model: self._try_model(model, body, api_key),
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
                    "provider": PROVIDER,
                    "attempts": run.attempts,
                },
            )
        hint = compose_failure_hint(
            run, label="Google", key_env=KEY_ENV, models_env=MODELS_ENV
        )
        return error_result(
            source_id,
            "Tutti i modelli Gemini hanno fallito. Dettagli: "
            + "; ".join(_explain(item, "Google") for item in run.attempts)
            + " " + hint,
        )
