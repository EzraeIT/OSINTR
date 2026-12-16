"""Catena di fallback automatica tra i provider di sintesi AI.

Ordine: Gemini, poi Groq, poi OpenRouter. Se un provider fallisce del
tutto si passa al successivo senza intervento; un provider senza chiave
viene saltato in silenzio (non e' un errore: i provider sono tutti
facoltativi). Se falliscono tutti, il report lo dice in italiano chiaro.

La provenienza dell'analisi (provider + modello usati) resta nei dati
restituiti (``provider`` / ``model_used``) e quindi nel JSON del target.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol, Sequence

from ..analysis.graph_model import redact_text
from ._common import SourceResult, error_result, skipped_result

# Ordine della catena. I nomi corrispondono a ``provider`` nelle sorgenti.
CHAIN_ORDER = ("gemini", "groq", "openrouter")

PROVIDER_LABELS = {
    "gemini": "Gemini",
    "groq": "Groq",
    "openrouter": "OpenRouter",
}


class AISource(Protocol):
    """Contratto minimo di una sorgente di sintesi AI."""

    def analyze(
        self, data: Mapping[str, Any], target: str
    ) -> SourceResult[dict[str, Any]]: ...

    def complete(
        self, prompt: str, source_id: str = "gemini_analysis"
    ) -> SourceResult[dict[str, Any]]: ...


@dataclass
class AIChain:
    """Prova i provider AI in ordine finche' uno restituisce l'analisi."""

    providers: Sequence[tuple[str, AISource]] = field(default_factory=list)
    preferred: str = "auto"

    def _ordered(self) -> list[tuple[str, AISource]]:
        ordered = [
            (name, source)
            for name, source in self.providers
            if name in CHAIN_ORDER
        ]
        ordered.sort(key=lambda item: CHAIN_ORDER.index(item[0]))
        if self.preferred and self.preferred != "auto":
            only = [item for item in ordered if item[0] == self.preferred]
            # Un nome sconosciuto non deve bloccare la scansione: si usa
            # la catena completa come se fosse "auto".
            return only or ordered
        return ordered

    def configured(self) -> list[str]:
        """Nomi dei provider presenti nella catena (con o senza chiave)."""
        return [name for name, _ in self._ordered()]

    def analyze(
        self, data: Mapping[str, Any], target: str
    ) -> SourceResult[dict[str, Any]]:
        return self._run(
            lambda source: source.analyze(data, target), "gemini_analysis"
        )

    def complete(
        self, prompt: str, source_id: str = "ai_insight"
    ) -> SourceResult[dict[str, Any]]:
        """Prompt generico con la stessa catena di fallback di analyze()."""

        def call(source: AISource) -> SourceResult[dict[str, Any]]:
            complete = getattr(source, "complete", None)
            if complete is None:
                return skipped_result(
                    source_id, "provider senza supporto prompt generico"
                )
            return complete(prompt, source_id)

        return self._run(call, source_id)

    def complete_validated(
        self,
        prompt: str,
        source_id: str,
        validate: Callable[[str], Any],
    ) -> SourceResult[dict[str, Any]]:
        """Come complete(), ma schema invalido passa al provider successivo.

        ``validate(text)`` deve restituire un valore truthy (es. dict
        validato) oppure None/False. I tentativi sono registrati in
        metadata/data senza chiavi ne' testo grezzo completo.
        """
        ordered = self._ordered()
        if not ordered:
            return skipped_result(
                source_id,
                "Nessun provider AI configurato: la sintesi non puo' essere eseguita.",
            )
        attempts: list[dict[str, str]] = []
        failures: list[str] = []
        skipped = 0
        for name, source in ordered:
            label = PROVIDER_LABELS.get(name, name)
            complete = getattr(source, "complete", None)
            if complete is None:
                skipped += 1
                attempts.append({"provider": name, "esito": "saltato", "dettaglio": "prompt generico non supportato"})
                continue
            try:
                result = complete(prompt, source_id)
            except Exception as exc:
                detail = f"{type(exc).__name__}: {redact_text(str(exc), 200)}"
                attempts.append({"provider": name, "esito": "errore", "dettaglio": detail})
                failures.append(f"{label}: {detail}")
                continue
            if not result.ok:
                if result.status.status == "skipped":
                    skipped += 1
                    attempts.append({"provider": name, "esito": "saltato", "dettaglio": "chiave non impostata o provider saltato"})
                    continue
                detail = redact_text(result.status.error or "errore non specificato", 300)
                attempts.append({"provider": name, "esito": "errore", "dettaglio": detail})
                failures.append(f"{label}: {detail}")
                continue
            data = dict(result.data or {}) if isinstance(result.data, Mapping) else {}
            text = str(data.get("analysis") or "")
            try:
                validated = validate(text)
            except Exception as exc:
                validated = None
                detail = f"validazione fallita ({type(exc).__name__})"
            else:
                detail = "risposta non valida rispetto allo schema atteso"
            if not validated:
                attempts.append({"provider": name, "esito": "schema_non_valido", "dettaglio": detail})
                failures.append(f"{label}: {detail}")
                continue
            attempts.append({"provider": name, "esito": "ok", "dettaglio": "schema valido"})
            data["provider"] = name
            data["provider_tentati"] = attempts
            data["validated"] = validated
            return SourceResult(source_id, data, result.status, result.raw, {"provider_tentati": attempts})
        if failures:
            return error_result(
                source_id,
                "Tutti i provider AI hanno fallito o restituito uno schema non valido. "
                + " ".join(failures)
                + " La scansione continua senza la sintesi AI: i dati raccolti restano validi.",
                metadata={"provider_tentati": attempts},
            )
        return skipped_result(
            source_id,
            "Nessuna chiave AI impostata (Gemini, Groq o OpenRouter): la sintesi AI e' saltata.",
            metadata={"provider_tentati": attempts},
        )

    def _run(self, call, source_id: str) -> SourceResult[dict[str, Any]]:
        ordered = self._ordered()
        if not ordered:
            return skipped_result(
                source_id,
                "Nessun provider AI configurato: la sintesi non puo' essere eseguita.",
            )
        failures: list[str] = []
        skipped: list[str] = []
        for name, source in ordered:
            try:
                result = call(source)
            except Exception as exc:  # un provider che solleva non aborta la catena
                failures.append(
                    f"{PROVIDER_LABELS.get(name, name)}: "
                    f"{type(exc).__name__}: {redact_text(str(exc), 300)}"
                )
                continue
            if result.ok:
                return result
            if result.status.status == "skipped":
                skipped.append(PROVIDER_LABELS.get(name, name))
                continue
            failures.append(
                f"{PROVIDER_LABELS.get(name, name)}: "
                f"{redact_text(result.status.error or 'errore non specificato', 300)}"
            )
        if failures:
            return error_result(
                source_id,
                "Tutti i provider AI hanno fallito. "
                + " ".join(failures)
                + " La scansione continua senza la sintesi AI: i dati raccolti restano validi.",
            )
        return skipped_result(
            source_id,
            "Nessuna chiave AI impostata (Gemini, Groq o OpenRouter): "
            "la sintesi AI e' saltata. Inserisci una chiave con "
            "«osintr --setup» (gratis: Google AI Studio, console.groq.com, "
            "openrouter.ai/keys) oppure usa «--no-analyze» per non vederla.",
        )
