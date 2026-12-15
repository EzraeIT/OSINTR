"""Client LeakCheck public: breach di un'email (senza chiave).

L'endpoint pubblico di LeakCheck (leakcheck.io/api/public) dice in
quanti leak compare un'email, le fonti (nome e data) e i tipi di dato
esposti (password, telefono, ecc.), senza restituire i valori. E'
complementare a XposedOrNot (gia' integrato in web_content.breaches,
che elenca i nomi dei breach): qui si aggiungono fonti datate e campi
esposti.

Limiti onesti: copertura parziale rispetto a servizi a pagamento
(HaveIBeenPwned); un'email in un breach prova un'esposizione passata,
non un illecito del titolare. Per il verdetto vale lo stesso segnale
breach gia' esistente (+15 una sola volta, anche se entrambe le fonti
confermano: nessun doppio conteggio).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    response_status,
)

SOURCE_ID = "leakcheck"
API_URL = "https://leakcheck.io/api/public"
MAX_SOURCES = 30


@dataclass
class LeakCheckConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_sources: int = MAX_SOURCES


@dataclass
class LeakCheckSource:
    """Client LeakCheck public dietro il port HTTP iniettato."""

    http: HttpClient
    config: LeakCheckConfig = field(default_factory=LeakCheckConfig)

    def lookup(self, email: str) -> SourceResult[dict[str, Any]]:
        """Fonti breach e campi esposti per un'email."""
        email = (email or "").strip().lower()
        if not email or "@" not in email:
            return error_result(SOURCE_ID, "email non valida")
        response = get_response(self.http, API_URL, params={"check": email})
        if response_status(response) == 429:
            return error_result(
                SOURCE_ID,
                "Limite di richieste LeakCheck raggiunto (429): riprova "
                "piu' tardi",
            )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta LeakCheck non valida")
        found = payload.get("found")
        sources: list[dict[str, Any]] = []
        for item in payload.get("sources") or []:
            if isinstance(item, Mapping):
                sources.append(
                    {"name": item.get("name"), "date": item.get("date")}
                )
        data: dict[str, Any] = {
            "email": email,
            "found_in_breaches": bool(found),
            "found_count": found if isinstance(found, int) else len(sources),
            "exposed_fields": [
                str(f) for f in (payload.get("fields") or [])
            ][:30],
            "sources": sources[: self.config.max_sources],
            "_source": "leakcheck.io (endpoint pubblico, senza chiave)",
            "_note": (
                "Copertura parziale (servizio gratuito): un'email in un "
                "breach prova un'esposizione passata, non un illecito del "
                "titolare. I valori esposti non vengono restituiti."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)


def leakcheck_lookup(
    email: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: breach di un'email da LeakCheck public."""
    return LeakCheckSource(http).lookup(email)


__all__ = ["LeakCheckConfig", "LeakCheckSource", "leakcheck_lookup"]
