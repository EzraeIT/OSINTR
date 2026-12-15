"""Client GLEIF LEI per entita' legali (senza chiave).

GLEIF (Global Legal Entity Identifier Foundation) pubblica il registro
mondiale dei codici LEI: ragione sociale, sede legale, stato
dell'entita', giurisdizione e relazioni di proprieta' (controllante
diretta/ultima). L'API e' pubblica e gratuita, senza chiave.

Limiti onesti: il LEI e' obbligatorio soprattutto per entita' che
operano sui mercati finanziari; l'assenza di un LEI non prova nulla su
una societa' ordinaria. La ricerca per nome puo' dare omonimi: il
riscontro va incrociato con il registro societario nazionale.
Informativo per il verdetto (0 punti).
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
)

SOURCE_ID = "gleif"
API_BASE = "https://api.gleif.org/api/v1"
MAX_RECORDS = 10


@dataclass
class GleifConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_records: int = MAX_RECORDS


@dataclass
class GleifSource:
    """Client GLEIF dietro il port HTTP iniettato."""

    http: HttpClient
    config: GleifConfig = field(default_factory=GleifConfig)

    def search(self, name: str) -> SourceResult[dict[str, Any]]:
        """Entita' legali il cui nome contiene ``name``."""
        name = (name or "").strip()
        if not name:
            return error_result(SOURCE_ID, "nome societa' non valido")
        response = get_response(
            self.http,
            f"{API_BASE}/lei-records",
            params={
                "filter[entity.legalName]": name,
                "page[size]": self.config.max_records,
            },
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta GLEIF non valida")
        records: list[dict[str, Any]] = []
        for item in payload.get("data") or []:
            if not isinstance(item, Mapping):
                continue
            attrs = item.get("attributes") or {}
            entity = attrs.get("entity") or {}
            legal_name = (entity.get("legalName") or {}).get("name")
            legal_address = entity.get("legalAddress") or {}
            records.append(
                {
                    "lei": attrs.get("lei") or item.get("id"),
                    "legal_name": legal_name,
                    "status": entity.get("status"),
                    "jurisdiction": entity.get("jurisdiction"),
                    "legal_form": (entity.get("legalForm") or {}).get("id"),
                    "city": legal_address.get("city"),
                    "country": legal_address.get("country"),
                    "registration_date": (
                        (attrs.get("registration") or {}).get(
                            "initialRegistrationDate"
                        )
                    ),
                }
            )
        meta = payload.get("meta") or {}
        pagination = meta.get("pagination") or {}
        data: dict[str, Any] = {
            "query": name,
            "records": records,
            "count": len(records),
            "total": pagination.get("total", len(records)),
            "_source": "api.gleif.org (registro LEI mondiale, senza chiave)",
            "_note": (
                "Ricerca per nome nel registro LEI: possibili omonimi, da "
                "incrociare con il registro societario nazionale. L'assenza "
                "di un LEI non prova nulla: e' obbligatorio soprattutto per "
                "chi opera sui mercati finanziari."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)


def gleif_search(name: str, http: HttpClient) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: entita' legali GLEIF per nome."""
    return GleifSource(http).search(name)


__all__ = ["GleifConfig", "GleifSource", "gleif_search"]
