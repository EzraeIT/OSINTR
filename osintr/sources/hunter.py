"""Client Hunter.io: email pubbliche di un dominio (chiave gratuita).

Hunter.io raccoglie gli indirizzi email pubblici associati a un
dominio (pattern aziendale, nomi, ruoli, confidenza). Richiede una
chiave API: il piano gratuito ha una piccola quota mensile. Senza
chiave il modulo resta dormiente (skipped), come SecurityTrails: la
chiave gratuita la crea l'utente su hunter.io e la inserisce con
``osintr --setup`` (HUNTER_API_KEY).

Limiti onesti: sono email raccolte da pagine pubbliche, possono
essere vecchie o di omonimi; la presenza di un pattern non prova che
una specifica casella esista. Informativo per il verdetto (0 punti).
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
    skipped_result,
)

SOURCE_ID = "hunter"
API_BASE = "https://api.hunter.io/v2"
MAX_EMAILS = 10  # il piano gratuito Hunter limita i risultati a 10 email (oltre: 400)

DISABLED_REASON = (
    "HUNTER_API_KEY non impostata (account gratuito su hunter.io, "
    "chiave da inserire con osintr --setup)"
)


@dataclass
class HunterConfig:
    """Impostazioni del provider; chiave gratuita richiesta."""

    api_key: str | None = None
    max_emails: int = MAX_EMAILS


@dataclass
class HunterSource:
    """Client Hunter.io dietro il port HTTP iniettato."""

    http: HttpClient
    config: HunterConfig = field(default_factory=HunterConfig)

    def domain_search(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Email pubbliche note per ``domain``."""
        if not self.config.api_key:
            return skipped_result(SOURCE_ID, DISABLED_REASON)
        domain = (domain or "").strip().lower()
        if not domain:
            return error_result(SOURCE_ID, "dominio non valido")
        response = get_response(
            self.http,
            f"{API_BASE}/domain-search",
            headers={"X-API-Key": self.config.api_key},
            params={"domain": domain, "limit": self.config.max_emails},
        )
        if response_status(response) in (401, 403):
            return error_result(
                SOURCE_ID,
                "Chiave Hunter.io non valida o piano senza accesso a "
                "questa API (controlla con: osintr --check-keys)",
            )
        if response_status(response) == 429:
            return error_result(
                SOURCE_ID,
                "Quota Hunter.io esaurita (429): il piano gratuito ha una "
                "piccola quota mensile, riprova il mese prossimo o passa "
                "a un piano a pagamento",
            )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta Hunter.io non valida")
        data_payload = payload.get("data") or {}
        emails: list[dict[str, Any]] = []
        for item in data_payload.get("emails") or []:
            if not isinstance(item, Mapping):
                continue
            emails.append(
                {
                    "value": item.get("value"),
                    "type": item.get("type"),
                    "confidence": item.get("confidence"),
                    "first_name": item.get("first_name"),
                    "last_name": item.get("last_name"),
                    "position": item.get("position"),
                }
            )
        data: dict[str, Any] = {
            "domain": domain,
            "pattern": data_payload.get("pattern"),
            "organization": data_payload.get("organization"),
            "emails": emails,
            "count": len(emails),
            "_source": "api.hunter.io (chiave gratuita, quota mensile piccola)",
            "_note": (
                "Email raccolte da pagine pubbliche: possono essere "
                "vecchie o di omonimi; un pattern non prova che una "
                "specifica casella esista."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)


def hunter_domain_search(
    domain: str, http: HttpClient, api_key: str | None = None
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: email pubbliche di un dominio da Hunter.io."""
    return HunterSource(http, HunterConfig(api_key=api_key)).domain_search(
        domain
    )


__all__ = ["HunterConfig", "HunterSource", "hunter_domain_search"]
