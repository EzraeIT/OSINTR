"""Client Hudson Rock Cavalier: log infostealer (senza chiave).

Hudson Rock indicizza i log degli infostealer (malware che ruba
credenziali dai computer infetti). Gli endpoint gratuiti Cavalier
dicono se un'email, un username o un dominio compaiono in quei log:
per l'email/username, se la macchina del titolare risulta infetta;
per il dominio, quanti dipendenti/utenti risultano infetti.

Limiti onesti: comparire in un log infostealer prova che una macchina
e' stata infetta e le credenziali rubate — e' un segnale di rischio
di impersonificazione/compromissione, non un illecito del titolare.
Il servizio rifiuta domini riservati (example.com) e alcuni grandi
domini con HTTP 400: va riportato come limite del servizio, non come
esito sul target. Verdetto: email/username infetti +20; dominio con
dipendenti infetti +10.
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

SOURCE_ID = "hudsonrock"
API_BASE = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"


@dataclass
class HudsonRockConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""


@dataclass
class HudsonRockSource:
    """Client Hudson Rock Cavalier dietro il port HTTP iniettato."""

    http: HttpClient
    config: HudsonRockConfig = field(default_factory=HudsonRockConfig)

    def _fetch(
        self, endpoint: str, param: str, value: str
    ) -> Mapping[str, Any] | SourceResult:
        response = get_response(
            self.http, f"{API_BASE}/{endpoint}", params={param: value}
        )
        if response_status(response) == 400:
            return error_result(
                SOURCE_ID,
                "Hudson Rock rifiuta la ricerca (400): dominio riservato o "
                "non ricercabile su questo endpoint gratuito — limite del "
                "servizio, non un esito sul target",
            )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta Hudson Rock non valida")
        return payload

    def _identity(self, kind: str, value: str) -> SourceResult[dict[str, Any]]:
        endpoint = (
            "search-by-email" if kind == "email" else "search-by-username"
        )
        payload = self._fetch(endpoint, kind, value)
        if isinstance(payload, SourceResult):
            return payload
        stealers = payload.get("stealers") or []
        infected = len(stealers) > 0
        data: dict[str, Any] = {
            kind: value,
            "in_stealer_logs": infected,
            "stealers_count": len(stealers),
            "total_corporate_services": payload.get("total_corporate_services"),
            "total_user_services": payload.get("total_user_services"),
            "_source": "cavalier.hudsonrock.com (gratis, senza chiave)",
            "_note": (
                "Comparire in un log infostealer prova che una macchina e' "
                "stata infetta e le credenziali rubate: segnale di rischio "
                "di compromissione/impersonificazione, non un illecito del "
                "titolare."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)

    def email(self, email: str) -> SourceResult[dict[str, Any]]:
        email = (email or "").strip().lower()
        if not email or "@" not in email:
            return error_result(SOURCE_ID, "email non valida")
        return self._identity("email", email)

    def username(self, username: str) -> SourceResult[dict[str, Any]]:
        username = (username or "").strip()
        if not username:
            return error_result(SOURCE_ID, "username non valido")
        return self._identity("username", username)

    def domain(self, domain: str) -> SourceResult[dict[str, Any]]:
        domain = (domain or "").strip().lower()
        if not domain:
            return error_result(SOURCE_ID, "dominio non valido")
        payload = self._fetch("search-by-domain", "domain", domain)
        if isinstance(payload, SourceResult):
            return payload
        employees = payload.get("employees")
        users = payload.get("users")
        data: dict[str, Any] = {
            "domain": domain,
            "total_stealers": payload.get("total"),
            "employees_infected": employees,
            "users_infected": users,
            "third_parties": payload.get("third_parties"),
            "_source": "cavalier.hudsonrock.com (gratis, senza chiave)",
            "_note": (
                "Dipendenti/utenti con macchine infette da infostealer: "
                "segnale di rischio di compromissione delle credenziali "
                "aziendali, non un illecito dell'azienda."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)


def hudsonrock_email(
    email: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: email nei log infostealer Hudson Rock."""
    return HudsonRockSource(http).email(email)


__all__ = ["HudsonRockConfig", "HudsonRockSource", "hudsonrock_email"]
