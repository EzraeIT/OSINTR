"""Client SecurityTrails per OSINTR/GeoSintr.

Piano gratuito documentato: 50 query API al mese con chiave gratuita
(``SECURITYTRAILS_API_KEY``, header ``APIKEY``). La chiave gratuita si
ottiene su securitytrails.com e si inserisce con ``osintr --setup``
(vedi PROVIDER_KEYS.md).

Cosa fa: sottodomini attuali di un dominio, storia DNS (record A/AAAA
con primo/ultimo avvistamento) e WHOIS attuale/storico. La storia DNS
e' informativa: un cambio di IP o di registrar non prova da solo un
cambio di proprieta' o un abuso, ma aiuta a ricostruire la vita di un
dominio (utile, es., per i domini ESEMPIO registrati prima della
costituzione delle societa').

Regole seguite da questo modulo, come gli altri provider con chiave:
- senza chiave non parte alcuna richiesta di rete: il risultato e'
  ``skipped`` / ``disabilitato``, mai un errore;
- gli errori HTTP 401, 403, 429 e 5xx e gli errori di rete sono tradotti
  in italiano chiaro; il testo grezzo resta solo in
  ``dettaglio_tecnico``;
- la lookup combinata usa 2 query (sottodomini + storia DNS A): lo
  storico WHOIS e' un comando separato per non consumare la quota
  gratuita (ogni query conta).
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
    skipped_result,
)

SOURCE_ID = "securitytrails"
SOURCE_LABEL = "SecurityTrails"
API_BASE = "https://api.securitytrails.com/v1"

DISABLED_REASON = (
    "SECURITYTRAILS_API_KEY non impostata (chiave gratuita su "
    "securitytrails.com, piano free 50 query/mese; inseriscila con "
    "osintr --setup): provider disabilitato, la scansione continua "
    "senza questi dati"
)


@dataclass
class SecurityTrailsConfig:
    """Impostazioni del provider; la chiave non viene mai letta da qui."""

    api_key: str | None = None


@dataclass
class SecurityTrailsSource:
    """Client SecurityTrails dietro il port HTTP iniettato."""

    http: HttpClient
    config: SecurityTrailsConfig = field(default_factory=SecurityTrailsConfig)

    # -- utilita' --------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        return {"APIKEY": self.config.api_key or ""}

    def _enabled(self) -> SourceResult[dict[str, Any]] | None:
        if not self.config.api_key:
            return skipped_result(SOURCE_ID, DISABLED_REASON)
        return None

    def _get(self, path: str):
        """GET su API_BASE + path: (payload, failure) con failure tradotta."""
        response = get_response(
            self.http, f"{API_BASE}{path}", headers=self._headers()
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return None, failure
        try:
            return parse_json(response), None
        except ValueError as exc:
            return None, error_result(SOURCE_ID, str(exc))

    # -- API pubblica ------------------------------------------------------
    def subdomains(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Sottodomini attuali di ``domain`` (1 query API)."""
        skipped = self._enabled()
        if skipped is not None:
            return skipped
        domain = (domain or "").strip().lower()
        if not domain:
            return error_result(SOURCE_ID, "dominio non valido")
        payload, failure = self._get(f"/domain/{domain}/subdomains")
        if failure is not None:
            return failure
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta SecurityTrails non valida")
        subs = payload.get("subdomains")
        names = [str(s) for s in subs] if isinstance(subs, list) else []
        return ok_result(
            SOURCE_ID,
            {
                "domain": domain,
                "subdomains": sorted(f"{name}.{domain}" for name in names),
                "subdomain_count": len(names),
            },
            raw=payload,
        )

    def dns_history(
        self, domain: str, record_type: str = "a"
    ) -> SourceResult[dict[str, Any]]:
        """Storia DNS di ``domain`` per un tipo di record (1 query API)."""
        skipped = self._enabled()
        if skipped is not None:
            return skipped
        domain = (domain or "").strip().lower()
        rtype = (record_type or "a").strip().lower()
        if not domain:
            return error_result(SOURCE_ID, "dominio non valido")
        payload, failure = self._get(f"/history/{domain}/dns/{rtype}")
        if failure is not None:
            return failure
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta SecurityTrails non valida")
        records = payload.get("records")
        rows: list[dict[str, Any]] = []
        if isinstance(records, list):
            for row in records:
                if not isinstance(row, Mapping):
                    continue
                values = row.get("values")
                rows.append(
                    {
                        "first_seen": row.get("first_seen"),
                        "last_seen": row.get("last_seen"),
                        "organizations": row.get("organizations"),
                        "values": [
                            str(v.get("ip")) if isinstance(v, Mapping) else str(v)
                            for v in (values or [])
                        ],
                    }
                )
        return ok_result(
            SOURCE_ID,
            {
                "domain": domain,
                "record_type": rtype,
                "history": rows,
                "record_count": len(rows),
            },
            raw=payload,
        )

    def whois(self, domain: str) -> SourceResult[dict[str, Any]]:
        """WHOIS attuale di ``domain`` (1 query API)."""
        skipped = self._enabled()
        if skipped is not None:
            return skipped
        domain = (domain or "").strip().lower()
        if not domain:
            return error_result(SOURCE_ID, "dominio non valido")
        payload, failure = self._get(f"/domain/{domain}/whois")
        if failure is not None:
            return failure
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta SecurityTrails non valida")
        return ok_result(
            SOURCE_ID,
            {
                "domain": domain,
                "registrar": payload.get("registrarName"),
                "created": payload.get("createdDate"),
                "expires": payload.get("expiresDate"),
                "registrant": payload.get("registrant"),
                "name_servers": payload.get("nameServers"),
            },
            raw=payload,
        )

    def whois_history(self, domain: str) -> SourceResult[dict[str, Any]]:
        """WHOIS storico di ``domain`` (1 query API, separata per quota)."""
        skipped = self._enabled()
        if skipped is not None:
            return skipped
        domain = (domain or "").strip().lower()
        if not domain:
            return error_result(SOURCE_ID, "dominio non valido")
        payload, failure = self._get(f"/history/{domain}/whois")
        if failure is not None:
            return failure
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta SecurityTrails non valida")
        records = payload.get("result")
        rows: list[dict[str, Any]] = []
        if isinstance(records, list):
            for row in records:
                if not isinstance(row, Mapping):
                    continue
                rows.append(
                    {
                        "date": row.get("date"),
                        "registrar": row.get("registrarName"),
                        "registrant": row.get("contactEmail"),
                        "name_servers": row.get("nameServers"),
                    }
                )
        return ok_result(
            SOURCE_ID,
            {"domain": domain, "history": rows, "record_count": len(rows)},
            raw=payload,
        )

    def lookup(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Sottodomini + storia DNS A di ``domain`` (2 query API)."""
        skipped = self._enabled()
        if skipped is not None:
            return skipped
        domain = (domain or "").strip().lower()
        if not domain:
            return error_result(SOURCE_ID, "dominio non valido")
        subs = self.subdomains(domain)
        if subs.status.status == "error":
            return subs
        history = self.dns_history(domain, "a")
        if history.status.status == "error":
            return history
        data = {
            "domain": domain,
            "subdomains": (subs.data or {}).get("subdomains", []),
            "subdomain_count": (subs.data or {}).get("subdomain_count", 0),
            "dns_history": (history.data or {}).get("history", []),
            "dns_history_count": (history.data or {}).get("record_count", 0),
            "api_queries_used": 2,
            "_note": (
                "Storia DNS informativa: cambi di IP o registrar non "
                "provano da soli un cambio di proprieta' o un abuso."
            ),
        }
        return ok_result(SOURCE_ID, data)


def securitytrails_lookup(
    domain: str, http: HttpClient, api_key: str | None
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: lookup SecurityTrails con chiave esplicita."""
    return SecurityTrailsSource(http, SecurityTrailsConfig(api_key=api_key)).lookup(
        domain
    )


__all__ = [
    "SecurityTrailsConfig",
    "SecurityTrailsSource",
    "securitytrails_lookup",
]
