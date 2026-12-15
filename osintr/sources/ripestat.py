"""Client RIPEstat per IP/ASN (senza chiave).

RIPEstat (RIPE NCC) espone dati pubblici di routing e registrazione:
per un IP, l'ASN che lo annuncia e il prefisso; per un ASN, il
titolare; in entrambi i casi il contatto abuse registrato. API
pubblica e gratuita, senza chiave (oltre ~1.000 richieste/giorno
chiede la registrazione).

Limiti onesti: descrive la rete che annuncia l'indirizzo, non chi usa
il servizio ospitato; un ASN di hosting/CDN non attribuisce il sito al
provider. Informativo per il verdetto (0 punti).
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

SOURCE_ID = "ripestat"
API_BASE = "https://stat.ripe.net/data"


@dataclass
class RipeStatConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""


@dataclass
class RipeStatSource:
    """Client RIPEstat dietro il port HTTP iniettato."""

    http: HttpClient
    config: RipeStatConfig = field(default_factory=RipeStatConfig)

    def _fetch(self, call: str, resource: str) -> Mapping[str, Any] | None:
        response = get_response(
            self.http,
            f"{API_BASE}/{call}/data.json",
            params={"resource": resource},
        )
        if http_failure(SOURCE_ID, response) is not None:
            return None
        try:
            payload = parse_json(response)
        except ValueError:
            return None
        if not isinstance(payload, Mapping):
            return None
        data = payload.get("data")
        return data if isinstance(data, Mapping) else None

    def lookup(self, resource: str) -> SourceResult[dict[str, Any]]:
        """ASN/prefisso e contatto abuse per un IP (o titolare per ASN)."""
        resource = (resource or "").strip()
        if not resource:
            return error_result(SOURCE_ID, "IP o ASN non valido")
        network = self._fetch("network-info", resource)
        abuse = self._fetch("abuse-contact-finder", resource)
        if network is None and abuse is None:
            return error_result(
                SOURCE_ID,
                "RIPEstat non ha restituito dati per la risorsa (rete non "
                "raggiungibile o risorsa sconosciuta)",
            )
        asns = (network or {}).get("asns") or []
        asn = str(asns[0]) if asns else None
        holder = None
        if asn:
            overview = self._fetch("as-overview", f"AS{asn}")
            if overview:
                holder = overview.get("holder")
        abuse_contacts = (abuse or {}).get("abuse_contacts") or []
        data: dict[str, Any] = {
            "resource": resource,
            "asn": asn,
            "asn_holder": holder,
            "prefix": (network or {}).get("prefix"),
            "abuse_contacts": [str(c) for c in abuse_contacts][:5],
            "_source": "stat.ripe.net (RIPEstat, senza chiave)",
            "_note": (
                "Descrive la rete che annuncia l'indirizzo, non chi usa il "
                "servizio ospitato: un ASN di hosting/CDN non attribuisce "
                "il sito al provider."
            ),
        }
        return ok_result(SOURCE_ID, data)


def ripestat_lookup(
    resource: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: ASN/prefisso/contatto abuse da RIPEstat."""
    return RipeStatSource(http).lookup(resource)


__all__ = ["RipeStatConfig", "RipeStatSource", "ripestat_lookup"]
