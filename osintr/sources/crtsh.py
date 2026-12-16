"""Client crt.sh (Certificate Transparency) per OSINTR/GeoSintr.

Nessuna chiave: crt.sh e' un servizio pubblico e gratuito. Due funzioni:

- enumerazione dei sottodomini di un dominio dai log Certificate
  Transparency (la stessa usata dallo scanner di dominio, qui esposta
  come modulo autonomo con cache in memoria e limite di risultati);
- ricerca per nome di organizzazione: i certificati la cui identita'
  contiene il nome cercato (utile per scoprire i domini di una societa'
  dal nome legale, es. "QZX LOTTERIA LTDA").

Limiti onesti: crt.sh risponde spesso 502/503 sotto carico (si riprova
tre volte con pausa crescente); la ricerca per organizzazione e' una
ricerca per sottostringa sull'identita' del certificato, quindi puo'
restituire omonimi — i risultati vanno incrociati con altre fonti e
non provano da soli la proprieta' di un dominio. I certificati con
wildcard vengono esclusi dai sottodomini elencati.
"""

from __future__ import annotations

import copy
import math
import threading
import time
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

SOURCE_ID = "crtsh"
SOURCE_ID_ORG = "crtsh_org"
API_BASE = "https://crt.sh/"

# crt.sh chiede di non esagerare con le richieste: pausa minima tra due
# chiamate e tetto ai certificati elaborati per ogni risposta.
MIN_INTERVAL_SECONDS = 2.0
MAX_CERTIFICATES = 200
MAX_SUBDOMAINS = 500


@dataclass
class CrtShConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    min_interval_seconds: float = MIN_INTERVAL_SECONDS
    max_certificates: int = MAX_CERTIFICATES


@dataclass
class CrtShSource:
    """Client crt.sh dietro il port HTTP iniettato."""

    http: HttpClient
    config: CrtShConfig = field(default_factory=CrtShConfig)

    def __post_init__(self) -> None:
        self._last_request: float = 0.0
        self._cache: dict[str, Any] = {}
        self._lock = threading.RLock()
        self._key_locks: dict[str, list[Any]] = {}

    # -- utilita' --------------------------------------------------------
    def _throttle(self) -> None:
        try:
            interval = float(self.config.min_interval_seconds or 0.0)
        except (TypeError, ValueError, OverflowError):
            interval = 0.0
        if not math.isfinite(interval) or interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            start = max(now, self._last_request + interval) if self._last_request else now
            self._last_request = start
            wait = start - now
        if wait > 0:
            time.sleep(wait)

    def _cached_copy(self, key: str) -> Any:
        with self._lock:
            cached = self._cache.get(key)
            return copy.deepcopy(cached) if cached is not None else None

    def _store(self, key: str, data: Any) -> None:
        with self._lock:
            self._cache[key] = copy.deepcopy(data)
            while len(self._cache) > 128:
                self._cache.pop(next(iter(self._cache)), None)

    def _fetch(self, query: str) -> Any:
        """GET https://crt.sh/?q=<query>&output=json con retry su 5xx."""
        self._throttle()
        response = None
        for attempt in range(3):
            response = get_response(
                self.http,
                API_BASE,
                params={"q": query, "output": "json"},
            )
            status = response_status(response)
            if 0 < status < 500:
                break  # crt.sh risponde spesso 502/503 a carico alto
            if attempt < 2:
                time.sleep(3.0 * (attempt + 1))
        failure = http_failure(SOURCE_ID, response)  # type: ignore[arg-type]
        if failure is not None:
            raise _CrtShError(failure.status.error or "errore crt.sh")
        payload = parse_json(response)  # type: ignore[arg-type]
        if not isinstance(payload, list):
            raise _CrtShError("risposta crt.sh non è una lista di certificati")
        return payload

    @staticmethod
    def _names_from(payload: list[Any]) -> set[str]:
        names: set[str] = set()
        for entry in payload:
            if not isinstance(entry, Mapping):
                continue
            for value in str(entry.get("name_value", "")).splitlines():
                name = value.strip().lower()
                if name and "*" not in name:
                    names.add(name)
        return names

    # -- API pubblica ------------------------------------------------------
    def subdomains(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Sottodomini di ``domain`` dai log Certificate Transparency."""
        domain = (domain or "").strip().lower()
        if not domain:
            return error_result(SOURCE_ID, "dominio non valido")
        cached = self._cached_copy(f"sub:{domain}")
        if cached is not None:
            return ok_result(SOURCE_ID, cached)
        try:
            payload = self._fetch(f"%.{domain}")
        except _CrtShError as exc:
            return error_result(SOURCE_ID, str(exc))
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        payload = payload[: self.config.max_certificates]
        names = self._names_from(payload)
        data = {
            "domain": domain,
            "subdomains": sorted(names)[:MAX_SUBDOMAINS],
            "count": len(names),
            "certificate_count": len(payload),
            "_note": (
                "Sottodomini dai log Certificate Transparency: un nome in "
                "un certificato non prova da solo che il sottodominio sia "
                "attivo o di proprieta' del titolare del dominio."
            ),
        }
        self._store(f"sub:{domain}", data)
        return ok_result(SOURCE_ID, data, raw=payload)

    def organization_search(self, name: str) -> SourceResult[dict[str, Any]]:
        """Certificati la cui identita' contiene ``name`` (organizzazione).

        Restituisce i certificati trovati (al massimo
        ``max_certificates``), i nomi distinti e l'emittente: serve a
        scoprire i domini collegati a un'organizzazione dal nome legale.
        La ricerca e' per sottostringa: omonimi e nomi generici possono
        dare falsi positivi, da verificare con altre fonti.
        """
        name = (name or "").strip()
        if not name:
            return error_result(SOURCE_ID_ORG, "nome organizzazione non valido")
        key = f"org:{name.lower()}"
        cached = self._cached_copy(key)
        if cached is not None:
            return ok_result(SOURCE_ID_ORG, cached)
        try:
            payload = self._fetch(name)
        except _CrtShError as exc:
            return error_result(SOURCE_ID_ORG, str(exc))
        except ValueError as exc:
            return error_result(SOURCE_ID_ORG, str(exc))
        payload = payload[: self.config.max_certificates]
        names = self._names_from(payload)
        certificates: list[dict[str, Any]] = []
        for entry in payload:
            if not isinstance(entry, Mapping):
                continue
            certificates.append(
                {
                    "common_name": entry.get("common_name"),
                    "issuer_name": entry.get("issuer_name"),
                    "not_before": entry.get("not_before"),
                    "not_after": entry.get("not_after"),
                }
            )
        data = {
            "organization": name,
            "certificates": certificates,
            "certificate_count": len(certificates),
            "names": sorted(names)[:MAX_SUBDOMAINS],
            "name_count": len(names),
            "_note": (
                "Ricerca crt.sh per sottostringa sull'identita' del "
                "certificato: i risultati possono includere omonimi. "
                "Incrocia con i registri societari prima di attribuire "
                "un dominio a un'organizzazione."
            ),
        }
        self._store(key, data)
        return ok_result(SOURCE_ID_ORG, data, raw=payload)

    def lookup(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Alias di :meth:`subdomains` (compatibilita' con gli scanner)."""
        return self.subdomains(domain)


class _CrtShError(ValueError):
    """Errore interno: messaggio gia' in italiano per l'utente."""


def crtsh_subdomains(
    domain: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: sottodomini di ``domain`` da crt.sh."""
    return CrtShSource(http).subdomains(domain)


def crtsh_organization_search(
    name: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: certificati per nome di organizzazione."""
    return CrtShSource(http).organization_search(name)


__all__ = [
    "CrtShConfig",
    "CrtShSource",
    "crtsh_organization_search",
    "crtsh_subdomains",
]
