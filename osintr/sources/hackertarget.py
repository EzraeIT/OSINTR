"""Client HackerTarget: reverse IP e host search (gratis, con limiti).

api.hackertarget.com offre endpoint gratuiti senza chiave con un
limite giornaliero per IP (oltre, risponde "API count exceeded").
Risposte in testo semplice, una riga per risultato:

- reverseiplookup: domini ospitati sullo stesso IP;
- hostsearch: hostname e IP noti di un dominio.

Quota (v0.16.0): ``reverse_ip`` e la sezione ``hackertarget`` dello
scanner chiedono la STESSA cosa alla STESSA API. Per non consumare
due volte la quota gratuita, un'istanza di ``HackerTargetSource``
tiene una cache in memoria per (endpoint, query) con lock per chiave:
la seconda richiesta identica — anche in parallelo — riusa il primo
risultato (dichiarato in ``_riuso``/metadata) senza nuova chiamata.
Anche un errore di quota viene riusato per qualche minuto: riprovare
subito consumerebbe solo tempo, la quota giornaliera non si resetta.

Retry prudente: una sola ripetizione su errori transitori di
trasporto/5xx; MAI su quota esaurita o 429 (peggiorerebbe il limite).

Limiti onesti: dati raccolti da fonti pubbliche, possono essere
vecchi o incompleti; domini sullo stesso IP (hosting condiviso/CDN)
non provano una proprieta' comune. Informativo per il verdetto
(0 punti), come i sottodomini crt.sh.
"""

from __future__ import annotations

import copy
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    response_status,
    response_text,
)

SOURCE_ID = "hackertarget"
API_BASE = "https://api.hackertarget.com"
MAX_RESULTS = 200

_QUOTA_MARKERS = ("api count exceeded", "quota", "rate limit")
_RIUSO_NOTA = (
    "risultato riusato dalla stessa chiamata HackerTarget gia' fatta in "
    "questa scansione (reverse_ip/hackertarget condividono l'API): "
    "nessuna seconda chiamata, quota gratuita non consumata di nuovo"
)


@dataclass
class HackerTargetConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_results: int = MAX_RESULTS
    # Cache in memoria per istanza: successi 1 ora, errori 5 minuti
    # (quota inclusa: un retry immediato non la ripristina).
    cache_ttl_seconds: float = 3600.0
    error_cache_ttl_seconds: float = 300.0
    retry_delay_seconds: float = 0.5


@dataclass
class HackerTargetSource:
    """Client HackerTarget dietro il port HTTP iniettato.

    La cache e' per istanza: chi chiama due volte la stessa query
    sulla stessa istanza (come fa lo scanner con reverse_ip +
    hackertarget_reverse_ip sullo stesso InfrastructureSources)
    paga una sola chiamata API.
    """

    http: HttpClient
    config: HackerTargetConfig = field(default_factory=HackerTargetConfig)
    _cache: dict[tuple[str, str], tuple[float, SourceResult[dict[str, Any]]]] = (
        field(default_factory=dict, init=False, repr=False)
    )
    _locks: dict[tuple[str, str], threading.Lock] = field(
        default_factory=dict, init=False, repr=False
    )
    _locks_guard: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False
    )

    # -- cache con lock per chiave (niente doppia chiamata in parallelo)
    def _key_lock(self, key: tuple[str, str]) -> threading.Lock:
        with self._locks_guard:
            lock = self._locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._locks[key] = lock
            return lock

    def _cached(
        self, key: tuple[str, str]
    ) -> SourceResult[dict[str, Any]] | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        stored_at, result = entry
        ttl = (
            self.config.cache_ttl_seconds
            if result.status.status == "ok"
            else self.config.error_cache_ttl_seconds
        )
        if ttl <= 0 or time.monotonic() - stored_at > ttl:
            self._cache.pop(key, None)
            return None
        data = copy.deepcopy(result.data) if isinstance(result.data, dict) else result.data
        if isinstance(data, dict):
            data["_riuso"] = _RIUSO_NOTA
        metadata = dict(result.metadata)
        metadata["riusato"] = True
        metadata["riuso_nota"] = _RIUSO_NOTA
        if result.status.status == "ok":
            return ok_result(result.source_id, data, metadata=metadata)
        if result.status.status == "skipped":
            from ._common import skipped_result

            return skipped_result(
                result.source_id,
                result.status.reason or "",
                data=data,
                metadata=metadata,
            )
        return error_result(
            result.source_id,
            result.status.error or "errore HackerTarget",
            data=data,
            metadata=metadata,
        )

    def _fetch_lines_once(
        self, endpoint: str, query: str
    ) -> list[str] | SourceResult:
        response = get_response(
            self.http, f"{API_BASE}/{endpoint}/", params={"q": query}
        )
        status = response_status(response)
        text = response_text(response).strip()
        lowered = text.lower()
        if any(marker in lowered for marker in _QUOTA_MARKERS) or status == 429:
            return error_result(
                SOURCE_ID,
                "Quota giornaliera gratuita HackerTarget esaurita per "
                "questo IP: riprova domani (il limite e' del servizio, "
                "non del target); nessun retry immediato, non "
                "ripristinerebbe la quota",
                data={"query": query, "quota_esaurita": True},
                metadata={"quota_esaurita": True, "http_status": status},
            )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            # Sezione mai persa: l'errore porta con se' la query.
            return error_result(
                SOURCE_ID,
                failure.status.error or "errore HackerTarget",
                data={"query": query},
                metadata=dict(failure.metadata),
            )
        if lowered.startswith("error") or "no records" in lowered:
            return []
        return [line.strip() for line in text.splitlines() if line.strip()]

    def _fetch_lines(
        self, endpoint: str, query: str
    ) -> list[str] | SourceResult:
        """Una chiamata, con un solo retry prudente se transitorio.

        Transitorio = trasporto fallito (status 0) o 5xx. Quota/429
        e 4xx non si riprovano: non sono guasti passeggeri.
        """
        result = self._fetch_lines_once(endpoint, query)
        if not isinstance(result, SourceResult):
            return result
        status = int(result.metadata.get("http_status") or 0)
        message = (result.status.error or "").lower()
        transient = status == 0 or 500 <= status < 600
        if not transient or "quota" in message:
            return result
        if self.config.retry_delay_seconds > 0:
            time.sleep(self.config.retry_delay_seconds)
        retry = self._fetch_lines_once(endpoint, query)
        if isinstance(retry, SourceResult):
            metadata = dict(retry.metadata)
            metadata["tentativi"] = 2
            return error_result(
                retry.source_id,
                (retry.status.error or "errore HackerTarget")
                + " (dopo un retry prudente su errore transitorio)",
                data=retry.data,
                metadata=metadata,
            )
        return retry

    def _through_cache(
        self,
        key: tuple[str, str],
        producer: Callable[[], SourceResult[dict[str, Any]]],
    ) -> SourceResult[dict[str, Any]]:
        with self._key_lock(key):
            cached = self._cached(key)
            if cached is not None:
                return cached
            result = producer()
            self._cache[key] = (time.monotonic(), result)
            # Tetto memoria: via le voci piu' vecchie (e i loro lock
            # non in uso) invece di crescere per tutta la cascata.
            while len(self._cache) > 256:
                oldest = min(self._cache, key=lambda k: self._cache[k][0])
                self._cache.pop(oldest, None)
                with self._locks_guard:
                    lock = self._locks.get(oldest)
                    if lock is not None and not lock.locked():
                        self._locks.pop(oldest, None)
            # Copia anche al primo uso: mutare il risultato restituito
            # non deve avvelenare la cache condivisa.
            copied = self._cached(key)
            if copied is not None:
                data = copied.data
                if isinstance(data, dict):
                    data.pop("_riuso", None)
                copied.metadata.pop("riusato", None)
                copied.metadata.pop("riuso_nota", None)
                return copied
            return result

    def reverse_ip(self, ip: str) -> SourceResult[dict[str, Any]]:
        """Domini ospitati sullo stesso IP (reverse IP lookup)."""
        ip = (ip or "").strip()
        if not ip:
            return error_result(SOURCE_ID, "IP non valido", data={"ip": ip})

        def produce() -> SourceResult[dict[str, Any]]:
            lines = self._fetch_lines("reverseiplookup", ip)
            if isinstance(lines, SourceResult):
                return lines
            domains = lines[: self.config.max_results]
            data: dict[str, Any] = {
                "ip": ip,
                "domains": domains,
                "count": len(lines),
                "_source": "api.hackertarget.com (gratis, limite giornaliero)",
                "_note": (
                    "Domini sullo stesso IP: con hosting condiviso o CDN non "
                    "provano una proprieta' comune; dati pubblici, possono "
                    "essere vecchi."
                ),
            }
            return ok_result(SOURCE_ID, data)

        return self._through_cache(("reverseiplookup", ip), produce)

    def host_search(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Hostname e IP noti di un dominio (host search)."""
        domain = (domain or "").strip().lower()
        if not domain:
            return error_result(
                SOURCE_ID, "dominio non valido", data={"domain": domain}
            )

        def produce() -> SourceResult[dict[str, Any]]:
            lines = self._fetch_lines("hostsearch", domain)
            if isinstance(lines, SourceResult):
                return lines
            hosts: list[dict[str, Any]] = []
            for line in lines[: self.config.max_results]:
                hostname, _, ip = line.partition(",")
                hosts.append(
                    {"hostname": hostname.strip(), "ip": ip.strip() or None}
                )
            data: dict[str, Any] = {
                "domain": domain,
                "hosts": hosts,
                "count": len(lines),
                "_source": "api.hackertarget.com (gratis, limite giornaliero)",
                "_note": (
                    "Hostname da fonti pubbliche: possono essere vecchi o "
                    "incompleti, da incrociare con crt.sh e DNS."
                ),
            }
            return ok_result(SOURCE_ID, data)

        return self._through_cache(("hostsearch", domain), produce)


def hackertarget_reverse_ip(
    ip: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: domini sullo stesso IP da HackerTarget."""
    return HackerTargetSource(http).reverse_ip(ip)


def hackertarget_host_search(
    domain: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: hostname noti di un dominio da HackerTarget."""
    return HackerTargetSource(http).host_search(domain)


__all__ = [
    "HackerTargetConfig",
    "HackerTargetSource",
    "hackertarget_host_search",
    "hackertarget_reverse_ip",
]
