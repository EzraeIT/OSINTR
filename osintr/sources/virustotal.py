"""Client VirusTotal (API v3) per OSINTR/GeoSintr.

Piano gratuito documentato: 500 richieste/giorno, 4 richieste/minuto
(1 richiesta ogni 15 secondi). La chiave gratuita si ottiene su
virustotal.com e si inserisce con ``osintr --setup`` come
``VIRUSTOTAL_API_KEY`` (vedi la documentazione riportata nella relazione
di consegna; questo modulo non tocca configurazione, CLI o report).

Regole seguite da questo modulo, come gli altri provider con chiave:
- senza chiave non parte alcuna richiesta di rete: il risultato e'
  ``skipped`` / ``disabilitato``, mai un errore;
- gli errori HTTP 401, 429 e 5xx e gli errori di rete (timeout, DNS)
  sono tradotti in italiano chiaro; il testo grezzo resta solo nel
  campo ``dettaglio_tecnico`` dei metadati, mai nel messaggio visibile;
- il verdetto e' un indicatore della fonte in quel momento, non una
  prova di malevolenza: va incrociato con altre evidenze.

Questo modulo NON cabla scanner di dominio ne' report di rete: espone
:class:`VirusTotalSource` e la funzione pulita :func:`virustotal_lookup`
(vedi lo snippet di cablaggio nella relazione di consegna).
"""

from __future__ import annotations

import base64
import ipaddress
import math
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from ..ports.http import HttpClient
from ..providers.errors import translate_provider_error
from ._common import (
    SourceResult,
    error_result,
    get_response,
    ok_result,
    parse_json,
    response_status,
    response_text,
    service_message,
    skipped_result,
)
from .http_client import HttpClientAdapter

SOURCE_ID = "virustotal"
SOURCE_LABEL = "VirusTotal"
API_BASE = "https://www.virustotal.com/api/v3"
FREE_DAILY_LIMIT = 500
FREE_PER_MINUTE_LIMIT = 4
# 4 richieste/minuto del piano gratuito = 1 richiesta ogni 15 secondi.
MIN_INTERVAL_SECONDS = 60.0 / FREE_PER_MINUTE_LIMIT

DISABLED_REASON = (
    "VIRUSTOTAL_API_KEY non impostata (chiave gratuita su virustotal.com; "
    "inseriscila con osintr --setup): provider disabilitato, la scansione "
    "continua senza questi dati"
)

_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,}$"
)


def detect_target_kind(target: str) -> str:
    """Classifica un target come ``domain`` | ``ip`` | ``url`` | ``hash`` | ``""``."""
    if not isinstance(target, str):
        return ""
    value = target.strip()
    if not value:
        return ""
    if _HASH_RE.match(value):
        return "hash"
    if value.lower().startswith(("http://", "https://")):
        return "url"
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if _DOMAIN_RE.match(value):
        return "domain"
    return ""


def _endpoint(kind: str, value: str) -> str:
    if kind == "domain":
        return f"{API_BASE}/domains/{urllib.parse.quote(value.lower(), safe='')}"
    if kind == "ip":
        return f"{API_BASE}/ip_addresses/{urllib.parse.quote(value, safe='')}"
    if kind == "hash":
        return f"{API_BASE}/files/{value.lower()}"
    # URL: l'ID e' l'URL in base64url senza padding (documentazione API v3).
    encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii")
    return f"{API_BASE}/urls/{encoded.rstrip('=')}"


def _verdetto(malevoli: int, sospetti: int) -> str:
    if malevoli > 0:
        return "malevolo"
    if sospetti > 0:
        return "sospetto"
    return "pulito"


def _data_italiana(timestamp: Any) -> str | None:
    if isinstance(timestamp, (int, float)) and timestamp > 0:
        try:
            return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(timestamp, str) and timestamp.strip():
        return timestamp.strip()
    return None


def parse_virustotal_payload(
    target: str, kind: str, payload: Mapping[str, Any]
) -> dict[str, Any]:
    """Normalizza una risposta API v3 in campi italiani chiari."""
    data = payload.get("data", {}) if isinstance(payload, Mapping) else {}
    attributes = data.get("attributes", {}) if isinstance(data, Mapping) else {}
    if not isinstance(attributes, Mapping):
        attributes = {}
    stats = attributes.get("last_analysis_stats", {}) or {}
    if not isinstance(stats, Mapping):
        stats = {}
    malevoli = int(stats.get("malicious", 0) or 0)
    sospetti = int(stats.get("suspicious", 0) or 0)
    innocui = int(stats.get("harmless", 0) or 0)
    non_rilevato = int(stats.get("undetected", 0) or 0)
    timeout = int(stats.get("timeout", 0) or 0)
    totale = malevoli + sospetti + innocui + non_rilevato + timeout
    categorie: dict[str, Any] = {}
    raw_categories = attributes.get("categories", {})
    if isinstance(raw_categories, Mapping):
        categorie = {str(k): v for k, v in raw_categories.items()}
    result: dict[str, Any] = {
        "target": target,
        "tipo": kind,
        "trovato": True,
        "verdetto": _verdetto(malevoli, sospetti),
        "motori_malevoli": malevoli,
        "motori_sospetti": sospetti,
        "motori_innocui": innocui,
        "motori_non_rilevato": non_rilevato,
        "motori_timeout": timeout,
        "totale_motori": totale,
        "ultima_analisi": _data_italiana(attributes.get("last_analysis_date")),
        "categorie": categorie,
        "reputazione": attributes.get("reputation"),
        "link": f"https://www.virustotal.com/gui/{kind}/{urllib.parse.quote(target, safe='')}"
        if kind in ("domain", "ip")
        else None,
        "_avviso": (
            "Il verdetto è un indicatore di VirusTotal in quel momento: "
            "va incrociato con altre evidenze e verificato manualmente."
        ),
    }
    return result


def _italian_error(status: int, raw: str) -> str:
    """Messaggio italiano chiaro per un errore HTTP di VirusTotal."""
    if status == 429:
        return (
            "Limite di richieste VirusTotal raggiunto (429, rate limit del "
            "piano gratuito: 500 richieste/giorno, 4 al minuto): aspetta "
            "qualche minuto e riprova; se il limite giornaliero è "
            "terminato, riprova domani."
        )
    # 401, 403, 404, 5xx e gli altri casi: traduzione centralizzata
    # (chiave non valida, errore temporaneo del servizio, ...).
    return translate_provider_error(SOURCE_LABEL, status, raw)


@dataclass
class VirusTotalConfig:
    """Impostazioni del provider; la chiave non viene mai letta da qui."""

    api_key: str | None = None
    min_interval_seconds: float = MIN_INTERVAL_SECONDS


@dataclass
class VirusTotalSource:
    """Client VirusTotal API v3 dietro il port HTTP iniettato."""

    http: HttpClient
    config: VirusTotalConfig = field(default_factory=VirusTotalConfig)

    def __post_init__(self) -> None:
        self._last_request: float = 0.0
        self._throttle_lock = threading.Lock()

    # -- throttle (piano gratuito: 4 richieste/minuto) -------------------
    def _throttle(self) -> None:
        try:
            interval = float(self.config.min_interval_seconds or 0.0)
        except (TypeError, ValueError, OverflowError):
            interval = 0.0
        if not math.isfinite(interval) or interval <= 0:
            return
        # Prenotazione atomica dello slot: thread paralleli non
        # partono insieme violando il limite 4/minuto.
        with self._throttle_lock:
            now = time.monotonic()
            start = max(now, self._last_request + interval) if self._last_request else now
            self._last_request = start
            wait = start - now
        if wait > 0:
            time.sleep(wait)

    def lookup(
        self, target: str, api_key: str | None = None
    ) -> SourceResult[dict[str, Any]]:
        source_id = SOURCE_ID
        key = (api_key if api_key is not None else self.config.api_key) or ""
        key = key.strip()
        if not key:
            return skipped_result(source_id, DISABLED_REASON)
        if not isinstance(target, str) or not target.strip():
            return error_result(source_id, "target vuoto: indica un dominio, un IP, un URL o un hash")
        value = target.strip()
        kind = detect_target_kind(value)
        if not kind:
            return error_result(
                source_id,
                f"target non valido: {value!r} non è un dominio, un IP, un URL o un hash riconosciuto",
            )
        self._throttle()
        url = _endpoint(kind, value)
        response = get_response(
            self.http,
            url,
            headers={"x-apikey": key, "Accept": "application/json"},
        )
        status = response_status(response)
        # Errore di rete / timeout / blocco di sicurezza: nessuna risposta.
        if status == 0:
            raw = getattr(response, "error_detail", "") or response_text(response) or getattr(response, "error", "")
            return error_result(
                source_id,
                translate_provider_error(SOURCE_LABEL, 0, raw or getattr(response, "error", "")),
                metadata={"http_status": 0, "dettaglio_tecnico": raw},
            )
        # 404: VirusTotal non ha mai analizzato questo target: non e'
        # un errore del servizio, e' assenza di dati.
        if status == 404:
            return ok_result(
                source_id,
                {
                    "target": value,
                    "tipo": kind,
                    "trovato": False,
                    "verdetto": "sconosciuto",
                    "motori_malevoli": 0,
                    "motori_sospetti": 0,
                    "totale_motori": 0,
                    "_nota": "VirusTotal non ha dati per questo target (404): non è mai stato analizzato, non è un errore",
                },
            )
        if not 200 <= status < 300:
            raw = service_message(response) or response_text(response)
            return error_result(
                source_id,
                _italian_error(status, raw),
                metadata={"http_status": status, "dettaglio_tecnico": raw},
            )
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(source_id, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(
                source_id, "Risposta VirusTotal non valida: atteso un oggetto JSON"
            )
        return ok_result(
            source_id,
            parse_virustotal_payload(value, kind, payload),
            raw=payload,
            metadata={"http_status": status},
        )


def virustotal_lookup(
    target: str,
    api_key: str | None = None,
    http: HttpClient | None = None,
    *,
    min_interval_seconds: float = MIN_INTERVAL_SECONDS,
) -> dict[str, Any]:
    """Interroga VirusTotal per un dominio/IP/URL/hash e restituisce un dict.

    Senza chiave restituisce ``{"status": "skipped", "stato":
    "disabilitato", ...}`` e non esegue alcuna richiesta di rete.
    Con chiave restituisce ``status`` ``"ok"`` (con ``verdetto`` in
    italiano: ``pulito`` / ``sospetto`` / ``malevolo`` / ``sconosciuto``)
    oppure ``"error"`` con ``error`` in italiano chiaro. Il dict e'
    serializzabile in JSON e pronto per essere persistito nei report.
    """
    source = VirusTotalSource(
        http if http is not None else HttpClientAdapter(),
        VirusTotalConfig(
            api_key=api_key, min_interval_seconds=min_interval_seconds
        ),
    )
    result = source.lookup(target, api_key=api_key)
    data = dict(result.data) if isinstance(result.data, Mapping) else {}
    out: dict[str, Any] = {
        "source": SOURCE_ID,
        "provider": SOURCE_LABEL,
        "status": result.status.status,
        "target": target.strip() if isinstance(target, str) else target,
        "data": data,
    }
    if result.status.status == "skipped":
        out["stato"] = "disabilitato"
        out["reason"] = result.status.reason
    if result.status.status == "error":
        out["error"] = result.status.error
    if result.status.metadata:
        out["metadata"] = dict(result.status.metadata)
    # Campi piatti di comodo per scanner/report: verdetto e conteggi.
    for key in (
        "verdetto",
        "motori_malevoli",
        "motori_sospetti",
        "totale_motori",
        "ultima_analisi",
        "categorie",
        "trovato",
    ):
        if key in data:
            out[key] = data[key]
    return out


__all__ = [
    "SOURCE_ID",
    "API_BASE",
    "FREE_DAILY_LIMIT",
    "FREE_PER_MINUTE_LIMIT",
    "MIN_INTERVAL_SECONDS",
    "DISABLED_REASON",
    "VirusTotalConfig",
    "VirusTotalSource",
    "detect_target_kind",
    "parse_virustotal_payload",
    "virustotal_lookup",
]
