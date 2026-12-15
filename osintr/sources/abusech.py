"""Client abuse.ch (URLhaus, ThreatFox, MalwareBazaar) per OSINTR/GeoSintr.

Una sola chiave gratuita ``ABUSECH_API_KEY`` (header ``Auth-Key``) per
tutti e tre i servizi. Dal giugno 2025 le chiamate senza chiave
restituiscono HTTP 401: la chiave e' obbligatoria, non facoltativa.
La chiave gratuita si ottiene su auth.abuse.ch e si inserisce con
``osintr --setup`` (vedi PROVIDER_KEYS.md).

Regole seguite da questo modulo, come gli altri provider con chiave:
- senza chiave non parte alcuna richiesta di rete: il risultato e'
  ``skipped`` / ``disabilitato``, mai un errore;
- gli errori HTTP 401, 429 e 5xx e gli errori di rete (timeout, DNS)
  sono tradotti in italiano chiaro; il testo grezzo resta solo nel
  campo ``dettaglio_tecnico`` dei metadati, mai nel messaggio visibile;
- un riscontro su abuse.ch e' un segnale forte ("noto malevolo") ma va
  comunque incrociato: URLhaus elenca URL segnalati, ThreatFox IOC
  della community, MalwareBazaar campioni di malware. Un "nessun
  riscontro" non significa "pulito in assoluto": significa solo che
  abuse.ch non ha segnalazioni per quel target in quel momento.
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ..providers.errors import translate_provider_error
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    post_bytes,
    response_status,
    skipped_result,
)
from .virustotal import detect_target_kind

SOURCE_ID = "abusech"
SOURCE_LABEL = "abuse.ch"

URLHAUS_URL_API = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST_API = "https://urlhaus-api.abuse.ch/v1/host/"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"

DISABLED_REASON = (
    "ABUSECH_API_KEY non impostata (chiave gratuita su auth.abuse.ch; "
    "inseriscila con osintr --setup): dal giugno 2025 abuse.ch richiede "
    "la chiave per tutte le API (senza chiave risponde 401). Provider "
    "disabilitato, la scansione continua senza questi dati"
)


@dataclass
class AbuseChConfig:
    """Impostazioni del provider; la chiave non viene mai letta da qui."""

    api_key: str | None = None


@dataclass
class AbuseChSource:
    """Client abuse.ch (URLhaus + ThreatFox + MalwareBazaar)."""

    http: HttpClient
    config: AbuseChConfig = field(default_factory=AbuseChConfig)

    # -- utilita' --------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        return {"Auth-Key": self.config.api_key or ""}

    def _enabled(self) -> SourceResult[dict[str, Any]] | None:
        if not self.config.api_key:
            return skipped_result(SOURCE_ID, DISABLED_REASON)
        return None

    def _post_json(self, url: str, payload: Mapping[str, Any]):
        """POST JSON: (payload, failure) con failure gia' tradotta."""
        response = post_bytes(
            self.http,
            url,
            json.dumps(payload).encode("utf-8"),
            headers={**self._headers(), "Content-Type": "application/json"},
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return None, failure
        try:
            return parse_json(response), None
        except ValueError as exc:
            return None, error_result(SOURCE_ID, str(exc))

    def _post_form(self, url: str, payload: Mapping[str, Any]):
        """POST form (URLhaus): (payload, failure) con failure tradotta."""
        body = urllib.parse.urlencode(payload, doseq=True).encode("utf-8")
        response = post_bytes(
            self.http,
            url,
            body,
            headers={
                **self._headers(),
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return None, failure
        try:
            return parse_json(response), None
        except ValueError as exc:
            return None, error_result(SOURCE_ID, str(exc))

    # -- singoli servizi ---------------------------------------------------
    def urlhaus(self, target: str, kind: str | None = None):
        """URLhaus: URL o host segnalato come distribuzione di malware.

        ``trovato`` e' True solo per un riscontro rilevante per il
        verdetto: almeno un URL attualmente **online** (host) oppure un
        URL con stato online (URL singolo). Gli URL solo offline
        (rimossi / honeypot storici — es. example.com compare in
        URLhaus per URL di test di honeypot) restano visibili come
        ``storico`` ma non muovono il verdetto: un dominio riservato o
        ripulito non deve risultare "noto malevolo" per un vecchio
        URL offline.
        """
        skipped = self._enabled()
        if skipped is not None:
            return skipped
        kind = kind or detect_target_kind(target)
        if kind == "url":
            payload, failure = self._post_form(URLHAUS_URL_API, {"url": target})
        elif kind in ("domain", "ip"):
            payload, failure = self._post_form(URLHAUS_HOST_API, {"host": target})
        else:
            return error_result(
                SOURCE_ID,
                "URLhaus accetta solo URL, domini o IP (non hash)",
            )
        if failure is not None:
            return failure
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta URLhaus non valida")
        status = str(payload.get("query_status", ""))
        present = status == "ok"
        data: dict[str, Any] = {
            "servizio": "urlhaus",
            "target": target,
            "presente_in_db": present,
            "trovato": False,
            "storico": False,
        }
        if kind == "url":
            url_status = str(payload.get("url_status") or "")
            online = url_status == "online"
            data.update(
                {
                    "trovato": present and online,
                    "storico": present and not online,
                    "stato_url": url_status or None,
                    "attivo": online,
                    "minaccia": payload.get("threat"),
                    "prima_visto": payload.get("date_added"),
                    "reporter": payload.get("reporter"),
                }
            )
        else:
            urls = payload.get("urls")
            rows = urls if isinstance(urls, list) else []
            online_rows = [
                row for row in rows
                if isinstance(row, Mapping) and row.get("url_status") == "online"
            ]
            offline_rows = [
                row for row in rows
                if isinstance(row, Mapping) and row.get("url_status") == "offline"
            ]
            threats = sorted(
                {
                    str(row.get("threat"))
                    for row in online_rows
                    if isinstance(row, Mapping) and row.get("threat")
                }
            )
            data.update(
                {
                    "trovato": present and bool(online_rows),
                    "storico": present and not online_rows and bool(offline_rows),
                    "url_online": len(online_rows),
                    "url_offline": len(offline_rows),
                    "url_count": payload.get("url_count"),
                    "prima_visto": payload.get("firstseen"),
                    "minaccia": threats[0] if threats else None,
                    "minacce_online": threats,
                }
            )
        return ok_result(SOURCE_ID, data, raw=payload)

    def threatfox(self, target: str):
        """ThreatFox: cerca l'IOC (dominio, IP, URL o hash) tra gli IOC."""
        skipped = self._enabled()
        if skipped is not None:
            return skipped
        payload, failure = self._post_json(
            THREATFOX_API, {"query": "search_ioc", "search_term": target}
        )
        if failure is not None:
            return failure
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta ThreatFox non valida")
        status = str(payload.get("query_status", ""))
        rows = payload.get("data") if isinstance(payload.get("data"), list) else []
        data = {
            "servizio": "threatfox",
            "target": target,
            "trovato": status == "ok" and bool(rows),
            "riscontri": len(rows),
            "tipi_minaccia": sorted(
                {str(r.get("threat_type")) for r in rows if isinstance(r, Mapping)}
            ),
            "malware": sorted(
                {
                    str(r.get("malware_printable"))
                    for r in rows
                    if isinstance(r, Mapping) and r.get("malware_printable")
                }
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)

    def malwarebazaar(self, file_hash: str):
        """MalwareBazaar: informazioni su un campione per hash."""
        skipped = self._enabled()
        if skipped is not None:
            return skipped
        value = (file_hash or "").strip().lower()
        if len(value) not in (32, 40, 64) or not all(
            c in "0123456789abcdef" for c in value
        ):
            return error_result(
                SOURCE_ID, "MalwareBazaar accetta solo hash MD5, SHA-1 o SHA-256"
            )
        key = {32: "md5_hash", 40: "sha1_hash", 64: "sha256_hash"}[len(value)]
        payload, failure = self._post_json(
            MALWAREBAZAAR_API, {"query": "get_info", key: value}
        )
        if failure is not None:
            return failure
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta MalwareBazaar non valida")
        rows = payload.get("data") if isinstance(payload.get("data"), list) else []
        first = rows[0] if rows and isinstance(rows[0], Mapping) else {}
        data = {
            "servizio": "malwarebazaar",
            "hash": value,
            "trovato": str(payload.get("query_status", "")) == "ok" and bool(rows),
            "nome_file": first.get("file_name"),
            "tipo_file": first.get("file_type"),
            "firma": first.get("signature"),
            "tag": first.get("tags"),
            "prima_visto": first.get("first_seen"),
        }
        return ok_result(SOURCE_ID, data, raw=payload)

    # -- lookup combinata ----------------------------------------------------
    def lookup(self, target: str) -> SourceResult[dict[str, Any]]:
        """Controlla ``target`` su URLhaus + ThreatFox (+ MalwareBazaar
        per gli hash) e restituisce un verdetto aggregato.

        ``malicious`` e' True se almeno un servizio trova il target:
        e' il segnale forte "noto malevolo" del motore di verdetto.
        """
        skipped = self._enabled()
        if skipped is not None:
            return skipped
        target = (target or "").strip()
        kind = detect_target_kind(target)
        if not kind:
            return error_result(
                SOURCE_ID,
                "target non riconosciuto (serve dominio, IP, URL o hash)",
            )
        checked: list[str] = []
        hits: list[str] = []
        details: dict[str, Any] = {}
        if kind == "hash":
            for name, fn in (
                ("malwarebazaar", lambda: self.malwarebazaar(target)),
                ("threatfox", lambda: self.threatfox(target)),
            ):
                result = fn()
                checked.append(name)
                if result.status.status == "error":
                    return result
                details[name] = result.data
                if isinstance(result.data, Mapping) and result.data.get("trovato"):
                    hits.append(name)
        else:
            for name, fn in (
                ("urlhaus", lambda: self.urlhaus(target, kind)),
                ("threatfox", lambda: self.threatfox(target)),
            ):
                result = fn()
                checked.append(name)
                if result.status.status == "error":
                    return result
                details[name] = result.data
                if isinstance(result.data, Mapping) and result.data.get("trovato"):
                    hits.append(name)
        data = {
            "target": target,
            "tipo": kind,
            "malicious": bool(hits),
            "servizi_controllati": checked,
            "servizi_con_riscontro": hits,
            "urlhaus": details.get("urlhaus"),
            "threatfox": details.get("threatfox"),
            "malwarebazaar": details.get("malwarebazaar"),
            "_avviso": (
                "Un riscontro su abuse.ch e' un segnale forte ma va "
                "incrociato: un 'nessun riscontro' significa solo che "
                "abuse.ch non ha segnalazioni per questo target ora."
            ),
        }
        return ok_result(SOURCE_ID, data)


def abusech_lookup(
    target: str, http: HttpClient, api_key: str | None
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: lookup abuse.ch con chiave esplicita."""
    return AbuseChSource(http, AbuseChConfig(api_key=api_key)).lookup(target)


__all__ = [
    "AbuseChConfig",
    "AbuseChSource",
    "abusech_lookup",
]
