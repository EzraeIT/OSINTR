"""Client AlienVault OTX (Open Threat Exchange) per OSINTR/GeoSintr.

Piano gratuito documentato: circa 10.000 richieste/giorno con chiave
gratuita. La chiave gratuita si ottiene su otx.alienvault.com e si
inserisce con ``osintr --setup`` come ``OTX_API_KEY`` (vedi la
documentazione riportata nella relazione di consegna; questo modulo non
tocca configurazione, CLI o report).

Regole seguite da questo modulo, come gli altri provider con chiave:
- senza chiave non parte alcuna richiesta di rete: il risultato e'
  ``skipped`` / ``disabilitato``, mai un errore;
- gli errori HTTP 401, 429 e 5xx e gli errori di rete (timeout, DNS)
  sono tradotti in italiano chiaro; il testo grezzo resta solo nel
  campo ``dettaglio_tecnico`` dei metadati, mai nel messaggio visibile;
- pulse e DNS passivo sono indicatori della community OTX in quel
  momento, non prove di malevolenza: vanno incrociati con altre
  evidenze.

Questo modulo NON cabla scanner di dominio ne' report di rete: espone
:class:`OTXSource` e la funzione pulita :func:`otx_lookup` (vedi lo
snippet di cablaggio nella relazione di consegna).
"""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass, field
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
from .virustotal import detect_target_kind

SOURCE_ID = "otx"
SOURCE_LABEL = "AlienVault OTX"
API_BASE = "https://otx.alienvault.com/api/v1"
FREE_DAILY_LIMIT = 10000

DISABLED_REASON = (
    "OTX_API_KEY non impostata (chiave gratuita su otx.alienvault.com; "
    "inseriscila con osintr --setup): provider disabilitato, la scansione "
    "continua senza questi dati"
)

_INDICATOR_PATH = {
    "domain": "indicators/domain",
    "ip": "indicators/IPv4",
    "url": "indicators/URL",
    "hash": "indicators/file",
}


def _general_url(kind: str, value: str) -> str:
    path = _INDICATOR_PATH[kind]
    if kind == "url":
        encoded = urllib.parse.quote(value, safe="")
    elif kind == "domain":
        encoded = urllib.parse.quote(value.lower(), safe="")
    elif kind == "hash":
        encoded = value.lower()
    else:
        encoded = value
    return f"{API_BASE}/{path}/{encoded}/general"


def _passive_dns_url(kind: str, value: str) -> str | None:
    if kind not in ("domain", "ip"):
        return None
    path = _INDICATOR_PATH[kind]
    encoded = urllib.parse.quote(value.lower(), safe="") if kind == "domain" else value
    return f"{API_BASE}/{path}/{encoded}/passive_dns"


def _pulse(entry: Mapping[str, Any]) -> dict[str, Any]:
    indicators = entry.get("indicators", [])
    count = len(indicators) if isinstance(indicators, list) else 0
    return {
        "nome": entry.get("name"),
        "descrizione": entry.get("description"),
        "autore": entry.get("author_name"),
        "data_creazione": entry.get("created"),
        "data_modifica": entry.get("modified"),
        "numero_indicatori": count,
        "tags": list(entry.get("tags", [])) if isinstance(entry.get("tags"), list) else [],
    }


def parse_otx_payload(
    target: str,
    kind: str,
    general: Mapping[str, Any],
    passive_dns: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalizza una risposta OTX ``general`` (+ DNS passivo) in italiano."""
    pulse_info = general.get("pulse_info", {}) if isinstance(general, Mapping) else {}
    if not isinstance(pulse_info, Mapping):
        pulse_info = {}
    raw_pulses = pulse_info.get("pulses", []) or []
    pulses = [
        _pulse(item) for item in raw_pulses if isinstance(item, Mapping)
    ]
    dns_passivo: list[dict[str, Any]] = []
    if isinstance(passive_dns, Mapping):
        for item in passive_dns.get("passive_dns", []) or []:
            if not isinstance(item, Mapping):
                continue
            dns_passivo.append(
                {
                    "hostname": item.get("hostname"),
                    "indirizzo": item.get("address"),
                    "prima_vista": item.get("first_seen"),
                    "ultima_vista": item.get("last_seen"),
                    "record_type": item.get("record_type"),
                }
            )
    reputation = general.get("reputation")
    return {
        "target": target,
        "tipo": kind,
        "trovato": True,
        "numero_pulse": int(pulse_info.get("count", len(pulses)) or len(pulses)),
        "pulse": pulses,
        "in_pulse": len(pulses) > 0,
        "dns_passivo": dns_passivo,
        "numero_record_dns_passivo": len(dns_passivo),
        "reputazione": reputation,
        "whois": general.get("whois"),
        "alexa": general.get("alexa"),
        "_avviso": (
            "Pulse e DNS passivo sono indicatori della community OTX in "
            "quel momento: vanno incrociati con altre evidenze e "
            "verificati manualmente."
        ),
    }


def _italian_error(status: int, raw: str) -> str:
    """Messaggio italiano chiaro per un errore HTTP di OTX."""
    if status == 429:
        return (
            "Limite di richieste AlienVault OTX raggiunto (429, rate limit "
            "del piano gratuito: circa 10.000 richieste/giorno): aspetta "
            "qualche minuto e riprova; se il limite giornaliero è "
            "terminato, riprova domani."
        )
    return translate_provider_error(SOURCE_LABEL, status, raw)


@dataclass
class OTXConfig:
    """Impostazioni del provider; la chiave non viene mai letta da qui."""

    api_key: str | None = None


@dataclass
class OTXSource:
    """Client AlienVault OTX API v1 dietro il port HTTP iniettato."""

    http: HttpClient
    config: OTXConfig = field(default_factory=OTXConfig)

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
        headers = {"X-OTX-API-KEY": key, "Accept": "application/json"}
        response = get_response(self.http, _general_url(kind, value), headers=headers)
        status = response_status(response)
        # Errore di rete / timeout / blocco di sicurezza: nessuna risposta.
        if status == 0:
            raw = getattr(response, "error_detail", "") or response_text(response) or getattr(response, "error", "")
            return error_result(
                source_id,
                translate_provider_error(SOURCE_LABEL, 0, raw or getattr(response, "error", "")),
                metadata={"http_status": 0, "dettaglio_tecnico": raw},
            )
        # 404: OTX non ha dati per questo indicatore: assenza di dati,
        # non errore del servizio.
        if status == 404:
            return ok_result(
                source_id,
                {
                    "target": value,
                    "tipo": kind,
                    "trovato": False,
                    "numero_pulse": 0,
                    "pulse": [],
                    "in_pulse": False,
                    "dns_passivo": [],
                    "numero_record_dns_passivo": 0,
                    "_nota": "AlienVault OTX non ha dati per questo indicatore (404): non è presente in alcun pulse, non è un errore",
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
            general = parse_json(response)
        except ValueError as exc:
            return error_result(source_id, str(exc))
        if not isinstance(general, Mapping):
            return error_result(
                source_id, "Risposta OTX non valida: atteso un oggetto JSON"
            )
        # DNS passivo (solo dominio/IP): un suo fallimento non annulla
        # il risultato generale, diventa un avviso in italiano.
        passive: Mapping[str, Any] | None = None
        avviso_dns: str | None = None
        dns_url = _passive_dns_url(kind, value)
        if dns_url is not None:
            dns_response = get_response(self.http, dns_url, headers=headers)
            dns_status = response_status(dns_response)
            if 200 <= dns_status < 300:
                try:
                    parsed_dns = parse_json(dns_response)
                    passive = parsed_dns if isinstance(parsed_dns, Mapping) else None
                except ValueError:
                    avviso_dns = "DNS passivo OTX non leggibile (risposta non valida): dati generali comunque disponibili"
            elif dns_status == 404:
                passive = {"passive_dns": []}
            elif dns_status == 0:
                avviso_dns = "DNS passivo OTX non raggiungibile (rete o timeout): dati generali comunque disponibili"
            else:
                avviso_dns = (
                    f"DNS passivo OTX non disponibile (HTTP {dns_status}): "
                    "dati generali comunque disponibili"
                )
        data = parse_otx_payload(value, kind, general, passive)
        if avviso_dns:
            data["_avviso_dns_passivo"] = avviso_dns
        return ok_result(
            source_id, data, raw=general, metadata={"http_status": status}
        )


def otx_lookup(
    target: str,
    api_key: str | None = None,
    http: HttpClient | None = None,
) -> dict[str, Any]:
    """Interroga AlienVault OTX per un dominio/IP/URL/hash e restituisce un dict.

    Senza chiave restituisce ``{"status": "skipped", "stato":
    "disabilitato", ...}`` e non esegue alcuna richiesta di rete.
    Con chiave restituisce ``status`` ``"ok"`` (con ``pulse``,
    ``numero_pulse`` e ``dns_passivo`` in italiano) oppure ``"error"``
    con ``error`` in italiano chiaro. Il dict e' serializzabile in JSON
    e pronto per essere persistito nei report.
    """
    source = OTXSource(
        http if http is not None else HttpClientAdapter(),
        OTXConfig(api_key=api_key),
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
    for key in ("numero_pulse", "pulse", "in_pulse", "dns_passivo", "trovato"):
        if key in data:
            out[key] = data[key]
    return out


__all__ = [
    "SOURCE_ID",
    "API_BASE",
    "FREE_DAILY_LIMIT",
    "DISABLED_REASON",
    "OTXConfig",
    "OTXSource",
    "parse_otx_payload",
    "otx_lookup",
]
