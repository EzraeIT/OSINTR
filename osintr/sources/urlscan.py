"""urlscan.io: ricerca keyless e scansioni con chiave gratuita opzionale.

Due modi d'uso, entrambi tramite ``HttpClient`` iniettato (mai rete
diretta qui dentro, mai chiavi hardcoded):

- RICERCA (keyless, gratuita, senza chiave): ``GET
  https://urlscan.io/api/v1/search/?q=page.domain:<dominio>``. Restituisce
  le scansioni pubbliche gia' esistenti per il dominio, con screenshot,
  verdetto e pagina osservata. Funziona senza ``URLSCAN_API_KEY``.
- SCANSIONE (serve la chiave gratuita opzionale): ``POST
  https://urlscan.io/api/v1/scan/`` con header ``API-Key``. Senza chiave
  la scansione non viene tentata e restituisce ``skipped`` con il
  messaggio "serve la chiave". Il risultato si legge con
  ``GET https://urlscan.io/api/v1/result/<uuid>/`` (404 = scansione non
  ancora pronta, non un errore di dati).

I domini contattati dal sito e l'URL del DOM sono disponibili solo nel
risultato completo di una scansione (``urlscan_result``), non nella
ricerca: la ricerca li lascia vuoti e lo dichiara nella nota.

Tutti gli errori HTTP (401/429/5xx) e di rete sono in italiano chiaro;
il testo grezzo del servizio resta in ``dettaglio_tecnico`` nei metadati
dello stato e non finisce mai nel messaggio visibile. Nessuna chiave
reale nei test: solo stringhe fittizie con HTTP fittizio.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    ok_result,
    parse_json,
    post_bytes,
    response_status,
    response_text,
    service_message,
    skipped_result,
)

__all__ = [
    "UrlscanConfig",
    "UrlscanSources",
    "urlscan_result",
    "urlscan_scan",
    "urlscan_search",
]

SEARCH_URL = "https://urlscan.io/api/v1/search/"
SCAN_URL = "https://urlscan.io/api/v1/scan/"
RESULT_URL = "https://urlscan.io/api/v1/result/{uuid}/"

#: Messaggio standard quando una scansione richiede la chiave.
MISSING_KEY_MESSAGE = (
    "Per sottomettere una scansione urlscan.io serve la chiave API gratuita "
    "(URLSCAN_API_KEY): la ricerca senza chiave resta attiva, ma la scansione "
    "non puo' partire senza chiave. Ottienila gratis su urlscan.io (vedi "
    "PROVIDER_KEYS.md) e inseriscila con «osintr --setup»."
)

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I
)


@dataclass(frozen=True)
class UrlscanConfig:
    """Impostazioni urlscan.io; la chiave e' passata esplicitamente, mai letta qui."""

    api_key: str | None = None
    max_results: int = 10
    visibility: str = "unlisted"
    user_agent: str = "osintr/1.0"


def _headers(config: UrlscanConfig, api_key: str | None = None) -> dict[str, str]:
    headers = {"User-Agent": config.user_agent, "Accept": "application/json"}
    key = (api_key if api_key is not None else config.api_key or "").strip()
    if key:
        headers["API-Key"] = key
    return headers


def _http_error(source_id: str, response: Any) -> SourceResult[Any]:
    """Errore HTTP/rete in italiano chiaro, con dettaglio tecnico a parte."""
    status = response_status(response)
    raw = service_message(response) or response_text(response).strip()[:160]
    if status == 0:
        message = (
            "urlscan.io non è raggiungibile (rete o timeout): controlla la "
            "connessione e riprova più tardi."
        )
    elif status == 400:
        message = (
            "Richiesta rifiutata da urlscan.io (400): i parametri inviati non "
            "sono validi o il target non è nel formato atteso. Controlla il "
            "target e riprova."
        )
    elif status == 401:
        message = (
            "Chiave API non valida o scaduta per urlscan.io (401): verifica la "
            "chiave con «osintr --check-keys» e, se serve, reinseriscila con "
            "«osintr --setup»."
        )
    elif status == 403:
        message = (
            "Accesso negato da urlscan.io (403): la chiave è stata letta ma il "
            "piano non include questa funzione. Controlla il piano sul sito "
            "del provider."
        )
    elif status == 404:
        message = (
            "urlscan.io non ha trovato la risorsa richiesta (404): non è un "
            "errore del servizio, significa solo che non ci sono dati per "
            "questo target."
        )
    elif status == 429:
        message = (
            "Limite di richieste raggiunto su urlscan.io (429, rate limit): "
            "aspetta qualche minuto e riprova; la ricerca gratuita ha un "
            "limite giornaliero."
        )
    elif 500 <= status < 600:
        message = (
            f"Errore temporaneo di urlscan.io ({status}): il problema è del "
            "provider, non dei tuoi dati. Riprova tra qualche minuto."
        )
    else:
        message = (
            f"Errore imprevisto di urlscan.io (HTTP {status}): riprova più "
            "tardi; il dettaglio tecnico è salvato in «dettaglio_tecnico»."
        )
    detail = getattr(response, "error_detail", "") or raw or message
    return error_result(
        source_id,
        message,
        metadata={"http_status": status, "dettaglio_tecnico": detail},
    )


def _failure(source_id: str, response: Any) -> SourceResult[Any] | None:
    if 200 <= response_status(response) < 300:
        return None
    return _http_error(source_id, response)


def _validate_domain(domain: Any) -> str:
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("dominio non valido: attesa stringa non vuota")
    cleaned = domain.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(cleaned):
        raise ValueError(f"dominio non valido: {domain!r}")
    return cleaned


def _verdict(verdicts: Mapping[str, Any]) -> tuple[bool | None, int | None, str, list[str], list[str]]:
    """(malevolo, punteggio, verdetto italiano, categorie, tag) dai verdicts urlscan."""
    overall = verdicts.get("overall", {}) if isinstance(verdicts, Mapping) else {}
    if not isinstance(overall, Mapping):
        overall = {}
    malicious = overall.get("malicious")
    score = overall.get("score")
    categories = [str(item) for item in overall.get("categories", []) if item]
    tags = [str(item) for item in overall.get("tags", []) if item]
    if malicious is True:
        verdict = "malevolo"
    elif isinstance(score, (int, float)) and score >= 50:
        verdict = "sospetto"
    elif malicious is False:
        verdict = "pulito"
    else:
        verdict = "sconosciuto"
    return (
        bool(malicious) if isinstance(malicious, bool) else None,
        int(score) if isinstance(score, (int, float)) else None,
        verdict,
        categories,
        tags,
    )


def _explain_search(domain: str, total: int, malicious_count: int, verdict: str) -> str:
    if total == 0:
        return (
            f"Nessuna scansione pubblica trovata su urlscan.io per {domain}: "
            "il dominio non risulta mai scansionato (o le scansioni sono "
            "private). Non è una prova di innocenza né di malevolenza."
        )
    if malicious_count:
        return (
            f"urlscan.io ha {total} scansioni pubbliche per {domain}, di cui "
            f"{malicious_count} segnalate come malevole: verdetto complessivo "
            "«malevolo». Verifica manualmente la scansione più recente prima "
            "di trarre conclusioni."
        )
    return (
        f"urlscan.io ha {total} scansioni pubbliche per {domain} e nessuna "
        "segnalata come malevola: verdetto complessivo «pulito» secondo "
        "urlscan.io. È un indicatore della fonte in quel momento, non una "
        "prova di innocenza: va incrociato con altre evidenze."
    )


def _parse_search_item(item: Mapping[str, Any]) -> dict[str, Any]:
    page = item.get("page", {}) if isinstance(item.get("page"), Mapping) else {}
    task = item.get("task", {}) if isinstance(item.get("task"), Mapping) else {}
    verdicts = item.get("verdicts", {}) if isinstance(item.get("verdicts"), Mapping) else {}
    malicious, score, verdict, categories, tags = _verdict(verdicts)
    uuid = str(task.get("uuid") or item.get("_id") or "")
    return {
        "uuid": uuid,
        "url": page.get("url") or task.get("url"),
        "domain": page.get("domain"),
        "ip": page.get("ip"),
        "country": page.get("country"),
        "server": page.get("server"),
        "asn": page.get("asn"),
        "asn_name": page.get("asnname"),
        "scanned_at": task.get("time"),
        "screenshot": item.get("screenshot"),
        "result_url": item.get("result"),
        "api_url": RESULT_URL.format(uuid=uuid) if uuid else None,
        "verdict_malicious": malicious,
        "verdict_score": score,
        "verdict": verdict,
        "verdict_categories": categories,
        "verdict_tags": tags,
    }


def _contacted_domains(payload: Mapping[str, Any]) -> tuple[list[str], list[str], int]:
    """Domini/IP contattati e numero di richieste, dal risultato completo."""
    domains: set[str] = set()
    ips: set[str] = set()
    requests: list[Any] = []
    lists = payload.get("lists", {})
    if isinstance(lists, Mapping):
        for value in lists.get("domains", []) or []:
            if isinstance(value, str) and value.strip():
                domains.add(value.strip().lower())
        for value in lists.get("ips", []) or []:
            if isinstance(value, str) and value.strip():
                ips.add(value.strip())
    data = payload.get("data", {})
    if isinstance(data, Mapping):
        raw_requests = data.get("requests", [])
        if isinstance(raw_requests, list):
            requests = raw_requests
            for entry in raw_requests:
                if not isinstance(entry, Mapping):
                    continue
                request = entry.get("request", {})
                url = request.get("url") if isinstance(request, Mapping) else None
                if isinstance(url, str) and url:
                    try:
                        host = urllib.parse.urlsplit(url).hostname
                    except ValueError:
                        host = None
                    if host:
                        domains.add(host.lower())
    return sorted(domains), sorted(ips), len(requests)


def _parse_scan_result(payload: Mapping[str, Any]) -> dict[str, Any]:
    page = payload.get("page", {}) if isinstance(payload.get("page"), Mapping) else {}
    task = payload.get("task", {}) if isinstance(payload.get("task"), Mapping) else {}
    verdicts = payload.get("verdicts", {}) if isinstance(payload.get("verdicts"), Mapping) else {}
    malicious, score, verdict, categories, tags = _verdict(verdicts)
    uuid = str(task.get("uuid") or payload.get("uuid") or "")
    domains, ips, request_count = _contacted_domains(payload)
    data = payload.get("data", {}) if isinstance(payload.get("data"), Mapping) else {}
    cookies = data.get("cookies", [])
    dom_url = payload.get("dom")
    if not isinstance(dom_url, str) or not dom_url:
        dom_url = f"https://urlscan.io/dom/{uuid}/" if uuid else None
    screenshot = payload.get("screenshot")
    if not isinstance(screenshot, str) or not screenshot:
        screenshot = f"https://urlscan.io/screenshots/{uuid}.png" if uuid else None
    if malicious:
        explanation = (
            "Il verdetto urlscan.io per questa scansione è «malevolo» "
            f"(punteggio {score if score is not None else 'n/d'}): il sito è "
            "stato segnalato come phishing o malevolo. Verifica manualmente "
            "screenshot e domini contattati prima di trarre conclusioni."
        )
    elif malicious is False:
        explanation = (
            "Il verdetto urlscan.io per questa scansione è «pulito»: nessuna "
            "segnalazione di phishing o malevolo in questa scansione. È un "
            "indicatore della fonte in quel momento, non una prova di "
            "innocenza: va incrociato con altre evidenze."
        )
    else:
        explanation = (
            "urlscan.io non ha espresso un verdetto chiaro per questa "
            "scansione: verifica manualmente screenshot e domini contattati."
        )
    return {
        "ready": True,
        "uuid": uuid,
        "url": page.get("url") or task.get("url"),
        "domain": page.get("domain"),
        "ip": page.get("ip"),
        "country": page.get("country"),
        "server": page.get("server"),
        "scanned_at": task.get("time"),
        "screenshot": screenshot,
        "dom_url": dom_url,
        "result_url": payload.get("result") or (f"https://urlscan.io/result/{uuid}/" if uuid else None),
        "verdict_malicious": malicious,
        "verdict_score": score,
        "verdict": verdict,
        "verdict_categories": categories,
        "verdict_tags": tags,
        "contacted_domains": domains,
        "contacted_domains_count": len(domains),
        "contacted_ips": ips,
        "requests_count": request_count,
        "cookies_count": len(cookies) if isinstance(cookies, list) else 0,
        "spiegazione": explanation,
    }


@dataclass
class UrlscanSources:
    """Client urlscan.io dietro il port HTTP iniettato."""

    http: HttpClient
    config: UrlscanConfig = field(default_factory=UrlscanConfig)

    def search(
        self, domain: str, max_results: int | None = None
    ) -> SourceResult[dict[str, Any]]:
        """Ricerca keyless delle scansioni pubbliche per un dominio."""
        source_id = "urlscan_search"
        try:
            target = _validate_domain(domain)
        except ValueError as exc:
            return error_result(source_id, str(exc))
        limit = max_results or self.config.max_results
        query = f"page.domain:{target}"
        response = get_response(
            self.http,
            SEARCH_URL,
            headers=_headers(self.config),
            params={"q": query, "size": limit},
        )
        failure = _failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            if not isinstance(payload, Mapping):
                raise ValueError("risposta urlscan.io non valida: atteso oggetto JSON")
            items = payload.get("results", [])
            if not isinstance(items, list):
                raise ValueError("risposta urlscan.io non valida: atteso campo 'results'")
            parsed = [_parse_search_item(item) for item in items if isinstance(item, Mapping)]
            malicious_count = sum(1 for item in parsed if item["verdict_malicious"] is True)
            total = payload.get("total")
            total = int(total) if isinstance(total, int) else len(parsed)
            overall = "malevolo" if malicious_count else ("pulito" if parsed else "sconosciuto")
            data = {
                "domain": target,
                "total": total,
                "count": len(parsed),
                "results": parsed,
                "screenshots": [item["screenshot"] for item in parsed if item.get("screenshot")],
                "malicious_count": malicious_count,
                "verdict": overall,
                "contacted_domains": [],
                "spiegazione": _explain_search(target, total, malicious_count, overall),
                "_note": (
                    "La ricerca elenca scansioni pubbliche già esistenti (con "
                    "screenshot e verdetto). I domini contattati dal sito e il "
                    "DOM sono disponibili solo nel risultato completo di una "
                    "scansione: usa urlscan_result con l'uuid della scansione."
                ),
            }
            return ok_result(source_id, data, raw=payload)
        except (TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def scan(
        self, url: str, api_key: str | None = None, visibility: str | None = None
    ) -> SourceResult[dict[str, Any]]:
        """Sottomette una scansione. Senza chiave: skipped ("serve la chiave")."""
        source_id = "urlscan_scan"
        key = (api_key if api_key is not None else self.config.api_key or "").strip()
        if not key:
            return skipped_result(source_id, MISSING_KEY_MESSAGE)
        if not isinstance(url, str) or not url.strip():
            return error_result(source_id, "url non valido: attesa stringa non vuota")
        target = url.strip()
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return error_result(
                source_id,
                f"url non valido: {target!r} (atteso http:// o https:// con host)",
            )
        body = {
            "url": target,
            "visibility": visibility or self.config.visibility,
        }
        import json as _json

        response = post_bytes(
            self.http,
            SCAN_URL,
            _json.dumps(body).encode("utf-8"),
            headers={**_headers(self.config, key), "Content-Type": "application/json"},
        )
        failure = _failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            if not isinstance(payload, Mapping):
                raise ValueError("risposta urlscan.io non valida: atteso oggetto JSON")
            uuid = str(payload.get("uuid") or "")
            if not uuid:
                raise ValueError("risposta urlscan.io non valida: uuid della scansione assente")
            data = {
                "uuid": uuid,
                "url": target,
                "api_url": payload.get("api") or RESULT_URL.format(uuid=uuid),
                "result_url": payload.get("result") or f"https://urlscan.io/result/{uuid}/",
                "visibility": payload.get("visibility") or body["visibility"],
                "spiegazione": (
                    "Scansione urlscan.io sottomessa: il risultato non è "
                    "immediato. Leggilo tra qualche minuto con urlscan_result "
                    f"(uuid {uuid}); se risponde 404 la scansione non è ancora pronta."
                ),
            }
            return ok_result(source_id, data, raw=payload)
        except (TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def result(
        self, uuid_or_url: str, api_key: str | None = None
    ) -> SourceResult[dict[str, Any]]:
        """Legge il risultato di una scansione (404 = non ancora pronta)."""
        source_id = "urlscan_result"
        if not isinstance(uuid_or_url, str) or not uuid_or_url.strip():
            return error_result(source_id, "uuid non valido: attesa stringa non vuota")
        match = _UUID_RE.search(uuid_or_url.strip())
        if not match:
            return error_result(
                source_id,
                f"uuid non valido: {uuid_or_url!r} (atteso uuid urlscan.io)",
            )
        uuid = match.group(0)
        response = get_response(
            self.http,
            RESULT_URL.format(uuid=uuid),
            headers=_headers(self.config, api_key),
        )
        if response_status(response) == 404:
            return ok_result(
                source_id,
                {
                    "ready": False,
                    "uuid": uuid,
                    "api_url": RESULT_URL.format(uuid=uuid),
                    "spiegazione": (
                        "Scansione urlscan.io non ancora pronta (404 sul "
                        "risultato): riprova tra qualche minuto con lo stesso "
                        "uuid. Non è un errore di dati."
                    ),
                },
            )
        failure = _failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            if not isinstance(payload, Mapping):
                raise ValueError("risposta urlscan.io non valida: atteso oggetto JSON")
            return ok_result(source_id, _parse_scan_result(payload), raw=payload)
        except (TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))


# --- Funzioni pulite di modulo (delegano alla classe) -----------------------


def urlscan_search(
    http: HttpClient,
    domain: str,
    max_results: int | None = None,
    api_key: str | None = None,
) -> SourceResult[dict[str, Any]]:
    """Ricerca keyless su urlscan.io per dominio (nessuna chiave richiesta)."""
    return UrlscanSources(http, UrlscanConfig(api_key=api_key)).search(
        domain, max_results=max_results
    )


def urlscan_scan(
    http: HttpClient,
    url: str,
    api_key: str | None = None,
    visibility: str | None = None,
) -> SourceResult[dict[str, Any]]:
    """Sottomette una scansione urlscan.io; senza chiave restituisce skipped."""
    return UrlscanSources(http, UrlscanConfig(api_key=api_key)).scan(
        url, api_key=api_key, visibility=visibility
    )


def urlscan_result(
    http: HttpClient,
    uuid_or_url: str,
    api_key: str | None = None,
) -> SourceResult[dict[str, Any]]:
    """Legge il risultato di una scansione urlscan.io (404 = non ancora pronta)."""
    return UrlscanSources(http, UrlscanConfig(api_key=api_key)).result(
        uuid_or_url, api_key=api_key
    )
