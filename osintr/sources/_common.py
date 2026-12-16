"""Shared result and HTTP helpers for source adapters.

The source layer deliberately keeps transport failures separate from an empty
or negative result.  Callers can therefore persist both the value and the
diagnostic ``SourceStatus`` without relying on exception text.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Generic, Mapping, TypeVar

from ..domain.results import SourceStatus
from ..ports.http import HttpClient, HttpResponse
from ..providers.errors import KNOWN_PROVIDER_SOURCES, translate_provider_error


ValueT = TypeVar("ValueT")


@dataclass(frozen=True)
class SourceResult(Generic[ValueT]):
    """Value returned by one source together with its stable status."""

    source_id: str
    data: ValueT | None
    status: SourceStatus
    raw: Any = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def value(self) -> ValueT | None:
        """Alias used by adapters that expose a value-oriented API."""

        return self.data

    @property
    def ok(self) -> bool:
        return self.status.status == "ok"

    def to_dict(self) -> dict[str, Any]:
        """Serialize the source result without discarding raw intermediates."""

        result: dict[str, Any] = {
            "source": self.source_id,
            "status": self.status.to_dict(),
            "data": self.data,
        }
        if self.raw is not None:
            result["raw"] = self.raw
        if self.metadata:
            result["metadata"] = dict(self.metadata)
        return result


def ok_result(
    source_id: str,
    data: ValueT,
    *,
    raw: Any = None,
    metadata: Mapping[str, Any] | None = None,
) -> SourceResult[ValueT]:
    return SourceResult(
        source_id, data, SourceStatus("ok", metadata=metadata or {}), raw, metadata or {}
    )


def error_result(
    source_id: str,
    message: str,
    *,
    data: ValueT | None = None,
    raw: Any = None,
    metadata: Mapping[str, Any] | None = None,
) -> SourceResult[ValueT]:
    return SourceResult(
        source_id,
        data,
        SourceStatus("error", error=message, metadata=metadata or {}),
        raw,
        metadata or {},
    )


def degraded_result(
    source_id: str,
    reason: str,
    data: ValueT | None = None,
    *,
    raw: Any = None,
    metadata: Mapping[str, Any] | None = None,
) -> SourceResult[ValueT]:
    """Fonte raggiunta ma copertura ridotta/ambigua: non e' assenza."""
    return SourceResult(
        source_id,
        data,
        SourceStatus("degraded", reason=reason, metadata=metadata or {}),
        raw,
        metadata or {},
    )


def skipped_result(
    source_id: str,
    reason: str,
    *,
    data: ValueT | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> SourceResult[ValueT]:
    return SourceResult(
        source_id,
        data,
        SourceStatus("skipped", reason=reason, metadata=metadata or {}),
        None,
        metadata or {},
    )


def append_query(url: str, params: Mapping[str, object] | None) -> str:
    if not params:
        return url
    parsed = urllib.parse.urlsplit(url)
    extra = urllib.parse.urlencode(params, doseq=True)
    query = "&".join(part for part in (parsed.query, extra) if part)
    return parsed._replace(query=query).geturl()


def verifica_ip(ip: str) -> tuple[bool, str]:
    """(verificabile, nota italiana) per un indirizzo IP.

    Un IP CGNAT (198.18.0.0/15) o comunque non globale NON e' verificabile:
    non e' l'indirizzo reale del servizio (su reti con proxy di egresso il
    DNS di sistema restituisce CGNAT al posto degli indirizzi veri) e non
    va mai analizzato come se lo fosse. Restituisce ``(True, "")`` solo per
    un indirizzo pubblico reale.
    """
    from .http_client import classify_ip

    kind = classify_ip(ip)
    if kind == "pubblico":
        return True, ""
    if kind == "cgnat":
        return (
            False,
            f"indirizzo {ip} non verificabile: e' un indirizzo CGNAT "
            "(198.18.0.0/15) del proxy di egresso, non l'indirizzo reale "
            "del servizio — non va analizzato come se lo fosse",
        )
    if kind == "non-valido":
        return False, f"indirizzo non valido: {ip!r}"
    return (
        False,
        f"indirizzo {ip} non verificabile: non e' un indirizzo pubblico "
        "reale (privato, locale o riservato)",
    )


def response_status(response: HttpResponse) -> int:
    """Read the new response contract and tolerate simple test doubles."""

    status = getattr(response, "status", None)
    if status is None:
        status = getattr(response, "status_code", 0)
    return int(status or 0)


def response_text(response: HttpResponse) -> str:
    text = getattr(response, "text", None)
    if isinstance(text, str):
        return text
    body = getattr(response, "body", b"")
    return body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)


def response_error(response: HttpResponse) -> str:
    error = getattr(response, "error", "")
    return str(error) if error else "richiesta HTTP fallita"


def get_response(
    http: HttpClient,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, object] | None = None,
) -> HttpResponse:
    return http.get(append_query(url, params), headers)


def parse_json(response: HttpResponse) -> Any:
    try:
        return response.json()
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        # Il testo grezzo dell'errore JSON (inglese, es. "Expecting
        # value: line 1 column 1") non deve finire nel messaggio visibile:
        # resta solo nella catena dell'eccezione (traceback con --verbose).
        raise ValueError("JSON non valido ricevuto dal servizio") from exc


_SECRETISH = re.compile(r"[A-Za-z0-9_\-]{24,}")


def service_message(response: HttpResponse, limit: int = 160) -> str:
    """Short, sanitized message the remote service put in its error body."""

    try:
        text = response_text(response)
    except Exception:
        return ""
    msg = ""
    try:
        payload = json.loads(text)
        if isinstance(payload, dict):
            for k in ("error", "message", "msg", "detail", "error_description"):
                v = payload.get(k)
                if isinstance(v, str) and v.strip():
                    msg = v
                    break
                if isinstance(v, dict) and isinstance(v.get("message"), str):
                    msg = v["message"]
                    break
    except (ValueError, TypeError):
        msg = ""
    if not msg and "<" not in text[:200]:
        msg = text
    msg = _SECRETISH.sub("[...]", " ".join(msg.split()))
    return msg[:limit]


def http_failure(
    source_id: str, response: HttpResponse, *, data: ValueT | None = None
) -> SourceResult[ValueT] | None:
    status = response_status(response)
    if 200 <= status < 300:
        return None
    message = response_error(response)
    if status:
        message = (
            f"{source_id} status {status}"
            if not message or message == "richiesta HTTP fallita"
            else message
        )
    extra = service_message(response) if status else ""
    if extra and extra not in message:
        message = f"{message} - risposta del servizio: {extra}"
    metadata: dict[str, Any] = {"http_status": status}
    # Salute provider dichiarata: attesa/quota vanno persistite, cosi'
    # retry e report non indovinano e non martellano un provider saturo.
    try:
        from .provider_health import parse_quota_headers

        metadata.update(parse_quota_headers(getattr(response, "headers", None)))
    except Exception:
        pass
    if status == 429 and metadata.get("retry_after_seconds") is not None:
        wait = int(float(metadata["retry_after_seconds"]) + 0.999)
        if wait > 0 and "secondi" not in message:
            message = f"{message} (riprova tra circa {wait} secondi)"
    # Dettaglio tecnico grezzo: il client HTTP lo fornisce separato
    # (``error_detail`` = testo dell'eccezione, mai mostrato all'utente);
    # altrimenti e' il messaggio composto qui sopra (testo grezzo del
    # servizio). Il messaggio visibile resta sempre italiano chiaro.
    raw_detail = getattr(response, "error_detail", "") or ""
    if source_id in KNOWN_PROVIDER_SOURCES:
        # Il messaggio visibile deve essere italiano chiaro; il testo
        # grezzo dell'API resta in "dettaglio_tecnico" (vedi
        # osintr/providers/errors.py).
        metadata["dettaglio_tecnico"] = raw_detail or message
        message = translate_provider_error(source_id, status, message)
    elif not status:
        # Errore di rete/SSRF/proxy/DNS (nessuna risposta): il testo grezzo
        # dell'eccezione (inglese, es. "TimeoutError: timed out") non deve
        # uscire tal quale nemmeno per le fonti non-provider. Per gli
        # errori HTTP delle altre fonti resta il messaggio esistente.
        metadata["dettaglio_tecnico"] = raw_detail or message
        message = translate_provider_error(source_id, status, message)
    return error_result(source_id, message, data=data, metadata=metadata)


def post_bytes(
    http: HttpClient, url: str, body: bytes, *, headers: Mapping[str, str]
) -> HttpResponse:
    return http.post(url, body, headers)
