"""Classificazione esiti fonte: errore/blocco separato dal verdetto.

Idea generica (Feed, doxxx MIT): una risposta bloccata/sfidata da
anti-bot e' un ERRORE di copertura, mai un segnale di rischio e mai
un'assenza. Implementazione originale, nessun codice di terzi.
"""
from __future__ import annotations
from typing import Any, Mapping

BLOCKED_MARKERS=("captcha","anti-bot","antibot","cloudflare","challenge","waf","access denied","accesso negato","blocked","bloccato","403","forbidden")
RATE_MARKERS=("429","rate limit","rate-limit","quota","too many requests","limite di richieste")
AUTH_MARKERS=("401","unauthorized","non autorizzat","api key","chiave")
NET_MARKERS=("timeout","timed out","unreachable","irraggiungibile","dns","connection","connessione","tempor")

def classify_source_outcome(status: str, detail: Any = None) -> dict[str, Any]:
    text=""
    if isinstance(detail, Mapping):
        text=" ".join(str(detail.get(k) or "") for k in ("reason","error","message","detail"))
    elif detail is not None:
        text=str(detail)
    low=text.lower(); st=str(status or "").lower()
    if st=="ok": kind="ok"
    elif st=="degraded": kind="degraded"
    elif st=="skipped": kind="skipped"
    elif any(m in low for m in RATE_MARKERS): kind="error_rate_limit"
    elif any(m in low for m in BLOCKED_MARKERS): kind="error_blocked"
    elif any(m in low for m in AUTH_MARKERS): kind="error_auth"
    elif any(m in low for m in NET_MARKERS): kind="error_network"
    elif st=="error": kind="error"
    else: kind=st or "unknown"
    is_error=kind.startswith("error") or kind=="degraded"
    return {"outcome":kind,"is_error":is_error,"is_blocked":kind=="error_blocked",
            "counts_as_risk":False,"counts_as_absence":False,
            "effect":"riduce la copertura; non e' un segnale di rischio ne' prova di assenza" if is_error else "esito utilizzabile" if kind=="ok" else "non eseguita"}

def source_outcomes(report: Mapping[str, Any], statuses: Mapping[str,str]) -> dict[str, dict[str,Any]]:
    raw=report.get("source_status") if isinstance(report,Mapping) else None
    errors={}
    raw_errors=report.get("errors") if isinstance(report,Mapping) else None
    for item in raw_errors if isinstance(raw_errors,(list,tuple)) else []:
        if isinstance(item,Mapping) and item.get("source"):
            errors[str(item["source"])]=item.get("message") or item.get("error") or ""
    out={}
    for source,status in statuses.items():
        detail=(raw.get(source) if isinstance(raw,Mapping) else None) or errors.get(source)
        out[source]=classify_source_outcome(status,detail)
    return out
__all__=["classify_source_outcome","source_outcomes"]
