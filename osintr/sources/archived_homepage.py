"""Fallback homepage archiviata (Wayback/urlscan pubblici esistenti).

Usato solo quando la homepage diretta non e' raggiungibile (timeout,
blocco/limitazione specifica del sito): NON aggira protezioni e non
sottomette nuove scansioni. Analizza contenuto gia' archiviato da
terzi, dichiarando fonte, data ed eta': non prova il contenuto attuale.
"""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Mapping

from ..analysis.content import (
    extract_company_ids,
    extract_crypto_addresses,
    extract_emails_clean,
    extract_phone_numbers,
    extract_social_media_links,
    is_junk_email,
)
from ..analysis.redflags import analyze_content_red_flags
from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    ok_result,
    parse_json,
    response_status,
    response_text,
)

MAX_HTML_BYTES = 2_000_000
_WAYBACK_TS = re.compile(r"/web/(\d{14})(?:id_)?/")


def _age(snapshot_at: datetime, now: datetime) -> tuple[int, str]:
    days = max(0, (now - snapshot_at).days)
    if days == 0:
        label = "oggi"
    elif days == 1:
        label = "1 giorno fa"
    elif days < 365:
        label = f"{days} giorni fa"
    else:
        years = days / 365.25
        label = f"{days} giorni fa (circa {years:.1f} anni)"
    return days, label


def _payload(
    *,
    domain: str,
    source: str,
    source_label: str,
    snapshot_url: str,
    original_url: str,
    snapshot_at: datetime,
    html: str,
    headers: Mapping[str, str] | None = None,
    now: datetime | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    raw = html.encode("utf-8", "replace")
    truncated = len(raw) > MAX_HTML_BYTES
    raw = raw[:MAX_HTML_BYTES]
    text = raw.decode("utf-8", "replace")
    age_days, age_label = _age(snapshot_at, now)
    data: dict[str, Any] = {
        "available": True,
        "archived": True,
        "source": source,
        "source_label": source_label,
        "snapshot_url": snapshot_url,
        "original_url": original_url,
        "snapshot_at": snapshot_at.astimezone(timezone.utc).isoformat(),
        "snapshot_date": snapshot_at.date().isoformat(),
        "age_days": age_days,
        "age_label": age_label,
        "html_sha256": hashlib.sha256(raw).hexdigest(),
        "html_bytes": len(raw),
        "html_truncated": truncated,
        "content_red_flags": analyze_content_red_flags(text, headers or {}),
        "emails_found": [e for e in extract_emails_clean(text) if not is_junk_email(e)],
        "social_links_found": extract_social_media_links(text),
        "phones_found": extract_phone_numbers(text),
        "crypto_addresses_found": extract_crypto_addresses(text),
        "company_ids_found": extract_company_ids(text),
        "_note": (
            f"Contenuto archiviato da {source_label} il "
            f"{snapshot_at.date().isoformat()} ({age_label}): descrive la "
            "homepage a quella data e NON prova il contenuto attuale. "
            "Nessun aggiramento del blocco diretto: solo archivi pubblici "
            "gia' esistenti."
        ),
    }
    if extra:
        data.update(extra)
    return data


def _wayback(
    http: HttpClient, domain: str, headers: Mapping[str, str], now: datetime
) -> tuple[dict[str, Any] | None, str]:
    hosts = [domain] if domain.startswith("www.") else [domain, f"www.{domain}"]
    problems: list[str] = []
    for host in hosts:
        response = get_response(
            http,
            "https://archive.org/wayback/available",
            headers=headers,
            params={"url": host},
        )
        if response_status(response) != 200:
            problems.append(f"Wayback non raggiungibile per {host} (HTTP {response_status(response)})")
            continue
        try:
            payload = parse_json(response)
            closest = (
                payload.get("archived_snapshots", {}).get("closest", {})
                if isinstance(payload, Mapping)
                else {}
            )
        except (AttributeError, TypeError, ValueError):
            closest = {}
        if not isinstance(closest, Mapping) or not closest.get("available"):
            problems.append("nessuno snapshot Wayback disponibile")
            continue
        snapshot_url = str(closest.get("url") or "")
        parsed = urllib.parse.urlsplit(snapshot_url)
        match = _WAYBACK_TS.search(parsed.path)
        if parsed.hostname not in {"web.archive.org", "wayback.archive-it.org"} or not match:
            problems.append("URL snapshot Wayback non valido")
            continue
        timestamp = str(closest.get("timestamp") or match.group(1))
        try:
            snapshot_at = datetime.strptime(timestamp[:14], "%Y%m%d%H%M%S").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            problems.append("timestamp snapshot Wayback non valido")
            continue
        # id_ = HTML originale archiviato, senza banner Wayback: e' la
        # copia d'archivio, non un modo per aggirare il sito diretto.
        raw_url = re.sub(r"(/web/\d{14})(?:id_)?/", r"\1id_/", snapshot_url, count=1)
        snap = get_response(http, raw_url, headers=headers)
        if response_status(snap) != 200 or not response_text(snap).strip():
            problems.append(
                "snapshot Wayback presente ma contenuto vuoto/non utilizzabile"
                if response_status(snap) == 200
                else f"snapshot Wayback non scaricabile (HTTP {response_status(snap)})"
            )
            continue
        return (
            _payload(
                domain=domain,
                source="wayback",
                source_label="Wayback Machine (Internet Archive)",
                snapshot_url=snapshot_url,
                original_url=f"https://{host}/",
                snapshot_at=snapshot_at,
                html=response_text(snap),
                headers=dict(getattr(snap, "headers", {}) or {}),
                now=now,
                extra={"snapshot_timestamp": timestamp},
            ),
            "",
        )
    return None, "; ".join(dict.fromkeys(problems))


def _urlscan(
    http: HttpClient,
    domain: str,
    headers: Mapping[str, str],
    now: datetime,
    api_key: str | None,
) -> tuple[dict[str, Any] | None, str]:
    search_headers = dict(headers)
    if api_key:
        search_headers["API-Key"] = api_key
    response = get_response(
        http,
        "https://urlscan.io/api/v1/search/",
        headers=search_headers,
        params={"q": f"page.domain:{domain}", "size": 10},
    )
    if response_status(response) != 200:
        return None, f"ricerca urlscan non riuscita (HTTP {response_status(response)})"
    try:
        payload = parse_json(response)
        results = payload.get("results", []) if isinstance(payload, Mapping) else []
    except (TypeError, ValueError):
        return None, "ricerca urlscan: risposta non valida"
    candidates: list[tuple[datetime, str, str]] = []
    allowed = {domain, f"www.{domain}"}
    for item in results if isinstance(results, list) else []:
        if not isinstance(item, Mapping):
            continue
        task = item.get("task", {}) if isinstance(item.get("task"), Mapping) else {}
        page = item.get("page", {}) if isinstance(item.get("page"), Mapping) else {}
        uuid = str(task.get("uuid") or item.get("_id") or "")
        page_url = str(page.get("url") or task.get("url") or "")
        host = (urllib.parse.urlsplit(page_url).hostname or "").lower()
        if not uuid or host not in allowed:
            continue
        # Solo homepage (path vuoto o /): una sottopagina archiviata
        # non rappresenta la homepage.
        if urllib.parse.urlsplit(page_url).path not in {"", "/"}:
            continue
        raw_time = str(task.get("time") or "")
        try:
            scanned_at = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
            if scanned_at.tzinfo is None:
                scanned_at = scanned_at.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        candidates.append((scanned_at, uuid, page_url))
    if not candidates:
        return None, "nessuna scansione urlscan pubblica esistente della homepage"
    scanned_at, uuid, page_url = max(candidates)
    dom_url = f"https://urlscan.io/dom/{uuid}/"
    dom = get_response(http, dom_url, headers=search_headers)
    if response_status(dom) != 200 or not response_text(dom).strip():
        return None, f"DOM urlscan pubblico non scaricabile (HTTP {response_status(dom)})"
    return (
        _payload(
            domain=domain,
            source="urlscan",
            source_label="urlscan.io (scansione pubblica esistente)",
            snapshot_url=f"https://urlscan.io/result/{uuid}/",
            original_url=page_url,
            snapshot_at=scanned_at,
            html=response_text(dom),
            now=now,
            extra={"urlscan_uuid": uuid, "dom_url": dom_url},
        ),
        "",
    )


def archived_homepage(
    http: HttpClient,
    domain: str,
    *,
    headers: Mapping[str, str] | None = None,
    urlscan_api_key: str | None = None,
    now: datetime | None = None,
) -> SourceResult[dict[str, Any]]:
    """Snapshot archiviato piu' recente: Wayback, poi urlscan esistente."""
    source_id = "archived_homepage"
    now = now or datetime.now(timezone.utc)
    hdrs = dict(headers or {})
    problems: list[str] = []
    for finder in (
        lambda: _wayback(http, domain, hdrs, now),
        lambda: _urlscan(http, domain, hdrs, now, urlscan_api_key),
    ):
        try:
            data, problem = finder()
        except Exception as exc:  # rete archivio: dichiarato, non fatale
            data, problem = None, f"{type(exc).__name__}: {exc}"
        if data is not None:
            if problems:
                data["fallback_problems"] = problems
            return ok_result(source_id, data)
        if problem:
            problems.append(problem)
    return error_result(
        source_id,
        "Homepage archiviata non disponibile: " + "; ".join(dict.fromkeys(problems)),
        data={
            "available": False,
            "archived": True,
            "_note": (
                "Nessuno snapshot pubblico esistente utilizzabile: il "
                "contenuto del sito resta non analizzato, non pulito."
            ),
        },
    )


__all__ = ["archived_homepage"]
