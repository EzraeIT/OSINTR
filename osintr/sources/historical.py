"""URL storici del dominio (concetto gau, reimplementato).

Fonti passive, solo metadati URL (nessun download massivo di contenuti):
Wayback CDX, Common Crawl index, OTX url_list (con chiave), urlscan
search (chiave opzionale). Ogni URL porta provenienza, prima/ultima
vista, status/mime se la fonte li dichiara. Deduplica per URL
normalizzato, filtri per percorsi interessanti/sensibili.

Un URL storico da solo NON e' rischio: segnala solo percorsi sensibili
(backup/config/.env/.sql/.git) visti in passato, con peso prudente nel
verdetto (WEB_HISTORICAL_SENSITIVE). Le pagine cancellate rilevanti
(login/clienti/investimenti) sono evidenza informativa per il pivot.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Mapping

from ..analysis.concurrency import map_ordered
from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    ok_result,
    response_status,
    response_text,
)

MAX_URLS = 500
INTERESTING_RE = re.compile(
    r"(admin|login|signin|dashboard|panel|api|backup|config|private|"
    r"client|account|invest|rendiment|arbitrag|wallet|deposit|withdraw|"
    r"\.pdf$|\.xls|\.xlsx$|\.csv$|\.zip$|\.sql$|\.env|\.git|wp-admin|"
    r"phpmyadmin|\.bak$|\.old$)",
    re.I,
)
SENSITIVE_RE = re.compile(
    r"(\.env(\.|$|/)|\.git(/|$)|\.sql(\.|$|/)|\.bak$|\.old$|backup|"
    r"wp-config|config\.php|\.zip$|dump)",
    re.I,
)


def _entry(
    url: str,
    source: str,
    *,
    first_seen: str = "",
    last_seen: str = "",
    status: str = "",
    mime: str = "",
) -> dict[str, Any]:
    return {
        "url": url,
        "sources": [source],
        "first_seen": first_seen,
        "last_seen": last_seen or first_seen,
        "status": status,
        "mime": mime,
        "interesting": bool(INTERESTING_RE.search(url)),
        "sensitive_path": bool(SENSITIVE_RE.search(url)),
    }


def _merge(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for entry in entries:
        url = str(entry["url"]).strip()
        if not url.startswith(("http://", "https://")):
            continue
        key = url.rstrip("/").lower()
        current = merged.get(key)
        if current is None:
            merged[key] = entry
            continue
        for source in entry["sources"]:
            if source not in current["sources"]:
                current["sources"].append(source)
        for field in ("first_seen",):
            if entry[field] and (not current[field] or entry[field] < current[field]):
                current[field] = entry[field]
        if entry["last_seen"] and entry["last_seen"] > current["last_seen"]:
            current["last_seen"] = entry["last_seen"]
        current["status"] = current["status"] or entry["status"]
        current["mime"] = current["mime"] or entry["mime"]
    ordered = sorted(
        merged.values(),
        key=lambda e: (not e["sensitive_path"], not e["interesting"], e["url"]),
    )
    return ordered[:MAX_URLS]


def _wayback(http: HttpClient, domain: str) -> tuple[list[dict[str, Any]], str]:
    query = urllib.parse.urlencode(
        {
            "url": f"{domain}/*",
            "output": "json",
            "fl": "timestamp,original,statuscode,mimetype",
            "collapse": "urlkey",
            "limit": "500",
        }
    )
    response = get_response(http, f"https://web.archive.org/cdx/search/cdx?{query}")
    if response_status(response) != 200:
        return [], f"Wayback CDX: HTTP {response_status(response)}"
    try:
        rows = json.loads(response_text(response) or "[]")
    except ValueError:
        return [], "Wayback CDX: risposta non JSON"
    entries = []
    for row in rows[1:] if rows and isinstance(rows[0], list) else rows:
        if not isinstance(row, list) or len(row) < 2:
            continue
        stamp = str(row[0])
        seen = (
            f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}" if len(stamp) >= 8 else stamp
        )
        entries.append(
            _entry(
                str(row[1]),
                "wayback",
                first_seen=seen,
                status=str(row[2]) if len(row) > 2 else "",
                mime=str(row[3]) if len(row) > 3 else "",
            )
        )
    return entries, ""


def _commoncrawl(http: HttpClient, domain: str) -> tuple[list[dict[str, Any]], str]:
    response = get_response(http, "https://index.commoncrawl.org/collinfo.json")
    if response_status(response) != 200:
        return [], f"Common Crawl: HTTP {response_status(response)}"
    try:
        collections = json.loads(response_text(response) or "[]")
    except ValueError:
        return [], "Common Crawl: collinfo non JSON"
    if not collections or not isinstance(collections[0], Mapping):
        return [], "Common Crawl: nessuna collezione disponibile"
    index_api = str(collections[0].get("cdx-api") or "")
    if not index_api.startswith("https://index.commoncrawl.org/"):
        return [], "Common Crawl: endpoint indice non atteso, saltato"
    query = urllib.parse.urlencode(
        {"url": f"{domain}/*", "output": "json", "limit": "500"}
    )
    response = get_response(http, f"{index_api}?{query}")
    if response_status(response) != 200:
        return [], f"Common Crawl indice: HTTP {response_status(response)}"
    entries = []
    for line in response_text(response).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        stamp = str(row.get("timestamp") or "")
        seen = f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}" if len(stamp) >= 8 else ""
        entries.append(
            _entry(
                str(row.get("url") or ""),
                "commoncrawl",
                first_seen=seen,
                status=str(row.get("status") or ""),
                mime=str(row.get("mime") or ""),
            )
        )
    return entries, ""


def _otx(
    http: HttpClient, domain: str, api_key: str | None
) -> tuple[list[dict[str, Any]], str]:
    if not api_key:
        return [], "OTX url_list saltato: nessuna chiave OTX configurata"
    response = get_response(
        http,
        f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list",
        headers={"X-OTX-API-KEY": api_key},
        params={"limit": 100},
    )
    if response_status(response) != 200:
        return [], f"OTX url_list: HTTP {response_status(response)}"
    try:
        payload = json.loads(response_text(response) or "{}")
    except ValueError:
        return [], "OTX url_list: risposta non JSON"
    entries = []
    for row in payload.get("url_list") or []:
        if isinstance(row, Mapping) and row.get("url"):
            entries.append(
                _entry(
                    str(row["url"]),
                    "otx",
                    first_seen=str(row.get("date") or "")[:10],
                    status=str(row.get("httpcode") or ""),
                )
            )
    return entries, ""


def _urlscan(
    http: HttpClient, domain: str, api_key: str | None
) -> tuple[list[dict[str, Any]], str]:
    headers = {"API-Key": api_key} if api_key else None
    response = get_response(
        http,
        "https://urlscan.io/api/v1/search/",
        headers=headers,
        params={"q": f"domain:{domain}", "size": 100},
    )
    if response_status(response) != 200:
        return [], f"urlscan search: HTTP {response_status(response)}"
    try:
        payload = json.loads(response_text(response) or "{}")
    except ValueError:
        return [], "urlscan search: risposta non JSON"
    entries = []
    for row in payload.get("results") or []:
        if not isinstance(row, Mapping):
            continue
        page = row.get("page") if isinstance(row.get("page"), Mapping) else {}
        task = row.get("task") if isinstance(row.get("task"), Mapping) else {}
        url = str(page.get("url") or task.get("url") or "")
        if url:
            entries.append(
                _entry(
                    url,
                    "urlscan",
                    first_seen=str(task.get("time") or "")[:10],
                    status=str(page.get("status") or ""),
                )
            )
    return entries, ""


def historical_urls(
    http: HttpClient,
    domain: str,
    *,
    otx_api_key: str | None = None,
    urlscan_api_key: str | None = None,
    workers: int | None = None,
) -> SourceResult[dict[str, Any]]:
    """URL storici da 4 fonti passive in parallelo, deduplicati."""

    source_id = "historical_urls"
    jobs = [
        lambda: _wayback(http, domain),
        lambda: _commoncrawl(http, domain),
        lambda: _otx(http, domain, otx_api_key),
        lambda: _urlscan(http, domain, urlscan_api_key),
    ]

    def run(job: Any) -> tuple[list[dict[str, Any]], str]:
        try:
            return job()
        except Exception as exc:  # una fonte giu' non blocca le altre
            return [], f"fonte storica non raggiungibile ({type(exc).__name__})"

    results = map_ordered(run, jobs, workers=workers)
    entries: list[dict[str, Any]] = []
    notes: list[str] = []
    for found, note in results:
        entries.extend(found)
        if note:
            notes.append(note)
    merged = _merge(entries)
    payload: dict[str, Any] = {
        "count": len(merged),
        "urls": merged,
        "interesting": [e for e in merged if e["interesting"]][:50],
        "sensitive_paths": [e for e in merged if e["sensitive_path"]][:20],
        "sources_notes": notes,
        "_note": (
            "Solo metadati URL da archivi pubblici, nessun contenuto "
            "scaricato. Un URL storico da solo non e' rischio: contano "
            "i percorsi sensibili e le pagine rilevanti sparite."
        ),
    }
    if not merged and notes:
        return error_result(source_id, "; ".join(notes[:3]), data=payload)
    return ok_result(source_id, payload)


__all__ = ["historical_urls"]
