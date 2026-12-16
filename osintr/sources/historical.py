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
from datetime import datetime, timedelta, timezone
import urllib.parse
from typing import Any, Mapping

from ..analysis.concurrency import map_ordered
from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    degraded_result,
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


_SENSITIVE_QUERY_RE = re.compile(
    r"(?:token|secret|password|passwd|api[_-]?key|auth|session|cookie|"
    r"signature|sig|key|code|otp)", re.I
)


def _valid_date(value: Any) -> str:
    text = str(value or "").strip()[:10]
    try:
        parsed = datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        return ""
    if parsed > (datetime.now(timezone.utc) + timedelta(days=1)).date():
        return ""
    if parsed.year < 1990:
        return ""
    return parsed.isoformat()


def _normalize_url(url: str, domain: str) -> str:
    """Normalizza senza fondere path/query case-sensitive diversi."""
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    wanted = domain.lower().rstrip(".")
    if host != wanted and not host.endswith("." + wanted):
        return ""
    try:
        host = host.encode("idna").decode("ascii")
        port = parsed.port
    except (UnicodeError, ValueError):
        return ""
    scheme = parsed.scheme.lower()
    if (scheme, port) in {("http", 80), ("https", 443)}:
        port = None
    netloc = host + (f":{port}" if port else "")
    path = parsed.path or "/"
    # Solo slash finale non-root resta significativo: /login != /login/
    # su alcuni server. Dot-segment evidenti risolti senza toccare case.
    path = urllib.parse.urljoin("/", path)
    query_pairs = []
    for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if _SENSITIVE_QUERY_RE.search(key):
            value = "REDATTO"
        query_pairs.append((key, value))
    query = urllib.parse.urlencode(sorted(query_pairs), doseq=True)
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def _entry(
    url: str,
    source: str,
    *,
    first_seen: str = "",
    last_seen: str = "",
    status: str = "",
    mime: str = "",
) -> dict[str, Any]:
    first = _valid_date(first_seen)
    last = _valid_date(last_seen) or first
    if first and last and last < first:
        first, last = last, first
    return {
        "url": url,
        "sources": [source],
        "first_seen": first,
        "last_seen": last,
        "status": str(status or ""),
        "mime": str(mime or ""),
        "observations": [
            {
                "source": source,
                "first_seen": first,
                "last_seen": last,
                "status": str(status or ""),
                "mime": str(mime or ""),
            }
        ],
        "interesting": bool(INTERESTING_RE.search(url)),
        "sensitive_path": bool(SENSITIVE_RE.search(url)),
    }


def _merge(
    entries: list[dict[str, Any]], domain: str = ""
) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for entry in entries:
        raw_url = str(entry.get("url") or "").strip()
        url = _normalize_url(raw_url, domain) if domain else raw_url
        if not url:
            continue
        entry = dict(entry)
        entry["url"] = url
        entry["interesting"] = bool(INTERESTING_RE.search(url))
        entry["sensitive_path"] = bool(SENSITIVE_RE.search(url))
        current = merged.get(url)
        if current is None:
            merged[url] = entry
            continue
        for source in entry["sources"]:
            if source not in current["sources"]:
                current["sources"].append(source)
        current["observations"].extend(entry.get("observations") or [])
        observations = current["observations"]
        first_values = [o["first_seen"] for o in observations if o.get("first_seen")]
        last_values = [o["last_seen"] for o in observations if o.get("last_seen")]
        current["first_seen"] = min(first_values) if first_values else ""
        current["last_seen"] = max(last_values) if last_values else ""
        # Status/mime dell'osservazione piu' recente che li dichiara,
        # non il primo valore incontrato.
        dated = sorted(
            observations,
            key=lambda o: o.get("last_seen") or o.get("first_seen") or "",
        )
        for field in ("status", "mime"):
            values = [o[field] for o in dated if o.get(field)]
            current[field] = values[-1] if values else ""
        current["interesting"] = bool(INTERESTING_RE.search(url))
        current["sensitive_path"] = bool(SENSITIVE_RE.search(url))
    for entry in merged.values():
        entry["sources"] = sorted(set(entry["sources"]))
        # Osservazioni duplicate identiche una volta sola.
        unique = []
        seen = set()
        for observation in entry["observations"]:
            key = tuple(sorted(observation.items()))
            if key not in seen:
                seen.add(key)
                unique.append(observation)
        entry["observations"] = unique
    return sorted(
        merged.values(),
        key=lambda e: (not e["sensitive_path"], not e["interesting"], e["url"]),
    )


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
    all_merged = _merge(entries, domain)
    merged = all_merged[:MAX_URLS]
    interesting = [e for e in all_merged if e["interesting"]]
    sensitive = [e for e in all_merged if e["sensitive_path"]]
    payload: dict[str, Any] = {
        "count": len(merged),
        "total_found": len(all_merged),
        "truncated": len(all_merged) > MAX_URLS,
        "urls": merged,
        "interesting": interesting[:50],
        "interesting_total": len(interesting),
        "interesting_truncated": len(interesting) > 50,
        "sensitive_paths": sensitive[:20],
        "sensitive_total": len(sensitive),
        "sensitive_truncated": len(sensitive) > 20,
        "sources_notes": notes,
        "coverage": (
            "partial"
            if any("saltato: nessuna chiave" not in note for note in notes)
            else "complete_without_optional"
        ),
        "_note": (
            "Solo metadati URL da archivi pubblici, nessun contenuto "
            "scaricato. Un URL storico da solo non e' rischio: contano "
            "i percorsi sensibili e le pagine rilevanti sparite. "
            "Date first/last sono osservazioni delle fonti campionate, "
            "non nascita/scomparsa provate dell'URL."
        ),
    }
    if not merged and notes:
        return error_result(source_id, "; ".join(notes[:3]), data=payload)
    failures = [n for n in notes if "saltato: nessuna chiave" not in n]
    if failures:
        return degraded_result(
            source_id,
            "URL storici copertura parziale: " + "; ".join(failures[:3]),
            data=payload,
        )
    return ok_result(source_id, payload)


__all__ = ["historical_urls"]
