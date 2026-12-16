"""Fallback homepage archiviata (Wayback/urlscan pubblici esistenti).

Usato solo quando la homepage diretta non e' raggiungibile (timeout,
blocco/limitazione specifica del sito): NON aggira protezioni e non
sottomette nuove scansioni. Analizza contenuto gia' archiviato da
terzi, dichiarando fonte, data ed eta': non prova il contenuto attuale.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from ..analysis.content import (
    extract_company_ids,
    extract_crypto_addresses,
    extract_emails_clean,
    extract_phone_numbers,
    extract_social_media_links,
    is_junk_email,
)
from ..analysis.archive_compare import compare_fingerprints, content_fingerprint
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
_UUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")
_FUTURE_TOLERANCE = timedelta(days=1)


def _age(snapshot_at: datetime, now: datetime) -> tuple[int, str]:
    if snapshot_at > now + _FUTURE_TOLERANCE:
        return 0, "data futura dichiarata dalla fonte (non valida come eta')"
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
    fingerprint = content_fingerprint(
        text, base_url=original_url, headers=headers, truncated=truncated
    )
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
        "content_fingerprint": {
            k: v for k, v in fingerprint.items() if not k.startswith("_")
        },
        "_fingerprint_internal": fingerprint,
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


def _clean_original(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme not in {"http", "https"} or not host:
        return ""
    port = f":{parsed.port}" if parsed.port else ""
    return urllib.parse.urlunsplit(
        (parsed.scheme, f"{host}{port}", parsed.path or "/", "", "")
    )


def _attach_comparison(
    latest: dict[str, Any], earliest: dict[str, Any] | None, *, note: str = ""
) -> dict[str, Any]:
    """Confronto primo/ultimo; impronte interne mai persistite."""
    latest_fp = latest.pop("_fingerprint_internal", None)
    if earliest is not None:
        earliest_fp = earliest.pop("_fingerprint_internal", None)
        if isinstance(latest_fp, Mapping) and isinstance(earliest_fp, Mapping):
            comparison = compare_fingerprints(
                earliest_fp,
                latest_fp,
                before_label=f"primo snapshot {earliest.get('snapshot_date') or 'n/d'}",
                after_label=f"ultimo snapshot {latest.get('snapshot_date') or 'n/d'}",
            )
            comparison["earliest_snapshot"] = {
                key: earliest.get(key)
                for key in (
                    "source", "snapshot_url", "original_url", "snapshot_at",
                    "snapshot_date", "age_days", "age_label", "html_sha256",
                    "html_bytes", "html_truncated",
                )
            }
            comparison["latest_snapshot"] = {
                key: latest.get(key)
                for key in (
                    "source", "snapshot_url", "original_url", "snapshot_at",
                    "snapshot_date", "age_days", "age_label", "html_sha256",
                    "html_bytes", "html_truncated",
                )
            }
            latest["content_comparison"] = comparison
    elif note:
        latest["content_comparison"] = {
            "classification": "non_disponibile",
            "note": note,
            "caveats": [
                "Senza un secondo snapshot distinto non si puo' descrivere "
                "l'evoluzione del contenuto."
            ],
        }
    return latest


def _wayback_history(
    http: HttpClient,
    host: str,
    headers: Mapping[str, str],
    now: datetime,
    latest: dict[str, Any],
) -> dict[str, Any]:
    """CDX homepage: sintesi e primo snapshot distinto, best-effort."""
    response = get_response(
        http,
        "https://web.archive.org/cdx/search/cdx",
        headers=headers,
        params={
            "url": f"{host}/",
            "output": "json",
            "fl": "timestamp,original,statuscode,mimetype,digest",
            "filter": ["statuscode:200", "mimetype:text/html"],
            "collapse": "digest",
            "limit": "1000",
        },
    )
    if response_status(response) != 200:
        return _attach_comparison(
            latest, None,
            note=f"indice CDX Wayback non disponibile (HTTP {response_status(response)})",
        )
    try:
        rows = json.loads(response_text(response) or "[]")
    except ValueError:
        return _attach_comparison(latest, None, note="indice CDX Wayback non JSON")
    captures: list[dict[str, Any]] = []
    if isinstance(rows, list):
        body = rows[1:] if rows and isinstance(rows[0], list) and rows[0] and rows[0][0] == "timestamp" else rows
        for row in body:
            if not isinstance(row, list) or len(row) < 5:
                continue
            stamp, original, status, mime, digest = (str(x or "") for x in row[:5])
            parsed = urllib.parse.urlsplit(original)
            if (parsed.hostname or "").lower().rstrip(".") not in {host, f"www.{host}"}:
                continue
            if parsed.path not in {"", "/"} or status != "200":
                continue
            if mime and not mime.lower().startswith("text/html"):
                continue
            try:
                at = datetime.strptime(stamp[:14], "%Y%m%d%H%M%S").replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                continue
            if at > now + _FUTURE_TOLERANCE:
                continue
            captures.append(
                {"timestamp": stamp[:14], "at": at, "original": _clean_original(original),
                 "status": status, "mime": mime, "digest": digest}
            )
    captures.sort(key=lambda item: item["at"])
    # Deduplica timestamp/digest preservando ordine cronologico.
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for capture in captures:
        key = (capture["timestamp"], capture["digest"])
        if key not in seen:
            seen.add(key)
            unique.append(capture)
    latest["archive_history"] = {
        "source": "wayback_cdx",
        "captures_sampled": len(unique),
        "sample_truncated": len(unique) >= 1000,
        "first_capture_at": unique[0]["at"].isoformat() if unique else None,
        "last_capture_at": unique[-1]["at"].isoformat() if unique else None,
        "distinct_digests": len({c["digest"] for c in unique if c["digest"]}),
        "note": (
            "Campione CDX homepage con collapse per digest: conteggio "
            "delle versioni distinte campionate, non totale assoluto "
            "delle catture Wayback."
        ),
    }
    if not unique:
        return _attach_comparison(
            latest, None, note="CDX senza catture homepage 200/text-html utilizzabili"
        )
    earliest_capture = unique[0]
    latest_stamp = str(latest.get("snapshot_timestamp") or "")[:14]
    if earliest_capture["timestamp"] == latest_stamp or len(unique) < 2:
        return _attach_comparison(
            latest, None, note="un solo snapshot homepage distinto nel campione CDX"
        )
    raw_url = (
        f"https://web.archive.org/web/{earliest_capture['timestamp']}id_/"
        f"{earliest_capture['original']}"
    )
    snap = get_response(http, raw_url, headers=headers)
    if response_status(snap) != 200 or not response_text(snap).strip():
        return _attach_comparison(
            latest, None,
            note=f"primo snapshot CDX non scaricabile (HTTP {response_status(snap)})",
        )
    earliest = _payload(
        domain=host,
        source="wayback",
        source_label="Wayback Machine (Internet Archive)",
        snapshot_url=(
            f"https://web.archive.org/web/{earliest_capture['timestamp']}/"
            f"{earliest_capture['original']}"
        ),
        original_url=earliest_capture["original"],
        snapshot_at=earliest_capture["at"],
        html=response_text(snap),
        headers=dict(getattr(snap, "headers", {}) or {}),
        now=now,
        extra={"snapshot_timestamp": earliest_capture["timestamp"],
               "cdx_digest": earliest_capture["digest"]},
    )
    return _attach_comparison(latest, earliest)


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
        available = closest.get("available") if isinstance(closest, Mapping) else None
        if not isinstance(closest, Mapping) or available not in (True, "true", "True", 1):
            problems.append("nessuno snapshot Wayback disponibile")
            continue
        snapshot_url = str(closest.get("url") or "")
        parsed = urllib.parse.urlsplit(snapshot_url)
        match = _WAYBACK_TS.search(parsed.path)
        if parsed.hostname not in {"web.archive.org", "wayback.archive-it.org"} or not match:
            problems.append("URL snapshot Wayback non valido")
            continue
        timestamp = str(closest.get("timestamp") or match.group(1))[:14]
        if timestamp != match.group(1):
            problems.append("timestamp Wayback incoerente con URL snapshot")
            continue
        original_match = re.search(
            r"/web/\d{14}(?:id_)?/(https?://.+)$", snapshot_url
        )
        original_url = _clean_original(original_match.group(1)) if original_match else ""
        original_host = (urllib.parse.urlsplit(original_url).hostname or "").lower()
        if original_host not in {host, f"www.{host}"} or urllib.parse.urlsplit(original_url).path not in {"", "/"}:
            problems.append("snapshot Wayback non riferito alla homepage richiesta")
            continue
        if str(closest.get("status") or "200") != "200":
            problems.append(
                f"snapshot Wayback con status originale {closest.get('status')}: "
                "non analizzato come homepage"
            )
            continue
        try:
            snapshot_at = datetime.strptime(timestamp[:14], "%Y%m%d%H%M%S").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            problems.append("timestamp snapshot Wayback non valido")
            continue
        if snapshot_at > now + _FUTURE_TOLERANCE:
            problems.append("timestamp snapshot Wayback nel futuro: scartato")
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
        latest = _payload(
            domain=domain,
            source="wayback",
            source_label="Wayback Machine (Internet Archive)",
            snapshot_url=snapshot_url,
            original_url=original_url,
            snapshot_at=snapshot_at,
            html=response_text(snap),
            headers=dict(getattr(snap, "headers", {}) or {}),
            now=now,
            extra={"snapshot_timestamp": timestamp},
        )
        try:
            latest = _wayback_history(http, host, headers, now, latest)
        except Exception as exc:  # confronto best-effort, latest resta valido
            latest = _attach_comparison(
                latest, None, note=f"confronto storico non disponibile ({type(exc).__name__})"
            )
        return latest, ""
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
        params={"q": f"page.domain:{domain}", "size": 100},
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
        if not _UUID_RE.match(uuid) or host not in allowed:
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
        if scanned_at > now + _FUTURE_TOLERANCE:
            continue
        clean_url = _clean_original(page_url)
        if clean_url:
            candidates.append((scanned_at, uuid, clean_url))
    if not candidates:
        return None, "nessuna scansione urlscan pubblica esistente della homepage"
    candidates = sorted(set(candidates))
    scanned_at, uuid, page_url = candidates[-1]
    dom_url = f"https://urlscan.io/dom/{uuid}/"
    dom = get_response(http, dom_url, headers=search_headers)
    if response_status(dom) != 200 or not response_text(dom).strip():
        return None, f"DOM urlscan pubblico non scaricabile (HTTP {response_status(dom)})"
    latest = _payload(
        domain=domain,
        source="urlscan",
        source_label="urlscan.io (scansione pubblica esistente)",
        snapshot_url=f"https://urlscan.io/result/{uuid}/",
        original_url=page_url,
        snapshot_at=scanned_at,
        html=response_text(dom),
        now=now,
        extra={"urlscan_uuid": uuid, "dom_url": dom_url},
    )
    latest["archive_history"] = {
        "source": "urlscan_search",
        "captures_sampled": len(candidates),
        "sample_truncated": len(results) >= 100 if isinstance(results, list) else False,
        "first_capture_at": candidates[0][0].isoformat(),
        "last_capture_at": candidates[-1][0].isoformat(),
        "note": "Scansioni pubbliche esistenti trovate nella ricerca, non totale storico.",
    }
    earliest = None
    note = "una sola scansione urlscan homepage distinta trovata"
    if len(candidates) > 1 and candidates[0][1] != uuid:
        first_at, first_uuid, first_url = candidates[0]
        first_dom_url = f"https://urlscan.io/dom/{first_uuid}/"
        first_dom = get_response(http, first_dom_url, headers=search_headers)
        if response_status(first_dom) == 200 and response_text(first_dom).strip():
            earliest = _payload(
                domain=domain,
                source="urlscan",
                source_label="urlscan.io (scansione pubblica esistente)",
                snapshot_url=f"https://urlscan.io/result/{first_uuid}/",
                original_url=first_url,
                snapshot_at=first_at,
                html=response_text(first_dom),
                now=now,
                extra={"urlscan_uuid": first_uuid, "dom_url": first_dom_url},
            )
        else:
            note = f"primo DOM urlscan non scaricabile (HTTP {response_status(first_dom)})"
    return _attach_comparison(latest, earliest, note=note), ""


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
            data.pop("_fingerprint_internal", None)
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
