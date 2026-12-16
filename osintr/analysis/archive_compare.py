"""Confronto deterministico tra snapshot web archiviati.

Solo HTML gia' scaricato da archivi pubblici esistenti. Il confronto
descrive cambiamenti di contenuto/identificatori: non prova continuita'
di proprieta', autenticita' o contenuto attuale.
"""

from __future__ import annotations

import hashlib
import html as html_lib
import re
import unicodedata
import urllib.parse
from typing import Any, Mapping

from .content import (
    extract_company_ids,
    extract_crypto_addresses,
    extract_emails_clean,
    extract_phone_numbers,
    extract_social_media_links,
    is_junk_email,
)
from .html_text import html_to_text
from .redflags import analyze_content_red_flags

_MAX_ITEMS = 50
_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,40}")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_META_RE = re.compile(
    r"<meta\b[^>]*(?:name|property)\s*=\s*[\"']([^\"']+)[\"'][^>]*"
    r"content\s*=\s*[\"']([^\"']*)[\"']"
    r"|<meta\b[^>]*content\s*=\s*[\"']([^\"']*)[\"'][^>]*"
    r"(?:name|property)\s*=\s*[\"']([^\"']+)[\"']",
    re.I,
)
_HREF_RE = re.compile(r"<a\b[^>]*href\s*=\s*[\"']([^\"']+)[\"']", re.I)
_VOLATILE_RE = re.compile(
    r"\b(?:csrf|nonce|session|token|timestamp|cache[-_ ]?buster)\b"
    r"(?:\s*[:=]\s*|\s+)[a-z0-9._-]{6,}",
    re.I,
)


def _clean(value: Any, limit: int = 240) -> str:
    text = html_lib.unescape(re.sub(r"<[^>]+>", " ", str(value or "")))
    return re.sub(r"\s+", " ", text).strip()[:limit]


def _fold(text: str) -> str:
    normalized = unicodedata.normalize("NFKD", text.casefold())
    normalized = "".join(c for c in normalized if not unicodedata.combining(c))
    normalized = _VOLATILE_RE.sub(" ", normalized)
    # Numeri lunghi (date/id dinamici) non devono rendere tutto diverso.
    normalized = re.sub(r"\b\d{8,}\b", " ", normalized)
    return normalized


def _words(text: str) -> list[str]:
    return _WORD_RE.findall(_fold(text))


def _shingles(words: list[str], size: int = 4) -> set[str]:
    if len(words) < size:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i : i + size]) for i in range(len(words) - size + 1)}


def _flat(value: Any) -> set[str]:
    if isinstance(value, Mapping):
        out: set[str] = set()
        for key, item in value.items():
            out.update(f"{key}:{v}" for v in _flat(item))
        return out
    if isinstance(value, (list, tuple, set)):
        out = set()
        for item in value:
            out.update(_flat(item))
        return out
    text = str(value or "").strip()
    return {text} if text else set()


def _links(html: str, base_url: str) -> tuple[set[str], set[str]]:
    paths: set[str] = set()
    hosts: set[str] = set()
    try:
        base_host = (urllib.parse.urlsplit(base_url).hostname or "").lower()
    except ValueError:
        base_host = ""
    for raw in _HREF_RE.findall(html or ""):
        href = html_lib.unescape(raw.strip())
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            continue
        joined = urllib.parse.urljoin(base_url or "https://invalid.example/", href)
        try:
            parsed = urllib.parse.urlsplit(joined)
            parsed_host = parsed.hostname
        except ValueError:
            continue
        if parsed.scheme not in {"http", "https"} or not parsed_host:
            continue
        host = parsed.hostname.lower().rstrip(".")
        if host in {"web.archive.org", "wayback.archive-it.org"}:
            # Link riscritti dal banner archivio: recupera l'originale.
            match = re.search(r"/web/\d{14}(?:[a-z]{2}_)?/(https?://.+)$", joined)
            if match:
                try:
                    parsed = urllib.parse.urlsplit(match.group(1))
                    host = (parsed.hostname or "").lower().rstrip(".")
                except ValueError:
                    continue
            else:
                continue
        if host == base_host or host == f"www.{base_host}" or f"www.{host}" == base_host:
            path = parsed.path or "/"
            # Query esclusa: tracking/sessioni non sono struttura sito.
            paths.add(path[:240])
        else:
            hosts.add(host)
    return paths, hosts


def content_fingerprint(
    html: str,
    *,
    base_url: str = "",
    headers: Mapping[str, str] | None = None,
    truncated: bool = False,
) -> dict[str, Any]:
    """Impronta confrontabile, senza conservare HTML/testo grezzo."""
    raw = (html or "").encode("utf-8", "replace")
    visible = _clean(html_to_text(html or ""), limit=2_000_000)
    words = _words(visible)
    shingles = _shingles(words)
    title_match = _TITLE_RE.search(html or "")
    meta: dict[str, str] = {}
    for match in _META_RE.finditer(html or ""):
        name = (match.group(1) or match.group(4) or "").strip().lower()
        value = _clean(match.group(2) or match.group(3) or "")
        if name in {"description", "generator", "robots", "og:title", "og:site_name"}:
            meta.setdefault(name, value)
    paths, external_hosts = _links(html or "", base_url)
    flags = analyze_content_red_flags(html or "", headers or {})
    flag_names = {
        name
        for name in (
            "noindex",
            "nofollow",
            "robots_disallow_all",
            "client_area",
            "crypto_arbitrage",
            "return_promise",
            "crypto_services_mentioned",
        )
        if flags.get(name)
    }
    identifiers = {
        "emails": sorted(
            {e.lower() for e in extract_emails_clean(html or "") if not is_junk_email(e)}
        )[:_MAX_ITEMS],
        "phones": sorted(set(extract_phone_numbers(html or "")))[:_MAX_ITEMS],
        "social": sorted(_flat(extract_social_media_links(html or "")))[:_MAX_ITEMS],
        "crypto": sorted(_flat(extract_crypto_addresses(html or "")))[:_MAX_ITEMS],
        "company_ids": sorted(_flat(extract_company_ids(html or "")))[:_MAX_ITEMS],
    }
    return {
        "html_sha256": hashlib.sha256(raw).hexdigest(),
        "html_bytes": len(raw),
        "html_truncated": bool(truncated),
        "title": _clean(title_match.group(1) if title_match else ""),
        "meta": meta,
        "visible_words": len(words),
        "visible_text_sha256": hashlib.sha256(
            " ".join(words).encode("utf-8")
        ).hexdigest(),
        "_shingles": sorted(shingles),
        "internal_paths": sorted(paths)[:200],
        "external_hosts": sorted(external_hosts)[:200],
        "identifiers": identifiers,
        "red_flags": sorted(flag_names),
    }


def _public_fingerprint(value: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in value.items() if not k.startswith("_")}


def _diff(before: set[str], after: set[str]) -> dict[str, Any]:
    return {
        "added": sorted(after - before)[:_MAX_ITEMS],
        "removed": sorted(before - after)[:_MAX_ITEMS],
        "added_count": len(after - before),
        "removed_count": len(before - after),
        "unchanged_count": len(before & after),
        "truncated": len(after - before) > _MAX_ITEMS or len(before - after) > _MAX_ITEMS,
    }


def compare_fingerprints(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    before_label: str = "snapshot precedente",
    after_label: str = "snapshot successivo",
) -> dict[str, Any]:
    """Confronta due impronte; similarita' Jaccard su shingle testuali."""
    before_shingles = set(before.get("_shingles") or [])
    after_shingles = set(after.get("_shingles") or [])
    union = before_shingles | after_shingles
    similarity = (
        round(len(before_shingles & after_shingles) / len(union), 4) if union else None
    )
    if before.get("html_sha256") == after.get("html_sha256"):
        classification = "identico"
    elif similarity is None:
        classification = "non_confrontabile"
    elif similarity >= 0.9:
        classification = "quasi_identico"
    elif similarity >= 0.55:
        classification = "modificato"
    elif similarity >= 0.2:
        classification = "fortemente_modificato"
    else:
        classification = "radicalmente_diverso"
    identifier_diffs = {}
    before_ids = before.get("identifiers") if isinstance(before.get("identifiers"), Mapping) else {}
    after_ids = after.get("identifiers") if isinstance(after.get("identifiers"), Mapping) else {}
    for key in sorted(set(before_ids) | set(after_ids)):
        identifier_diffs[key] = _diff(
            set(before_ids.get(key) or []), set(after_ids.get(key) or [])
        )
    caveats = [
        "Il confronto riguarda copie archiviate: non prova proprieta', "
        "continuita' dell'operatore o contenuto attuale.",
        "Contenuti dinamici, A/B test, lingua, cookie banner e risorse "
        "esterne non archiviate possono produrre differenze.",
    ]
    if before.get("html_truncated") or after.get("html_truncated"):
        caveats.append(
            "Almeno uno snapshot e' troncato al limite locale: assenze "
            "oltre il limite non sono provate."
        )
    return {
        "before_label": before_label,
        "after_label": after_label,
        "classification": classification,
        "text_similarity": similarity,
        "html_identical": before.get("html_sha256") == after.get("html_sha256"),
        "visible_text_identical": (
            before.get("visible_text_sha256") == after.get("visible_text_sha256")
        ),
        "title": {
            "before": before.get("title") or "",
            "after": after.get("title") or "",
            "changed": (before.get("title") or "") != (after.get("title") or ""),
        },
        "meta_changed": (before.get("meta") or {}) != (after.get("meta") or {}),
        "visible_words": {
            "before": before.get("visible_words"),
            "after": after.get("visible_words"),
        },
        "internal_paths": _diff(
            set(before.get("internal_paths") or []),
            set(after.get("internal_paths") or []),
        ),
        "external_hosts": _diff(
            set(before.get("external_hosts") or []),
            set(after.get("external_hosts") or []),
        ),
        "identifiers": identifier_diffs,
        "red_flags": _diff(
            set(before.get("red_flags") or []), set(after.get("red_flags") or [])
        ),
        "before": _public_fingerprint(before),
        "after": _public_fingerprint(after),
        "caveats": caveats,
    }


def compare_html_snapshots(
    before_html: str,
    after_html: str,
    *,
    before_url: str = "",
    after_url: str = "",
    before_label: str = "snapshot precedente",
    after_label: str = "snapshot successivo",
    before_truncated: bool = False,
    after_truncated: bool = False,
) -> dict[str, Any]:
    return compare_fingerprints(
        content_fingerprint(
            before_html, base_url=before_url, truncated=before_truncated
        ),
        content_fingerprint(after_html, base_url=after_url, truncated=after_truncated),
        before_label=before_label,
        after_label=after_label,
    )


__all__ = ["compare_fingerprints", "compare_html_snapshots", "content_fingerprint"]
