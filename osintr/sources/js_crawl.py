"""Crawl statico JS: endpoint, contatti e segreti SOLO redatti.

Concetti katana/LinkFinder (MIT) e SecretFinder (GPL, solo idea),
reimplementati: parsing statico regex, nessuna esecuzione JS, solo
script dello stesso dominio referenziati dalla homepage, limiti di
numero/dimensione dichiarati.

SICUREZZA: un segreto trovato non viene MAI riportato in chiaro in
output, log, JSON o bundle: solo tipo, prefisso/suffisso mascherati e
hash SHA-256. Mai verifica live di segreti altrui. Le chiavi pubbliche
per design (Stripe pk_, Firebase apiKey, Google browser key) sono
classificate "pubblicabile" e non generano finding di rischio.
"""

from __future__ import annotations

import hashlib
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

MAX_SCRIPTS = 10
MAX_SCRIPT_BYTES = 512_000
MAX_HOMEPAGE_BYTES = 2_000_000

_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
_ENDPOINT_RE = re.compile(
    r"""["'`](/(?:api|v\d|graphql|auth|login|admin|dashboard|wallet|"""
    r"""deposit|withdraw|payment|user|account|client)[A-Za-z0-9_./\-]*)["'`]"""
)
_URL_RE = re.compile(r"https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s\"'<>)]*)?")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_WALLET_RES = (
    ("ethereum", re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
    ("tron", re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")),
    ("bitcoin", re.compile(r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b")),
)
_HANDLE_RE = re.compile(
    r"(?:t\.me|telegram\.me|instagram\.com|twitter\.com|x\.com)/([A-Za-z0-9_.]{3,32})"
)

# (tipo, regex, pubblicabile_per_design)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], bool], ...] = (
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), False),
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), False),
    ("stripe_secret_live", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), False),
    ("stripe_publishable", re.compile(r"\bpk_(?:live|test)_[A-Za-z0-9]{16,}\b"), True),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), False),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), False),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), True),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), False),
    (
        "generic_secret_assignment",
        re.compile(
            r"""(?i)(?:api[_-]?key|secret|private[_-]?key|access[_-]?token|"""
            r"""auth[_-]?token|password)\s*[:=]\s*["']([A-Za-z0-9_\-./+]{20,})["']"""
        ),
        False,
    ),
)
_PLACEHOLDER_RE = re.compile(
    r"(?i)(example|placeholder|your[_-]|xxxx|test[_-]?key|dummy|sample|"
    r"changeme|insert|todo|lorem|1234567890)"
)


def redact_secret(value: str) -> dict[str, str]:
    """Rappresentazione sicura: mai il valore completo."""

    text = value.strip()
    return {
        "masked": (text[:4] + "…" + text[-2:]) if len(text) > 8 else "…",
        "length": str(len(text)),
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }


def find_secrets(text: str, *, source_url: str) -> list[dict[str, Any]]:
    """Segreti redatti in un testo JS/HTML. Nessun valore in chiaro."""

    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for kind, pattern, publishable in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(1) if match.groups() else match.group(0)
            if _PLACEHOLDER_RE.search(value):
                continue
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            found.append(
                {
                    "type": kind,
                    "publishable_by_design": publishable,
                    "source_url": source_url,
                    **redact_secret(value),
                }
            )
    return found


def extract_js_signals(text: str) -> dict[str, Any]:
    endpoints = sorted({m.group(1) for m in _ENDPOINT_RE.finditer(text)})[:50]
    urls = sorted({m.group(0).rstrip(".,;") for m in _URL_RE.finditer(text)})[:50]
    emails = sorted({m.group(0).lower() for m in _EMAIL_RE.finditer(text)})[:20]
    wallets: dict[str, list[str]] = {}
    for chain, pattern in _WALLET_RES:
        values = sorted({m.group(0) for m in pattern.finditer(text)})[:10]
        if values:
            wallets[chain] = values
    handles = sorted({m.group(1) for m in _HANDLE_RE.finditer(text)})[:20]
    return {
        "endpoints": endpoints,
        "urls": urls,
        "emails": emails,
        "wallets": wallets,
        "handles": handles,
    }


def _same_domain(url: str, domain: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return host == domain or host.endswith("." + domain)


def js_analysis(
    http: HttpClient,
    domain: str,
    *,
    workers: int | None = None,
) -> SourceResult[dict[str, Any]]:
    """Homepage -> script stesso dominio -> endpoint/segreti redatti."""

    source_id = "js_analysis"
    homepage_url = ""
    html = ""
    last_error = ""
    for scheme in ("https", "http"):
        response = get_response(http, f"{scheme}://{domain}")
        if response_status(response) == 200:
            homepage_url = str(getattr(response, "url", "") or f"{scheme}://{domain}")
            html = response_text(response)[:MAX_HOMEPAGE_BYTES]
            break
        last_error = f"HTTP {response_status(response)}"
    if not html:
        return error_result(
            source_id,
            f"homepage non scaricabile per analisi JS ({last_error or 'nessuna risposta'})",
            data={"scripts_analyzed": 0, "secrets_redacted": []},
        )

    script_urls: list[str] = []
    for raw in _SCRIPT_SRC_RE.findall(html):
        absolute = urllib.parse.urljoin(homepage_url, raw)
        if _same_domain(absolute, domain) and absolute not in script_urls:
            script_urls.append(absolute)
    script_urls = script_urls[:MAX_SCRIPTS]

    def fetch(url: str) -> tuple[str, str, str]:
        try:
            response = get_response(http, url)
        except Exception as exc:
            return url, "", f"{type(exc).__name__}"
        if response_status(response) != 200:
            return url, "", f"HTTP {response_status(response)}"
        return url, response_text(response)[:MAX_SCRIPT_BYTES], ""

    fetched = map_ordered(fetch, script_urls, workers=workers)

    secrets: list[dict[str, Any]] = find_secrets(html, source_url=homepage_url)
    signals = extract_js_signals(html)
    script_reports: list[dict[str, Any]] = []
    for url, text, error in fetched:
        if error or not text:
            script_reports.append({"url": url, "status": error or "vuoto"})
            continue
        script_reports.append(
            {"url": url, "status": "ok", "bytes": len(text.encode("utf-8"))}
        )
        secrets.extend(find_secrets(text, source_url=url))
        extra = extract_js_signals(text)
        for key in ("endpoints", "urls", "emails", "handles"):
            signals[key] = sorted(set(signals[key]) | set(extra[key]))[:50]
        for chain, values in extra["wallets"].items():
            signals["wallets"][chain] = sorted(
                set(signals["wallets"].get(chain, [])) | set(values)
            )[:10]

    # Deduplica segreti per hash.
    unique_secrets: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    for secret in secrets:
        if secret["sha256"] in seen_hashes:
            continue
        seen_hashes.add(secret["sha256"])
        unique_secrets.append(secret)
    exposed = [s for s in unique_secrets if not s["publishable_by_design"]]

    payload: dict[str, Any] = {
        "homepage_url": homepage_url,
        "scripts_found": len(script_urls),
        "scripts_analyzed": sum(1 for s in script_reports if s["status"] == "ok"),
        "scripts": script_reports,
        "endpoints": signals["endpoints"],
        "external_urls": [
            u for u in signals["urls"] if not _same_domain(u, domain)
        ][:30],
        "emails": signals["emails"],
        "wallets": signals["wallets"],
        "handles": signals["handles"],
        "secrets_redacted": unique_secrets,
        "exposed_secret_count": len(exposed),
        "_note": (
            "Analisi statica, nessuna esecuzione JS, solo script dello "
            "stesso dominio. I segreti sono riportati SOLO redatti "
            "(tipo, maschera, hash): mai in chiaro, mai verificati dal vivo."
        ),
    }
    return ok_result(source_id, payload)


__all__ = ["extract_js_signals", "find_secrets", "js_analysis", "redact_secret"]
