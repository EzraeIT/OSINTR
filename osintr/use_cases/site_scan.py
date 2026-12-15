"""Passive site acquisition: one page, its same-site scripts and a few legal pages.

No login, no bypass, no unusual requests: only GETs of public resources through
the injected HttpClient (SSRF-safe, per-hop validation).  Analysis of the
acquired evidence is pure and lives in analysis/web.py.
"""

from __future__ import annotations

import os
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Optional

from ..analysis.addresses import find_addresses
from ..analysis.entities import find_company_mentions
from ..analysis.formatting import sha256_bytes
from ..analysis.web import (
    LANG_TO_COUNTRY,
    LEGAL_COMMON,
    LEGAL_HREF,
    MAX_BODY,
    MAX_ENDPOINTS,
    MAX_PAGES,
    PAGE_HINT,
    SECURITY_HEADERS,
    URL_LANG_RE,
    _acceptable,
    _cookie_issues,
    _host,
    _looks_textual,
    analyze_js,
    analyze_text,
    categorize_response,
    detect_locale_hint,
    endpoint_candidates,
    parse_html,
    _snip,
)


def discover(
    http,
    page_url: str,
    js_sources: list[tuple[str, str]],
    links: list[str],
    already: list[str],
    max_endpoints: int = MAX_ENDPOINTS,
    max_pages: int = MAX_PAGES,
    progress=None,
) -> dict:
    """Ritorna {'endpoints': [...], 'pages': [...], 'addresses': [...], 'skipped': n}.
    `progress`, se passato, viene richiamato periodicamente con un messaggio breve durante le richieste
    (possono essere fino a max_endpoints + max_pages, utile per sapere che lo script sta ancora lavorando,
    specie su connessioni lente come Tor)."""
    _p = progress or (lambda _msg: None)
    base_host = _host(page_url)
    seen = set(already) | {page_url}
    res: dict = {"endpoints": [], "pages": [], "addresses": [], "skipped": 0}
    found: dict[tuple[str, str], dict] = {}

    def record(items, source: str):
        for a in items:
            d = a.to_dict()
            d["source"] = source
            found.setdefault((d["family"], d["address"].lower()), d)

    # --- endpoint citati nel codice JS (e inline)
    cands: list[str] = []
    for _, code in js_sources:
        for c in endpoint_candidates(code):
            full = urllib.parse.urljoin(page_url, c)
            if full not in cands:
                cands.append(full)
    n = 0
    for full in cands:
        if not _acceptable(full, base_host, seen):
            res["skipped"] += 1
            continue
        if n >= max_endpoints:
            res["skipped"] += 1
            continue
        seen.add(full)
        n += 1
        if n == 1 or n % 5 == 0:
            _p(f"  endpoint {n}/{min(len(cands), max_endpoints)}: {full}")
        r = http.get(full)
        entry = {
            "url": full,
            "status": r.status,
            "size": len(r.body),
            "content_type": r.headers.get("content-type", ""),
            "addresses": [],
            "fields": [],
            "categories": [],
            "auth_required": False,
        }
        if r.body and len(r.body) <= MAX_BODY:
            cat = categorize_response(r.body)
            entry.update(cat)
        if (
            r.ok
            and len(r.body) <= MAX_BODY
            and _looks_textual(r)
            and not entry["auth_required"]
        ):
            entry["sha256"] = sha256_bytes(r.body)
            hits = find_addresses(r.text, urllib.parse.urlparse(full).path)
            entry["addresses"] = [a.address for a in hits]
            record(hits, "endpoint:" + urllib.parse.urlparse(full).path)
        res["endpoints"].append(entry)

    # --- pagine interne linkate che di solito mostrano dati di pagamento
    pages: list[str] = []
    for href in links:
        full = urllib.parse.urljoin(page_url, href).split("#")[0]
        path = urllib.parse.urlparse(full).path
        if (
            PAGE_HINT.search(path)
            and _acceptable(full, base_host, seen)
            and full not in pages
        ):
            pages.append(full)
    for i, full in enumerate(pages[:max_pages], 1):
        seen.add(full)
        if i == 1 or i % 5 == 0:
            _p(f"  pagina {i}/{min(len(pages), max_pages)}: {full}")
        r = http.get(full)
        entry = {
            "url": full,
            "status": r.status,
            "size": len(r.body),
            "content_type": r.headers.get("content-type", ""),
            "addresses": [],
            "fields": [],
            "categories": [],
            "auth_required": False,
        }
        if r.body and len(r.body) <= MAX_BODY:
            entry.update(categorize_response(r.body))
        if r.ok and len(r.body) <= MAX_BODY and not entry["auth_required"]:
            hits = find_addresses(r.text, urllib.parse.urlparse(full).path)
            entry["addresses"] = [a.address for a in hits]
            record(hits, "page:" + urllib.parse.urlparse(full).path)
        res["pages"].append(entry)
    res["skipped"] += max(0, len(pages) - max_pages)
    res["addresses"] = list(found.values())
    return res


def scan_site(
    http,
    url: str,
    max_js: int = 12,
    save_dir: Optional[str] = None,
    now: Optional[datetime] = None,
    discover_enabled: bool = True,
    progress=None,
) -> dict:
    if not re.match(r"^https?://", url):
        url = "https://" + url
    now = now or datetime.now(timezone.utc)
    page_r = http.get(url)
    res: dict = {
        "url": url,
        "final_url": page_r.url,
        "status": page_r.status,
        "error": page_r.error,
        "fetched_at": now.isoformat(timespec="seconds"),
        "js_files": [],
        "legal_pages": [],
        "addresses": [],
        "random_hits": [],
        "feed": [],
        "uploads": False,
        "endpoints": [],
        "pages": [],
        "endpoints_skipped": 0,
    }
    if not page_r.ok and not page_r.body:
        return res
    html = page_r.text
    host = urllib.parse.urlparse(page_r.url).netloc
    res["html_sha256"] = sha256_bytes(page_r.body)
    p = parse_html(html)
    res["title"] = _snip(p.title, 120)
    res["locale_hint"] = detect_locale_hint(html, page_r.url)
    res["server"] = page_r.headers.get("server", "")
    res["x_powered_by"] = page_r.headers.get("x-powered-by", "")
    res["security_headers"] = {
        label: (h in page_r.headers) for h, label in SECURITY_HEADERS.items()
    }
    res["cors"] = {
        "acao": page_r.headers.get("access-control-allow-origin", ""),
        "acac": page_r.headers.get("access-control-allow-credentials", ""),
    }
    res["cookie_issues"] = _cookie_issues(page_r.set_cookies)

    if save_dir:
        os.makedirs(os.path.join(save_dir, "js"), exist_ok=True)
        with open(os.path.join(save_dir, "index.html"), "wb") as f:
            f.write(page_r.body)

    visible = " ".join(p.text)
    res["text"] = analyze_text(visible)
    res["company_mentions"] = find_company_mentions(visible)
    res["addresses"] = [a.to_dict() for a in find_addresses(html, page_r.url)]

    # script: inline + same-site (stesso host o sottodomini)
    sources: list[tuple[str, str]] = [
        (f"inline#{i + 1}", c) for i, c in enumerate(p.inline) if c.strip()
    ]
    fetched = 0
    for src in p.scripts:
        full = urllib.parse.urljoin(page_r.url, src)
        sh = urllib.parse.urlparse(full).netloc
        if not (sh == host or sh.endswith("." + host.removeprefix("www."))):
            continue
        if fetched >= max_js:
            break
        r = http.get(full)
        fetched += 1
        if r.ok:
            name = urllib.parse.urlparse(full).path.rsplit("/", 1)[-1] or full
            res["js_files"].append(
                {"url": full, "size": len(r.body), "sha256": sha256_bytes(r.body)}
            )
            sources.append((name, r.text))
            if save_dir:
                safe = re.sub(r"[^\w.-]", "_", name)[:80]
                with open(os.path.join(save_dir, "js", safe), "wb") as f:
                    f.write(r.body)
            if (
                r.headers.get("access-control-allow-origin") == "*"
                and not res["cors"]["acao"]
            ):
                res["cors"] = {
                    "acao": "*",
                    "acac": r.headers.get("access-control-allow-credentials", ""),
                }

    addrs = {(a["family"], a["address"].lower()): a for a in res["addresses"]}
    for name, code in sources:
        js = analyze_js(name, code)
        res["random_hits"] += [{**h, "file": name} for h in js["random_hits"]]
        res["uploads"] = res["uploads"] or js["uploads"]
        for e in js["feed"]:
            if e not in res["feed"]:
                res["feed"].append(e)
        for a in find_addresses(code, name):
            addrs.setdefault((a.family, a.address.lower()), a.to_dict())
    res["addresses"] = list(addrs.values())

    # endpoint e pagine che il sito stesso cita (solo GET, stesso host): qui compaiono spesso gli indirizzi di deposito
    res["endpoints"], res["pages"], res["endpoints_skipped"] = [], [], 0
    if discover_enabled:
        d = discover(
            http,
            page_r.url,
            sources,
            p.links,
            [j["url"] for j in res["js_files"]],
            progress=progress,
        )
        res["endpoints"], res["pages"], res["endpoints_skipped"] = (
            d["endpoints"],
            d["pages"],
            d["skipped"],
        )
        for a in d["addresses"]:
            addrs.setdefault((a["family"], a["address"].lower()), a)
        res["addresses"] = list(addrs.values())

    # pagine legali
    cands: list[str] = []
    for href in p.links:
        if LEGAL_HREF.search(href):
            full = urllib.parse.urljoin(page_r.url, href)
            if urllib.parse.urlparse(full).netloc == host and full not in cands:
                cands.append(full)
    res["legal_links_found"] = bool(cands)
    if not cands:
        base = f"{urllib.parse.urlparse(page_r.url).scheme}://{host}"
        cands = [base + c for c in LEGAL_COMMON[:3]]
    for full in cands[:5]:
        r = http.get(full)
        if r.ok:
            t = " ".join(parse_html(r.text).text)
            res["legal_pages"].append({"url": full, "chars": len(t)})

    if res["locale_hint"] is None:
        for u in (
            [lp["url"] for lp in res["legal_pages"]]
            + [e["url"] for e in res["pages"]]
            + [e["url"] for e in res["endpoints"]]
        ):
            m = URL_LANG_RE.search(u)
            if m:
                lang = (m.group(1) or m.group(2) or "").lower()
                if lang in LANG_TO_COUNTRY:
                    res["locale_hint"] = {
                        "lang": lang,
                        "country": LANG_TO_COUNTRY[lang],
                        "source": "url",
                    }
                    break
    return res
