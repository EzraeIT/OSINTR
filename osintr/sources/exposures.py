"""Check esposizioni mirati (concetto nuclei, reimplementazione selettiva).

Solo ricognizione leggera su target pubblico: richieste GET limitate
a percorsi noti, bucket existence-only, fingerprint stack/WAF/
analytics/favicon. Metodo dichiarato in output.

SICUREZZA/REDAZIONE: per .env/.git/config/backup si prova SOLO
l'esistenza (status, tipo, dimensione, hash SHA-256, prima riga
mascherata): il contenuto segreto non viene mai scaricato per intero
ne' mostrato, salvato o loggato. Nessuna verifica live di segreti,
nessun download di oggetti da bucket, nessuna rivendicazione di
sottodomini takeover: solo segnalazione del rischio.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping, Sequence

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    get_response,
    ok_result,
    response_status,
    response_text,
)

SOURCE_ID = "exposures"
MAX_BODY_CHARS = 200_000

# (percorso, codice finding, classe) — classe: forte/media/debole.
EXPOSURE_PATHS: tuple[tuple[str, str, str], ...] = (
    ("/.env", "WEB_ENV_EXPOSED", "forte"),
    ("/.git/HEAD", "WEB_GIT_EXPOSED", "forte"),
    ("/backup.zip", "WEB_BACKUP_EXPOSED", "forte"),
    ("/backup.sql", "WEB_BACKUP_EXPOSED", "forte"),
    ("/wp-config.php.bak", "WEB_BACKUP_EXPOSED", "forte"),
    ("/config.php.bak", "WEB_BACKUP_EXPOSED", "forte"),
    ("/phpinfo.php", "WEB_PHPINFO_EXPOSED", "media"),
    ("/.DS_Store", "WEB_DS_STORE", "media"),
    ("/server-status", "WEB_SERVER_STATUS", "media"),
    ("/admin", "WEB_ADMIN_PANEL", "debole"),
    ("/wp-admin", "WEB_ADMIN_PANEL", "debole"),
    ("/phpmyadmin", "WEB_ADMIN_PANEL", "debole"),
)

# Servizi takeover noti: suffisso CNAME -> fingerprint risposta.
TAKEOVER_SERVICES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("github.io", "GitHub Pages", ("there isn't a github pages site here",)),
    ("s3.amazonaws.com", "Amazon S3", ("nosuchbucket", "the specified bucket does not exist")),
    ("herokuapp.com", "Heroku", ("no such app", "heroku | no such app")),
    ("azurewebsites.net", "Azure App Service", ("404 web site not found",)),
    ("cloudapp.net", "Azure", ("404 web site not found",)),
    ("myshopify.com", "Shopify", ("sorry, this shop is currently unavailable",)),
    ("fastly.net", "Fastly", ("fastly error: unknown domain",)),
    ("ghost.io", "Ghost", ("the thing you were looking for is no longer here",)),
    ("surge.sh", "Surge", ("project not found",)),
    ("bitbucket.io", "Bitbucket Pages", ("repository not found",)),
    ("pantheonsite.io", "Pantheon", ("the gods are wise",)),
    ("wordpress.com", "WordPress.com", ("do you want to register",)),
    ("tumblr.com", "Tumblr", ("whatever you were looking for doesn't currently exist",)),
    ("netlify.app", "Netlify", ("not found - request id",)),
    ("vercel.app", "Vercel", ("deployment_not_found", "the deployment could not be found")),
)

_GENERIC_LABELS = {
    "www", "mail", "shop", "store", "blog", "test", "demo", "app",
    "web", "site", "home", "info", "cloud", "server", "host",
    "backup", "files", "data", "media", "static", "assets",
}

_ANALYTICS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("google_analytics_ga4", re.compile(r"\bG-[A-Z0-9]{8,12}\b")),
    ("google_analytics_ua", re.compile(r"\bUA-\d{4,10}-\d{1,4}\b")),
    ("google_tag_manager", re.compile(r"\bGTM-[A-Z0-9]{5,9}\b")),
    ("meta_pixel", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")),
    ("tiktok_pixel", re.compile(r"ttq\.load\(\s*['\"]([A-Z0-9]{10,30})['\"]")),
    ("yandex_metrika", re.compile(r"ym\(\s*(\d{6,10})\s*,")),
    ("hotjar", re.compile(r"hjid\s*[:=]\s*(\d{5,10})")),
)

_STACK_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("WordPress", ("wp-content/", "wp-includes/", "/wp-json")),
    ("Joomla", ("/media/jui/", "joomla!")),
    ("Drupal", ("/sites/default/files", "drupal-settings-json")),
    ("Shopify", ("cdn.shopify.com", "shopify.theme")),
    ("Wix", ("static.wixstatic.com", "wix.com")),
    ("Squarespace", ("squarespace.com", "static1.squarespace")),
    ("Webflow", ("webflow.io", "data-wf-page")),
    ("Laravel", ("laravel_session",)),
    ("Django", ("csrftoken", "django")),
    ("Next.js", ("__next_data__", "/_next/static")),
    ("Nuxt", ("__nuxt__", "/_nuxt/")),
    ("React", ("data-reactroot", "react-dom")),
    ("Vue.js", ("data-v-app", "vue.js")),
    ("Angular", ("ng-version", "angular")),
    ("Bootstrap", ("bootstrap.min.css", "bootstrap.bundle")),
    ("jQuery", ("jquery.min.js", "jquery-")),
)

_WAF_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Cloudflare", ("cf-ray", "cloudflare")),
    ("Sucuri", ("x-sucuri-id", "sucuri")),
    ("Akamai", ("akamai", "x-akamai")),
    ("Imperva/Incapsula", ("incapsula", "x-iinfo", "visid_incap")),
    ("AWS WAF/CloudFront", ("x-amz-cf-id", "cloudfront")),
    ("Fastly", ("x-served-by", "fastly")),
)


def _headers_lower(response: Any) -> dict[str, str]:
    headers = getattr(response, "headers", {}) or {}
    return {str(k).lower(): str(v) for k, v in dict(headers).items()}


def _masked_first_line(text: str) -> str:
    """Prima riga con valori mascherati: prova senza rivelare segreti."""
    line = (text.strip().splitlines() or [""])[0][:120]
    if "=" in line:
        key, _, _value = line.partition("=")
        return f"{key.strip()}=[...redatto...]"
    if line.startswith("ref:"):
        return "ref: [...redatto...]"
    return re.sub(r"[A-Za-z0-9_\-]{12,}", "[...]", line)


def _is_spa_fallback(text: str, headers: Mapping[str, str]) -> bool:
    lowered = text[:500].lower()
    return "<!doctype html" in lowered or "<html" in lowered


def _path_exposed(path: str, status: int, text: str,
                  headers: Mapping[str, str]) -> bool:
    if path in ("/admin", "/wp-admin", "/phpmyadmin"):
        return status in (200, 401, 403)
    if status != 200 or not text.strip():
        return False
    if path == "/.env":
        return bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", text)) and not _is_spa_fallback(text, headers)
    if path == "/.git/HEAD":
        return text.strip().startswith("ref:")
    if path.endswith((".zip", ".sql", ".bak")):
        return not _is_spa_fallback(text, headers)
    if path == "/phpinfo.php":
        return "phpinfo()" in text.lower() or "php version" in text.lower()
    if path == "/.DS_Store":
        return "bud1" in text[:16].lower() or not _is_spa_fallback(text, headers)
    if path == "/server-status":
        return "apache server status" in text.lower()
    return not _is_spa_fallback(text, headers)


def check_paths(http: HttpClient, domain: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for path, code, strength in EXPOSURE_PATHS:
        response = get_response(http, f"https://{domain}{path}")
        status = response_status(response)
        text = response_text(response)[:MAX_BODY_CHARS] if status else ""
        headers = _headers_lower(response)
        exposed = _path_exposed(path, status, text, headers)
        entry: dict[str, Any] = {
            "path": path, "status": status, "exposed": exposed,
            "finding_code": code if exposed else None,
            "strength": strength,
            "content_type": headers.get("content-type", ""),
            "size_bytes": len(text.encode("utf-8", "replace")) if text else 0,
        }
        if exposed:
            entry["sha256"] = hashlib.sha256(text.encode()).hexdigest()
            entry["evidence_masked"] = _masked_first_line(text)
            entry["_note"] = ("contenuto NON scaricato/mostrato: solo "
                              "esistenza, hash e prima riga mascherata")
        results.append(entry)
    # Directory listing sulla homepage/percorsi comuni.
    for path in ("/", "/uploads/", "/files/", "/backup/"):
        response = get_response(http, f"https://{domain}{path}")
        status = response_status(response)
        text = response_text(response)[:MAX_BODY_CHARS] if status else ""
        if status == 200 and re.search(r"(?i)index of\s*/", text):
            results.append({
                "path": path, "status": status, "exposed": True,
                "finding_code": "WEB_DIR_LISTING", "strength": "media",
                "content_type": _headers_lower(response).get("content-type", ""),
                "size_bytes": len(text.encode()),
                "sha256": hashlib.sha256(text.encode()).hexdigest(),
                "evidence_masked": "Index of [...]",
                "_note": "elenco directory pubblico; contenuto non scaricato",
            })
    return results


def check_takeover(http: HttpClient,
                   hosts: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for entry in hosts:
        host = str(entry.get("host") or "")
        for cname in entry.get("cname") or []:
            target = str(cname).lower().rstrip(".")
            for suffix, service, fingerprints in TAKEOVER_SERVICES:
                if not (target == suffix or target.endswith("." + suffix)):
                    continue
                response = get_response(http, f"https://{host}/")
                status = response_status(response)
                text = response_text(response)[:MAX_BODY_CHARS].lower() if status else ""
                matched = [fp for fp in fingerprints if fp in text]
                findings.append({
                    "host": host, "cname": target, "service": service,
                    "status": status,
                    "takeover_risk": bool(matched),
                    "fingerprint": matched[0] if matched else None,
                    "_note": ("CNAME verso servizio noto con risposta "
                              "'non rivendicato': rischio takeover da "
                              "verificare; nessuna rivendicazione tentata"
                              if matched else
                              "CNAME verso servizio noto, nessuna "
                              "fingerprint di abbandono rilevata"),
                })
    return findings


def bucket_candidates(domain: str) -> list[str]:
    label = domain.split(".")[0].lower()
    label = re.sub(r"[^a-z0-9\-]", "-", label).strip("-")
    if len(label) < 4 or label in _GENERIC_LABELS:
        return []
    names = [label, f"{label}-backup", f"backup-{label}",
             f"{label}-uploads", f"{label}-assets", f"{label}-storage",
             f"{label}-files", f"{label}-media"]
    return list(dict.fromkeys(names))


def check_buckets(http: HttpClient, domain: str) -> list[dict[str, Any]]:
    """Existence-only: status, mai download oggetti ne' elenco chiavi."""
    results: list[dict[str, Any]] = []
    for name in bucket_candidates(domain):
        for provider, url in (
            ("Amazon S3", f"https://{name}.s3.amazonaws.com/"),
            ("Google Cloud Storage", f"https://storage.googleapis.com/{name}/"),
            ("Azure Blob", f"https://{name}.blob.core.windows.net/"),
        ):
            response = get_response(http, url)
            status = response_status(response)
            if status in (0, 404):
                continue
            text = response_text(response)[:50_000] if status else ""
            public_listing = status == 200 and (
                "listbucketresult" in text.lower()
                or "<enumerationresults" in text.lower()
            )
            results.append({
                "bucket": name, "provider": provider, "status": status,
                "exists": status in (200, 403),
                "public_listing": public_listing,
                "_note": ("listing pubblico: contenuto NON scaricato"
                          if public_listing else
                          "bucket esistente ma non pubblico (403) o "
                          "risposta da verificare; nessun download"),
            })
    return results


def fingerprint_site(http: HttpClient, domain: str) -> dict[str, Any]:
    response = get_response(http, f"https://{domain}/")
    status = response_status(response)
    text = response_text(response)[:MAX_BODY_CHARS] if status else ""
    headers = _headers_lower(response)
    haystack = (text + " " + " ".join(f"{k}: {v}" for k, v in headers.items())).lower()

    analytics: dict[str, list[str]] = {}
    for kind, pattern in _ANALYTICS_PATTERNS:
        values = sorted({m if isinstance(m, str) else m for m in pattern.findall(text)})
        values = [v for v in values if v]
        if values:
            analytics[kind] = values
    stack = [name for name, signs in _STACK_SIGNATURES
             if any(sign in haystack for sign in signs)]
    generator = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
        text, re.I)
    waf = [name for name, signs in _WAF_SIGNATURES
           if any(sign in haystack for sign in signs)]

    favicon_sha256 = None
    favicon_mmh3 = None
    fav = get_response(http, f"https://{domain}/favicon.ico")
    if response_status(fav) == 200:
        body = getattr(fav, "body", b"") or b""
        if isinstance(body, str):
            body = body.encode()
        if body:
            favicon_sha256 = hashlib.sha256(body).hexdigest()
            try:
                from ..infrastructure.favicon import favicon_hash
                favicon_mmh3 = favicon_hash(body)
            except Exception:
                favicon_mmh3 = None

    return {
        "status": status,
        "server": headers.get("server", ""),
        "x_powered_by": headers.get("x-powered-by", ""),
        "generator": generator.group(1) if generator else "",
        "stack": stack,
        "waf_cdn": waf,
        "analytics_ids": analytics,
        "favicon_sha256": favicon_sha256,
        "favicon_mmh3": favicon_mmh3,
        "_note": ("ID analytics condivisi tra domini = correlazione forte; "
                  "stack/WAF/favicon comuni = debole (template/CDN diffusi)"),
    }


def exposures(
    http: HttpClient,
    domain: str,
    *,
    surface_hosts: Sequence[Mapping[str, Any]] = (),
) -> SourceResult[dict[str, Any]]:
    """Check esposizioni completo per un dominio (leggero, redatto)."""
    domain = (domain or "").strip().lower().rstrip(".")
    paths = check_paths(http, domain)
    takeover = check_takeover(http, surface_hosts)
    buckets = check_buckets(http, domain)
    fingerprint = fingerprint_site(http, domain)
    exposed_paths = [p for p in paths if p["exposed"]]
    data = {
        "domain": domain,
        "paths": paths,
        "exposed_paths": exposed_paths,
        "exposed_count": len(exposed_paths),
        "takeover": takeover,
        "takeover_risk_count": sum(1 for t in takeover if t["takeover_risk"]),
        "buckets": buckets,
        "public_bucket_count": sum(1 for b in buckets if b["public_listing"]),
        "fingerprint": fingerprint,
        "method": (
            "GET limitate a percorsi noti su target pubblico; .env/.git/"
            "backup: solo esistenza+hash+prima riga mascherata, contenuto "
            "segreto mai scaricato/mostrato; bucket existence-only senza "
            "download; takeover solo segnalazione, nessuna rivendicazione; "
            "nessuna verifica live di segreti."
        ),
    }
    return ok_result(SOURCE_ID, data)
