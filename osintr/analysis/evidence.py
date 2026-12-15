"""Archivio prove verificabile (concetto Bellingcat auto-archiver).

Bundle locale per scansione dominio: snapshot HTML homepage, header
redatti, URL finale/redirect, timestamp UTC+locale, screenshot urlscan
solo se davvero disponibile via API (mai fingere uno screenshot),
manifest JSON con hash SHA-256 di ogni file e catena di custodia
semplice (chi/quando/come). ``verify_evidence_bundle`` ricalcola gli
hash e segnala manomissioni/file mancanti/extra.

Sicurezza: niente cookie/token/segreti nel bundle (header sensibili
redatti, query sensibili rimosse dagli URL salvati), dimensione
limitata e dichiarata, nomi file sicuri.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from ..ports.http import HttpClient
from ..sources.cache import redact_headers
from ..sources._common import get_response, response_status, response_text

MAX_HTML_BYTES = 2_000_000
MAX_SCREENSHOT_BYTES = 5_000_000
_SENSITIVE_QUERY = re.compile(
    r"(?i)(key|token|password|secret|auth|session|signature|sig)="
)


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._+-]", "_", value)[:80] or "target"


def _clean_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    kept = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parts.query)
        if not _SENSITIVE_QUERY.match(k + "=")
    ]
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(kept), "")
    )


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_evidence_bundle(
    http: HttpClient,
    domain: str,
    output_dir: str | Path,
    *,
    case_ref: str = "",
    analyst: str = "",
    urlscan_api_key: str | None = None,
    urlscan_screenshot_url: str | None = None,
    archived_homepage: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Crea il bundle prove per un dominio. Ritorna riferimento+hash."""

    stamp = datetime.now(timezone.utc)
    local_stamp = datetime.now().astimezone()
    bundle_dir = (
        Path(output_dir)
        / "evidenze"
        / f"{_safe_name(case_ref + '_' if case_ref else '')}{_safe_name(domain)}"
        f"_{stamp.strftime('%Y%m%d_%H%M%S')}"
    )
    bundle_dir.mkdir(parents=True, exist_ok=True)

    files: list[dict[str, Any]] = []
    notes: list[str] = []

    def store(name: str, data: bytes, kind: str, source: str) -> None:
        path = bundle_dir / name
        path.write_bytes(data)
        files.append(
            {
                "file": name,
                "kind": kind,
                "source": source,
                "bytes": len(data),
                "sha256": _sha256(data),
            }
        )

    homepage: dict[str, Any] = {"requested": f"https://{domain}"}
    html_bytes = b""
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            response = get_response(http, url)
        except Exception as exc:
            homepage[f"{scheme}_error"] = type(exc).__name__
            continue
        status = response_status(response)
        homepage[f"{scheme}_status"] = status
        if status == 0:
            homepage[f"{scheme}_error"] = str(
                getattr(response, "error", "") or "richiesta bloccata"
            )
            continue
        final_url = _clean_url(str(getattr(response, "url", url) or url))
        homepage.update(
            {
                "final_url": final_url,
                "status_code": status,
                "redirected": final_url.rstrip("/") != url.rstrip("/"),
                "headers_redacted": redact_headers(
                    getattr(response, "headers", {}) or {}
                ),
            }
        )
        raw = bytes(getattr(response, "body", b"") or b"")
        if len(raw) > MAX_HTML_BYTES:
            notes.append(
                f"HTML homepage troncato a {MAX_HTML_BYTES} byte "
                f"(originale {len(raw)} byte): limite dichiarato del bundle"
            )
            raw = raw[:MAX_HTML_BYTES]
        html_bytes = raw
        store("homepage.html", raw, "snapshot_html", final_url)
        store(
            "homepage_headers.json",
            json.dumps(homepage, ensure_ascii=False, indent=2).encode("utf-8"),
            "header_redatti",
            final_url,
        )
        break
    archived_meta: dict[str, Any] | None = None
    if not html_bytes and archived_homepage and archived_homepage.get("available"):
        snapshot_url = str(archived_homepage.get("snapshot_url") or "")
        # Wayback: scarica la copia id_ (HTML originale archiviato);
        # urlscan: DOM pubblico esistente. Solo host archivio noti.
        fetch_url = snapshot_url
        if archived_homepage.get("source") == "wayback":
            fetch_url = re.sub(r"(/web/\d{14})(?:id_)?/", r"\1id_/", snapshot_url, count=1)
        elif archived_homepage.get("source") == "urlscan":
            fetch_url = str(archived_homepage.get("dom_url") or snapshot_url)
        host = urllib.parse.urlsplit(fetch_url).hostname or ""
        if host in {"web.archive.org", "urlscan.io"}:
            try:
                headers = {"API-Key": urlscan_api_key} if urlscan_api_key and host == "urlscan.io" else None
                response = get_response(http, fetch_url, headers=headers)
                raw = bytes(getattr(response, "body", b"") or b"")
                if not raw:
                    raw = response_text(response).encode("utf-8", "replace")
                if response_status(response) == 200 and raw:
                    if len(raw) > MAX_HTML_BYTES:
                        notes.append("snapshot archiviato troncato al limite bundle, dichiarato")
                        raw = raw[:MAX_HTML_BYTES]
                    archived_meta = {
                        "source": archived_homepage.get("source"),
                        "source_label": archived_homepage.get("source_label"),
                        "snapshot_url": _clean_url(snapshot_url),
                        "fetched_url": _clean_url(fetch_url),
                        "original_url": archived_homepage.get("original_url"),
                        "snapshot_at": archived_homepage.get("snapshot_at"),
                        "snapshot_date": archived_homepage.get("snapshot_date"),
                        "age_days": archived_homepage.get("age_days"),
                        "age_label": archived_homepage.get("age_label"),
                        "html_sha256_at_scan": archived_homepage.get("html_sha256"),
                        "html_sha256_in_bundle": _sha256(raw),
                        "limit": "contenuto archiviato alla data indicata: non prova la homepage attuale",
                    }
                    store("archived_homepage.html", raw, "snapshot_html_archiviato", _clean_url(fetch_url))
                    store(
                        "archived_homepage.json",
                        json.dumps(archived_meta, ensure_ascii=False, indent=2).encode("utf-8"),
                        "metadati_snapshot_archiviato",
                        _clean_url(snapshot_url),
                    )
                    notes.append(
                        "homepage diretta non scaricabile: bundle contiene "
                        "snapshot archiviato dichiarato con fonte/data/hash"
                    )
                else:
                    notes.append(f"snapshot archiviato non riscaricabile nel bundle: HTTP {response_status(response)}")
            except Exception as exc:
                notes.append(f"snapshot archiviato non riscaricabile nel bundle: {type(exc).__name__}")
        else:
            notes.append("snapshot archiviato con host non consentito: non incluso nel bundle")
    if not html_bytes and archived_meta is None:
        notes.append(
            "homepage non scaricabile al momento del bundle: snapshot "
            "assente, dichiarato nel manifest (nessuna prova inventata)"
        )

    # Screenshot: solo urlscan reale. Se il chiamante passa l'URL
    # screenshot di una scansione urlscan esistente (con chiave), lo
    # scarichiamo; altrimenti lo dichiariamo assente.
    screenshot_status = "assente: nessuno screenshot urlscan disponibile"
    if urlscan_screenshot_url:
        try:
            headers = {"API-Key": urlscan_api_key} if urlscan_api_key else None
            response = get_response(http, urlscan_screenshot_url, headers=headers)
            body = bytes(getattr(response, "body", b"") or b"")
            if response_status(response) == 200 and body[:8] == b"\x89PNG\r\n\x1a\n":
                if len(body) > MAX_SCREENSHOT_BYTES:
                    notes.append("screenshot urlscan oltre il limite, non salvato")
                    screenshot_status = "presente su urlscan ma oltre limite bundle"
                else:
                    store(
                        "screenshot_urlscan.png",
                        body,
                        "screenshot_urlscan",
                        _clean_url(urlscan_screenshot_url),
                    )
                    screenshot_status = "salvato da urlscan"
            else:
                screenshot_status = (
                    f"urlscan screenshot non scaricabile (HTTP {response_status(response)})"
                )
        except Exception as exc:
            screenshot_status = f"urlscan screenshot errore ({type(exc).__name__})"
    elif not urlscan_api_key:
        screenshot_status = (
            "assente: senza chiave urlscan non si sottomettono scansioni; "
            "nessuno screenshot finto nel bundle"
        )

    manifest: dict[str, Any] = {
        "bundle_version": 1,
        "target": domain,
        "case_ref": case_ref or None,
        "created_utc": stamp.isoformat(),
        "created_local": local_stamp.isoformat(),
        "method": (
            "fetch diretto homepage via client HTTP osintr (redirect "
            "validati, header sensibili redatti) + screenshot urlscan "
            "solo se disponibile"
        ),
        "custody": {
            "collected_by": analyst or "osintr (analista non dichiarato)",
            "collected_at_utc": stamp.isoformat(),
            "tool": "osintr --evidence-bundle",
            "note": (
                "Catena di custodia semplice: gli hash nel manifest "
                "provano l'integrita' dei file dal momento della "
                "raccolta; non provano da soli l'autenticita' della fonte."
            ),
        },
        "homepage": homepage,
        "archived_homepage": archived_meta,
        "screenshot": screenshot_status,
        "limits": {
            "max_html_bytes": MAX_HTML_BYTES,
            "max_screenshot_bytes": MAX_SCREENSHOT_BYTES,
        },
        "notes": notes,
        "files": files,
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, indent=2, sort_keys=True
    ).encode("utf-8")
    (bundle_dir / "manifest.json").write_bytes(manifest_bytes)
    manifest_hash = _sha256(manifest_bytes)
    # Hash del manifest anche in file separato: manomettere un file e
    # riscrivere il manifest cambia questo hash.
    (bundle_dir / "manifest.sha256").write_text(
        f"{manifest_hash}  manifest.json\n", encoding="utf-8"
    )
    return {
        "bundle_dir": str(bundle_dir),
        "manifest": str(bundle_dir / "manifest.json"),
        "manifest_sha256": manifest_hash,
        "files": files,
        "screenshot": screenshot_status,
        "notes": notes,
        "created_utc": stamp.isoformat(),
    }


def verify_evidence_bundle(bundle_dir: str | Path) -> dict[str, Any]:
    """Ricalcola gli hash: ok / manomesso / mancante / extra."""

    root = Path(bundle_dir)
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        return {
            "ok": False,
            "bundle_dir": str(root),
            "problems": ["manifest.json mancante: bundle non verificabile"],
            "checked": 0,
        }
    manifest_bytes = manifest_path.read_bytes()
    problems: list[str] = []
    hash_file = root / "manifest.sha256"
    if hash_file.is_file():
        recorded = hash_file.read_text(encoding="utf-8").split()[0]
        if recorded != _sha256(manifest_bytes):
            problems.append(
                "manifest.json manomesso: hash diverso da manifest.sha256"
            )
    else:
        problems.append("manifest.sha256 mancante: integrita' manifest non provata")
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except ValueError:
        return {
            "ok": False,
            "bundle_dir": str(root),
            "problems": problems + ["manifest.json non e' JSON valido"],
            "checked": 0,
        }
    checked = 0
    listed: set[str] = set()
    for entry in manifest.get("files") or []:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("file") or "")
        listed.add(name)
        path = root / name
        if not path.is_file():
            problems.append(f"file mancante: {name}")
            continue
        checked += 1
        actual = _sha256(path.read_bytes())
        if actual != str(entry.get("sha256") or ""):
            problems.append(f"file manomesso (hash diverso): {name}")
    for path in sorted(root.iterdir()):
        if path.is_file() and path.name not in listed | {
            "manifest.json",
            "manifest.sha256",
        }:
            problems.append(f"file extra non nel manifest: {path.name}")
    return {
        "ok": not problems,
        "bundle_dir": str(root),
        "target": manifest.get("target"),
        "created_utc": manifest.get("created_utc"),
        "checked": checked,
        "problems": problems,
    }


__all__ = ["create_evidence_bundle", "verify_evidence_bundle"]
