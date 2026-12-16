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
BUNDLE_VERSION = 2
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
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


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def _integrity_root(files: list[Mapping[str, Any]]) -> str:
    """Hash radice deterministico sulle voci file (nome/dimensione/hash)."""
    canonical = [
        {
            "file": str(entry.get("file") or ""),
            "bytes": entry.get("bytes"),
            "sha256": str(entry.get("sha256") or ""),
        }
        for entry in sorted(files, key=lambda e: str(e.get("file") or ""))
    ]
    return _sha256(
        json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )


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
    base_dir = Path(output_dir) / "evidenze"
    base_dir.mkdir(parents=True, exist_ok=True)
    stem = (
        f"{_safe_name(case_ref + '_' if case_ref else '')}{_safe_name(domain)}"
        f"_{stamp.strftime('%Y%m%d_%H%M%S_%f')}"
    )
    bundle_dir = base_dir / stem
    suffix = 2
    while True:
        try:
            bundle_dir.mkdir(parents=False, exist_ok=False)
            break
        except FileExistsError:
            bundle_dir = base_dir / f"{stem}_{suffix}"
            suffix += 1

    files: list[dict[str, Any]] = []
    notes: list[str] = []

    def store(name: str, data: bytes, kind: str, source: str) -> None:
        path = bundle_dir / name
        _atomic_write(path, data)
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
        try:
            host = urllib.parse.urlsplit(fetch_url).hostname or ""
        except ValueError:
            host = ""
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
                        "original_url": _clean_url(str(archived_homepage.get("original_url") or "")),
                        "snapshot_at": archived_homepage.get("snapshot_at"),
                        "snapshot_date": archived_homepage.get("snapshot_date"),
                        "age_days": archived_homepage.get("age_days"),
                        "age_label": archived_homepage.get("age_label"),
                        "html_sha256_at_scan": archived_homepage.get("html_sha256"),
                        "html_sha256_in_bundle": _sha256(raw),
                        "html_matches_scan": (
                            _sha256(raw) == archived_homepage.get("html_sha256")
                        ),
                        "content_fingerprint": archived_homepage.get(
                            "content_fingerprint"
                        ),
                        "archive_history": archived_homepage.get("archive_history"),
                        "content_comparison": archived_homepage.get(
                            "content_comparison"
                        ),
                        "limit": "contenuto archiviato alla data indicata: non prova la homepage attuale",
                    }
                    if not archived_meta["html_matches_scan"]:
                        notes.append(
                            "HTML archiviato nel bundle diverso da quello "
                            "analizzato in scansione (troncamento o copia "
                            "cambiata): hash entrambi dichiarati"
                        )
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
            _shot = urllib.parse.urlsplit(urlscan_screenshot_url)
            if _shot.scheme != "https" or (_shot.hostname or "").lower() != "urlscan.io":
                raise ValueError("host screenshot non consentito")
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
        "bundle_version": BUNDLE_VERSION,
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
        "integrity": {
            "algorithm": "sha256",
            "file_count": len(files),
            "total_bytes": sum(int(entry["bytes"]) for entry in files),
            "root_sha256": _integrity_root(files),
            "external_anchor": (
                "conserva manifest_sha256 fuori dal bundle (report/caso): "
                "manifest.sha256 interno da solo non prova autenticita', "
                "perche' puo' essere riscritto insieme al manifest"
            ),
        },
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, indent=2, sort_keys=True
    ).encode("utf-8")
    _atomic_write(bundle_dir / "manifest.json", manifest_bytes)
    manifest_hash = _sha256(manifest_bytes)
    # Hash del manifest anche in file separato: manomettere un file e
    # riscrivere il manifest cambia questo hash.
    _atomic_write(
        bundle_dir / "manifest.sha256",
        f"{manifest_hash}  manifest.json\n".encode("utf-8"),
    )
    return {
        "bundle_dir": str(bundle_dir),
        "manifest": str(bundle_dir / "manifest.json"),
        "manifest_sha256": manifest_hash,
        "files": files,
        "screenshot": screenshot_status,
        "notes": notes,
        "created_utc": stamp.isoformat(),
        "integrity_root_sha256": manifest["integrity"]["root_sha256"],
    }



def verify_evidence_bundle(
    bundle_dir: str | Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Verifica offline rigorosa: struttura, hash, dimensioni, extra.

    ``expected_manifest_sha256`` e' l'ancora esterna (dal report/caso):
    senza, un manifest riscritto insieme a manifest.sha256 risulta
    coerente internamente ma non autentico, e viene dichiarato.
    """

    given = Path(bundle_dir)
    root = given.parent if given.name == "manifest.json" else given
    problems: list[str] = []
    warnings: list[str] = []
    result: dict[str, Any] = {
        "ok": False,
        "bundle_dir": str(root),
        "problems": problems,
        "warnings": warnings,
        "checked": 0,
        "manifest_sha256": None,
        "integrity_root_sha256": None,
        "external_anchor_checked": bool(expected_manifest_sha256),
    }
    if root.is_symlink() or not root.is_dir():
        problems.append("cartella bundle mancante o symlink: non verificabile")
        return result
    manifest_path = root / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        problems.append("manifest.json mancante o symlink: bundle non verificabile")
        return result
    try:
        manifest_bytes = manifest_path.read_bytes()
    except OSError as exc:
        problems.append(f"manifest.json non leggibile: {type(exc).__name__}")
        return result
    manifest_hash = _sha256(manifest_bytes)
    result["manifest_sha256"] = manifest_hash
    if expected_manifest_sha256:
        expected = str(expected_manifest_sha256).strip().lower()
        if not _HASH_RE.match(expected):
            problems.append("hash manifest atteso non valido (servono 64 hex)")
        elif expected != manifest_hash:
            problems.append(
                "manifest.json diverso dall'ancora esterna attesa: "
                "bundle sostituito o manomesso"
            )
    else:
        warnings.append(
            "ancora esterna non fornita: coerenza interna verificata, "
            "autenticita' del manifest non provata"
        )
    hash_file = root / "manifest.sha256"
    if hash_file.is_symlink() or not hash_file.is_file():
        problems.append("manifest.sha256 mancante o symlink: integrita' manifest non provata")
    else:
        try:
            parts = hash_file.read_text(encoding="utf-8").split()
        except (OSError, UnicodeDecodeError):
            parts = []
        if len(parts) != 2 or parts[1].lstrip("*") != "manifest.json" or not _HASH_RE.match(parts[0].lower()):
            problems.append("manifest.sha256 malformato")
        elif parts[0].lower() != manifest_hash:
            problems.append("manifest.json manomesso: hash diverso da manifest.sha256")
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        problems.append("manifest.json non e' JSON valido")
        return result
    if not isinstance(manifest, dict):
        problems.append("manifest.json non e' un oggetto JSON")
        return result
    version = manifest.get("bundle_version")
    if version not in (1, BUNDLE_VERSION):
        problems.append(f"bundle_version non supportata: {version!r}")
    entries = manifest.get("files")
    if not isinstance(entries, list):
        problems.append("manifest senza lista files valida")
        entries = []
    listed: set[str] = set()
    valid_entries: list[Mapping[str, Any]] = []
    checked = 0
    for entry in entries:
        if not isinstance(entry, Mapping):
            problems.append("voce manifest malformata: non e' un oggetto")
            continue
        name = entry.get("file")
        if (
            not isinstance(name, str)
            or not name
            or name != Path(name).name
            or name in {".", "..", "manifest.json", "manifest.sha256"}
            or "/" in name
            or "\\" in name
            or "\x00" in name
        ):
            problems.append(f"nome file manifest non sicuro: {name!r}")
            continue
        if name in listed:
            problems.append(f"file duplicato nel manifest: {name}")
            continue
        listed.add(name)
        digest = entry.get("sha256")
        size = entry.get("bytes")
        if not isinstance(digest, str) or not _HASH_RE.match(digest.lower()):
            problems.append(f"hash manifest non valido: {name}")
            continue
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            problems.append(f"dimensione manifest non valida: {name}")
            continue
        valid_entries.append(entry)
        path = root / name
        if path.is_symlink() or not path.is_file():
            problems.append(f"file mancante o symlink: {name}")
            continue
        try:
            actual_size = path.stat().st_size
            actual_hash = _sha256_file(path)
        except OSError as exc:
            problems.append(f"file non leggibile: {name} ({type(exc).__name__})")
            continue
        checked += 1
        if actual_size != size:
            problems.append(f"dimensione diversa dal manifest: {name}")
        if actual_hash != digest.lower():
            problems.append(f"file manomesso (hash diverso): {name}")
    # Extra ricorsivi: sottocartelle, symlink e file nascosti inclusi.
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if rel in {"manifest.json", "manifest.sha256"}:
            continue
        if path.is_symlink():
            problems.append(f"symlink extra non nel manifest: {rel}")
        elif path.is_dir():
            problems.append(f"cartella extra non nel manifest: {rel}")
        elif rel not in listed:
            problems.append(f"file extra non nel manifest: {rel}")
    if version == BUNDLE_VERSION:
        integrity = manifest.get("integrity")
        if not isinstance(integrity, Mapping):
            problems.append("manifest v2 senza sezione integrity")
        else:
            root_hash = _integrity_root(valid_entries)
            result["integrity_root_sha256"] = root_hash
            if integrity.get("algorithm") != "sha256":
                problems.append("algoritmo integrity non supportato")
            if integrity.get("file_count") != len(entries):
                problems.append("file_count integrity incoerente")
            if integrity.get("total_bytes") != sum(int(e["bytes"]) for e in valid_entries):
                problems.append("total_bytes integrity incoerente")
            if str(integrity.get("root_sha256") or "").lower() != root_hash:
                problems.append("root_sha256 integrity incoerente: voci manifest alterate")
    result.update(
        {
            "ok": not problems,
            "target": manifest.get("target"),
            "created_utc": manifest.get("created_utc"),
            "checked": checked,
            "file_count": len(entries),
        }
    )
    return result


__all__ = ["create_evidence_bundle", "verify_evidence_bundle"]
