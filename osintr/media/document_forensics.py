"""Forensics documenti locali: PDF, Office OOXML, immagini (stdlib).

- PDF: metadati Info (riuso ``pdf_metadata``), JavaScript/azioni,
  file incorporati, testo estraibile di base, incoerenze tra date.
- Office OOXML (docx/xlsx/pptx e varianti macro): core/app properties
  da ZIP/XML, presenza macro VBA (mai eseguite), link esterni,
  oggetti incorporati, revisioni.
- Immagini: EXIF esistente integrato nel rapporto documento.

Segnali prudenti: metadati e date sono dichiarati da chi ha prodotto
il file e possono essere falsificati; un segnale indica un documento
da verificare, non prova da solo un falso. Mai eseguire macro o JS.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
_IMAGE_EXT = {".jpg", ".jpeg", ".tif", ".tiff", ".png", ".webp", ".heic"}
_OOXML_EXT = {
    ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
    ".dotx", ".xltx", ".potx", ".dotm", ".xltm", ".potm",
}
_MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}
# Limiti anti zip-bomb/entity-expansion su documenti non fidati.
_MAX_XML_BYTES = 1024 * 1024
_MAX_PDF_STREAM_BYTES = 5 * 1024 * 1024


def _signal(signals: list, code: str, severity: str, detail: str) -> None:
    signals.append(
        {"code": code, "severity": severity, "confidence": "high", "detail": detail}
    )


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


def _pdf_streams_text(data: bytes) -> str:
    """Testo grezzo da stream decompressi (base, senza rendering)."""
    chunks: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        raw = match.group(1).strip(b"\r\n")
        try:
            raw = zlib.decompressobj().decompress(
                raw, _MAX_PDF_STREAM_BYTES + 1
            )[:_MAX_PDF_STREAM_BYTES]
        except zlib.error:
            pass
        # Stringhe mostrate (Tj/TJ): estrazione prudente delle parentesi.
        for text in re.findall(rb"\((?:\\.|[^()\\]){2,}\)", raw):
            chunks.append(text[1:-1].decode("latin-1", "replace"))
        if sum(len(c) for c in chunks) > 20000:
            break
    return " ".join(chunks)[:20000]


def analyze_pdf_bytes(data: bytes) -> dict[str, Any]:
    from .pdf_metadata import extract_pdf_metadata_from_bytes

    raw_metadata = extract_pdf_metadata_from_bytes(data)
    metadata = raw_metadata.get("metadata") if isinstance(raw_metadata, dict) else {}
    if not isinstance(metadata, dict):
        metadata = {}
    signals: list[dict[str, Any]] = []
    has_js = bool(re.search(rb"/JavaScript\b|/JS\s*[<(]", data))
    has_actions = bool(re.search(rb"/OpenAction\b|/AA\b|/Launch\b", data))
    embedded = sorted(
        {
            m.decode("latin-1", "replace")
            for m in re.findall(rb"/EmbeddedFile\b.*?/F\s*\(([^)]{1,120})\)", data, re.S)
        }
    )
    has_embedded = bool(re.search(rb"/EmbeddedFiles\b|/EmbeddedFile\b", data))
    urls = sorted({u.rstrip(".,;") for u in _URL_RE.findall(data.decode("latin-1", "replace"))})
    text = _pdf_streams_text(data)

    created = _parse_iso(metadata.get("creation_date"))
    modified = _parse_iso(metadata.get("modification_date"))
    if created and modified and modified < created:
        _signal(
            signals,
            "DOC_DATE_INCONSISTENT",
            "medium",
            f"data di modifica ({modified.date()}) precedente alla creazione "
            f"({created.date()}): metadati incoerenti o manipolati",
        )
    if has_js:
        _signal(signals, "DOC_PDF_JAVASCRIPT", "high",
                "JavaScript incorporato nel PDF (mai eseguito)")
    if has_actions:
        _signal(signals, "DOC_PDF_ACTIONS", "medium",
                "azioni automatiche all'apertura (OpenAction/AA/Launch)")
    if has_embedded:
        _signal(signals, "DOC_PDF_EMBEDDED", "medium",
                f"file incorporati nel PDF: {', '.join(embedded) or 'presenti'}")
    if not metadata.get("author") and not metadata.get("creator"):
        _signal(signals, "DOC_NO_AUTHOR", "low",
                "autore/creatore assenti nei metadati: provenienza debole")
    return {
        "kind": "pdf",
        "metadata": metadata,
        "has_javascript": has_js,
        "has_auto_actions": has_actions,
        "embedded_files": embedded,
        "has_embedded_files": has_embedded,
        "urls": urls[:100],
        "extractable_text_preview": text[:1000],
        "extractable_text_chars": len(text),
        "findings": signals,
    }


def _read_zip_member(zf: zipfile.ZipFile, name: str) -> bytes:
    """Lettura limitata di un membro ZIP (anti zip-bomb)."""
    info = zf.getinfo(name)
    if info.file_size > _MAX_XML_BYTES:
        raise zipfile.BadZipFile(f"membro {name} oltre il limite di lettura")
    with zf.open(info, "r") as handle:
        data = handle.read(_MAX_XML_BYTES + 1)
    if len(data) > _MAX_XML_BYTES:
        raise zipfile.BadZipFile(f"membro {name} oltre il limite di lettura")
    return data


def _xml_texts(zf: zipfile.ZipFile, name: str) -> dict[str, str]:
    try:
        data = _read_zip_member(zf, name)
        if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
            return {}  # DTD/entita': mai parsate da documenti non fidati
        root = ElementTree.fromstring(data)
    except (KeyError, ElementTree.ParseError, zipfile.BadZipFile):
        return {}
    out: dict[str, str] = {}
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if element.text and element.text.strip():
            out.setdefault(tag, element.text.strip())
    return out


def analyze_ooxml_bytes(data: bytes, ext: str = "") -> dict[str, Any]:
    signals: list[dict[str, Any]] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        names = zf.namelist()
    except zipfile.BadZipFile:
        return {
            "kind": "office",
            "error": "archivio OOXML non leggibile (ZIP corrotto o formato diverso)",
            "findings": [
                {"code": "DOC_UNREADABLE", "severity": "medium",
                 "confidence": "high", "detail": "file Office non leggibile come OOXML"}
            ],
        }
    core = _xml_texts(zf, "docProps/core.xml")
    app = _xml_texts(zf, "docProps/app.xml")
    macro_parts = [n for n in names if "vbaProject" in n or n.endswith(".bin") and "vba" in n.lower()]
    has_macro = bool(macro_parts) or ext in _MACRO_EXT
    embedded = [n for n in names if "/embeddings/" in n or "/oleObject" in n]
    revisions = [n for n in names if "revision" in n.lower() or "people" in n.lower()]
    external_links: set[str] = set()
    for name in names:
        if name.endswith(".rels"):
            try:
                content = _read_zip_member(zf, name).decode("utf-8", "replace")
            except (KeyError, zipfile.BadZipFile):
                continue
            if 'TargetMode="External"' in content:
                external_links.update(_URL_RE.findall(content))
    created = _parse_iso(core.get("created"))
    modified = _parse_iso(core.get("modified"))
    if created and modified and modified < created:
        _signal(signals, "DOC_DATE_INCONSISTENT", "medium",
                f"modifica ({modified.date()}) precedente alla creazione ({created.date()})")
    if has_macro:
        _signal(signals, "DOC_MACRO_PRESENT", "medium",
                "macro VBA presenti (mai eseguite): documento attivo, da aprire solo isolato")
    if external_links:
        _signal(signals, "DOC_EXTERNAL_LINKS", "medium",
                f"{len(external_links)} link esterni: il contenuto può cambiare da remoto")
    if has_macro and external_links:
        _signal(signals, "DOC_MACRO_EXTERNAL_LINKS", "high",
                "macro + link esterni: combinazione tipica di documenti malevoli o manipolati")
    if embedded:
        _signal(signals, "DOC_EMBEDDED_OBJECTS", "medium",
                f"oggetti incorporati: {', '.join(embedded[:5])}")
    if not core.get("creator") and not core.get("lastModifiedBy"):
        _signal(signals, "DOC_NO_AUTHOR", "low",
                "autore assente nelle proprietà del documento")
    return {
        "kind": "office",
        "core_properties": core,
        "app_properties": {k: app[k] for k in ("Application", "AppVersion", "Company") if k in app},
        "has_macro": has_macro,
        "macro_parts": macro_parts,
        "embedded_objects": embedded,
        "revision_parts": revisions,
        "external_links": sorted(external_links)[:100],
        "parts_count": len(names),
        "findings": signals,
    }


def analyze_document_file(path: str) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.is_file():
        raise ValueError(f"file non trovato: {path}")
    data = file_path.read_bytes()
    ext = file_path.suffix.lower()
    result: dict[str, Any] = {
        "file": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "extension": ext,
        "limits": (
            "Metadati/date dichiarati dal produttore del file, falsificabili; "
            "segnali da corroborare, non prova di falso. Macro/JS mai eseguiti."
        ),
    }
    if ext == ".pdf" or data[:5] == b"%PDF-":
        result.update(analyze_pdf_bytes(data))
    elif ext in _OOXML_EXT or data[:2] == b"PK":
        result.update(analyze_ooxml_bytes(data, ext))
    elif ext in _IMAGE_EXT:
        from .exif_local import extract_exif_from_bytes

        result["kind"] = "image"
        result["exif"] = extract_exif_from_bytes(data)
        result["findings"] = []
    else:
        result["kind"] = "sconosciuto"
        result["findings"] = []
        result["note"] = (
            "Formato non supportato dalla forensics documenti "
            "(PDF, Office OOXML, immagini EXIF); registrato solo hash/dimensione."
        )
    return result
