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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .safe_metadata import clean_metadata_text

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
# Oltre: hash/dimensione registrati, analisi metadati dichiarata non
# eseguita invece di caricare tutto in memoria sul telefono.
MAX_DOCUMENT_BYTES = 128 * 1024 * 1024
_MAX_ZIP_MEMBERS = 10000
_MAX_REL_PARTS = 256


def _signal(signals: list, code: str, severity: str, detail: str) -> None:
    signals.append(
        {"code": code, "severity": severity, "confidence": "high", "detail": detail}
    )


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        pass
    from ..domain.timeparse import parse_iso_datetime

    try:
        return parse_iso_datetime(text)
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


def _pdf_names_normalized(data: bytes) -> bytes:
    """Decodifica escape esadecimali nei nomi PDF (/J#61vaScript).

    Senza, un PDF puo' nascondere /JavaScript o /OpenAction alla
    ricerca testuale scrivendoli con escape #xx, validi per specifica.
    """
    def _sub(match: re.Match[bytes]) -> bytes:
        try:
            return bytes([int(match.group(1), 16)])
        except ValueError:
            return match.group(0)

    return re.sub(rb"#([0-9A-Fa-f]{2})", _sub, data)


def _future_date_signal(signals: list, label: str, value: datetime | None) -> None:
    if value is None:
        return
    aware = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if aware > datetime.now(timezone.utc) + timedelta(days=1):
        _signal(
            signals,
            "DOC_DATE_FUTURE",
            "low",
            f"{label} nel futuro ({aware.date()}): orologio errato o "
            "metadati manipolati, da corroborare",
        )


def analyze_pdf_bytes(data: bytes) -> dict[str, Any]:
    from .pdf_metadata import extract_pdf_metadata_from_bytes

    raw_metadata = extract_pdf_metadata_from_bytes(data)
    metadata = raw_metadata.get("metadata") if isinstance(raw_metadata, dict) else {}
    if not isinstance(metadata, dict):
        metadata = {}
    signals: list[dict[str, Any]] = []
    normalized = _pdf_names_normalized(data)
    has_js = bool(re.search(rb"/JavaScript\b|/JS\s*[<(]", normalized))
    has_actions = bool(re.search(rb"/OpenAction\b|/AA\b|/Launch\b", normalized))
    embedded = sorted(
        {
            cleaned
            for m in re.findall(rb"/EmbeddedFile\b.*?/F\s*\(([^)]{1,120})\)", normalized, re.S)
            if (cleaned := clean_metadata_text(m.decode("latin-1", "replace"), limit=200))
        }
    )[:50]
    has_embedded = bool(re.search(rb"/EmbeddedFiles\b|/EmbeddedFile\b", normalized))
    urls = sorted(
        {
            cleaned
            for u in _URL_RE.findall(data.decode("latin-1", "replace"))
            if (cleaned := clean_metadata_text(u.rstrip(".,;"), limit=500))
        }
    )
    text = _pdf_streams_text(data)

    created = _parse_iso(metadata.get("creation_date"))
    modified = _parse_iso(metadata.get("modification_date"))
    _future_date_signal(signals, "data di creazione", created)
    _future_date_signal(signals, "data di modifica", modified)
    if created and modified:
        created_aware = created if created.tzinfo else created.replace(tzinfo=timezone.utc)
        modified_aware = modified if modified.tzinfo else modified.replace(tzinfo=timezone.utc)
        if modified_aware < created_aware:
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
        "extractable_text_preview": clean_metadata_text(text, limit=1000),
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
        if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", data, re.I):
            return {}  # DTD/entita': mai parsate da documenti non fidati
        root = ElementTree.fromstring(data)
    except (KeyError, ElementTree.ParseError, zipfile.BadZipFile):
        return {}
    out: dict[str, str] = {}
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if element.text and element.text.strip():
            cleaned = clean_metadata_text(element.text)
            if cleaned:
                out.setdefault(tag, cleaned)
    return out


def _external_relationships(zf: zipfile.ZipFile, names: list[str]) -> list[str]:
    """Target esterni dalle .rels (qualsiasi schema, non solo http).

    Parsa l'XML invece di cercare la stringa esatta TargetMode:
    virgolette singole/spazi e target file://, UNC o mailto: sono
    link esterni veri e vanno dichiarati (ripuliti/redatti).
    """
    targets: set[str] = set()
    rel_parts = [n for n in names if n.endswith(".rels")][:_MAX_REL_PARTS]
    for name in rel_parts:
        try:
            content = _read_zip_member(zf, name)
        except (KeyError, zipfile.BadZipFile):
            continue
        if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", content, re.I):
            continue
        try:
            root = ElementTree.fromstring(content)
        except ElementTree.ParseError:
            continue
        for element in root.iter():
            if element.get("TargetMode", "").lower() != "external":
                continue
            target = clean_metadata_text(element.get("Target", ""), limit=500)
            if target:
                targets.add(target)
    return sorted(targets)[:100]


_FIELD_RE = re.compile(
    r"\b(DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE|LINK|HYPERLINK)\b[^<]{0,200}",
    re.I,
)


def _external_fields_and_authors(
    zf: zipfile.ZipFile, names: list[str]
) -> tuple[list[str], list[str], int]:
    """Campi DDE/link e autori revisioni/commenti dalle parti principali."""
    fields: set[str] = set()
    authors: set[str] = set()
    revisions = 0
    main_parts = [
        n for n in names
        if re.search(r"(?:^|/)(?:document|header\d*|footer\d*|comments|"
                     r"people|workbook|presentation)\.xml$", n)
    ][:64]
    for name in main_parts:
        try:
            content = _read_zip_member(zf, name).decode("utf-8", "replace")
        except (KeyError, zipfile.BadZipFile):
            continue
        for match in _FIELD_RE.finditer(content):
            cleaned = clean_metadata_text(match.group(0), limit=200)
            if cleaned:
                fields.add(cleaned)
        revisions += len(re.findall(r"<w:(?:ins|del)\b", content))
        for author in re.findall(r'w:author="([^"]{1,120})"', content):
            cleaned = clean_metadata_text(author, limit=120)
            if cleaned:
                authors.add(cleaned)
    return sorted(fields)[:50], sorted(authors)[:50], revisions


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
    if len(names) > _MAX_ZIP_MEMBERS:
        _signal(
            signals, "DOC_MANY_PARTS", "low",
            f"archivio con {len(names)} parti (oltre {_MAX_ZIP_MEMBERS}): "
            "analisi limitata alle parti principali dichiarate",
        )
        names = names[:_MAX_ZIP_MEMBERS]
    core = _xml_texts(zf, "docProps/core.xml")
    app = _xml_texts(zf, "docProps/app.xml")
    custom = _xml_texts(zf, "docProps/custom.xml")
    macro_parts = [n for n in names if "vbaProject" in n or n.endswith(".bin") and "vba" in n.lower()]
    has_macro = bool(macro_parts) or ext in _MACRO_EXT
    embedded = [n for n in names if "/embeddings/" in n or "/oleObject" in n]
    revisions = [n for n in names if "revision" in n.lower() or "people" in n.lower()]
    external_links = _external_relationships(zf, names)
    external_fields, revision_authors, tracked_changes = (
        _external_fields_and_authors(zf, names)
    )
    created = _parse_iso(core.get("created"))
    modified = _parse_iso(core.get("modified"))
    _future_date_signal(signals, "data di creazione", created)
    _future_date_signal(signals, "data di modifica", modified)
    if created and modified:
        created_aware = created if created.tzinfo else created.replace(tzinfo=timezone.utc)
        modified_aware = modified if modified.tzinfo else modified.replace(tzinfo=timezone.utc)
        if modified_aware < created_aware:
            _signal(signals, "DOC_DATE_INCONSISTENT", "medium",
                    f"modifica ({modified.date()}) precedente alla creazione ({created.date()})")
    if external_fields:
        _signal(signals, "DOC_EXTERNAL_FIELDS", "high",
                "campi esterni/DDE nel documento (mai eseguiti): "
                + "; ".join(external_fields[:3]))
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
        "macro_parts": [clean_metadata_text(n, limit=200) for n in macro_parts[:50]],
        "embedded_objects": [clean_metadata_text(n, limit=200) for n in embedded[:50]],
        "revision_parts": [clean_metadata_text(n, limit=200) for n in revisions[:50]],
        "external_links": external_links,
        "external_fields": external_fields,
        "revision_authors": revision_authors,
        "tracked_changes": tracked_changes,
        "custom_properties": custom,
        "parts_count": len(names),
        "findings": signals,
    }


def _detect_kind(data: bytes) -> str:
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:2] == b"PK":
        return "office"
    if data[:2] == b"\xff\xd8" or data[:8] == b"\x89PNG\r\n\x1a\n" \
            or data[8:12] == b"WEBP" or data[:4] in (b"II*\x00", b"MM\x00*"):
        return "image"
    return "sconosciuto"


def analyze_document_file(path: str) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.is_file():
        raise ValueError(f"file non trovato: {path}")
    ext = file_path.suffix.lower()
    # Hash in streaming: mai caricare un file enorme solo per l'hash.
    digest = hashlib.sha256()
    size = 0
    chunks: list[bytes] = []
    stored = 0
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            if stored <= MAX_DOCUMENT_BYTES:
                chunks.append(chunk)
                stored += len(chunk)
    result: dict[str, Any] = {
        "file": str(path),
        "sha256": digest.hexdigest(),
        "size_bytes": size,
        "extension": ext,
        "limits": (
            "Metadati/date dichiarati dal produttore del file, falsificabili; "
            "segnali da corroborare, non prova di falso. Macro/JS mai eseguiti."
        ),
    }
    if size > MAX_DOCUMENT_BYTES:
        result["kind"] = "non-analizzato"
        result["findings"] = [{
            "code": "DOC_TOO_LARGE", "severity": "low", "confidence": "high",
            "detail": (
                f"file oltre {MAX_DOCUMENT_BYTES // (1024 * 1024)} MB: "
                "registrati hash/dimensione, metadati non analizzati "
                "per non saturare la memoria del dispositivo"
            ),
        }]
        return result
    data = b"".join(chunks)
    kind = _detect_kind(data)
    expected = (
        "pdf" if ext == ".pdf"
        else "office" if ext in _OOXML_EXT
        else "image" if ext in _IMAGE_EXT
        else None
    )
    mismatch = expected is not None and kind != expected
    findings_prefix: list[dict[str, Any]] = []
    if mismatch:
        findings_prefix.append({
            "code": "DOC_FORMAT_MISMATCH", "severity": "medium",
            "confidence": "high",
            "detail": (
                f"estensione {ext} ma contenuto rilevato: {kind}; "
                "possibile file rinominato o poliglotta, da verificare"
            ),
        })
    if kind == "pdf" or (kind == "sconosciuto" and ext == ".pdf"):
        try:
            result.update(analyze_pdf_bytes(data))
        except ValueError as exc:
            result["kind"] = "pdf"
            result["error"] = clean_metadata_text(str(exc))
            result["findings"] = [{
                "code": "DOC_UNREADABLE", "severity": "medium",
                "confidence": "high",
                "detail": "file con estensione PDF non leggibile come PDF",
            }]
    elif kind == "office" or (kind == "sconosciuto" and ext in _OOXML_EXT):
        result.update(analyze_ooxml_bytes(data, ext))
    elif kind == "image" or ext in _IMAGE_EXT:
        from .exif_local import extract_exif_from_bytes

        result["kind"] = "image"
        try:
            result["exif"] = extract_exif_from_bytes(data)
        except ValueError as exc:
            # Immagine senza EXIF o non valida: esito dichiarato,
            # mai crash dell'intera analisi documento.
            result["exif"] = {"has_exif": False}
            result["note"] = clean_metadata_text(str(exc))
        result["findings"] = []
    else:
        result["kind"] = "sconosciuto"
        result["findings"] = []
        result["note"] = (
            "Formato non supportato dalla forensics documenti "
            "(PDF, Office OOXML, immagini EXIF); registrato solo hash/dimensione."
        )
    if findings_prefix:
        result["findings"] = findings_prefix + list(result.get("findings") or [])
    return result
