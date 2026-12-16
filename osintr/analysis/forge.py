"""Analisi forense offline delle prove: citazioni, fonti, versioni, caso.

Implementazione originale, solo libreria standard, nessuna rete.
I concetti generali (validazione claim->citazione, indipendenza delle
fonti, confronto tra versioni, ipotesi/contraddizioni strutturate,
trascrizioni, metadati documento, storico browser locale opt-in e
archivio caso verificato) sono ispirati a OSINT Forge (licenza
Apache-2.0); nessun codice di quel progetto e' stato copiato o adattato.

Convenzioni API
---------------
- Input: dict/list/str/bytes/Path gia' in memoria o file locali indicati
  esplicitamente dal chiamante. Nessuna funzione accede alla rete.
- Output: sempre dict JSON-serializzabili (str/int/float/bool/None/list/
  dict), con chiavi in inglese e messaggi esplicativi in italiano.
- Gli errori di contenuto (citazione non trovata, hash diverso, archivio
  manomesso) sono riportati nel dict di ritorno, non sollevati; le
  eccezioni sono riservate a input strutturalmente inutilizzabili
  (tipo sbagliato, opt-in mancante, percorso non sicuro in scrittura).
- Le euristiche (similarita', punteggio ipotesi) sono dichiarate come
  tali nel risultato: aiutano l'analista, non emettono verdetti.
"""

from __future__ import annotations
from .html_text import html_to_text

import csv
import difflib
import hashlib
import io
import json
import mimetypes
import os
import re
import unicodedata
import urllib.parse
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

__all__ = [
    "CASE_MANIFEST_NAME",
    "aggregate_browser_history_by_domain",
    "assess_source_independence",
    "compare_csv_versions",
    "compare_html_versions",
    "compare_json_versions",
    "compare_report_json",
    "compare_text_versions",
    "compare_versions",
    "document_file_metadata",
    "document_text_metadata",
    "export_case_archive",
    "find_contradictions",
    "format_subtitle_timestamp",
    "import_case_archive",
    "normalize_text",
    "parse_browser_history_export",
    "parse_subtitles",
    "redact_url",
    "score_hypotheses",
    "search_subtitles",
    "sha256_bytes",
    "sha256_text",
    "strip_html",
    "validate_claim_citations",
    "validate_hypotheses",
    "verify_case_archive",
]

CASE_MANIFEST_NAME = "osintr-case-manifest.json"
_CASE_FORMAT = "osintr-case-archive"
_CASE_FORMAT_VERSION = 1

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)
_URL_RE = re.compile(r"https?://[^\s<>\]\)\"']+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


# ---------------------------------------------------------------------------
# Helper generici
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    """SHA-256 esadecimale di ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """SHA-256 esadecimale di ``text`` codificato UTF-8."""
    return sha256_bytes(text.encode("utf-8"))


def normalize_text(
    text: Any,
    *,
    casefold: bool = True,
    collapse_whitespace: bool = True,
    strip_accents: bool = False,
) -> str:
    """Normalizza testo per confronti: Unicode NFC, spazi, maiuscole.

    ``strip_accents`` e' opt-in perche' in italiano gli accenti possono
    distinguere parole diverse; di default vengono conservati.
    """
    value = "" if text is None else str(text)
    value = unicodedata.normalize("NFC", value)
    if strip_accents:
        value = "".join(
            ch
            for ch in unicodedata.normalize("NFKD", value)
            if not unicodedata.combining(ch)
        )
        value = unicodedata.normalize("NFC", value)
    if casefold:
        value = value.casefold()
    if collapse_whitespace:
        value = re.sub(r"\s+", " ", value).strip()
    return value


def _tokens(text: Any) -> list[str]:
    return _WORD_RE.findall(normalize_text(text))


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _truncate(value: Any, limit: int = 500) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"…[+{len(value) - limit} caratteri]"
    return value


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _first(mapping: Mapping[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return default


def _round(value: float, digits: int = 4) -> float:
    return round(float(value), digits)


# ---------------------------------------------------------------------------
# 1. Validazione claim -> citazioni
# ---------------------------------------------------------------------------

def _normalize_sources(
    sources: Mapping[str, Any] | Iterable[Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Accetta {id: fonte} oppure [{id: ..., ...}, ...]."""
    normalized: dict[str, dict[str, Any]] = {}
    if isinstance(sources, Mapping):
        items = list(sources.items())
    else:
        items = []
        for entry in sources or []:
            if isinstance(entry, Mapping):
                sid = _first(entry, "id", "source_id", "name")
                items.append((sid, entry))
    for sid, entry in items:
        if sid is None:
            continue
        if isinstance(entry, str):
            entry = {"text": entry}
        if isinstance(entry, Mapping):
            normalized[str(sid)] = dict(entry)
    return normalized


def _resolve_source_content(
    source: Mapping[str, Any], base_dir: Path | None
) -> dict[str, Any]:
    """Risolve testo/record/hash di una fonte. Mai rete, solo file locali."""
    result: dict[str, Any] = {
        "text": None,
        "records": None,
        "sha256": None,
        "origin_kind": None,
        "error": None,
    }
    path_value = _first(source, "path", "file", "filepath")
    if path_value:
        path = Path(str(path_value))
        if not path.is_absolute() and base_dir is not None:
            path = base_dir / path
        try:
            resolved = path.resolve()
            if base_dir is not None:
                base_resolved = base_dir.resolve()
                if resolved != base_resolved and base_resolved not in resolved.parents:
                    result["error"] = (
                        "percorso fonte fuori da base_dir: rifiutato "
                        "(possibile path traversal)"
                    )
                    return result
            raw = resolved.read_bytes()
        except OSError as exc:
            result["error"] = f"file fonte non leggibile: {exc.strerror or exc}"
            return result
        result["sha256"] = sha256_bytes(raw)
        result["text"] = raw.decode("utf-8", errors="replace")
        result["origin_kind"] = "file"
        return result

    records = source.get("records")
    if isinstance(records, list):
        result["records"] = records
        result["sha256"] = sha256_bytes(_canonical_json_bytes(records))
        result["text"] = "\n".join(
            json.dumps(r, ensure_ascii=False, sort_keys=True)
            if not isinstance(r, str)
            else r
            for r in records
        )
        result["origin_kind"] = "records"
        return result

    text = _first(source, "text", "content", "body")
    if text is not None:
        result["text"] = str(text)
        result["sha256"] = sha256_text(result["text"])
        result["origin_kind"] = "text"
        return result

    result["error"] = "fonte senza text/content, records o path"
    return result


def _record_text(record: Any) -> str:
    if isinstance(record, str):
        return record
    if isinstance(record, Mapping):
        parts = [str(v) for v in record.values() if isinstance(v, (str, int, float))]
        return "\n".join(parts) if parts else json.dumps(
            record, ensure_ascii=False, sort_keys=True
        )
    return json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)


def _find_quote_lines(lines: Sequence[str], quote: str) -> list[int]:
    """Righe (1-based) coperte dalla citazione normalizzata, o []."""
    needle = normalize_text(quote)
    if not needle:
        return []
    normalized_lines = [normalize_text(line) for line in lines]
    joined = " ".join(normalized_lines)
    start = joined.find(needle)
    if start < 0:
        return []
    end = start + len(needle)
    covered: list[int] = []
    offset = 0
    for idx, line in enumerate(normalized_lines, start=1):
        line_end = offset + len(line)
        if line and offset < end and line_end > start:
            covered.append(idx)
        offset = line_end + 1  # spazio di giunzione
    return covered


def validate_claim_citations(
    claims: Iterable[Mapping[str, Any]],
    sources: Mapping[str, Any] | Iterable[Mapping[str, Any]],
    *,
    base_dir: str | Path | None = None,
    require_quote: bool = False,
    require_hash: bool = False,
) -> dict[str, Any]:
    """Verifica che ogni claim sia sostenuto da citazioni rintracciabili.

    ``claims``: [{id, text, citations: [{source_id, quote,
    line_start, line_end, record_id | record_index, sha256}]}].
    Alias accettati: source, excerpt, start_line/end_line,
    source_sha256/expected_sha256.

    ``sources``: {id: {text|content | records | path, sha256?}} oppure
    lista di dict con ``id``. Con ``base_dir`` i path relativi sono
    risolti li' dentro e quelli che ne escono sono rifiutati.

    Controlli per citazione: fonte esistente e leggibile, intervallo
    righe valido (1-based, inclusivo), record esistente, quote presente
    (match esatto oppure normalizzato spazi/maiuscole) nell'ambito
    indicato (record, righe o intera fonte), hash SHA-256 coerente con
    quello dichiarato in citazione o nella fonte (file: byte grezzi;
    testo: UTF-8; records: JSON canonico).
    """
    source_map = _normalize_sources(sources)
    base = Path(base_dir) if base_dir is not None else None
    resolved_cache: dict[str, dict[str, Any]] = {}

    def resolved(sid: str) -> dict[str, Any]:
        if sid not in resolved_cache:
            resolved_cache[sid] = _resolve_source_content(source_map[sid], base)
        return resolved_cache[sid]

    claim_results: list[dict[str, Any]] = []
    seen_claim_ids: set[str] = set()
    total_citations = valid_citations = 0
    total_warnings = 0

    for position, claim in enumerate(claims or []):
        if not isinstance(claim, Mapping):
            claim_results.append(
                {
                    "id": None,
                    "index": position,
                    "ok": False,
                    "errors": ["claim non e' un oggetto/dict"],
                    "warnings": [],
                    "citations": [],
                }
            )
            continue
        claim_id = str(_first(claim, "id", "claim_id", default=f"claim-{position + 1}"))
        errors: list[str] = []
        warnings: list[str] = []
        if claim_id in seen_claim_ids:
            errors.append(f"id claim duplicato: {claim_id}")
        seen_claim_ids.add(claim_id)
        if not str(_first(claim, "text", "claim", "statement", default="")).strip():
            errors.append("testo del claim mancante")

        citations = _as_list(claim.get("citations") or claim.get("sources"))
        if not citations:
            errors.append("nessuna citazione: claim non verificabile")

        citation_results: list[dict[str, Any]] = []
        for cit in citations:
            total_citations += 1
            if not isinstance(cit, Mapping):
                citation_results.append(
                    {"source_id": None, "ok": False,
                     "errors": ["citazione non e' un oggetto/dict"], "warnings": []}
                )
                continue
            cit_errors: list[str] = []
            cit_warnings: list[str] = []
            source_id = _first(cit, "source_id", "source", "id")
            source_id = str(source_id) if source_id is not None else None
            quote = _first(cit, "quote", "excerpt", "citation_text")
            quote = str(quote) if quote is not None else None
            line_start = _first(cit, "line_start", "start_line", "line")
            line_end = _first(cit, "line_end", "end_line", default=line_start)
            record_id = _first(cit, "record_id", "record")
            record_index = cit.get("record_index")
            expected_hash = _first(
                cit, "sha256", "source_sha256", "expected_sha256"
            )

            entry: dict[str, Any] = {
                "source_id": source_id,
                "ok": False,
                "quote_found": None,
                "quote_match": None,
                "matched_lines": [],
                "line_range_ok": None,
                "record_found": None,
                "hash_ok": None,
                "computed_sha256": None,
                "errors": cit_errors,
                "warnings": cit_warnings,
            }
            citation_results.append(entry)

            if source_id is None or source_id not in source_map:
                cit_errors.append(f"fonte citata inesistente: {source_id!r}")
                continue
            content = resolved(source_id)
            entry["computed_sha256"] = content["sha256"]
            entry["source_kind"] = content["origin_kind"]
            if content["error"]:
                cit_errors.append(content["error"])
                continue

            declared_hash = expected_hash or source_map[source_id].get("sha256")
            if declared_hash:
                entry["hash_ok"] = (
                    str(declared_hash).strip().lower() == content["sha256"]
                )
                if not entry["hash_ok"]:
                    cit_errors.append(
                        "hash SHA-256 dichiarato diverso da quello calcolato "
                        "sulla fonte (fonte cambiata o citazione errata)"
                    )
            elif require_hash:
                cit_errors.append("hash SHA-256 richiesto ma non dichiarato")
            else:
                cit_warnings.append("nessun hash dichiarato: integrita' non verificata")

            # Ambito di ricerca della quote: record, righe o intera fonte.
            scope_text: str | None = content["text"]
            scope_lines: list[str] | None = (
                content["text"].splitlines() if content["text"] is not None else None
            )
            if record_id is not None or record_index is not None:
                records = content["records"]
                record = None
                if records is None:
                    cit_errors.append("citazione a record ma la fonte non ha records")
                    entry["record_found"] = False
                else:
                    if record_index is not None:
                        try:
                            idx = int(record_index)
                            record = records[idx] if 0 <= idx < len(records) else None
                        except (TypeError, ValueError):
                            record = None
                    else:
                        for candidate in records:
                            if isinstance(candidate, Mapping) and str(
                                _first(candidate, "id", "record_id", default="")
                            ) == str(record_id):
                                record = candidate
                                break
                    entry["record_found"] = record is not None
                    if record is None:
                        cit_errors.append(
                            f"record citato inesistente: {record_id!r}"
                            if record_id is not None
                            else f"record_index fuori intervallo: {record_index!r}"
                        )
                    else:
                        scope_text = _record_text(record)
                        scope_lines = scope_text.splitlines()
            elif line_start is not None:
                try:
                    start_i, end_i = int(line_start), int(line_end)
                except (TypeError, ValueError):
                    cit_errors.append("line_start/line_end non numerici")
                    entry["line_range_ok"] = False
                    start_i = end_i = 0
                if scope_lines is not None and start_i:
                    entry["line_range_ok"] = (
                        1 <= start_i <= end_i <= len(scope_lines)
                    )
                    if entry["line_range_ok"]:
                        scope_lines = scope_lines[start_i - 1 : end_i]
                        scope_text = "\n".join(scope_lines)
                    else:
                        cit_errors.append(
                            f"intervallo righe {start_i}-{end_i} fuori dalla "
                            f"fonte (1-{len(scope_lines)})"
                        )
                        scope_text = None

            if quote is None or not quote.strip():
                if require_quote:
                    cit_errors.append("quote richiesta ma mancante")
                else:
                    cit_warnings.append(
                        "quote mancante: citazione presente ma non verificabile nel testo"
                    )
            elif scope_text is not None:
                if quote in scope_text:
                    entry["quote_found"] = True
                    entry["quote_match"] = "exact"
                elif normalize_text(quote) in normalize_text(scope_text):
                    entry["quote_found"] = True
                    entry["quote_match"] = "normalized"
                    cit_warnings.append(
                        "quote trovata solo dopo normalizzazione spazi/maiuscole"
                    )
                else:
                    entry["quote_found"] = False
                    entry["quote_match"] = "none"
                    cit_errors.append("quote non presente nell'ambito citato della fonte")
                if entry["quote_found"] and scope_lines is not None:
                    found = _find_quote_lines(scope_lines, quote)
                    if line_start is not None and record_id is None and record_index is None:
                        try:
                            base_line = int(line_start) - 1
                        except (TypeError, ValueError):
                            base_line = 0
                        found = [n + base_line for n in found]
                    entry["matched_lines"] = found

            entry["ok"] = not cit_errors
            if entry["ok"]:
                valid_citations += 1
            total_warnings += len(cit_warnings)

        total_warnings += len(warnings)
        claim_ok = not errors and all(c["ok"] for c in citation_results) and bool(
            citation_results
        )
        claim_results.append(
            {
                "id": claim_id,
                "text": _truncate(
                    str(_first(claim, "text", "claim", "statement", default="")), 300
                ),
                "ok": claim_ok,
                "errors": errors,
                "warnings": warnings,
                "citations": citation_results,
            }
        )

    valid_claims = sum(1 for c in claim_results if c["ok"])
    return {
        "ok": valid_claims == len(claim_results) and bool(claim_results),
        "summary": {
            "claims": len(claim_results),
            "valid_claims": valid_claims,
            "invalid_claims": len(claim_results) - valid_claims,
            "citations": total_citations,
            "valid_citations": valid_citations,
            "invalid_citations": total_citations - valid_citations,
            "warnings": total_warnings,
            "sources": len(source_map),
        },
        "claims": claim_results,
    }


# ---------------------------------------------------------------------------
# 2. Indipendenza delle fonti
# ---------------------------------------------------------------------------

_ATTRIBUTION_RE = re.compile(
    r"(?i)\b(secondo|fonte|source|according to|riporta(?:to)? da|"
    r"citando|via|come riferisce|come riporta)\b"
)


def _host_of(url: Any) -> str | None:
    if not url:
        return None
    text = str(url).strip()
    if "://" not in text:
        text = "//" + text
    try:
        host = urllib.parse.urlsplit(text).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.lower()
    return host[4:] if host.startswith("www.") else host


def _shingles(tokens: Sequence[str], size: int) -> set[tuple[str, ...]]:
    if len(tokens) < size:
        return {tuple(tokens)} if tokens else set()
    return {tuple(tokens[i : i + size]) for i in range(len(tokens) - size + 1)}


def _text_similarity(a: str, b: str, shingle_size: int) -> dict[str, float]:
    tokens_a, tokens_b = _tokens(a), _tokens(b)
    if not tokens_a or not tokens_b:
        return {"jaccard": 0.0, "containment": 0.0}
    shingles_a = _shingles(tokens_a, shingle_size)
    shingles_b = _shingles(tokens_b, shingle_size)
    intersection = len(shingles_a & shingles_b)
    union = len(shingles_a | shingles_b)
    return {
        "jaccard": _round(intersection / union) if union else 0.0,
        "containment": _round(intersection / min(len(shingles_a), len(shingles_b))),
    }


def assess_source_independence(
    sources: Mapping[str, Any] | Iterable[Mapping[str, Any]],
    *,
    similarity_threshold: float = 0.85,
    containment_threshold: float = 0.9,
    shingle_size: int = 5,
) -> dict[str, Any]:
    """Stima quante fonti sono davvero indipendenti tra loro.

    Segnali di dipendenza tra due fonti: stessa origine dichiarata
    (origin/publisher), stesso host, stesso autore, riferimento
    esplicito (derived_from/cites/attribution che nomina l'altra
    fonte), attribuzione nel testo che nomina l'altra fonte, testo
    quasi identico (Jaccard su shingle di parole o contenimento alto:
    tipico copia/incolla o syndication), titolo quasi identico.

    Restituisce coppie dipendenti con motivi e punteggi, gruppi di
    fonti dipendenti (componenti connesse) e ``independent_groups``:
    il numero di voci indipendenti effettive. E' un'euristica
    trasparente, non una prova di coordinamento.
    """
    source_map = _normalize_sources(sources)
    ids = sorted(source_map)
    info: dict[str, dict[str, Any]] = {}
    for sid in ids:
        src = source_map[sid]
        text = str(_first(src, "text", "content", "body", default="") or "")
        origin = _first(src, "origin", "origin_id", "publisher", "outlet")
        host = _host_of(_first(src, "url", "link", "source_url"))
        info[sid] = {
            "id": sid,
            "text": text,
            "title": str(_first(src, "title", "headline", default="") or ""),
            "origin": normalize_text(origin) if origin else None,
            "host": host,
            "author": (
                normalize_text(src["author"]) if src.get("author") else None
            ),
            "attribution": str(
                _first(src, "attribution", "derived_from", "cites", default="") or ""
            ),
            "origin_key": (
                normalize_text(origin) if origin else host
            ),
        }

    parent = {sid: sid for sid in ids}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    pairs: list[dict[str, Any]] = []
    for i, a_id in enumerate(ids):
        for b_id in ids[i + 1 :]:
            a, b = info[a_id], info[b_id]
            reasons: list[str] = []
            if a["origin"] and a["origin"] == b["origin"]:
                reasons.append("same_origin")
            if a["host"] and a["host"] == b["host"]:
                reasons.append("same_host")
            if a["author"] and a["author"] == b["author"]:
                reasons.append("same_author")

            for src, other, other_id in ((a, b, b_id), (b, a, a_id)):
                attribution = normalize_text(src["attribution"])
                markers = {
                    normalize_text(other_id),
                    other["origin"] or "",
                    other["host"] or "",
                } - {""}
                if attribution and any(m in attribution for m in markers):
                    reasons.append("explicit_attribution")
                    break
            else:
                for src, other in ((a, b), (b, a)):
                    text_norm = normalize_text(src["text"])
                    markers = {other["origin"] or "", other["host"] or ""} - {""}
                    if (
                        text_norm
                        and markers
                        and _ATTRIBUTION_RE.search(src["text"])
                        and any(m in text_norm for m in markers)
                    ):
                        reasons.append("attribution_in_text")
                        break

            similarity = _text_similarity(a["text"], b["text"], shingle_size)
            if similarity["jaccard"] >= similarity_threshold or (
                similarity["containment"] >= containment_threshold
                and min(len(_tokens(a["text"])), len(_tokens(b["text"]))) >= 20
            ):
                reasons.append("near_duplicate_text")
            title_similarity = None
            if a["title"] and b["title"]:
                title_similarity = _round(
                    difflib.SequenceMatcher(
                        None, normalize_text(a["title"]), normalize_text(b["title"])
                    ).ratio()
                )
                if title_similarity >= 0.95 and a["origin_key"] != b["origin_key"]:
                    # Titolo identico su testate diverse: possibile
                    # syndication, ma da solo non basta a dichiarare
                    # dipendenza; lo segnaliamo come motivo debole.
                    reasons.append("identical_title_other_outlet")

            strong = [r for r in reasons if r != "identical_title_other_outlet"]
            dependent = bool(strong)
            if reasons:
                pairs.append(
                    {
                        "sources": [a_id, b_id],
                        "dependent": dependent,
                        "reasons": sorted(set(reasons)),
                        "text_similarity": similarity,
                        "title_similarity": title_similarity,
                    }
                )
            if dependent:
                union(a_id, b_id)

    groups_map: dict[str, list[str]] = defaultdict(list)
    for sid in ids:
        groups_map[find(sid)].append(sid)
    groups = sorted((sorted(g) for g in groups_map.values()), key=lambda g: g[0])

    dependent_with: dict[str, list[str]] = {sid: [] for sid in ids}
    for pair in pairs:
        if pair["dependent"]:
            a_id, b_id = pair["sources"]
            dependent_with[a_id].append(b_id)
            dependent_with[b_id].append(a_id)

    return {
        "summary": {
            "sources": len(ids),
            "independent_groups": len(groups),
            "dependent_pairs": sum(1 for p in pairs if p["dependent"]),
            "flagged_pairs": len(pairs),
            "similarity_threshold": similarity_threshold,
            "note": (
                "euristica: stessa origine/testo quasi identico/"
                "attribuzione indicano dipendenza, non provano "
                "coordinamento ne' falsita'"
            ),
        },
        "independent_groups": len(groups),
        "groups": groups,
        "pairs": pairs,
        "sources": [
            {
                "id": sid,
                "origin_key": info[sid]["origin_key"],
                "host": info[sid]["host"],
                "group": groups.index(next(g for g in groups if sid in g)),
                "dependent_with": sorted(dependent_with[sid]),
                "has_text": bool(info[sid]["text"].strip()),
            }
            for sid in ids
        ],
    }


# ---------------------------------------------------------------------------
# 3. Confronto tra versioni: testo, HTML, CSV, JSON/report
# ---------------------------------------------------------------------------

def compare_text_versions(
    old: str,
    new: str,
    *,
    max_diff_lines: int = 200,
    ignore_whitespace: bool = False,
    ignore_case: bool = False,
) -> dict[str, Any]:
    """Diff riga per riga tra due testi (unified diff + conteggi)."""
    old_text, new_text = str(old or ""), str(new or "")

    def key(line: str) -> str:
        value = line
        if ignore_case:
            value = value.casefold()
        if ignore_whitespace:
            value = re.sub(r"\s+", " ", value).strip()
        return value

    old_lines, new_lines = old_text.splitlines(), new_text.splitlines()
    old_keys = [key(line) for line in old_lines]
    new_keys = [key(line) for line in new_lines]
    matcher = difflib.SequenceMatcher(None, old_keys, new_keys, autojunk=False)
    added: list[str] = []
    removed: list[str] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in ("delete", "replace"):
            removed.extend(old_lines[i1:i2])
        if tag in ("insert", "replace"):
            added.extend(new_lines[j1:j2])
    diff = list(
        difflib.unified_diff(
            old_lines, new_lines, fromfile="old", tofile="new", lineterm=""
        )
    )
    return {
        "kind": "text",
        "changed": old_keys != new_keys,
        "summary": {
            "old_lines": len(old_lines),
            "new_lines": len(new_lines),
            "added_lines": len(added),
            "removed_lines": len(removed),
            "similarity": _round(matcher.ratio()),
            "old_sha256": sha256_text(old_text),
            "new_sha256": sha256_text(new_text),
        },
        "added": [_truncate(line, 300) for line in added[:max_diff_lines]],
        "removed": [_truncate(line, 300) for line in removed[:max_diff_lines]],
        "unified_diff": diff[:max_diff_lines],
        "diff_truncated": len(diff) > max_diff_lines
        or len(added) > max_diff_lines
        or len(removed) > max_diff_lines,
    }


class _HTMLStripper(HTMLParser):
    """Estrae testo visibile, titolo, link e meta da HTML (offline)."""

    _SKIP = {"script", "style", "noscript", "template", "svg"}
    _BLOCK = {
        "address", "article", "aside", "blockquote", "br", "dd", "div",
        "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
        "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main",
        "nav", "ol", "p", "pre", "section", "table", "td", "th", "tr", "ul",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title_parts: list[str] = []
        self.links: list[str] = []
        self.meta: dict[str, str] = {}
        self._skip_depth = 0
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag in self._SKIP:
            self._skip_depth += 1
        if tag == "title":
            self._in_title = True
        if tag == "a" and attr.get("href"):
            self.links.append(attr["href"].strip())
        if tag == "meta":
            name = (attr.get("name") or attr.get("property") or "").strip().lower()
            if name and attr.get("content"):
                self.meta[name] = attr["content"].strip()
        if tag in self._BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self._SKIP and self._skip_depth:
            self._skip_depth -= 1
        if tag == "title":
            self._in_title = False
        if tag in self._BLOCK:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._in_title:
            self.title_parts.append(data)
            return
        if data.strip():
            self.parts.append(data)


def _parse_html(html: str) -> dict[str, Any]:
    parser = _HTMLStripper()
    try:
        parser.feed(str(html or ""))
        parser.close()
    except Exception:  # HTML malformato: si usa cio' che e' stato estratto
        pass
    raw = "".join(parser.parts)
    lines = [re.sub(r"\s+", " ", line).strip() for line in raw.splitlines()]
    text = "\n".join(line for line in lines if line)
    return {
        "text": text,
        "title": re.sub(r"\s+", " ", "".join(parser.title_parts)).strip() or None,
        "links": parser.links,
        "meta": parser.meta,
    }


def strip_html(html: str) -> str:
    """Testo visibile da HTML: niente script/style, entita' decodificate."""
    return _parse_html(html)["text"]


def compare_html_versions(
    old: str, new: str, *, max_diff_lines: int = 200
) -> dict[str, Any]:
    """Confronta due pagine HTML sul testo visibile, titolo, link e meta."""
    old_parsed, new_parsed = _parse_html(old), _parse_html(new)
    text_diff = compare_text_versions(
        old_parsed["text"], new_parsed["text"], max_diff_lines=max_diff_lines
    )
    old_links, new_links = Counter(old_parsed["links"]), Counter(new_parsed["links"])
    links_added = sorted((new_links - old_links).elements())
    links_removed = sorted((old_links - new_links).elements())
    meta_keys = sorted(set(old_parsed["meta"]) | set(new_parsed["meta"]))
    meta_changes = {
        key: {"old": old_parsed["meta"].get(key), "new": new_parsed["meta"].get(key)}
        for key in meta_keys
        if old_parsed["meta"].get(key) != new_parsed["meta"].get(key)
    }
    changed = bool(
        text_diff["changed"]
        or old_parsed["title"] != new_parsed["title"]
        or links_added
        or links_removed
        or meta_changes
    )
    return {
        "kind": "html",
        "changed": changed,
        "summary": {
            **text_diff["summary"],
            "links_added": len(links_added),
            "links_removed": len(links_removed),
            "meta_changed": len(meta_changes),
            "title_changed": old_parsed["title"] != new_parsed["title"],
        },
        "title": {"old": old_parsed["title"], "new": new_parsed["title"]},
        "text_diff": text_diff,
        "links_added": links_added[:max_diff_lines],
        "links_removed": links_removed[:max_diff_lines],
        "meta_changes": meta_changes,
    }


def _parse_csv(value: Any) -> tuple[list[str], list[dict[str, str]], list[str]]:
    """Ritorna (colonne, righe dict, avvisi). Accetta testo o list[dict]."""
    warnings: list[str] = []
    if isinstance(value, (list, tuple)):
        rows = [dict(r) for r in value if isinstance(r, Mapping)]
        columns: list[str] = []
        for row in rows:
            for key in row:
                if str(key) not in columns:
                    columns.append(str(key))
        return columns, [
            {col: "" if row.get(col) is None else str(row.get(col)) for col in columns}
            for row in rows
        ], warnings
    text = str(value or "").lstrip("\ufeff")
    if not text.strip():
        return [], [], ["CSV vuoto"]
    sample = "\n".join(text.splitlines()[:5])
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        delimiter = dialect.delimiter
    except csv.Error:
        delimiter = "\t" if "\t" in sample.splitlines()[0] else ","
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    try:
        raw_rows = [row for row in reader if any(cell.strip() for cell in row)]
    except csv.Error as exc:
        return [], [], [f"CSV non leggibile: {exc}"]
    if not raw_rows:
        return [], [], ["CSV senza righe"]
    columns = [cell.strip() for cell in raw_rows[0]]
    if len(set(columns)) != len(columns):
        warnings.append("intestazioni CSV duplicate")
    rows = []
    for raw in raw_rows[1:]:
        if len(raw) != len(columns):
            warnings.append(
                f"riga con {len(raw)} celle invece di {len(columns)}: adattata"
            )
            raw = (raw + [""] * len(columns))[: len(columns)]
        rows.append({col: cell.strip() for col, cell in zip(columns, raw)})
    return columns, rows, warnings


def compare_csv_versions(
    old: Any,
    new: Any,
    *,
    key: str | None = None,
    max_rows: int = 200,
) -> dict[str, Any]:
    """Confronta due CSV/TSV (testo o list[dict]).

    Con ``key`` (colonna chiave) riporta righe aggiunte/rimosse/modificate
    per chiave con i campi cambiati; senza, confronto multinsieme delle
    righe intere. Colonne aggiunte/rimosse sempre riportate.
    """
    old_cols, old_rows, old_warnings = _parse_csv(old)
    new_cols, new_rows, new_warnings = _parse_csv(new)
    columns_added = [c for c in new_cols if c not in old_cols]
    columns_removed = [c for c in old_cols if c not in new_cols]
    common = [c for c in old_cols if c in new_cols]
    result: dict[str, Any] = {
        "kind": "csv",
        "changed": False,
        "key": key,
        "summary": {
            "old_rows": len(old_rows),
            "new_rows": len(new_rows),
            "old_columns": old_cols,
            "new_columns": new_cols,
            "columns_added": columns_added,
            "columns_removed": columns_removed,
        },
        "warnings": old_warnings + new_warnings,
        "added_rows": [],
        "removed_rows": [],
        "changed_rows": [],
    }
    if key:
        if key not in old_cols or key not in new_cols:
            result["warnings"].append(
                f"colonna chiave {key!r} assente in una delle versioni"
            )
            result["changed"] = True
            return result

        def index(rows: list[dict[str, str]]) -> dict[str, dict[str, str]]:
            indexed: dict[str, dict[str, str]] = {}
            for row in rows:
                row_key = row.get(key, "")
                if row_key in indexed:
                    result["warnings"].append(f"chiave duplicata: {row_key!r}")
                indexed[row_key] = row
            return indexed

        old_index, new_index = index(old_rows), index(new_rows)
        for row_key in sorted(set(new_index) - set(old_index)):
            result["added_rows"].append(new_index[row_key])
        for row_key in sorted(set(old_index) - set(new_index)):
            result["removed_rows"].append(old_index[row_key])
        for row_key in sorted(set(old_index) & set(new_index)):
            changes = {
                col: {"old": old_index[row_key].get(col), "new": new_index[row_key].get(col)}
                for col in common
                if old_index[row_key].get(col) != new_index[row_key].get(col)
            }
            if changes:
                result["changed_rows"].append({"key": row_key, "changes": changes})
    else:
        def row_tuple(row: dict[str, str], cols: list[str]) -> tuple[str, ...]:
            return tuple(row.get(col, "") for col in cols)

        all_cols = old_cols + columns_added
        old_counter = Counter(row_tuple(r, all_cols) for r in old_rows)
        new_counter = Counter(row_tuple(r, all_cols) for r in new_rows)
        result["added_rows"] = [
            dict(zip(all_cols, row))
            for row in sorted((new_counter - old_counter).elements())
        ]
        result["removed_rows"] = [
            dict(zip(all_cols, row))
            for row in sorted((old_counter - new_counter).elements())
        ]
    result["summary"].update(
        {
            "added_rows": len(result["added_rows"]),
            "removed_rows": len(result["removed_rows"]),
            "changed_rows": len(result["changed_rows"]),
        }
    )
    result["changed"] = bool(
        columns_added
        or columns_removed
        or result["added_rows"]
        or result["removed_rows"]
        or result["changed_rows"]
    )
    for field in ("added_rows", "removed_rows", "changed_rows"):
        result[field] = result[field][:max_rows]
    return result


def _coerce_json(value: Any) -> Any:
    if isinstance(value, (str, bytes)):
        text = value.decode("utf-8") if isinstance(value, bytes) else value
        return json.loads(text)
    return value


def compare_json_versions(
    old: Any,
    new: Any,
    *,
    ignore_keys: Iterable[str] = (),
    max_changes: int = 500,
) -> dict[str, Any]:
    """Diff strutturale ricorsivo tra due valori JSON (o stringhe JSON).

    Percorsi in stile ``$.verdict.score`` / ``$.findings[2].detail``.
    Le liste sono confrontate per indice (limite dichiarato: un
    inserimento in testa sposta gli indici successivi).
    ``ignore_keys`` salta chiavi ovunque compaiano (es. timestamp).
    """
    old_value, new_value = _coerce_json(old), _coerce_json(new)
    ignored = {str(k) for k in ignore_keys or ()}
    changes: list[dict[str, Any]] = []

    def walk(path: str, a: Any, b: Any) -> None:
        if len(changes) >= max_changes:
            return
        if isinstance(a, Mapping) and isinstance(b, Mapping):
            for key in sorted(set(a) | set(b), key=str):
                if str(key) in ignored:
                    continue
                child = f"{path}.{key}"
                if key not in a:
                    changes.append(
                        {"path": child, "type": "added", "old": None,
                         "new": _truncate(b[key])}
                    )
                elif key not in b:
                    changes.append(
                        {"path": child, "type": "removed",
                         "old": _truncate(a[key]), "new": None}
                    )
                else:
                    walk(child, a[key], b[key])
        elif isinstance(a, list) and isinstance(b, list):
            for idx in range(max(len(a), len(b))):
                child = f"{path}[{idx}]"
                if idx >= len(a):
                    changes.append(
                        {"path": child, "type": "added", "old": None,
                         "new": _truncate(b[idx])}
                    )
                elif idx >= len(b):
                    changes.append(
                        {"path": child, "type": "removed",
                         "old": _truncate(a[idx]), "new": None}
                    )
                else:
                    walk(child, a[idx], b[idx])
        elif a != b or type(a) is not type(b) and not (
            isinstance(a, (int, float)) and isinstance(b, (int, float))
        ):
            changes.append(
                {
                    "path": path,
                    "type": "changed",
                    "old": _truncate(a),
                    "new": _truncate(b),
                }
            )

    walk("$", old_value, new_value)
    counts = Counter(change["type"] for change in changes)
    return {
        "kind": "json",
        "changed": bool(changes),
        "summary": {
            "changes": len(changes),
            "added": counts.get("added", 0),
            "removed": counts.get("removed", 0),
            "changed_values": counts.get("changed", 0),
            "ignored_keys": sorted(ignored),
            "truncated": len(changes) >= max_changes,
        },
        "changes": changes,
    }


_REPORT_VOLATILE_KEYS = (
    "generated_at", "scanned_at", "timestamp", "created_at", "updated_at",
    "checked_at", "run_id",
)


def compare_report_json(
    old: Any,
    new: Any,
    *,
    ignore_keys: Iterable[str] | None = None,
    max_changes: int = 500,
) -> dict[str, Any]:
    """Diff tra report JSON ignorando di default le chiavi volatili.

    ``ignore_keys=None`` usa l'elenco predefinito (timestamp/run id);
    passare ``()`` per non ignorare nulla.
    """
    keys = _REPORT_VOLATILE_KEYS if ignore_keys is None else tuple(ignore_keys)
    result = compare_json_versions(
        old, new, ignore_keys=keys, max_changes=max_changes
    )
    result["kind"] = "report_json"
    return result


def _detect_version_kind(old: Any, new: Any) -> str:
    if isinstance(old, (Mapping, list)) or isinstance(new, (Mapping, list)):
        return "json"
    for value in (old, new):
        text = str(value or "").strip()
        if text.startswith("{") or text.startswith("["):
            try:
                json.loads(text)
                return "json"
            except (ValueError, TypeError):
                pass
        if re.search(r"(?i)<\s*(html|body|div|p|article|main|head)\b", text):
            return "html"
    for value in (old, new):
        lines = str(value or "").strip().splitlines()
        if len(lines) >= 2 and any(
            delimiter in lines[0] for delimiter in (",", "\t", ";")
        ):
            return "csv"
    return "text"


def compare_versions(
    old: Any, new: Any, *, kind: str = "auto", **options: Any
) -> dict[str, Any]:
    """Dispatcher: kind in auto|text|html|csv|json|report_json.

    Le opzioni sono inoltrate alla funzione specifica (max_diff_lines,
    key, ignore_keys, max_changes, ignore_whitespace, ignore_case).
    """
    resolved = _detect_version_kind(old, new) if kind == "auto" else kind
    if resolved == "text":
        allowed = {"max_diff_lines", "ignore_whitespace", "ignore_case"}
        return compare_text_versions(
            str(old or ""), str(new or ""),
            **{k: v for k, v in options.items() if k in allowed},
        )
    if resolved == "html":
        allowed = {"max_diff_lines"}
        return compare_html_versions(
            str(old or ""), str(new or ""),
            **{k: v for k, v in options.items() if k in allowed},
        )
    if resolved == "csv":
        allowed = {"key", "max_rows"}
        return compare_csv_versions(
            old, new, **{k: v for k, v in options.items() if k in allowed}
        )
    if resolved == "json":
        allowed = {"ignore_keys", "max_changes"}
        return compare_json_versions(
            old, new, **{k: v for k, v in options.items() if k in allowed}
        )
    if resolved == "report_json":
        allowed = {"ignore_keys", "max_changes"}
        return compare_report_json(
            old, new, **{k: v for k, v in options.items() if k in allowed}
        )
    raise ValueError(f"kind non supportato: {kind!r}")


# ---------------------------------------------------------------------------
# 4. Ipotesi e contraddizioni strutturate
# ---------------------------------------------------------------------------

_HYPOTHESIS_STATUSES = {"open", "supported", "refuted", "inconclusive", "contested"}


def validate_hypotheses(
    hypotheses: Iterable[Mapping[str, Any]],
    evidence: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Controlla struttura ipotesi: id univoci, stato, riferimenti prove.

    Ipotesi: {id, statement, status?, confidence? (0-1),
    supporting_evidence: [id...], contradicting_evidence: [id...]}.
    Se ``evidence`` e' fornita, i riferimenti devono esistere.
    """
    evidence_ids = None
    if evidence is not None:
        evidence_ids = {
            str(_first(item, "id", "evidence_id"))
            for item in evidence
            if isinstance(item, Mapping) and _first(item, "id", "evidence_id")
        }
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    for position, hypothesis in enumerate(hypotheses or []):
        errors: list[str] = []
        warnings: list[str] = []
        if not isinstance(hypothesis, Mapping):
            results.append(
                {"id": None, "ok": False, "errors": ["ipotesi non e' un dict"],
                 "warnings": []}
            )
            continue
        hid = str(_first(hypothesis, "id", "hypothesis_id",
                         default=f"hypothesis-{position + 1}"))
        if hid in seen:
            errors.append(f"id ipotesi duplicato: {hid}")
        seen.add(hid)
        if not str(_first(hypothesis, "statement", "text", default="")).strip():
            errors.append("statement mancante")
        status = str(hypothesis.get("status") or "open").lower()
        if status not in _HYPOTHESIS_STATUSES:
            errors.append(
                f"status non valido: {status!r} "
                f"(ammessi: {sorted(_HYPOTHESIS_STATUSES)})"
            )
        confidence = hypothesis.get("confidence")
        if confidence is not None:
            try:
                if not 0.0 <= float(confidence) <= 1.0:
                    errors.append("confidence fuori intervallo 0-1")
            except (TypeError, ValueError):
                errors.append("confidence non numerica")
        supporting = [str(x) for x in _as_list(
            hypothesis.get("supporting_evidence") or hypothesis.get("supports"))]
        contradicting = [str(x) for x in _as_list(
            hypothesis.get("contradicting_evidence") or hypothesis.get("contradicts"))]
        overlap = sorted(set(supporting) & set(contradicting))
        if overlap:
            warnings.append(
                f"prove sia a supporto sia contro: {overlap} (da chiarire)"
            )
        if evidence_ids is not None:
            missing = sorted(
                (set(supporting) | set(contradicting)) - evidence_ids
            )
            if missing:
                errors.append(f"riferimenti a prove inesistenti: {missing}")
        if not supporting and not contradicting:
            warnings.append("nessuna prova collegata")
        results.append(
            {
                "id": hid,
                "ok": not errors,
                "status": status,
                "supporting_evidence": supporting,
                "contradicting_evidence": contradicting,
                "errors": errors,
                "warnings": warnings,
            }
        )
    return {
        "ok": all(r["ok"] for r in results) and bool(results),
        "summary": {
            "hypotheses": len(results),
            "valid": sum(1 for r in results if r["ok"]),
            "evidence_known": len(evidence_ids) if evidence_ids is not None else None,
        },
        "hypotheses": results,
    }


def score_hypotheses(
    hypotheses: Iterable[Mapping[str, Any]],
    evidence: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Punteggio trasparente ipotesi da prove a supporto/contro.

    Collegamenti accettati da entrambi i lati: ipotesi.supporting_
    evidence/contradicting_evidence e prova.supports/contradicts
    (liste di id ipotesi). Peso prova: ``weight`` o ``reliability``
    (default 1, valori negativi azzerati). Ogni coppia prova-ipotesi
    conta una sola volta per direzione.

    Output per ipotesi: support_score, contradiction_score, net_score,
    normalized_score in [-1, 1], rank e status_suggestion euristico
    (supported/refuted/contested/inconclusive): e' un aiuto di
    ordinamento, non una probabilita' ne' un verdetto.
    """
    hypothesis_list = [h for h in hypotheses or [] if isinstance(h, Mapping)]
    evidence_list = [e for e in evidence or [] if isinstance(e, Mapping)]
    weights: dict[str, float] = {}
    for item in evidence_list:
        eid = _first(item, "id", "evidence_id")
        if eid is None:
            continue
        raw_weight = _first(item, "weight", "reliability", default=1.0)
        try:
            weights[str(eid)] = max(0.0, float(raw_weight))
        except (TypeError, ValueError):
            weights[str(eid)] = 1.0

    links: dict[str, dict[str, set[str]]] = {}
    order: list[str] = []
    for position, hypothesis in enumerate(hypothesis_list):
        hid = str(_first(hypothesis, "id", "hypothesis_id",
                         default=f"hypothesis-{position + 1}"))
        order.append(hid)
        links[hid] = {
            "support": {str(x) for x in _as_list(
                hypothesis.get("supporting_evidence") or hypothesis.get("supports"))},
            "contradict": {str(x) for x in _as_list(
                hypothesis.get("contradicting_evidence")
                or hypothesis.get("contradicts"))},
        }
    warnings: list[str] = []
    for item in evidence_list:
        eid = _first(item, "id", "evidence_id")
        if eid is None:
            warnings.append("prova senza id ignorata nei collegamenti")
            continue
        for hid in _as_list(item.get("supports")):
            if str(hid) in links:
                links[str(hid)]["support"].add(str(eid))
            else:
                warnings.append(f"prova {eid} supporta ipotesi ignota {hid}")
        for hid in _as_list(item.get("contradicts")):
            if str(hid) in links:
                links[str(hid)]["contradict"].add(str(eid))
            else:
                warnings.append(f"prova {eid} contraddice ipotesi ignota {hid}")

    scored: list[dict[str, Any]] = []
    for hypothesis, hid in zip(hypothesis_list, order):
        support_ids = sorted(links[hid]["support"])
        contradict_ids = sorted(links[hid]["contradict"])
        unknown = sorted(
            (set(support_ids) | set(contradict_ids)) - set(weights)
        )
        if unknown and evidence_list:
            warnings.append(f"ipotesi {hid}: prove non definite {unknown} (peso 1)")
        support_score = sum(weights.get(eid, 1.0) for eid in support_ids)
        contradiction_score = sum(weights.get(eid, 1.0) for eid in contradict_ids)
        net = support_score - contradiction_score
        total = support_score + contradiction_score
        if net >= 2:
            suggestion = "supported"
        elif net <= -2:
            suggestion = "refuted"
        elif support_score >= 1 and contradiction_score >= 1:
            suggestion = "contested"
        else:
            suggestion = "inconclusive"
        scored.append(
            {
                "id": hid,
                "statement": _truncate(
                    str(_first(hypothesis, "statement", "text", default="")), 300
                ),
                "declared_status": str(hypothesis.get("status") or "open").lower(),
                "supporting_evidence": support_ids,
                "contradicting_evidence": contradict_ids,
                "support_score": _round(support_score),
                "contradiction_score": _round(contradiction_score),
                "net_score": _round(net),
                "normalized_score": _round(net / total) if total else 0.0,
                "status_suggestion": suggestion,
            }
        )
    ranked = sorted(
        scored,
        key=lambda h: (-h["net_score"], -h["support_score"], h["id"]),
    )
    for rank, item in enumerate(ranked, start=1):
        item["rank"] = rank
    return {
        "summary": {
            "hypotheses": len(scored),
            "evidence": len(evidence_list),
            "note": "punteggio euristico di ordinamento, non probabilita'",
        },
        "hypotheses": ranked,
        "warnings": sorted(set(warnings)),
    }


def _assertion_value_key(value: Any) -> tuple[str, Any]:
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float)):
        return ("number", float(value))
    text = normalize_text(value)
    try:
        return ("number", float(text.replace(",", ".")))
    except ValueError:
        return ("text", text)


def _time_range(assertion: Mapping[str, Any]) -> tuple[str | None, str | None]:
    start = _first(assertion, "valid_from", "from", "date", "observed_at")
    end = _first(assertion, "valid_to", "to", "date", "observed_at")
    return (str(start) if start else None, str(end) if end else None)


def find_contradictions(
    assertions: Iterable[Mapping[str, Any]],
    *,
    numeric_tolerance: float = 0.0,
    ignore_time: bool = False,
) -> dict[str, Any]:
    """Trova contraddizioni tra asserzioni strutturate.

    Asserzione: {id, subject, predicate, value, negated?/polarity?,
    source_id?, valid_from?, valid_to? | date?}. Alias: entity,
    attribute/property, object.

    Tipi rilevati, a parita' di subject+predicate normalizzati:
    - ``negation``: stesso valore affermato e negato;
    - ``value_conflict``: valori diversi con stessa polarita'
      (numeri: solo oltre ``numeric_tolerance``).
    Coppie con intervalli temporali disgiunti sono saltate (il valore
    puo' essere cambiato nel tempo), salvo ``ignore_time=True``.
    """
    items: list[dict[str, Any]] = []
    for position, assertion in enumerate(assertions or []):
        if not isinstance(assertion, Mapping):
            continue
        polarity = str(assertion.get("polarity") or "").lower()
        negated = bool(assertion.get("negated")) or polarity in (
            "negative", "negated", "false", "no",
        )
        items.append(
            {
                "id": str(_first(assertion, "id", "assertion_id",
                                 default=f"assertion-{position + 1}")),
                "subject": str(_first(assertion, "subject", "entity", default="")),
                "predicate": str(_first(
                    assertion, "predicate", "attribute", "property", default="")),
                "value": _first(assertion, "value", "object"),
                "negated": negated,
                "source_id": _first(assertion, "source_id", "source"),
                "range": _time_range(assertion),
            }
        )

    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for item in items:
        groups[(normalize_text(item["subject"]), normalize_text(item["predicate"]))].append(item)

    contradictions: list[dict[str, Any]] = []
    consistent_pairs = 0
    skipped_time = 0
    for (subject, predicate), group in sorted(groups.items()):
        if not subject or not predicate:
            continue
        for i, a in enumerate(group):
            for b in group[i + 1 :]:
                if not ignore_time:
                    a_from, a_to = a["range"]
                    b_from, b_to = b["range"]
                    if a_to and b_from and a_to < b_from:
                        skipped_time += 1
                        continue
                    if b_to and a_from and b_to < a_from:
                        skipped_time += 1
                        continue
                a_kind, a_value = _assertion_value_key(a["value"])
                b_kind, b_value = _assertion_value_key(b["value"])
                same_value = a_kind == b_kind and (
                    abs(a_value - b_value) <= numeric_tolerance
                    if a_kind == "number"
                    else a_value == b_value
                )
                kind = None
                if same_value and a["negated"] != b["negated"]:
                    kind = "negation"
                elif not same_value and a["negated"] == b["negated"]:
                    kind = "value_conflict"
                if kind is None:
                    consistent_pairs += 1
                    continue
                contradictions.append(
                    {
                        "type": kind,
                        "subject": a["subject"],
                        "predicate": a["predicate"],
                        "assertions": [a["id"], b["id"]],
                        "values": [_truncate(a["value"], 200),
                                   _truncate(b["value"], 200)],
                        "negated": [a["negated"], b["negated"]],
                        "sources": [a["source_id"], b["source_id"]],
                        "same_source": (
                            a["source_id"] is not None
                            and a["source_id"] == b["source_id"]
                        ),
                        "explanation": (
                            "stesso valore affermato e negato"
                            if kind == "negation"
                            else "valori diversi per lo stesso attributo"
                        ),
                    }
                )
    return {
        "summary": {
            "assertions": len(items),
            "groups": len([g for g in groups.values() if len(g) > 1]),
            "contradictions": len(contradictions),
            "consistent_pairs": consistent_pairs,
            "skipped_time_separated_pairs": skipped_time,
        },
        "contradictions": contradictions,
    }


# ---------------------------------------------------------------------------
# 5. Sottotitoli SRT/VTT: parsing e ricerca
# ---------------------------------------------------------------------------

_SRT_TIME_RE = re.compile(
    r"(\d{1,3}):(\d{2}):(\d{2})[,.](\d{1,3})\s*-->\s*"
    r"(\d{1,3}):(\d{2}):(\d{2})[,.](\d{1,3})"
)
_VTT_TIME_RE = re.compile(
    r"(?:(\d{1,3}):)?(\d{2}):(\d{2})[,.](\d{1,3})\s*-->\s*"
    r"(?:(\d{1,3}):)?(\d{2}):(\d{2})[,.](\d{1,3})"
)
_TAG_RE = re.compile(r"<[^>]+>")
_VOICE_RE = re.compile(r"<v(?:\.[^>\s]+)?\s+([^>]+)>")


def format_subtitle_timestamp(seconds: float, *, vtt: bool = False) -> str:
    """Secondi -> ``HH:MM:SS,mmm`` (SRT) o ``HH:MM:SS.mmm`` (VTT)."""
    total_ms = max(0, int(round(float(seconds) * 1000)))
    hours, remainder = divmod(total_ms, 3_600_000)
    minutes, remainder = divmod(remainder, 60_000)
    secs, millis = divmod(remainder, 1000)
    separator = "." if vtt else ","
    return f"{hours:02d}:{minutes:02d}:{secs:02d}{separator}{millis:03d}"


def _timestamp_seconds(hours: Any, minutes: Any, seconds: Any, millis: Any) -> float:
    return (
        int(hours or 0) * 3600
        + int(minutes) * 60
        + int(seconds)
        + int(str(millis).ljust(3, "0")[:3]) / 1000.0
    )


def parse_subtitles(text: str, *, format: str = "auto") -> dict[str, Any]:
    """Analizza sottotitoli SRT o WebVTT gia' in memoria.

    Ritorna cue ordinati con start/end in secondi e timestamp, testo
    ripulito dai tag, speaker da tag voce VTT ``<v Nome>`` quando
    presente, ed errori per blocchi malformati (mai eccezioni per
    contenuto sporco). Blocchi NOTE/STYLE/REGION di VTT sono saltati.
    """
    raw = str(text or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    detected = format.lower()
    if detected == "auto":
        detected = "vtt" if raw.lstrip().upper().startswith("WEBVTT") else "srt"
    if detected not in ("srt", "vtt"):
        raise ValueError(f"format sottotitoli non supportato: {format!r}")

    cues: list[dict[str, Any]] = []
    errors: list[str] = []
    blocks = re.split(r"\n\s*\n", raw.strip()) if raw.strip() else []
    for block in blocks:
        lines = [line for line in block.splitlines() if line.strip() != ""]
        if not lines:
            continue
        first = lines[0].strip()
        if detected == "vtt" and (
            first.upper().startswith("WEBVTT")
            or first.upper().startswith(("NOTE", "STYLE", "REGION"))
        ):
            continue
        time_line_index = next(
            (i for i, line in enumerate(lines) if "-->" in line), None
        )
        if time_line_index is None:
            errors.append(f"blocco senza timestamp ignorato: {first[:60]!r}")
            continue
        time_line = lines[time_line_index]
        if detected == "srt":
            match = _SRT_TIME_RE.search(time_line)
            if not match:
                errors.append(f"timestamp SRT malformato: {time_line[:60]!r}")
                continue
            g = match.groups()
            start = _timestamp_seconds(g[0], g[1], g[2], g[3])
            end = _timestamp_seconds(g[4], g[5], g[6], g[7])
            cue_id = lines[0].strip() if time_line_index > 0 else None
        else:
            match = _VTT_TIME_RE.search(time_line)
            if not match:
                errors.append(f"timestamp VTT malformato: {time_line[:60]!r}")
                continue
            g = match.groups()
            start = _timestamp_seconds(g[0], g[1], g[2], g[3])
            end = _timestamp_seconds(g[4], g[5], g[6], g[7])
            cue_id = lines[0].strip() if time_line_index > 0 else None
        body = "\n".join(lines[time_line_index + 1 :])
        voice = _VOICE_RE.search(body)
        clean = html_to_text(body)
        clean = re.sub(r"[ \t]+", " ", clean).strip()
        if end < start:
            errors.append(f"cue con fine prima dell'inizio: {time_line[:60]!r}")
        cues.append(
            {
                "index": len(cues) + 1,
                "id": cue_id,
                "start_seconds": _round(start, 3),
                "end_seconds": _round(end, 3),
                "duration_seconds": _round(max(0.0, end - start), 3),
                "start": format_subtitle_timestamp(start, vtt=detected == "vtt"),
                "end": format_subtitle_timestamp(end, vtt=detected == "vtt"),
                "speaker": voice.group(1).strip() if voice else None,
                "text": clean,
            }
        )
    cues.sort(key=lambda cue: (cue["start_seconds"], cue["index"]))
    for position, cue in enumerate(cues, start=1):
        cue["index"] = position
    return {
        "format": detected,
        "summary": {
            "cues": len(cues),
            "errors": len(errors),
            "duration_seconds": _round(
                max((c["end_seconds"] for c in cues), default=0.0), 3
            ),
            "speakers": sorted({c["speaker"] for c in cues if c["speaker"]}),
        },
        "cues": cues,
        "errors": errors,
    }


def search_subtitles(
    subtitles: Any,
    query: str,
    *,
    regex: bool = False,
    case_sensitive: bool = False,
    context_cues: int = 0,
    max_matches: int = 200,
) -> dict[str, Any]:
    """Cerca nei cue: accetta testo SRT/VTT, risultato di parse o lista cue."""
    if isinstance(subtitles, str):
        cues = parse_subtitles(subtitles)["cues"]
    elif isinstance(subtitles, Mapping):
        cues = list(subtitles.get("cues") or [])
    else:
        cues = list(subtitles or [])
    if not str(query or ""):
        raise ValueError("query di ricerca vuota")
    if regex:
        pattern = re.compile(query, 0 if case_sensitive else re.IGNORECASE)
        matcher = lambda text: bool(pattern.search(text))  # noqa: E731
    elif case_sensitive:
        matcher = lambda text: query in text  # noqa: E731
    else:
        needle = normalize_text(query)
        matcher = lambda text: needle in normalize_text(text)  # noqa: E731

    matches: list[dict[str, Any]] = []
    for position, cue in enumerate(cues):
        if not isinstance(cue, Mapping) or not matcher(str(cue.get("text") or "")):
            continue
        entry = {
            "index": cue.get("index", position + 1),
            "start_seconds": cue.get("start_seconds"),
            "end_seconds": cue.get("end_seconds"),
            "start": cue.get("start"),
            "end": cue.get("end"),
            "speaker": cue.get("speaker"),
            "text": cue.get("text"),
        }
        if context_cues > 0:
            before = cues[max(0, position - context_cues) : position]
            after = cues[position + 1 : position + 1 + context_cues]
            entry["context_before"] = [
                {"index": c.get("index"), "text": c.get("text")}
                for c in before if isinstance(c, Mapping)
            ]
            entry["context_after"] = [
                {"index": c.get("index"), "text": c.get("text")}
                for c in after if isinstance(c, Mapping)
            ]
        matches.append(entry)
        if len(matches) >= max_matches:
            break
    return {
        "query": query,
        "regex": regex,
        "summary": {"cues_searched": len(cues), "matches": len(matches)},
        "matches": matches,
    }


# ---------------------------------------------------------------------------
# 6. Metadati e hash di documenti testuali
# ---------------------------------------------------------------------------

_FRONT_MATTER_RE = re.compile(r"\A---\n(.*?)\n---\n", re.DOTALL)
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*$", re.MULTILINE)


def document_text_metadata(
    text: str, *, filename: str | None = None, max_items: int = 100
) -> dict[str, Any]:
    """Metadati descrittivi + SHA-256 di un documento testuale in memoria.

    Include conteggi, titolo (front matter / H1 Markdown / <title> /
    prima riga breve), intestazioni Markdown, front matter semplice
    chiave:valore, URL/email/domìni citati (limitati a ``max_items``).
    Nessuna inferenza su autore o lingua: solo cio' che e' nel testo.
    """
    value = str(text or "")
    raw = value.encode("utf-8")
    words = _tokens(value)
    lines = value.splitlines()
    urls = [url.rstrip(".,;:!?") for url in _URL_RE.findall(value)]
    emails = sorted(set(_EMAIL_RE.findall(value)))
    domains = sorted(
        {host for host in (_host_of(url) for url in urls) if host}
    )
    front_matter: dict[str, str] = {}
    fm_match = _FRONT_MATTER_RE.match(value)
    if fm_match:
        for line in fm_match.group(1).splitlines():
            if ":" in line and not line.startswith((" ", "\t", "-")):
                key, _, item = line.partition(":")
                front_matter[key.strip()] = item.strip().strip("\"'")
    headings = [
        {"level": len(m.group(1)), "text": m.group(2).strip()}
        for m in _HEADING_RE.finditer(value)
    ]
    title = front_matter.get("title")
    if not title and headings and headings[0]["level"] == 1:
        title = headings[0]["text"]
    if not title and re.search(r"(?i)<\s*(html|head|title)\b", value):
        title = _parse_html(value)["title"]
    if not title:
        first_line = next((line.strip() for line in lines if line.strip()), "")
        title = first_line[:120] if 0 < len(first_line) <= 120 else None
    extension = Path(filename).suffix.lower() if filename else None
    return {
        "filename": Path(filename).name if filename else None,
        "extension": extension,
        "mime_guess": mimetypes.guess_type(filename)[0] if filename else None,
        "sha256": sha256_bytes(raw),
        "bytes": len(raw),
        "chars": len(value),
        "lines": len(lines),
        "words": len(words),
        "unique_words": len(set(words)),
        "sentences": len(re.findall(r"[.!?…]+(?=\s|$)", value)),
        "paragraphs": len([p for p in re.split(r"\n\s*\n", value) if p.strip()]),
        "reading_time_minutes": _round(len(words) / 200.0, 2),
        "empty": not value.strip(),
        "title": title,
        "headings": headings[:max_items],
        "front_matter": front_matter,
        "urls": urls[:max_items],
        "url_count": len(urls),
        "emails": emails[:max_items],
        "email_count": len(emails),
        "domains": domains[:max_items],
    }


def document_file_metadata(
    path: str | Path, *, max_text_bytes: int = 50_000_000
) -> dict[str, Any]:
    """Metadati di un file locale: hash in streaming + statistiche testo.

    Se il file supera ``max_text_bytes`` o sembra binario (byte NUL),
    le statistiche testuali sono omesse ma hash/dimensione restano.
    """
    file_path = Path(path)
    digest = hashlib.sha256()
    size = 0
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    stat = file_path.stat()
    result: dict[str, Any] = {
        "filename": file_path.name,
        "extension": file_path.suffix.lower() or None,
        "mime_guess": mimetypes.guess_type(file_path.name)[0],
        "sha256": digest.hexdigest(),
        "bytes": size,
        "modified_at": datetime.fromtimestamp(
            stat.st_mtime, tz=timezone.utc
        ).isoformat(),
        "text": None,
        "text_note": None,
    }
    if size > max_text_bytes:
        result["text_note"] = (
            f"file oltre max_text_bytes ({max_text_bytes}): "
            "statistiche testo omesse"
        )
        return result
    raw = file_path.read_bytes()
    if b"\x00" in raw[:8192]:
        result["text_note"] = "contenuto binario: statistiche testo omesse"
        return result
    text_meta = document_text_metadata(
        raw.decode("utf-8-sig", errors="replace"), filename=file_path.name
    )
    text_meta.pop("sha256", None)
    text_meta.pop("bytes", None)
    result["text"] = text_meta
    return result


# ---------------------------------------------------------------------------
# 7. Storico browser: export locale, solo opt-in, minimizzato
# ---------------------------------------------------------------------------

_SENSITIVE_QUERY_PARAMS = {
    "access_token", "api_key", "apikey", "auth", "authorization", "code",
    "credential", "email", "id_token", "key", "otp", "pass", "password",
    "passwd", "pin", "pwd", "refresh_token", "secret", "session",
    "session_id", "sessionid", "sig", "signature", "token", "totp",
    "verification_code",
}
_SENSITIVE_PATH_SEGMENTS = {
    "auth", "confirm", "magic-link", "otp", "password", "reset",
    "token", "verify",
}
_TOKEN_LIKE_RE = re.compile(r"^[A-Za-z0-9_\-]{32,}$")


def _is_sensitive_param(name: str) -> bool:
    lowered = name.strip().lower()
    return (
        lowered in _SENSITIVE_QUERY_PARAMS
        or any(marker in lowered for marker in ("token", "password", "secret"))
    )


def redact_url(
    url: str,
    *,
    include_query: bool = False,
    redact_sensitive_query: bool = True,
) -> str | None:
    """URL ripulito: niente userinfo/fragment, query rimossa o redatta.

    Con ``include_query`` i parametri non sensibili restano, quelli
    sensibili (token/password/secret/code/email...) e i valori
    token-like lunghi hanno il valore sostituito da ``REDACTED``.
    Anche i segmenti di percorso dopo reset/token/verify... e i
    segmenti token-like sono redatti. Solo http/https: altro -> None.
    """
    text = str(url or "").strip()
    if not text:
        return None
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower()
    netloc = host
    try:
        if parts.port:
            netloc = f"{host}:{parts.port}"
    except ValueError:
        return None
    segments = parts.path.split("/")
    cleaned_segments: list[str] = []
    redact_next = False
    for segment in segments:
        if redact_next and segment:
            cleaned_segments.append("REDACTED")
            redact_next = False
            continue
        if segment.lower() in _SENSITIVE_PATH_SEGMENTS:
            redact_next = True
            cleaned_segments.append(segment)
        elif _TOKEN_LIKE_RE.match(segment) and any(
            ch.isdigit() for ch in segment
        ):
            cleaned_segments.append("REDACTED")
        else:
            cleaned_segments.append(segment)
    path = "/".join(cleaned_segments) or "/"
    query = ""
    if include_query and parts.query:
        pairs: list[tuple[str, str]] = []
        for name, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
            if redact_sensitive_query and (
                _is_sensitive_param(name)
                or _TOKEN_LIKE_RE.match(value or "")
                or _EMAIL_RE.fullmatch(value or "")
            ):
                pairs.append((name, "REDACTED"))
            else:
                pairs.append((name, value))
        query = urllib.parse.urlencode(pairs)
    return urllib.parse.urlunsplit((parts.scheme.lower(), netloc, path, query, ""))


_HISTORY_FIELD_ALIASES = {
    "url": ("url", "link", "href", "address", "page_url"),
    "title": ("title", "page_title", "name"),
    "visited_at": (
        "visited_at", "visit_time", "last_visit_time", "last_visited",
        "date", "time", "timestamp", "datetime", "visited",
    ),
    "visit_count": ("visit_count", "visits", "count", "visitcount"),
}


def _history_field(record: Mapping[str, Any], field: str) -> Any:
    lowered = {str(k).strip().lower(): v for k, v in record.items()}
    for alias in _HISTORY_FIELD_ALIASES[field]:
        if alias in lowered and lowered[alias] not in (None, ""):
            return lowered[alias]
    return None


def _parse_history_time(value: Any) -> str | None:
    """Timestamp export -> ISO UTC. Gestisce epoch s/ms/us e Chrome."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) or (
        isinstance(value, str) and re.fullmatch(r"\d+(\.\d+)?", value.strip())
    ):
        number = float(value)
        try:
            if number >= 1e16:  # microsecondi Chrome dal 1601-01-01
                moment = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(
                    microseconds=number
                )
            elif number >= 1e14:  # microsecondi Unix
                moment = datetime.fromtimestamp(number / 1e6, tz=timezone.utc)
            elif number >= 1e11:  # millisecondi Unix
                moment = datetime.fromtimestamp(number / 1e3, tz=timezone.utc)
            elif number > 0:  # secondi Unix
                moment = datetime.fromtimestamp(number, tz=timezone.utc)
            else:
                return None
        except (OverflowError, OSError, ValueError):
            return None
        return moment.isoformat()
    text = str(value).strip()
    candidate = text.replace("Z", "+00:00")
    try:
        moment = datetime.fromisoformat(candidate)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).isoformat()
    except ValueError:
        pass
    for fmt in (
        "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d",
    ):
        try:
            moment = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return moment.isoformat()
        except ValueError:
            continue
    return None


def _load_history_records(
    data: Any, format: str
) -> tuple[list[dict[str, Any]], str, list[str]]:
    warnings: list[str] = []
    if isinstance(data, Path):
        text = data.read_text(encoding="utf-8-sig", errors="replace")
        if format == "auto":
            suffix = data.suffix.lower()
            format = {".json": "json", ".tsv": "tsv", ".csv": "csv"}.get(
                suffix, "auto"
            )
    elif isinstance(data, bytes):
        text = data.decode("utf-8-sig", errors="replace")
    elif isinstance(data, (list, Mapping)):
        parsed = data
        text = ""
        format = "json"
        return _history_records_from_json(parsed), "json", warnings
    else:
        text = str(data or "")
    stripped = text.lstrip("\ufeff").strip()
    detected = format.lower()
    if detected == "auto":
        if stripped.startswith(("{", "[")):
            detected = "json"
        elif stripped and "\t" in stripped.splitlines()[0]:
            detected = "tsv"
        else:
            detected = "csv"
    if detected == "json":
        return _history_records_from_json(json.loads(stripped)), "json", warnings
    if detected in ("csv", "tsv"):
        delimiter = "\t" if detected == "tsv" else None
        if delimiter is None:
            sample = "\n".join(stripped.splitlines()[:5])
            try:
                delimiter = csv.Sniffer().sniff(sample, delimiters=",\t;|").delimiter
            except csv.Error:
                delimiter = ","
        reader = csv.DictReader(io.StringIO(stripped), delimiter=delimiter)
        try:
            fieldnames = reader.fieldnames
            rows = [dict(row) for row in reader]
        except csv.Error as exc:
            raise ValueError(f"export CSV/TSV non leggibile: {exc}") from None
        if not fieldnames or not any(
            (name or "").strip().lower() in _HISTORY_FIELD_ALIASES["url"]
            for name in fieldnames
        ):
            raise ValueError(
                "export CSV/TSV senza colonna URL riconoscibile "
                f"(intestazioni: {fieldnames})"
            )
        return rows, detected, warnings
    raise ValueError(f"format export storico non supportato: {format!r}")


def _history_records_from_json(parsed: Any) -> list[dict[str, Any]]:
    if isinstance(parsed, list):
        return [dict(item) for item in parsed if isinstance(item, Mapping)]
    if isinstance(parsed, Mapping):
        for key in ("history", "items", "visits", "entries", "records", "data"):
            value = parsed.get(key)
            if isinstance(value, list):
                return [dict(item) for item in value if isinstance(item, Mapping)]
        if _history_field(parsed, "url"):
            return [dict(parsed)]
    raise ValueError(
        "JSON storico non riconosciuto: atteso lista di record o "
        "oggetto con history/items/visits/entries"
    )


def aggregate_browser_history_by_domain(
    records: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Aggrega record gia' minimizzati per dominio (conteggi e intervallo)."""
    by_domain: dict[str, dict[str, Any]] = {}
    for record in records or []:
        domain = record.get("domain")
        if not domain:
            continue
        entry = by_domain.setdefault(
            str(domain),
            {
                "domain": str(domain),
                "records": 0,
                "total_visit_count": 0,
                "first_seen": None,
                "last_seen": None,
            },
        )
        entry["records"] += 1
        try:
            entry["total_visit_count"] += int(record.get("visit_count") or 0)
        except (TypeError, ValueError):
            pass
        visited = record.get("visited_at")
        if visited:
            if entry["first_seen"] is None or visited < entry["first_seen"]:
                entry["first_seen"] = visited
            if entry["last_seen"] is None or visited > entry["last_seen"]:
                entry["last_seen"] = visited
    return sorted(
        by_domain.values(), key=lambda e: (-e["records"], e["domain"])
    )


def parse_browser_history_export(
    data: Any,
    *,
    opt_in: bool = False,
    format: str = "auto",
    include_titles: bool = False,
    include_urls: bool = False,
    include_query: bool = False,
    redact_sensitive_query: bool = True,
    aggregate_by_domain: bool = False,
    allowed_domains: Iterable[str] | None = None,
    excluded_domains: Iterable[str] | None = None,
    max_records: int | None = None,
) -> dict[str, Any]:
    """Analizza un export locale dello storico browser (CSV/TSV/JSON).

    Privacy by design:
    - ``opt_in=True`` e' obbligatorio: senza consenso esplicito la
      funzione rifiuta di leggere i dati. Nessun accesso diretto ai
      profili del browser: solo l'export fornito dal chiamante.
    - Minimizzazione di default: per record solo dominio, data visita
      normalizzata e conteggio visite. Titoli e URL completi solo con
      ``include_titles``/``include_urls``; query solo con
      ``include_query`` e comunque con valori sensibili redatti
      (vedi :func:`redact_url`). Schemi non http/https scartati.
    """
    if not opt_in:
        raise ValueError(
            "opt-in esplicito richiesto: passare opt_in=True solo con "
            "consenso dell'utente all'analisi del suo export locale"
        )
    raw_records, detected_format, warnings = _load_history_records(data, format)
    allowed = (
        {str(d).lower().removeprefix("www.") for d in allowed_domains}
        if allowed_domains is not None
        else None
    )
    excluded = {
        str(d).lower().removeprefix("www.") for d in (excluded_domains or ())
    }

    records: list[dict[str, Any]] = []
    skipped = Counter()
    for raw in raw_records:
        url = _history_field(raw, "url")
        if not url:
            skipped["missing_url"] += 1
            continue
        cleaned = redact_url(
            str(url),
            include_query=include_query,
            redact_sensitive_query=redact_sensitive_query,
        )
        if cleaned is None:
            skipped["non_http_or_invalid_url"] += 1
            continue
        host = _host_of(cleaned)
        if not host:
            skipped["missing_host"] += 1
            continue
        if allowed is not None and host not in allowed:
            skipped["domain_not_allowed"] += 1
            continue
        if host in excluded:
            skipped["domain_excluded"] += 1
            continue
        record: dict[str, Any] = {
            "domain": host,
            "visited_at": _parse_history_time(_history_field(raw, "visited_at")),
        }
        visit_count = _history_field(raw, "visit_count")
        if visit_count is not None:
            try:
                record["visit_count"] = int(float(visit_count))
            except (TypeError, ValueError):
                record["visit_count"] = None
        if include_urls or include_query:
            record["url"] = cleaned
        if include_titles:
            title = _history_field(raw, "title")
            record["title"] = str(title)[:300] if title else None
        records.append(record)
        if max_records is not None and len(records) >= max_records:
            warnings.append(f"limite max_records={max_records} raggiunto")
            break

    records.sort(key=lambda r: (r["visited_at"] or "", r["domain"]))
    domains = aggregate_browser_history_by_domain(records)
    visited_values = [r["visited_at"] for r in records if r["visited_at"]]
    result: dict[str, Any] = {
        "format": detected_format,
        "summary": {
            "total_records": len(raw_records),
            "kept_records": len(records),
            "skipped": dict(skipped),
            "unique_domains": len(domains),
            "date_range": {
                "first": min(visited_values) if visited_values else None,
                "last": max(visited_values) if visited_values else None,
            },
        },
        "minimization": {
            "opt_in": True,
            "include_titles": include_titles,
            "include_urls": bool(include_urls or include_query),
            "include_query": include_query,
            "redact_sensitive_query": redact_sensitive_query,
            "aggregate_by_domain": aggregate_by_domain,
        },
        "domains": domains,
        "warnings": warnings,
    }
    if aggregate_by_domain:
        result["records"] = []
    else:
        result["records"] = records
    return result


# ---------------------------------------------------------------------------
# 8. Archivio caso ZIP verificato (manifest SHA-256, anti-traversal)
# ---------------------------------------------------------------------------

def _safe_archive_relpath(name: Any) -> str | None:
    """Percorso relativo POSIX sicuro per zip, o None se pericoloso."""
    text = str(name or "")
    if not text or "\x00" in text or "\\" in text:
        return None
    if text.startswith("/") or re.match(r"^[A-Za-z]:", text):
        return None
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    return "/".join(parts)


def _collect_case_files(
    source: Any, output_path: Path
) -> tuple[dict[str, bytes], list[str], list[str]]:
    """Ritorna (file relpath->byte, directory, avvisi). Niente symlink."""
    files: dict[str, bytes] = {}
    directories: list[str] = []
    warnings: list[str] = []
    if isinstance(source, Mapping):
        for name, content in source.items():
            rel = _safe_archive_relpath(name)
            if rel is None:
                raise ValueError(f"percorso file non sicuro nell'archivio: {name!r}")
            if isinstance(content, str):
                files[rel] = content.encode("utf-8")
            elif isinstance(content, (bytes, bytearray)):
                files[rel] = bytes(content)
            else:
                raise ValueError(
                    f"contenuto non supportato per {name!r}: atteso str/bytes"
                )
        return files, directories, warnings

    root = Path(source)
    if not root.is_dir():
        raise ValueError(f"sorgente caso non e' una directory: {root}")
    output_resolved = output_path.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        kept_dirs = []
        for dirname in sorted(dirnames):
            candidate = current / dirname
            if candidate.is_symlink():
                warnings.append(f"directory symlink saltata: {candidate}")
                continue
            kept_dirs.append(dirname)
            directories.append(candidate.relative_to(root).as_posix())
        dirnames[:] = kept_dirs
        for filename in sorted(filenames):
            candidate = current / filename
            if candidate.is_symlink() or not candidate.is_file():
                warnings.append(f"file non regolare/symlink saltato: {candidate}")
                continue
            if candidate.resolve() == output_resolved:
                warnings.append("archivio di output dentro la sorgente: escluso")
                continue
            rel = candidate.relative_to(root).as_posix()
            if _safe_archive_relpath(rel) != rel:
                warnings.append(f"nome file non sicuro saltato: {rel}")
                continue
            files[rel] = candidate.read_bytes()
    return files, sorted(directories), warnings


def export_case_archive(
    source: str | Path | Mapping[str, str | bytes],
    output_path: str | Path,
    *,
    metadata: Mapping[str, Any] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Esporta un caso in ZIP con manifest SHA-256 verificabile.

    ``source``: directory locale (symlink saltati, mai seguiti) oppure
    mapping {percorso_relativo: str/bytes}. Il manifest
    ``osintr-case-manifest.json`` elenca path/dimensione/SHA-256 di
    ogni file; se la sorgente contiene gia' quel nome a root l'export
    rifiuta, per non sovrascrivere dati del caso.
    """
    output = Path(output_path)
    files, directories, warnings = _collect_case_files(source, output)
    if CASE_MANIFEST_NAME in files:
        raise ValueError(
            f"la sorgente contiene gia' {CASE_MANIFEST_NAME} a root: "
            "rinominarlo prima dell'export"
        )
    if metadata is not None:
        try:
            json.dumps(metadata)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"metadata non JSON-serializzabili: {exc}") from exc
    manifest = {
        "format": _CASE_FORMAT,
        "format_version": _CASE_FORMAT_VERSION,
        "created_at": created_at
        or datetime.now(timezone.utc).isoformat(),
        "metadata": dict(metadata or {}),
        "directories": directories,
        "files": [
            {
                "path": rel,
                "size": len(files[rel]),
                "sha256": sha256_bytes(files[rel]),
            }
            for rel in sorted(files)
        ],
        "file_count": len(files),
        "total_bytes": sum(len(data) for data in files.values()),
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, indent=2, sort_keys=True
    ).encode("utf-8")
    output.parent.mkdir(parents=True, exist_ok=True)
    fixed_time = (1980, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for rel in sorted(files):
            info = zipfile.ZipInfo(rel, date_time=fixed_time)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o644 << 16
            archive.writestr(info, files[rel])
        info = zipfile.ZipInfo(CASE_MANIFEST_NAME, date_time=fixed_time)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3
        info.external_attr = 0o644 << 16
        archive.writestr(info, manifest_bytes)
    return {
        "archive": str(output),
        "manifest_name": CASE_MANIFEST_NAME,
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "file_count": manifest["file_count"],
        "total_bytes": manifest["total_bytes"],
        "files": manifest["files"],
        "warnings": warnings,
    }


def verify_case_archive(
    archive_path: str | Path,
    *,
    max_files: int = 10_000,
    max_total_bytes: int = 512 * 1024 * 1024,
    max_file_bytes: int = 256 * 1024 * 1024,
) -> dict[str, Any]:
    """Verifica un archivio caso senza estrarlo.

    Controlla: zip leggibile, manifest presente e coerente, nessuna
    voce duplicata, nessun path traversal/symlink, limiti anti zip-bomb,
    corrispondenza esatta manifest<->voci, dimensione e SHA-256 di
    ogni file. Gli errori sono nel dict (``ok=False``), non eccezioni,
    salvo file inesistente.
    """
    path = Path(archive_path)
    errors: list[str] = []
    warnings: list[str] = []
    result: dict[str, Any] = {
        "ok": False,
        "archive": str(path),
        "manifest": None,
        "files_checked": 0,
        "total_bytes": 0,
        "errors": errors,
        "warnings": warnings,
    }
    if not path.is_file():
        raise FileNotFoundError(f"archivio non trovato: {path}")
    try:
        archive = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile:
        errors.append("file non e' uno ZIP valido")
        return result
    with archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        duplicates = sorted(n for n, c in Counter(names).items() if c > 1)
        if duplicates:
            errors.append(f"voci duplicate nello ZIP: {duplicates}")
        if len(infos) > max_files:
            errors.append(f"troppi file: {len(infos)} > {max_files}")
        total_uncompressed = sum(info.file_size for info in infos)
        result["total_bytes"] = total_uncompressed
        if total_uncompressed > max_total_bytes:
            errors.append(
                f"dimensione decompressa {total_uncompressed} oltre il "
                f"limite {max_total_bytes} (possibile zip bomb)"
            )
        for info in infos:
            if _safe_archive_relpath(info.filename.rstrip("/")) is None and not (
                info.is_dir() and _safe_archive_relpath(info.filename.rstrip("/"))
            ):
                errors.append(f"percorso non sicuro nello ZIP: {info.filename!r}")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                errors.append(f"voce symlink non ammessa: {info.filename!r}")
            if info.file_size > max_file_bytes:
                errors.append(
                    f"file oltre il limite {max_file_bytes}: {info.filename!r}"
                )
        if CASE_MANIFEST_NAME not in names:
            errors.append(f"manifest {CASE_MANIFEST_NAME} assente")
            return result
        try:
            manifest = json.loads(archive.read(CASE_MANIFEST_NAME).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, KeyError) as exc:
            errors.append(f"manifest non leggibile: {exc}")
            return result
        result["manifest"] = manifest
        if not isinstance(manifest, Mapping):
            errors.append("manifest non e' un oggetto JSON")
            return result
        if manifest.get("format") != _CASE_FORMAT:
            errors.append(f"formato manifest inatteso: {manifest.get('format')!r}")
        if manifest.get("format_version") != _CASE_FORMAT_VERSION:
            errors.append(
                f"versione formato non supportata: {manifest.get('format_version')!r}"
            )
        manifest_files = manifest.get("files")
        if not isinstance(manifest_files, list):
            errors.append("manifest senza lista files valida")
            return result
        declared: dict[str, Mapping[str, Any]] = {}
        for entry in manifest_files:
            if not isinstance(entry, Mapping) or not entry.get("path"):
                errors.append("voce manifest malformata")
                continue
            rel = _safe_archive_relpath(entry["path"])
            if rel is None or rel != entry["path"]:
                errors.append(f"percorso manifest non sicuro: {entry['path']!r}")
                continue
            if rel in declared:
                errors.append(f"percorso duplicato nel manifest: {rel}")
            declared[rel] = entry
        actual = {
            info.filename
            for info in infos
            if not info.is_dir() and info.filename != CASE_MANIFEST_NAME
        }
        for missing in sorted(set(declared) - actual):
            errors.append(f"file dichiarato nel manifest ma assente: {missing}")
        for extra in sorted(actual - set(declared)):
            errors.append(f"file presente ma non dichiarato nel manifest: {extra}")
        for rel in sorted(set(declared) & actual):
            data = archive.read(rel)
            result["files_checked"] += 1
            if len(data) != declared[rel].get("size"):
                errors.append(
                    f"dimensione diversa dal manifest: {rel} "
                    f"({len(data)} != {declared[rel].get('size')})"
                )
            if sha256_bytes(data) != str(declared[rel].get("sha256") or "").lower():
                errors.append(f"SHA-256 diverso dal manifest: {rel} (manomesso?)")
    result["ok"] = not errors
    return result


def import_case_archive(
    archive_path: str | Path,
    destination_dir: str | Path,
    *,
    overwrite: bool = False,
    max_files: int = 10_000,
    max_total_bytes: int = 512 * 1024 * 1024,
    max_file_bytes: int = 256 * 1024 * 1024,
) -> dict[str, Any]:
    """Importa un archivio caso dopo verifica completa.

    Estrazione manuale voce per voce (mai ``extractall``): ogni
    percorso e' rivalidato e deve restare dentro ``destination_dir``.
    Se la destinazione esiste e non e' vuota serve ``overwrite=True``
    esplicito. Anche il manifest viene estratto, per audit.
    """
    verification = verify_case_archive(
        archive_path,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
        max_file_bytes=max_file_bytes,
    )
    if not verification["ok"]:
        raise ValueError(
            "archivio caso non verificato, import rifiutato: "
            + "; ".join(verification["errors"])
        )
    destination = Path(destination_dir)
    if destination.exists() and any(destination.iterdir()) and not overwrite:
        raise FileExistsError(
            f"destinazione non vuota: {destination} "
            "(passare overwrite=True per sovrascrivere)"
        )
    destination.mkdir(parents=True, exist_ok=True)
    destination_resolved = destination.resolve()
    manifest = verification["manifest"] or {}
    extracted: list[str] = []
    for directory in manifest.get("directories") or []:
        rel = _safe_archive_relpath(directory)
        if rel is None:
            raise ValueError(f"directory manifest non sicura: {directory!r}")
        target = (destination / rel).resolve()
        if destination_resolved not in target.parents and target != destination_resolved:
            raise ValueError(f"directory fuori destinazione: {directory!r}")
        target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive_path, "r") as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            rel = _safe_archive_relpath(info.filename)
            if rel is None:
                raise ValueError(f"percorso non sicuro nello ZIP: {info.filename!r}")
            target = (destination / rel).resolve()
            if destination_resolved not in target.parents:
                raise ValueError(f"percorso fuori destinazione: {info.filename!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info, "r") as source_handle, target.open("wb") as out:
                while True:
                    chunk = source_handle.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
            extracted.append(rel)
    return {
        "ok": True,
        "archive": str(archive_path),
        "destination": str(destination),
        "extracted_files": sorted(extracted),
        "file_count": len([f for f in extracted if f != CASE_MANIFEST_NAME]),
        "manifest": manifest,
        "verification": {
            "files_checked": verification["files_checked"],
            "total_bytes": verification["total_bytes"],
        },
    }
