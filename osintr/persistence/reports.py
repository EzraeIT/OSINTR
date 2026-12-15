"""Atomic publication of rendered artifacts."""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from ..analysis.verdict import compute_verdict
from ..domain.results import build_result
from ..ports.reports import ReportRenderer
from .json_store import read_result, write_json_atomic, write_result


def persist_site_findings(
    json_path: str | os.PathLike[str], findings: Any
) -> str:
    """Salva i finding del caso forense live nel JSON del target.

    Il JSON viene letto, arricchito con ``site_findings`` (finding serializzati)
    e riscritto atomicamente sullo stesso percorso: le rigenerazioni offline
    (``case_from_scan_offline``) li rileggono invece di perderli. Gli altri
    campi del JSON restano invariati, tranne il verdetto, che viene
    ricalcolato sui dati aggiornati: il verdetto calcolato durante la
    scansione precede l'arrivo dei finding di sito e senza ricalcolo
    resterebbe fermo al punteggio senza di loro. Anche il compagno
    ``.txt`` (stesso nome, stessa cartella), se esiste, viene riscritto
    con il verdetto aggiornato: un errore nella riscrittura del TXT non
    blocca mai il salvataggio del JSON.
    """

    data = read_result(json_path)
    data["site_findings"] = [
        dict(f) if isinstance(f, Mapping) else f for f in findings
    ]
    data["verdict"] = compute_verdict(data)
    write_json_atomic(json_path, data)
    txt_path = os.path.splitext(str(json_path))[0] + ".txt"
    if os.path.exists(txt_path):
        try:
            target = str(
                data.get("target_normalized") or data.get("target") or ""
            )
            with open(txt_path, "w", encoding="utf-8") as handle:
                handle.write(_render_txt_report(data, target))
        except OSError:
            pass
    return str(json_path)


def _render_txt_report(result: Mapping[str, Any], target: str) -> str:
    """Testo del report leggibile (``.txt``): verdetto, sintesi AI, JSON grezzo."""
    lines: list[str] = []
    lines.append(f"REPORT OSINT - {target}\n")
    lines.append(f"Generato: {result.get('scanned_at')}\n")
    lines.append("=" * 60 + "\n\n")
    verdict = result.get("verdict")
    if isinstance(verdict, dict) and verdict.get("verdict"):
        lines.append("--- VERDETTO ---\n\n")
        lines.append(
            f"{verdict['verdict']} (punteggio rischio "
            f"{verdict.get('score', '?')}/100)\n"
        )
        for reason in verdict.get("reasons") or []:
            lines.append(f"- {reason}\n")
        lines.append("\n" + "=" * 60 + "\n\n")
    analysis = result.get("gemini_analysis")
    if isinstance(analysis, dict) and analysis.get("analysis"):
        lines.append("--- SINTESI AI ---\n\n")
        provider = analysis.get("provider")
        model = analysis.get("model_used")
        if provider or model:
            lines.append(
                f"(Analisi generata da {provider or 'sconosciuto'}"
                + (f", modello {model}" if model else "")
                + ")\n\n"
            )
        lines.append(str(analysis["analysis"]) + "\n\n")
        lines.append("=" * 60 + "\n\n")
    ai_insights = result.get("ai_insights")
    if isinstance(ai_insights, dict) and ai_insights:
        from ..analysis.ai_insights import render_ai_section

        lines.append("--- " + render_ai_section(ai_insights) + "\n\n")
        lines.append("=" * 60 + "\n\n")
    lines.append("--- DATI GREZZI (JSON) ---\n\n")
    lines.append(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return "".join(lines)


def _valid_pdf(path: Path) -> bool:
    with path.open("rb") as handle:
        header = handle.read(5)
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        handle.seek(max(0, size - 64))
        trailer = handle.read()
    return header == b"%PDF-" and size >= 10 and b"%%EOF" in trailer


def render_pdf_atomic(
    renderer: ReportRenderer,
    payload: Mapping[str, Any],
    destination: str | os.PathLike[str],
    **kwargs: Any,
) -> str:
    """Render to a sibling temporary file and publish only a valid PDF."""
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
    )
    os.close(fd)
    try:
        renderer(payload, temporary, **kwargs)
        if not _valid_pdf(Path(temporary)):
            raise OSError("il renderer non ha prodotto un PDF valido")
        os.replace(temporary, target)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return str(target)


def safe_name(target: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._+-]", "_", target)


def write_report(
    data: Mapping[str, Any],
    target: str,
    output_dir: str,
    now: datetime | None = None,
) -> tuple[str, str]:
    """Persist the JSON result (atomic) and the readable ``.txt`` companion.

    The JSON is written first, so a failure later never loses the raw data.
    """

    os.makedirs(output_dir, exist_ok=True)
    stamp = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
    json_path = os.path.join(output_dir, f"{safe_name(target)}_{stamp}.json")
    txt_path = os.path.join(output_dir, f"{safe_name(target)}_{stamp}.txt")
    result = build_result(
        dict(data),
        raw=str(data.get("target_raw", target)),
        normalized=target,
        target_class=str(data.get("type", "unknown")),
    )
    # Verdetto ricalcolato sempre sui dati che si stanno scrivendo:
    # compute_verdict e' deterministico sul report e il verdetto
    # calcolato durante la scansione puo' precedere l'arrivo dei
    # finding di sito (persistiti dopo). Ricalcolare qui garantisce
    # che JSON e TXT escano coerenti con i dati del file.
    result["verdict"] = compute_verdict(result)
    write_result(json_path, result)
    with open(txt_path, "w", encoding="utf-8") as handle:
        handle.write(_render_txt_report(result, target))
    return json_path, txt_path


def resolve_pdf_path(
    value: str | None, target: str, output_dir: str, now: datetime | None = None
) -> str:
    """``auto``/empty -> ``<output>/<target>_<timestamp>.pdf``; otherwise the given
    path with ``.pdf`` appended when missing."""

    if value and value != "auto":
        return value if value.lower().endswith(".pdf") else value + ".pdf"
    os.makedirs(output_dir, exist_ok=True)
    stamp = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
    return os.path.join(output_dir, f"{safe_name(target)}_{stamp}.pdf")


__all__ = [
    "persist_site_findings",
    "render_pdf_atomic",
    "resolve_pdf_path",
    "safe_name",
    "write_report",
]
