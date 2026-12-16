"""Checkpoint pivot validato: ripresa solo di prove fresche e coerenti.

Un checkpoint serve a riprendere una cascata interrotta (telefono
spento, app chiusa), non a riusare report vecchi come se fossero
nuovi. Per questo la ripresa richiede:

* stessa impronta di esecuzione (seed e opzioni che cambiano scansione
  o coda): un checkpoint di un'altra configurazione viene ignorato;
* eta' massima dichiarata (default 7 giorni): oltre, si riparte;
* report completati dentro la cartella di output, non parziali, senza
  errore e con target/tipo coerenti con la chiave del checkpoint.

Ogni scarto e' dichiarato con motivo in italiano; niente viene
riusato in silenzio. I checkpoint legacy senza impronta sono ignorati.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from .json_store import read_result, write_json_atomic

MAX_AGE_DAYS = 7
SCHEMA = "pivot-checkpoint/2"


def execution_fingerprint(payload: Mapping[str, Any]) -> str:
    """Impronta stabile delle opzioni che definiscono l'esecuzione."""
    canonical = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, default=str
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def save_pivot_checkpoint(
    path: str | os.PathLike[str],
    *,
    seeds: list[str],
    fingerprint: str,
    completed: Mapping[str, str],
    now: datetime | None = None,
) -> None:
    moment = now or datetime.now(timezone.utc)
    write_json_atomic(
        path,
        {
            "schema": SCHEMA,
            "seeds": list(seeds),
            "fingerprint": fingerprint,
            "completed": dict(completed),
            "saved_at": moment.astimezone(timezone.utc).isoformat(),
        },
    )


def clear_pivot_checkpoint(path: str | os.PathLike[str]) -> None:
    try:
        Path(path).unlink()
    except FileNotFoundError:
        return


def load_pivot_checkpoint(
    path: str | os.PathLike[str],
    *,
    output_dir: str | os.PathLike[str],
    fingerprint: str,
    key_for: Callable[[str, str], str],
    now: datetime | None = None,
    max_age_days: int = MAX_AGE_DAYS,
) -> tuple[dict[str, dict[str, Any]], dict[str, str], list[str]]:
    """Carica i report riutilizzabili; ritorna (report, completati, motivi).

    ``key_for(tipo, target)`` e' la stessa chiave entita' della cascata,
    cosi' un report di un altro target/tipo non puo' essere riusato.
    """
    notes: list[str] = []
    checkpoint = Path(path)
    if not checkpoint.is_file():
        return {}, {}, notes
    try:
        saved = read_result(checkpoint)
    except Exception:
        return {}, {}, ["checkpoint pivot non leggibile: riparto da zero"]
    if saved.get("schema") != SCHEMA or not saved.get("fingerprint"):
        return {}, {}, [
            "checkpoint pivot di formato precedente senza impronta: "
            "ignorato per non riusare report non verificabili"
        ]
    if saved.get("fingerprint") != fingerprint:
        return {}, {}, [
            "checkpoint pivot di un'altra configurazione (seed/opzioni "
            "diversi): ignorato, riparto da zero"
        ]
    moment = now or datetime.now(timezone.utc)
    try:
        saved_at = datetime.fromisoformat(str(saved.get("saved_at")))
        if saved_at.tzinfo is None:
            saved_at = saved_at.replace(tzinfo=timezone.utc)
    except ValueError:
        return {}, {}, ["checkpoint pivot senza data valida: ignorato"]
    if saved_at - moment > timedelta(hours=1):
        return {}, {}, [
            "checkpoint pivot con data futura non plausibile: ignorato"
        ]
    if moment - saved_at > timedelta(days=max_age_days):
        return {}, {}, [
            f"checkpoint pivot piu' vecchio di {max_age_days} giorni: "
            "report troppo vecchi per essere riusati, riparto da zero"
        ]
    output_root = Path(output_dir).resolve()
    reports: dict[str, dict[str, Any]] = {}
    completed: dict[str, str] = {}
    raw_completed = saved.get("completed")
    if not isinstance(raw_completed, Mapping):
        return {}, {}, ["checkpoint pivot senza elenco completati: ignorato"]
    for key, report_path in raw_completed.items():
        key_text = str(key)
        candidate = Path(str(report_path))
        try:
            resolved = candidate.resolve()
        except OSError:
            notes.append(f"report checkpoint scartato ({key_text}): percorso non valido")
            continue
        if resolved.parent != output_root or not resolved.is_file():
            notes.append(
                f"report checkpoint scartato ({key_text}): fuori dalla "
                "cartella di output o mancante"
            )
            continue
        try:
            data = read_result(resolved)
        except Exception:
            notes.append(f"report checkpoint scartato ({key_text}): non leggibile")
            continue
        if data.get("partial") or data.get("error"):
            notes.append(
                f"report checkpoint scartato ({key_text}): parziale o in "
                "errore, verra' riscansionato"
            )
            continue
        target = str(
            data.get("target_normalized") or data.get("target") or ""
        )
        data_type = str(data.get("type") or "")
        expected_type = key_text.split(":", 1)[0]
        if (
            not target or not data_type or data_type != expected_type
            or key_for(data_type, target) != key_text
        ):
            notes.append(
                f"report checkpoint scartato ({key_text}): target/tipo "
                "non coerenti col checkpoint"
            )
            continue
        reports[key_text] = data
        completed[key_text] = str(resolved)
    return reports, completed, notes


__all__ = [
    "MAX_AGE_DAYS",
    "SCHEMA",
    "clear_pivot_checkpoint",
    "execution_fingerprint",
    "load_pivot_checkpoint",
    "save_pivot_checkpoint",
]
