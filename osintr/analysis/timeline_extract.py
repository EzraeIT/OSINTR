"""Timeline unificata da un report di scansione (solo date da evidenze).

Estrae eventi datati già presenti nel report: scansione, registrazione/
aggiornamento/scadenza dominio, certificati, costituzione/modifiche
società da registro, prima/ultima vista URL storici, transazioni wallet,
avvisi regolatori. Nessuna data viene inventata: chiavi non riconosciute
o valori non parsabili vengono ignorati, e ogni evento dichiara fonte
(sezione del report) e confidenza della data (``certa`` con orario,
``approssimata`` se solo giorno/anno).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Mapping

# chiave normalizzata -> etichetta evento
_DATE_KEYS: dict[str, str] = {
    "scanned_at": "Scansione eseguita",
    "creation_date": "Creazione registrata",
    "created_at": "Creazione registrata",
    "created": "Creazione registrata",
    "registered_at": "Registrazione",
    "registration_date": "Registrazione",
    "domain_created": "Dominio registrato",
    "updated_at": "Aggiornamento registrato",
    "updated_date": "Aggiornamento registrato",
    "last_updated": "Ultimo aggiornamento",
    "expires_at": "Scadenza",
    "expiration_date": "Scadenza",
    "expiry_date": "Scadenza",
    "not_before": "Certificato valido da",
    "not_after": "Certificato valido fino a",
    "valid_from": "Validità da",
    "valid_until": "Validità fino a",
    "incorporation_date": "Costituzione società",
    "incorporated": "Costituzione società",
    "data_abertura": "Apertura società (registro)",
    "abertura": "Apertura società (registro)",
    "opened_at": "Apertura registrata",
    "first_seen": "Prima vista",
    "last_seen": "Ultima vista",
    "first_snapshot": "Primo snapshot storico",
    "last_snapshot": "Ultimo snapshot storico",
    "timestamp": "Evento registrato",
    "block_time": "Transazione on-chain",
    "tx_time": "Transazione on-chain",
    "date": "Data registrata",
    "warning_date": "Avviso regolatore",
    "published_at": "Pubblicazione",
    "last_change": "Ultima modifica registro",
    "last_modified": "Ultima modifica",
    "modification_date": "Modifica documento",
}

_SKIP_SECTIONS = {"gemini_analysis", "ai_insights", "verdict"}
_MAX_EVENTS = 300
_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_YEAR_ONLY = re.compile(r"^\d{4}$")


def _parse(value: Any) -> tuple[datetime, str] | None:
    """(datetime UTC, confidenza) o None se non è una data plausibile."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        # epoch secondi o millisecondi (transazioni wallet)
        seconds = value / 1000 if value > 10_000_000_000 else value
        if seconds < 631152000 or seconds > 4102444800:  # 1990..2100
            return None
        return datetime.fromtimestamp(seconds, tz=timezone.utc), "certa"
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 40:
        return None
    if _YEAR_ONLY.match(text):
        return datetime(int(text), 1, 1, tzinfo=timezone.utc), "approssimata"
    confidence = "approssimata" if _DATE_ONLY.match(text) else "certa"
    candidate = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        for fmt in ("%d/%m/%Y", "%d-%m-%Y", "%Y/%m/%d", "%d/%m/%Y %H:%M:%S"):
            try:
                dt = datetime.strptime(text, fmt)
                confidence = "approssimata" if " " not in text else "certa"
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if dt.year < 1990 or dt.year > 2100:
        return None
    return dt.astimezone(timezone.utc), confidence


def extract_timeline(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Eventi datati dal report, ordinati, deduplicati."""
    events: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    target = str(report.get("target_normalized") or report.get("target") or "")

    def add(label: str, value: Any, source: str, detail: str = "") -> None:
        parsed = _parse(value)
        if parsed is None or len(events) >= _MAX_EVENTS:
            return
        dt, confidence = parsed
        key = (dt.date().isoformat(), label, source)
        if key in seen:
            return
        seen.add(key)
        events.append(
            {
                "date": dt.isoformat(),
                "label": label,
                "target": target,
                "source": source,
                "date_confidence": confidence,
                "detail": detail,
            }
        )

    def walk(node: Any, path: str, depth: int) -> None:
        if depth > 6 or len(events) >= _MAX_EVENTS:
            return
        if isinstance(node, Mapping):
            for key, value in node.items():
                name = str(key).lower()
                if name in _SKIP_SECTIONS:
                    continue
                child = f"{path}.{key}" if path else str(key)
                if name in _DATE_KEYS and not isinstance(value, (Mapping, list)):
                    # 'date' generico solo in sezioni che parlano di eventi
                    if name != "date" or any(
                        hint in path.lower()
                        for hint in ("regulat", "warning", "transaction", "tx", "historical", "registry", "company")
                    ):
                        add(_DATE_KEYS[name], value, child)
                walk(value, child, depth + 1)
        elif isinstance(node, list):
            for item in node[:200]:
                walk(item, path, depth + 1)

    walk(report, "", 0)
    events.sort(key=lambda e: e["date"])
    return events


def merge_timelines(*timelines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for timeline in timelines:
        for event in timeline:
            key = (
                str(event.get("date")),
                str(event.get("label")),
                str(event.get("target")),
                str(event.get("source")),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(event)
    merged.sort(key=lambda e: str(e.get("date")))
    return merged


def timeline_to_markdown(events: list[dict[str, Any]], title: str = "Timeline") -> str:
    lines = [f"# {title}", ""]
    if not events:
        lines.append("Nessun evento datato nelle evidenze raccolte.")
        return "\n".join(lines) + "\n"
    lines += ["| Data (UTC) | Evento | Target | Fonte | Confidenza data |", "|---|---|---|---|---|"]
    for e in events:
        date = str(e.get("date", ""))[:16].replace("T", " ")
        lines.append(
            f"| {date} | {e.get('label', '')} | {e.get('target', '')} "
            f"| {e.get('source', '')} | {e.get('date_confidence', '')} |"
        )
    lines.append("")
    return "\n".join(lines)
