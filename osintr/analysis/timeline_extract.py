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

import math
import re
import unicodedata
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
    "data_situacao_cadastral": "Cambio situazione societaria (registro)",
    "data_entrada": "Ingresso soggetto in società (registro)",
    "data_entrada_sociedade": "Ingresso soggetto in società (registro)",
    "joined_on": "Ingresso soggetto in società (registro)",
    "appointed_on": "Nomina soggetto societario (registro)",
    "left_on": "Uscita soggetto da società (registro)",
    "resigned_on": "Dimissioni soggetto societario (registro)",
    "data_saida": "Uscita soggetto da società (registro)",
}

_SKIP_SECTIONS = {"gemini_analysis", "ai_insights", "verdict"}
_MAX_EVENTS = 300
_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_YEAR_ONLY = re.compile(r"^\d{4}$")
_MONTH_ONLY = re.compile(r"^\d{4}-\d{2}$")


def _parse(value: Any) -> tuple[datetime, str, str, str] | None:
    """(datetime UTC, confidenza, precisione, display) o None.

    Anno/mese non vengono presentati come 1 gennaio/1 del mese: il
    datetime interno serve solo a ordinare, ``display_date`` conserva
    la precisione reale della fonte.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(float(value)):
            return None
        # epoch secondi o millisecondi (transazioni wallet)
        seconds = value / 1000 if value > 10_000_000_000 else value
        if seconds < 631152000 or seconds > 4102444800:  # 1990..2100
            return None
        dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
        return dt, "certa", "ora", dt.strftime("%Y-%m-%d %H:%M UTC")
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 40:
        return None
    if _YEAR_ONLY.match(text):
        year = int(text)
        if year < 1990 or year > 2100:
            return None
        return datetime(year, 1, 1, tzinfo=timezone.utc), "approssimata", "anno", text
    if _MONTH_ONLY.match(text):
        try:
            dt = datetime.strptime(text, "%Y-%m").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
        if dt.year < 1990 or dt.year > 2100:
            return None
        return dt, "approssimata", "mese", text
    confidence = "approssimata" if _DATE_ONLY.match(text) else "certa"
    precision = "giorno" if _DATE_ONLY.match(text) else "ora"
    candidate = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        for fmt in ("%d/%m/%Y", "%d-%m-%Y", "%Y/%m/%d", "%d/%m/%Y %H:%M:%S"):
            try:
                dt = datetime.strptime(text, fmt)
                confidence = "approssimata" if " " not in text else "certa"
                precision = "giorno" if " " not in text else "ora"
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if dt.year < 1990 or dt.year > 2100:
        return None
    dt = dt.astimezone(timezone.utc)
    display = dt.strftime("%Y-%m-%d") if precision == "giorno" else dt.strftime("%Y-%m-%d %H:%M UTC")
    return dt, confidence, precision, display


def _fold_key(value: Any) -> str:
    text = unicodedata.normalize("NFKD", str(value or "").casefold())
    text = "".join(char for char in text if not unicodedata.combining(char))
    return re.sub(r"[^a-z0-9]+", " ", text).strip()


def extract_timeline(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Eventi datati dal report, ordinati, deduplicati."""
    events: list[dict[str, Any]] = []
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    target = str(report.get("target_normalized") or report.get("target") or "")

    def add(label: str, value: Any, source: str, detail: str = "") -> None:
        parsed = _parse(value)
        if parsed is None or len(events) >= _MAX_EVENTS:
            return
        dt, confidence, precision, display = parsed
        # Stesso evento dichiarato da piu' sezioni: una riga, fonti unite.
        # Precisioni diverse restano separate per non inventare un orario.
        key = (
            display.strip(), _fold_key(label), _fold_key(target),
            _fold_key(detail),
        )
        if key in seen:
            existing = seen[key]
            sources = existing.setdefault("sources", [existing["source"]])
            if source not in sources:
                sources.append(source)
                existing["source"] = "; ".join(sources)
            return
        event = {
            "date": dt.isoformat(),
            "display_date": display,
            "precision": precision,
            "label": label,
            "target": target,
            "source": source,
            "sources": [source],
            "date_confidence": confidence,
            "confidence": confidence,
            "detail": detail,
            "future": dt > datetime.now(timezone.utc),
        }
        seen[key] = event
        events.append(event)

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
                        person_name = (
                            node.get("name") or node.get("nome")
                            or node.get("nome_socio")
                        )
                        role = (
                            node.get("role_label") or node.get("qualificacao")
                            or node.get("qualificacao_socio")
                            or node.get("role") or node.get("relation")
                        )
                        detail = ""
                        if person_name and any(
                            hint in name
                            for hint in ("entrada", "joined", "appointed",
                                         "left", "resigned", "saida")
                        ):
                            detail = str(person_name)
                            if role:
                                detail += f" ({role})"
                        add(_DATE_KEYS[name], value, child, detail)
                walk(value, child, depth + 1)
        elif isinstance(node, list):
            for item in node[:200]:
                walk(item, path, depth + 1)

    walk(report, "", 0)
    events.sort(key=lambda e: e["date"])
    return events


def merge_timelines(*timelines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for timeline in timelines:
        if not isinstance(timeline, (list, tuple)):
            continue
        for raw in timeline:
            if not isinstance(raw, Mapping):
                continue
            event = dict(raw)
            display = str(event.get("display_date") or event.get("date") or "")
            key = (
                display.strip(), _fold_key(event.get("label")),
                _fold_key(event.get("target")), _fold_key(event.get("detail")),
            )
            if key in seen:
                existing = seen[key]
                sources = existing.setdefault(
                    "sources", [existing["source"]] if existing.get("source") else []
                )
                for source in event.get("sources") or ([event["source"]] if event.get("source") else []):
                    if source not in sources:
                        sources.append(source)
                existing["source"] = "; ".join(str(s) for s in sources)
                continue
            seen[key] = event
            merged.append(event)
    merged.sort(key=lambda e: (str(e.get("date") or "9999"), str(e.get("label") or "")))
    return merged


def timeline_to_markdown(events: list[dict[str, Any]], title: str = "Timeline") -> str:
    lines = [f"# {title}", ""]
    if not events:
        lines.append("Nessun evento datato nelle evidenze raccolte.")
        return "\n".join(lines) + "\n"
    def cell(value: Any) -> str:
        return re.sub(r"\s+", " ", str(value or "")).replace("|", "\\|").strip()

    lines += ["| Data | Precisione | Evento | Target | Fonte | Confidenza data |", "|---|---|---|---|---|---|"]
    for e in events:
        if not isinstance(e, Mapping):
            continue
        date = cell(e.get("display_date") or str(e.get("date", ""))[:16].replace("T", " "))
        if e.get("future"):
            date += " (futura/scadenza)"
        lines.append(
            f"| {date} | {cell(e.get('precision'))} | "
            f"{cell(e.get('label'))}"
            f"{' — ' + cell(e.get('detail')) if e.get('detail') else ''} | "
            f"{cell(e.get('target'))} | {cell(e.get('source'))} | "
            f"{cell(e.get('date_confidence') or e.get('confidence'))} |"
        )
    lines.append("")
    return "\n".join(lines)
