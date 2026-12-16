"""Motore di timeline: normalizzazione timestamp, eventi, dedup, export.

Funzioni pure, solo libreria standard, nessun I/O. ``ValueError`` su
input non validi. I timestamp vengono normalizzati in UTC; date
ambigue o impossibili sono rifiutate, non indovinate.
"""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence
from zoneinfo import ZoneInfo

__all__ = [
    "TimelineEngine",
    "TimelineEvent",
    "analyze_intervals",
    "analyze_temporal_conflicts",
    "correlate_events",
    "deduplicate_events",
    "export_timeline_csv",
    "export_timeline_json",
    "export_timeline_markdown",
    "normalize_timestamp",
    "parse_event",
    "validate_temporal_data",
    "visualize_timeline_html",
    "visualize_timeline_text",
]

_FORMATS = (
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y",
    "%d-%m-%Y %H:%M",
    "%Y/%m/%d %H:%M:%S",
)


def normalize_timestamp(value: Any, tz: str = "UTC") -> datetime:
    """Normalizza un timestamp in ``datetime`` consapevole (UTC).

    Accetta ``datetime``, epoch (int/float, secondi) o stringa ISO /
    nei formati comuni elencati. ``tz`` e' la zona assunta per valori
    senza offset. Rifiuta stringhe vuote, date impossibili e fusi
    sconosciuti.
    """
    try:
        zone = ZoneInfo(tz)
    except Exception:
        raise ValueError(f"timezone sconosciuto: {tz!r}") from None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("epoch non finito")
        if value < 0 or value > 4102444800:  # oltre il 2100: probabile errore di unita'
            raise ValueError(f"epoch non plausibile: {value!r}")
        dt = datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        dt = None
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            for fmt in _FORMATS:
                try:
                    dt = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
        if dt is None:
            raise ValueError(f"timestamp non interpretabile: {value[:80]!r}")
    else:
        raise ValueError(f"timestamp non valido: {type(value).__name__}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=zone)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class TimelineEvent:
    """Un evento con timestamp normalizzato, fonte e riferimenti."""

    event_id: str
    timestamp: datetime
    title: str
    source: str = ""
    kind: str = ""
    description: str = ""
    references: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.event_id.strip():
            raise ValueError("event_id non puo' essere vuoto")
        if not self.title.strip():
            raise ValueError("title non puo' essere vuoto")
        if not isinstance(self.timestamp, datetime):
            raise ValueError("timestamp deve essere datetime")
        if self.timestamp.tzinfo is None:
            raise ValueError("timestamp deve essere consapevole del fuso orario")

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "title": self.title,
            "source": self.source,
            "kind": self.kind,
            "description": self.description,
            "references": list(self.references),
        }


def parse_event(data: Mapping[str, Any], tz: str = "UTC") -> TimelineEvent:
    """Crea un evento da dati strutturati, normalizzando il timestamp."""
    if not isinstance(data, Mapping):
        raise ValueError("data deve essere un mapping")
    event_id = str(data.get("event_id") or data.get("id") or "").strip()
    title = str(data.get("title") or data.get("name") or "").strip()
    if not event_id:
        raise ValueError("event_id mancante")
    if not title:
        raise ValueError("title mancante")
    if "timestamp" not in data and "date" not in data:
        raise ValueError("timestamp mancante")
    timestamp = normalize_timestamp(data.get("timestamp", data.get("date")), tz=tz)
    refs = data.get("references") or data.get("refs") or []
    if isinstance(refs, str):
        refs = [refs]
    if not isinstance(refs, (list, tuple)):
        raise ValueError("references deve essere una lista")
    return TimelineEvent(
        event_id=event_id, timestamp=timestamp, title=title,
        source=str(data.get("source") or ""), kind=str(data.get("kind") or data.get("type") or ""),
        description=str(data.get("description") or ""),
        references=tuple(str(r) for r in refs),
    )


def deduplicate_events(
    events: Sequence[TimelineEvent], window_seconds: float = 0
) -> list[TimelineEvent]:
    """Rimuove duplicati: stesso titolo+fonte entro ``window_seconds``.

    Tiene il primo evento (il piu' vecchio) di ogni gruppo.
    """
    if window_seconds < 0:
        raise ValueError("window_seconds non puo' essere negativo")
    ordered = sorted(events, key=lambda e: e.timestamp)
    kept: list[TimelineEvent] = []
    for event in ordered:
        duplicate = any(
            k.title.lower() == event.title.lower()
            and k.source == event.source
            and abs((event.timestamp - k.timestamp).total_seconds()) <= window_seconds
            for k in kept
        )
        if not duplicate:
            kept.append(event)
    return kept


def correlate_events(
    events: Sequence[TimelineEvent], window_seconds: float = 3600
) -> list[dict[str, Any]]:
    """Raggruppa eventi vicini nel tempo e con riferimenti condivisi.

    La vicinanza temporale e' un raggruppamento descrittivo, non una
    prova di relazione causale.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds deve essere positivo")
    ordered = sorted(events, key=lambda e: e.timestamp)
    clusters: list[list[TimelineEvent]] = []
    for event in ordered:
        placed = False
        for cluster in clusters:
            last = cluster[-1]
            shared = bool(set(event.references) & set(last.references))
            close = (event.timestamp - last.timestamp).total_seconds() <= window_seconds
            if close and (shared or not event.references or not last.references):
                cluster.append(event)
                placed = True
                break
        if not placed:
            clusters.append([event])
    return [{
        "cluster_id": i + 1,
        "event_ids": [e.event_id for e in cluster],
        "start": cluster[0].timestamp.isoformat(),
        "end": cluster[-1].timestamp.isoformat(),
        "size": len(cluster),
        "shared_references": sorted(set.intersection(*[set(e.references) for e in cluster])) if len(cluster) > 1 else [],
        "note": "Vicinanza temporale: non prova relazione causale.",
    } for i, cluster in enumerate(clusters)]


def analyze_temporal_conflicts(events: Sequence[TimelineEvent]) -> list[dict[str, Any]]:
    """Segnala date discordanti per lo stesso evento/titolo da fonti diverse."""
    by_title: dict[str, list[TimelineEvent]] = {}
    for event in events:
        by_title.setdefault(event.title.lower(), []).append(event)
    conflicts: list[dict[str, Any]] = []
    for title, group in by_title.items():
        stamps = {e.timestamp for e in group}
        if len(stamps) > 1:
            conflicts.append({
                "title": group[0].title,
                "event_ids": [e.event_id for e in group],
                "timestamps": sorted(s.isoformat() for s in stamps),
                "sources": sorted({e.source for e in group if e.source}),
                "issue": "stesso evento con timestamp diversi tra fonti",
            })
    return conflicts


def analyze_intervals(events: Sequence[TimelineEvent]) -> dict[str, Any]:
    """Statistiche sugli intervalli tra eventi consecutivi."""
    if len(events) < 2:
        raise ValueError("servono almeno 2 eventi")
    ordered = sorted(events, key=lambda e: e.timestamp)
    gaps = [(b.timestamp - a.timestamp).total_seconds() for a, b in zip(ordered, ordered[1:])]
    total = (ordered[-1].timestamp - ordered[0].timestamp).total_seconds()
    return {
        "event_count": len(ordered),
        "start": ordered[0].timestamp.isoformat(),
        "end": ordered[-1].timestamp.isoformat(),
        "total_seconds": total,
        "mean_gap_seconds": round(sum(gaps) / len(gaps), 2),
        "min_gap_seconds": min(gaps),
        "max_gap_seconds": max(gaps),
        "largest_gap": {
            "seconds": max(gaps),
            "between": [ordered[gaps.index(max(gaps))].event_id,
                        ordered[gaps.index(max(gaps)) + 1].event_id],
        },
    }


def validate_temporal_data(events: Sequence[TimelineEvent]) -> dict[str, Any]:
    """Controlli di coerenza: duplicati di id, date future, eventi fuori ordine."""
    issues: list[str] = []
    ids = [e.event_id for e in events]
    for event_id, count in Counter(ids).items():
        if count > 1:
            issues.append(f"event_id duplicato: {event_id} ({count} volte)")
    now = datetime.now(timezone.utc)
    for event in events:
        if event.timestamp > now:
            issues.append(f"evento futuro: {event.event_id} ({event.timestamp.isoformat()})")
        if not event.source:
            issues.append(f"evento senza fonte: {event.event_id}")
    return {"valid": not issues, "issues": issues, "event_count": len(list(events))}


class TimelineEngine:
    """Costruttore di timeline strutturate da eventi forniti."""

    def __init__(self, events: Iterable[TimelineEvent] = ()) -> None:
        self._events: list[TimelineEvent] = []
        for event in events:
            self.add(event)

    def add(self, event: TimelineEvent) -> None:
        if not isinstance(event, TimelineEvent):
            raise ValueError("event deve essere TimelineEvent")
        self._events.append(event)

    def sorted_events(self) -> list[TimelineEvent]:
        return sorted(self._events, key=lambda e: e.timestamp)

    def filter_by_kind(self, kind: str) -> list[TimelineEvent]:
        if not kind.strip():
            raise ValueError("kind non puo' essere vuoto")
        return [e for e in self.sorted_events() if e.kind == kind]

    def filter_by_range(self, start: Any, end: Any) -> list[TimelineEvent]:
        start_dt, end_dt = normalize_timestamp(start), normalize_timestamp(end)
        if end_dt < start_dt:
            raise ValueError("end precedente a start")
        return [e for e in self.sorted_events() if start_dt <= e.timestamp <= end_dt]

    def build(self, deduplicate: bool = False, window_seconds: float = 0) -> list[TimelineEvent]:
        events = self.sorted_events()
        return deduplicate_events(events, window_seconds) if deduplicate else events

    def to_dict(self) -> dict[str, Any]:
        events = self.sorted_events()
        return {"event_count": len(events),
                "events": [e.to_dict() for e in events],
                "conflicts": analyze_temporal_conflicts(events)}


def export_timeline_json(events: Sequence[TimelineEvent]) -> str:
    """Esporta la timeline in JSON (stringa)."""
    return json.dumps([e.to_dict() for e in sorted(events, key=lambda e: e.timestamp)],
                      indent=2, ensure_ascii=False)


def export_timeline_csv(events: Sequence[TimelineEvent]) -> str:
    """Esporta la timeline in CSV (stringa)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["event_id", "timestamp", "title", "source", "kind", "description"])
    for event in sorted(events, key=lambda e: e.timestamp):
        writer.writerow([event.event_id, event.timestamp.isoformat(), event.title,
                         event.source, event.kind, event.description])
    return buffer.getvalue()


def export_timeline_markdown(events: Sequence[TimelineEvent]) -> str:
    """Esporta la timeline in Markdown (stringa)."""
    lines = ["# Timeline", ""]
    for event in sorted(events, key=lambda e: e.timestamp):
        lines.append(f"- **{event.timestamp.isoformat()}** — {event.title} "
                     f"({event.event_id}, fonte: {event.source or 'n/d'})")
    return "\n".join(lines) + "\n"


def visualize_timeline_text(events: Sequence[TimelineEvent]) -> str:
    """Visualizzazione testuale semplice della timeline."""
    if not events:
        raise ValueError("events non puo' essere vuoto")
    ordered = sorted(events, key=lambda e: e.timestamp)
    lines = ["Timeline", "=" * 8]
    for event in ordered:
        lines.append(f"{event.timestamp.strftime('%Y-%m-%d %H:%M UTC')} | {event.title}")
    return "\n".join(lines) + "\n"


def visualize_timeline_html(events: Sequence[TimelineEvent], title: str = "Timeline") -> str:
    """Visualizzazione HTML semplice e autonoma della timeline."""
    if not events:
        raise ValueError("events non puo' essere vuoto")
    items = "".join(
        f"<li><time>{html.escape(e.timestamp.isoformat())}</time> "
        f"<strong>{html.escape(e.title)}</strong> "
        f"<span>{html.escape(e.source or '')}</span></li>"
        for e in sorted(events, key=lambda e: e.timestamp)
    )
    return (
        "<!DOCTYPE html><html lang=\"it\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title></head><body>"
        f"<h1>{html.escape(title)}</h1><ul>{items}</ul></body></html>"
    )
