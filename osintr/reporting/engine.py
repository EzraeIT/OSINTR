"""Reporting centralizzato: markdown, JSON, CSV, HTML, mappe, grafi, timeline.

Complementare a ``presentation/`` (PDF/markdown di scansione) e a
``persistence/reports.py``: qui i reporter lavorano su dict forniti dal
chiamante (finding, evidenze, fonti, confidenza, contraddizioni) e non
duplicano i PDF esistenti. Modulo puro, senza rete né filesystem.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping, Optional

FORMATS = ("markdown", "json", "csv", "html")


def _require_dict(data: Any, name: str = "data") -> dict[str, Any]:
    if not isinstance(data, Mapping):
        raise ValueError(f"{name} deve essere una mapping")
    return dict(data)


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} deve essere una stringa non vuota")
    return value.strip()


def _parse_ts(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"timestamp non valido: {value!r}")
    text = value.strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"timestamp ISO non valido: {value!r}")


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _rows_from(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows = data.get("rows", data.get("findings", []))
    if not isinstance(rows, (list, tuple)):
        raise ValueError("rows/findings deve essere una lista")
    out = []
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError("ogni riga deve essere una mapping")
        out.append(dict(row))
    return out


def markdown_report(data: Mapping[str, Any]) -> str:
    """Report Markdown da dict fornito: titolo, sezioni, finding, fonti."""
    data = _require_dict(data)
    title = str(data.get("title") or data.get("target") or "Report OSINT")
    lines = [f"# {title}", ""]
    if data.get("generated_at"):
        lines.append(f"*Generato: {data['generated_at']}*")
        lines.append("")
    for section, content in (data.get("sections") or {}).items():
        lines.append(f"## {section}")
        lines.append(str(content))
        lines.append("")
    findings = _rows_from(data) if ("rows" in data or "findings" in data) else []
    if findings:
        lines.append("## Finding")
        for f in findings:
            lines.append(
                f"- **{f.get('code', '?')}** "
                f"({f.get('severity', '?')}, confidenza {f.get('confidence', '?')}): "
                f"{f.get('detail', f.get('title', ''))}")
        lines.append("")
    sources = data.get("sources") or []
    if sources:
        lines.append("## Fonti")
        for s in sources:
            lines.append(f"- {s}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def json_report(data: Mapping[str, Any], indent: int = 2) -> str:
    """Report JSON canonico (chiavi ordinate, indentazione stabile)."""
    data = _require_dict(data)
    if not isinstance(indent, int) or indent < 0:
        raise ValueError("indent deve essere un intero >= 0")
    return json.dumps(data, indent=indent, sort_keys=True,
                      ensure_ascii=False, default=str)


def csv_report(data: Mapping[str, Any]) -> str:
    """Report CSV dalle righe in ``rows``/``findings`` del dict fornito."""
    data = _require_dict(data)
    rows = _rows_from(data)
    if not rows:
        raise ValueError("csv_report richiede almeno una riga in rows/findings")
    columns = list(data.get("columns") or rows[0].keys())
    if not columns:
        raise ValueError("columns non può essere vuoto")
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({c: row.get(c, "") for c in columns})
    return buf.getvalue()


def html_report(data: Mapping[str, Any]) -> str:
    """Report HTML autonomo (con escaping) da dict fornito."""
    data = _require_dict(data)
    title = _escape(data.get("title") or data.get("target") or "Report OSINT")
    parts = ["<!DOCTYPE html>", "<html lang=\"it\"><head><meta charset=\"utf-8\">",
             f"<title>{title}</title></head><body>", f"<h1>{title}</h1>"]
    if data.get("generated_at"):
        parts.append(f"<p>Generato: {_escape(data['generated_at'])}</p>")
    for section, content in (data.get("sections") or {}).items():
        parts.append(f"<h2>{_escape(section)}</h2><p>{_escape(content)}</p>")
    findings = _rows_from(data) if ("rows" in data or "findings" in data) else []
    if findings:
        parts.append("<h2>Finding</h2><ul>")
        for f in findings:
            parts.append(
                f"<li><strong>{_escape(f.get('code', '?'))}</strong> "
                f"({_escape(f.get('severity', '?'))}): "
                f"{_escape(f.get('detail', f.get('title', '')))}</li>")
        parts.append("</ul>")
    parts.append("</body></html>")
    return "\n".join(parts)


class MarkdownReporter:
    def render(self, data: Mapping[str, Any]) -> str:
        return markdown_report(data)


class JSONReporter:
    def render(self, data: Mapping[str, Any]) -> str:
        return json_report(data)


class CSVReporter:
    def render(self, data: Mapping[str, Any]) -> str:
        return csv_report(data)


class HTMLReporter:
    def render(self, data: Mapping[str, Any]) -> str:
        return html_report(data)


def map_report(data: Mapping[str, Any]) -> dict[str, Any]:
    """Mappa: punti geografici forniti -> GeoJSON-like + tabella HTML."""
    data = _require_dict(data)
    points = data.get("points")
    if not isinstance(points, (list, tuple)) or not points:
        raise ValueError("points deve essere una lista non vuota")
    features = []
    for point in points:
        if not isinstance(point, Mapping):
            raise ValueError("ogni punto deve essere una mapping")
        try:
            lat = float(point["lat"])
            lon = float(point["lon"])
        except (KeyError, TypeError, ValueError):
            raise ValueError(f"punto senza coordinate valide: {point!r}")
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError(f"coordinate fuori intervallo: {lat}, {lon}")
        features.append({"type": "Feature",
                         "geometry": {"type": "Point", "coordinates": [lon, lat]},
                         "properties": {"label": str(point.get("label", "")),
                                        "source": str(point.get("source", ""))}})
    return {"type": "FeatureCollection", "features": features,
            "count": len(features)}


def graph_report(data: Mapping[str, Any]) -> dict[str, Any]:
    """Grafo: nodi e archi da correlazioni fornite (niente inferenze nuove)."""
    data = _require_dict(data)
    nodes = data.get("nodes")
    edges = data.get("edges", [])
    if not isinstance(nodes, (list, tuple)) or not nodes:
        raise ValueError("nodes deve essere una lista non vuota")
    if not isinstance(edges, (list, tuple)):
        raise ValueError("edges deve essere una lista")
    node_ids = set()
    for node in nodes:
        if not isinstance(node, Mapping) or "id" not in node:
            raise ValueError("ogni nodo deve avere 'id'")
        node_ids.add(str(node["id"]))
    normalized_edges = []
    for edge in edges:
        if not isinstance(edge, Mapping):
            raise ValueError("ogni arco deve essere una mapping")
        src, dst = str(edge.get("from", "")), str(edge.get("to", ""))
        if src not in node_ids or dst not in node_ids:
            raise ValueError(f"arco verso nodo sconosciuto: {src!r} -> {dst!r}")
        normalized_edges.append({"from": src, "to": dst,
                                 "label": str(edge.get("label", ""))})
    return {"nodes": [dict(n) for n in nodes], "edges": normalized_edges,
            "node_count": len(nodes), "edge_count": len(normalized_edges)}


def timeline_report(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Timeline: eventi forniti ordinati per timestamp ISO crescente."""
    data = _require_dict(data)
    events = data.get("events")
    if not isinstance(events, (list, tuple)) or not events:
        raise ValueError("events deve essere una lista non vuota")
    parsed = []
    for event in events:
        if not isinstance(event, Mapping) or "timestamp" not in event:
            raise ValueError("ogni evento deve avere 'timestamp'")
        parsed.append((_parse_ts(event["timestamp"]), dict(event)))
    parsed.sort(key=lambda item: item[0])
    return [event for _, event in parsed]


def evidence_report(evidence: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Report delle evidenze fornite, con conteggio per tipo."""
    items = [dict(e) for e in evidence]
    if not items:
        raise ValueError("evidence non può essere vuoto")
    by_kind: dict[str, int] = {}
    for item in items:
        if "evidence_id" not in item or "content_hash" not in item:
            raise ValueError("ogni evidenza richiede evidence_id e content_hash")
        by_kind[str(item.get("kind", "?"))] = by_kind.get(str(item.get("kind", "?")), 0) + 1
    return {"count": len(items), "by_kind": by_kind, "evidence": items}


def source_report(sources: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Report delle fonti: stato, affidabilità dichiarata, errori."""
    items = [dict(s) for s in sources]
    if not items:
        raise ValueError("sources non può essere vuoto")
    by_status: dict[str, int] = {}
    for item in items:
        if "name" not in item:
            raise ValueError("ogni fonte richiede 'name'")
        by_status[str(item.get("status", "unknown"))] = \
            by_status.get(str(item.get("status", "unknown")), 0) + 1
    return {"count": len(items), "by_status": by_status, "sources": items}


def confidence_report(findings: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Report di confidenza: distribuzione e media pesata dei finding."""
    items = [dict(f) for f in findings]
    if not items:
        raise ValueError("findings non può essere vuoto")
    weights = {"high": 1.0, "medium-high": 0.8, "medium": 0.6, "low": 0.3}
    by_confidence: dict[str, int] = {}
    total = 0.0
    for item in items:
        conf = str(item.get("confidence", "low"))
        if conf not in weights:
            raise ValueError(f"confidenza non valida: {conf!r}")
        by_confidence[conf] = by_confidence.get(conf, 0) + 1
        total += weights[conf]
    return {"count": len(items), "by_confidence": by_confidence,
            "average_confidence": round(total / len(items), 2),
            "low_confidence_count": by_confidence.get("low", 0)}


def contradiction_report(statements: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Report delle contraddizioni tra affermazioni fornite sullo stesso tema.

    Due affermazioni sullo stesso ``subject`` con ``value`` diverso sono una
    contraddizione documentale da verificare, non una prova di falsità.
    """
    items = [dict(s) for s in statements]
    if not items:
        raise ValueError("statements non può essere vuoto")
    by_subject: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        if "subject" not in item or "value" not in item:
            raise ValueError("ogni affermazione richiede subject e value")
        by_subject.setdefault(str(item["subject"]), []).append(item)
    contradictions = []
    for subject, group in by_subject.items():
        values = {str(g["value"]) for g in group}
        if len(values) > 1:
            contradictions.append({"subject": subject, "values": sorted(values),
                                   "sources": [str(g.get("source", "")) for g in group]})
    return {"count": len(items), "contradiction_count": len(contradictions),
            "contradictions": contradictions}


REPORT_TEMPLATES: dict[str, dict[str, Any]] = {
    "standard": {"title": "Report OSINT", "sections": ["Sommario", "Finding", "Fonti"]},
    "incident": {"title": "Report Incidente",
                 "sections": ["Sommario", "Evidenze", "Timeline", "Fonti"]},
    "threatintel": {"title": "Report Threat Intelligence",
                    "sections": ["Sommario", "IOC", "Correlazioni", "Fonti"]},
}


def get_template(name: str) -> dict[str, Any]:
    template = REPORT_TEMPLATES.get(_require_str(name, "name"))
    if template is None:
        raise ValueError(f"template sconosciuto: {name!r}")
    return {"name": name, "title": template["title"],
            "sections": list(template["sections"])}


def report_hash(content: str) -> str:
    """SHA-256 del contenuto del report (integrità)."""
    if not isinstance(content, str):
        raise ValueError("content deve essere una stringa")
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def integrity_metadata(content: str, generator: str = "osintr",
                       generated_at: str = "") -> dict[str, Any]:
    """Metadati di integrità: hash, lunghezza, generatore, data."""
    if generated_at:
        _parse_ts(generated_at)
    return {"sha256": report_hash(content), "length": len(content),
            "generator": _require_str(generator, "generator") or "osintr",
            "generated_at": generated_at}


def verify_integrity(content: str, expected_hash: str) -> bool:
    return report_hash(content) == _require_str(expected_hash, "expected_hash")


class ReportEngine:
    """Motore centralizzato: registra reporter e genera report per formato."""

    def __init__(self) -> None:
        self._reporters: dict[str, Callable[[Mapping[str, Any]], str]] = {
            "markdown": MarkdownReporter().render,
            "json": JSONReporter().render,
            "csv": CSVReporter().render,
            "html": HTMLReporter().render,
        }

    def register(self, format_name: str,
                 reporter: Callable[[Mapping[str, Any]], str]) -> None:
        format_name = _require_str(format_name, "format_name").lower()
        if not callable(reporter):
            raise ValueError("reporter deve essere callable")
        self._reporters[format_name] = reporter

    def formats(self) -> list[str]:
        return sorted(self._reporters)

    def generate(self, format_name: str, data: Mapping[str, Any]) -> str:
        reporter = self._reporters.get(
            _require_str(format_name, "format_name").lower())
        if reporter is None:
            raise ValueError(f"formato non supportato: {format_name!r}")
        return reporter(_require_dict(data))

    def generate_with_integrity(self, format_name: str,
                                data: Mapping[str, Any],
                                generated_at: str = "") -> dict[str, Any]:
        content = self.generate(format_name, data)
        return {"format": format_name, "content": content,
                "integrity": integrity_metadata(content, generated_at=generated_at)}


__all__ = [
    "FORMATS", "ReportEngine", "MarkdownReporter", "JSONReporter",
    "CSVReporter", "HTMLReporter", "REPORT_TEMPLATES",
    "markdown_report", "json_report", "csv_report", "html_report",
    "map_report", "graph_report", "timeline_report", "evidence_report",
    "source_report", "confidence_report", "contradiction_report",
    "get_template", "report_hash", "integrity_metadata", "verify_integrity",
]
