"""Generatore di report multimediali strutturati (dict e Markdown).

Limite: il report descrive contenuti ed evidenze fornite, mai
riconoscimento facciale ne' attribuzione di identita' a persone.
Funzioni pure, solo libreria standard.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

__all__ = ["MediaReport", "generate_media_report", "media_report_to_markdown"]


def _require_mapping(value: Any, nome: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{nome} deve essere un mapping")
    return value


@dataclass
class MediaReport:
    """Report multimediale strutturato."""

    title: str
    items: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""
    limitations: list[str] = field(default_factory=list)
    generated_at: str = ""

    def __post_init__(self) -> None:
        if not self.title.strip():
            raise ValueError("title non puo' essere vuoto")

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "generated_at": self.generated_at,
            "summary": self.summary,
            "item_count": len(self.items),
            "items": list(self.items),
            "limitations": list(self.limitations),
        }


def generate_media_report(
    title: str,
    items: Sequence[Mapping[str, Any]],
    summary: str = "",
    generated_at: str = "",
) -> MediaReport:
    """Costruisce un report da voci multimediali fornite.

    Ogni voce deve avere almeno ``type`` (es. ``image``/``video``/``ocr``)
    e ``reference`` (id o URL). Le limitazioni standard vengono sempre
    incluse: il report non attribuisce identita' e non prova l'origine.
    """
    if not isinstance(title, str) or not title.strip():
        raise ValueError("title deve essere una stringa non vuota")
    items = list(items)
    if not items:
        raise ValueError("items non puo' essere vuoto")
    norm: list[dict[str, Any]] = []
    for item in items:
        item = _require_mapping(item, "item")
        kind = str(item.get("type") or "").strip()
        reference = str(item.get("reference") or "").strip()
        if not kind:
            raise ValueError("ogni voce deve avere 'type'")
        if not reference:
            raise ValueError("ogni voce deve avere 'reference'")
        entry = dict(item)
        entry["type"] = kind
        entry["reference"] = reference
        norm.append(entry)
    limitations = [
        "Il report descrive solo i contenuti forniti; non attribuisce identita' a persone.",
        "La similarita' visiva non prova stessa origine, autore o identita'.",
        "Gli indicatori tecnici richiedono verifica umana prima di qualsiasi conclusione.",
    ]
    auto_summary = summary or (
        f"{len(norm)} voci multimediali analizzate "
        f"({', '.join(sorted({i['type'] for i in norm}))})."
    )
    return MediaReport(title=title.strip(), items=norm, summary=auto_summary,
                       limitations=limitations, generated_at=generated_at)


def media_report_to_markdown(report: MediaReport | Mapping[str, Any]) -> str:
    """Rende un report multimediale in Markdown."""
    if isinstance(report, Mapping):
        data = dict(report)
    elif isinstance(report, MediaReport):
        data = report.to_dict()
    else:
        raise ValueError("report deve essere MediaReport o mapping")
    title = str(data.get("title") or "").strip()
    if not title:
        raise ValueError("report senza title")
    lines = [f"# {title}", ""]
    if data.get("generated_at"):
        lines.append(f"Generato: {data['generated_at']}")
        lines.append("")
    if data.get("summary"):
        lines.append(str(data["summary"]))
        lines.append("")
    lines.append(f"## Voci ({data.get('item_count', len(data.get('items', [])))})")
    lines.append("")
    for item in data.get("items", []):
        item = dict(item)
        lines.append(f"- **{item.get('type', '?')}** — {item.get('reference', '?')}")
        for key, value in item.items():
            if key not in ("type", "reference"):
                lines.append(f"  - {key}: {value}")
    if data.get("limitations"):
        lines.append("")
        lines.append("## Limiti")
        lines.append("")
        for limit in data["limitations"]:
            lines.append(f"- {limit}")
    return "\n".join(lines) + "\n"
