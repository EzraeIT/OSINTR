"""Generatore di report satellitari strutturati (dict -> markdown).

Modulo puro: compone report da immagini/metadati/confronti forniti in
memoria, nessuna rete e nessun filesystem. I report descrivono il
territorio osservato e le sue limitazioni.

Limiti: analisi di territorio e dataset pubblici, NON sorveglianza,
NON ricostruzione dei movimenti di persone, NON localizzazione di persone.
Le immagini satellitari sono analisi del territorio, non identificazione
di persone.
"""

from __future__ import annotations

from dataclasses import dataclass, field

_DEFAULT_LIMITATIONS = (
    "Risoluzione limitata: i dettagli al di sotto della dimensione del pixel non sono osservabili.",
    "La copertura nuvolosa può nascondere parte del territorio.",
    "Gli indici spettrali (es. NDVI) sono indicatori, non misure di verità a terra.",
    "Il report descrive il territorio, non identifica persone.",
)


@dataclass
class SatelliteImageEntry:
    """Voce di report per un'immagine satellitare (solo metadati)."""

    name: str
    date: str
    resolution_m: float | None = None
    cloud_fraction: float | None = None
    source: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("nome immagine vuoto")
        if not self.date.strip():
            raise ValueError("data immagine vuota")
        if self.resolution_m is not None and self.resolution_m <= 0:
            raise ValueError("resolution_m deve essere positiva")
        if self.cloud_fraction is not None and not 0.0 <= self.cloud_fraction <= 1.0:
            raise ValueError("cloud_fraction fuori intervallo 0..1")

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name, "date": self.date,
            "resolution_m": self.resolution_m, "cloud_fraction": self.cloud_fraction,
            "source": self.source, "notes": self.notes,
        }


@dataclass
class SatelliteReport:
    """Report satellitare strutturato."""

    title: str
    area: str
    images: list[SatelliteImageEntry] = field(default_factory=list)
    comparison: dict[str, object] = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.title.strip():
            raise ValueError("titolo report vuoto")
        if not self.area.strip():
            raise ValueError("area report vuota")
        if not self.limitations:
            self.limitations = list(_DEFAULT_LIMITATIONS)

    def to_dict(self) -> dict[str, object]:
        return {
            "title": self.title,
            "area": self.area,
            "images": [image.to_dict() for image in self.images],
            "comparison": dict(self.comparison),
            "findings": list(self.findings),
            "limitations": list(self.limitations),
        }


def generate_satellite_report(
    *,
    title: str,
    area: str,
    images: list[dict[str, object]] | None = None,
    comparison: dict[str, object] | None = None,
    findings: list[str] | None = None,
    limitations: list[str] | None = None,
) -> SatelliteReport:
    """Costruisce un report satellitare strutturato dai dati forniti.

    ``images`` è una lista di dict con chiavi ``name`` e ``date``
    (opzionali: ``resolution_m``, ``cloud_fraction``, ``source``, ``notes``).
    """
    entries: list[SatelliteImageEntry] = []
    for image in images or []:
        if not isinstance(image, dict):
            raise ValueError(f"voce immagine non dict: {image!r}")
        try:
            name = image["name"]
            date = image["date"]
        except KeyError as exc:
            raise ValueError(f"voce immagine incompleta, manca {exc.args[0]!r}") from exc
        if not isinstance(name, str) or not isinstance(date, str):
            raise ValueError("name/date dell'immagine devono essere stringhe")
        entries.append(SatelliteImageEntry(
            name=name, date=date,
            resolution_m=image.get("resolution_m"),  # type: ignore[arg-type]
            cloud_fraction=image.get("cloud_fraction"),  # type: ignore[arg-type]
            source=str(image.get("source", "")),
            notes=str(image.get("notes", "")),
        ))
    clean_findings = [f for f in (findings or []) if isinstance(f, str) and f.strip()]
    if findings and len(clean_findings) != len(findings):
        raise ValueError("ogni finding deve essere una stringa non vuota")
    return SatelliteReport(
        title=title, area=area, images=entries,
        comparison=dict(comparison or {}), findings=clean_findings,
        limitations=list(limitations) if limitations is not None else [],
    )


def _format_value(value: object) -> str:
    if isinstance(value, float):
        return f"{value:.4f}"
    if isinstance(value, bool):
        return "sì" if value else "no"
    if isinstance(value, dict):
        return ", ".join(f"{k}: {_format_value(v)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return ", ".join(_format_value(v) for v in value)
    return str(value)


def report_to_markdown(report: SatelliteReport | dict[str, object]) -> str:
    """Converte un report satellitare (oggetto o dict) in markdown."""
    if isinstance(report, dict):
        data = report
        title = str(data.get("title", ""))
        area = str(data.get("area", ""))
        images = data.get("images", [])
        comparison = data.get("comparison", {})
        findings = data.get("findings", [])
        limitations = data.get("limitations", [])
        if not title.strip() or not area.strip():
            raise ValueError("report dict senza title o area")
        if not isinstance(images, list) or not isinstance(findings, list) or not isinstance(limitations, list):
            raise ValueError("campi images/findings/limitations del report devono essere liste")
    elif isinstance(report, SatelliteReport):
        data = report.to_dict()
        title, area = report.title, report.area
        images, comparison, findings, limitations = (
            data["images"], data["comparison"], data["findings"], data["limitations"],
        )
    else:
        raise ValueError("report deve essere SatelliteReport o dict")
    lines = [f"# {title}", "", f"**Area:** {area}", ""]
    lines.append("## Immagini")
    lines.append("")
    if not images:
        lines.append("Nessuna immagine inclusa.")
    else:
        for image in images:  # type: ignore[union-attr]
            if not isinstance(image, dict):
                raise ValueError("voce immagine del report non dict")
            parts = [f"- **{image.get('name', '')}** ({image.get('date', '')})"]
            if image.get("resolution_m") is not None:
                parts.append(f"risoluzione {image['resolution_m']} m")
            if image.get("cloud_fraction") is not None:
                parts.append(f"nuvole {float(image['cloud_fraction']) * 100:.1f}%")
            if image.get("source"):
                parts.append(f"fonte: {image['source']}")
            lines.append(" — ".join(parts))
            if image.get("notes"):
                lines.append(f"  - Note: {image['notes']}")
    lines.append("")
    lines.append("## Confronto")
    lines.append("")
    if not comparison:
        lines.append("Nessun confronto incluso.")
    else:
        for key, value in comparison.items():  # type: ignore[union-attr]
            lines.append(f"- **{key}:** {_format_value(value)}")
    lines.append("")
    lines.append("## Risultati")
    lines.append("")
    if not findings:
        lines.append("Nessun risultato registrato.")
    else:
        lines.extend(f"- {finding}" for finding in findings)  # type: ignore[union-attr]
    lines.append("")
    lines.append("## Limitazioni")
    lines.append("")
    if not limitations:
        lines.extend(f"- {item}" for item in _DEFAULT_LIMITATIONS)
    else:
        lines.extend(f"- {item}" for item in limitations)  # type: ignore[union-attr]
    lines.append("")
    lines.append(
        "_Questo report descrive il territorio da immagini satellitari pubbliche; "
        "non identifica persone e non ricostruisce movimenti di persone._"
    )
    lines.append("")
    return "\n".join(lines)


def validate_report(report: SatelliteReport | dict[str, object]) -> list[str]:
    """Valida un report e restituisce la lista di problemi (vuota se valido)."""
    problems: list[str] = []
    try:
        data = report.to_dict() if isinstance(report, SatelliteReport) else report
        if not isinstance(data, dict):
            return ["report non dict né SatelliteReport"]
        if not str(data.get("title", "")).strip():
            problems.append("titolo mancante")
        if not str(data.get("area", "")).strip():
            problems.append("area mancante")
        images = data.get("images", [])
        if not isinstance(images, list):
            problems.append("images non è una lista")
        else:
            for image in images:
                if not isinstance(image, dict) or not str(image.get("name", "")).strip():
                    problems.append("voce immagine senza nome")
                elif not str(image.get("date", "")).strip():
                    problems.append(f"immagine {image.get('name')} senza data")
        if not data.get("limitations"):
            problems.append("limitazioni mancanti")
    except (ValueError, TypeError) as exc:
        problems.append(str(exc))
    return problems


__all__ = [
    "SatelliteImageEntry",
    "SatelliteReport",
    "generate_satellite_report",
    "report_to_markdown",
    "validate_report",
]
