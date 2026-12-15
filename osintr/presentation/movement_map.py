"""Mappa statica dei movimenti per il report PDF forense.

Disegna i record di posizione in ordine cronologico con reportlab
(``Drawing``): punti numerati, cerchi di incertezza con raggio
proporzionale ad ``accuracy_m`` e colori per affidabilità della fonte
(verde alta, blu media, arancione bassa, rosso molto bassa).

Limiti, dichiarati anche in legenda: proiezione equirettangolare
semplice, senza strade né tile; i cerchi rappresentano l'incertezza
dichiarata, non posizioni esatte; un solo punto o punti coincidenti
producono una mappa centrata senza scala geografica significativa;
un record senza ``accuracy_m`` è disegnato con raggio minimo
convenzionale.

Modulo puro: solo reportlab e libreria standard, nessuna rete,
nessun filesystem.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Mapping, Sequence

from ..domain.timeparse import parse_iso_datetime

from reportlab.graphics.shapes import Circle, Drawing, Line, String
from reportlab.lib.colors import HexColor, white

__all__ = [
    "RELIABILITY_COLORS",
    "movement_map_drawing",
    "reliability_color",
]

# Colori per affidabilità (stessa scala di movement.reliability_label).
RELIABILITY_COLORS: dict[str, str] = {
    "alta": "#16a34a",
    "media": "#2563eb",
    "bassa": "#ea580c",
    "molto bassa": "#dc2626",
}

_MIN_CIRCLE_RADIUS_PT = 3.0
_MAX_CIRCLE_RADIUS_PT = 90.0


def reliability_color(value: float) -> str:
    """Colore esadecimale per un'affidabilità 0..1."""
    if value >= 0.8:
        return RELIABILITY_COLORS["alta"]
    if value >= 0.5:
        return RELIABILITY_COLORS["media"]
    if value >= 0.25:
        return RELIABILITY_COLORS["bassa"]
    return RELIABILITY_COLORS["molto bassa"]


def _label_for(value: float) -> str:
    if value >= 0.8:
        return "alta"
    if value >= 0.5:
        return "media"
    if value >= 0.25:
        return "bassa"
    return "molto bassa"


def _normalize(records: Sequence[Any]) -> list[dict[str, Any]]:
    """Normalizza PositionRecord o dict in {timestamp, lat, lon, accuracy_m, reliability}."""
    normalized: list[dict[str, Any]] = []
    for item in records:
        if isinstance(item, Mapping):
            raw_ts = item.get("timestamp")
            if isinstance(raw_ts, datetime):
                ts = raw_ts
            elif isinstance(raw_ts, str):
                ts = parse_iso_datetime(raw_ts)
            else:
                raise ValueError("record di posizione senza timestamp valido")
            lat = float(item["latitude"])  # type: ignore[arg-type]
            lon = float(item["longitude"])  # type: ignore[arg-type]
            accuracy = item.get("accuracy_m")
            rel = item.get("effective_reliability", item.get("reliability"))
            normalized.append(
                {
                    "timestamp": ts,
                    "latitude": lat,
                    "longitude": lon,
                    "accuracy_m": float(accuracy) if accuracy is not None else None,
                    "reliability": float(rel) if rel is not None else 0.5,
                    "source": str(item.get("source") or ""),
                }
            )
            continue
        # PositionRecord (o duck-typed): attributi + effective_reliability.
        normalized.append(
            {
                "timestamp": item.timestamp,
                "latitude": float(item.latitude),
                "longitude": float(item.longitude),
                "accuracy_m": (
                    float(item.accuracy_m) if item.accuracy_m is not None else None
                ),
                "reliability": float(item.effective_reliability),
                "source": str(getattr(item, "source", "") or ""),
            }
        )
    if not normalized:
        raise ValueError("nessun record di posizione per la mappa")
    for point in normalized:
        if not -90.0 <= point["latitude"] <= 90.0:
            raise ValueError(f"latitudine fuori intervallo: {point['latitude']}")
        if not -180.0 <= point["longitude"] <= 180.0:
            raise ValueError(f"longitudine fuori intervallo: {point['longitude']}")
    normalized.sort(key=lambda p: p["timestamp"])
    return normalized


def movement_map_drawing(
    records: Sequence[Any],
    *,
    width: int = 480,
    height: int = 320,
    title: str = "Mappa dei movimenti",
) -> Drawing:
    """Restituisce un Drawing reportlab con punti, cerchi e legenda."""
    if width <= 0 or height <= 0:
        raise ValueError("width/height devono essere positivi")
    points = _normalize(records)

    drawing = Drawing(width, height)
    drawing.add(
        Line(0, 0, width, 0, strokeColor=HexColor("#94a3b8"), strokeWidth=0.5)
    )
    drawing.add(
        Line(0, height, width, height, strokeColor=HexColor("#94a3b8"), strokeWidth=0.5)
    )
    drawing.add(
        String(12, height - 16, title, fontName="Helvetica-Bold", fontSize=12)
    )

    # Area di disegno sotto il titolo e sopra la legenda.
    pad = 36
    legend_h = 52
    map_top = height - 28
    map_bottom = legend_h + 8
    map_left = pad
    map_right = width - pad
    lats = [p["latitude"] for p in points]
    lons = [p["longitude"] for p in points]
    min_lat, max_lat = min(lats), max(lats)
    min_lon, max_lon = min(lons), max(lons)
    span_lat = max(max_lat - min_lat, 1e-9)
    span_lon = max(max_lon - min_lon, 1e-9)
    mean_lat_rad = math.radians(sum(lats) / len(lats))
    # Metri per punto nelle due direzioni (proiezione equirettangolare).
    meters_per_pt_x = span_lon * 111320.0 * max(math.cos(mean_lat_rad), 0.01) / max(
        map_right - map_left, 1
    )
    meters_per_pt_y = span_lat * 110540.0 / max(map_top - map_bottom, 1)
    meters_per_pt = max(min(meters_per_pt_x, meters_per_pt_y), 1.0)

    def project(lat: float, lon: float) -> tuple[float, float]:
        x = map_left + (lon - min_lon) / span_lon * (map_right - map_left)
        y = map_bottom + (lat - min_lat) / span_lat * (map_top - map_bottom)
        return x, y

    # Griglia di riferimento.
    for frac in (0.25, 0.5, 0.75):
        gx = map_left + frac * (map_right - map_left)
        drawing.add(
            Line(gx, map_bottom, gx, map_top, strokeColor=HexColor("#e2e8f0"), strokeWidth=0.5)
        )
        gy = map_bottom + frac * (map_top - map_bottom)
        drawing.add(
            Line(map_left, gy, map_right, gy, strokeColor=HexColor("#e2e8f0"), strokeWidth=0.5)
        )

    for index, point in enumerate(points, start=1):
        x, y = project(point["latitude"], point["longitude"])
        color = HexColor(reliability_color(point["reliability"]))
        if point["accuracy_m"] is not None:
            radius = point["accuracy_m"] / meters_per_pt
        else:
            radius = _MIN_CIRCLE_RADIUS_PT
        radius = max(_MIN_CIRCLE_RADIUS_PT, min(radius, _MAX_CIRCLE_RADIUS_PT))
        drawing.add(
            Circle(
                x,
                y,
                radius,
                strokeColor=color,
                fillColor=color,
                fillOpacity=0.15,
                strokeWidth=1.0,
            )
        )
        drawing.add(
            Circle(x, y, 4, strokeColor=color, fillColor=color, strokeWidth=1.0)
        )
        drawing.add(
            String(
                x + 7,
                y + 3,
                str(index),
                fontName="Helvetica-Bold",
                fontSize=9,
                fillColor=color,
            )
        )

    # Legenda: incertezza, affidabilità, coordinate.
    legend_y = legend_h - 6
    drawing.add(
        String(
            12,
            legend_y,
            "Cerchi = incertezza dichiarata (accuracy_m), non posizioni esatte.",
            fontName="Helvetica",
            fontSize=8,
            fillColor=HexColor("#334155"),
        )
    )
    drawing.add(
        String(
            12,
            legend_y - 12,
            "Colori = affidabilità della fonte: verde alta, blu media, arancione bassa, rosso molto bassa.",
            fontName="Helvetica",
            fontSize=8,
            fillColor=HexColor("#334155"),
        )
    )
    drawing.add(
        String(
            12,
            legend_y - 24,
            f"Punti numerati in ordine cronologico (1..{len(points)}). "
            f"Lat {min_lat:.4f}–{max_lat:.4f}, Lon {min_lon:.4f}–{max_lon:.4f}. "
            f"Scala: 1 punto ≈ {meters_per_pt:.0f} m.",
            fontName="Helvetica",
            fontSize=8,
            fillColor=HexColor("#334155"),
        )
    )
    drawing.add(
        String(
            12,
            legend_y - 36,
            "Senza accuracy_m il cerchio è disegnato con raggio minimo convenzionale.",
            fontName="Helvetica",
            fontSize=8,
            fillColor=HexColor("#334155"),
        )
    )
    return drawing
