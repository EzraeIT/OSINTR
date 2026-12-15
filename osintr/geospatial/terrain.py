"""Analisi del territorio: DEM, idrografia, confini, landmark e catalogo dataset.

Modulo puro: analizza solo griglie e dataset forniti in memoria, nessuna
rete e nessun filesystem. Descrive il territorio (quote, corsi d'acqua,
confini amministrativi, punti di riferimento pubblici).

Limiti: analisi di territorio e dataset pubblici, NON sorveglianza,
NON ricostruzione dei movimenti di persone, NON localizzazione di persone.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field

from .coordinates import BoundingBox, Coordinate, bounding_box, haversine_km

# --- DEM -------------------------------------------------------------------


@dataclass(frozen=True)
class DemStats:
    """Statistiche di una griglia di quote (DEM fornita)."""

    rows: int
    columns: int
    min_elevation: float
    max_elevation: float
    mean_elevation: float
    median_elevation: float
    max_slope: float  # pendenza massima approssimata (dislivello / cella, in quota per cella)
    missing_cells: int

    def to_dict(self) -> dict[str, object]:
        return {
            "rows": self.rows, "columns": self.columns,
            "min_elevation": self.min_elevation, "max_elevation": self.max_elevation,
            "mean_elevation": self.mean_elevation, "median_elevation": self.median_elevation,
            "max_slope": self.max_slope, "missing_cells": self.missing_cells,
        }


def _validate_dem(elevations: list[list[float | None]]) -> tuple[int, int, list[float]]:
    if not elevations or not elevations[0]:
        raise ValueError("griglia DEM vuota")
    columns = len(elevations[0])
    values: list[float] = []
    for row in elevations:
        if len(row) != columns:
            raise ValueError("griglia DEM non rettangolare: le righe hanno lunghezze diverse")
        for value in row:
            if value is None:
                continue
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ValueError(f"quota DEM non numerica: {value!r}")
            if math.isnan(float(value)) or math.isinf(float(value)):
                raise ValueError("quota DEM non finita")
            values.append(float(value))
    if not values:
        raise ValueError("griglia DEM senza quote valide")
    return len(elevations), columns, values


def analyze_dem(elevations: list[list[float | None]]) -> DemStats:
    """Statistiche di base di una griglia DEM fornita (min/max/media/mediana)."""
    rows, columns, values = _validate_dem(elevations)
    missing = sum(1 for row in elevations for v in row if v is None)
    max_slope = 0.0
    for r in range(rows):
        for c in range(columns):
            current = elevations[r][c]
            if current is None:
                continue
            for dr, dc in ((0, 1), (1, 0)):
                nr, nc = r + dr, c + dc
                if nr < rows and nc < columns and elevations[nr][nc] is not None:
                    max_slope = max(max_slope, abs(float(elevations[nr][nc]) - float(current)))
    return DemStats(
        rows=rows, columns=columns,
        min_elevation=min(values), max_elevation=max(values),
        mean_elevation=statistics.fmean(values), median_elevation=statistics.median(values),
        max_slope=max_slope, missing_cells=missing,
    )


def slope_grid(elevations: list[list[float | None]]) -> list[list[float | None]]:
    """Pendenza approssimata per cella: massimo dislivello verso i vicini (4-connessi)."""
    rows, columns, _ = _validate_dem(elevations)
    out: list[list[float | None]] = []
    for r in range(rows):
        row_out: list[float | None] = []
        for c in range(columns):
            current = elevations[r][c]
            if current is None:
                row_out.append(None)
                continue
            slopes = [
                abs(float(elevations[nr][nc]) - float(current))
                for nr, nc in ((r - 1, c), (r + 1, c), (r, c - 1), (r, c + 1))
                if 0 <= nr < rows and 0 <= nc < columns and elevations[nr][nc] is not None
            ]
            row_out.append(max(slopes) if slopes else 0.0)
        out.append(row_out)
    return out


# --- Idrografia --------------------------------------------------------------


@dataclass(frozen=True)
class WaterwayStats:
    """Statistiche di un insieme di corsi d'acqua (linee di coordinate)."""

    count: int
    total_length_km: float
    longest_km: float
    average_length_km: float

    def to_dict(self) -> dict[str, object]:
        return {
            "count": self.count, "total_length_km": self.total_length_km,
            "longest_km": self.longest_km, "average_length_km": self.average_length_km,
        }


def _line_length_km(line: list[Coordinate]) -> float:
    return sum(haversine_km(a, b) for a, b in zip(line, line[1:]))


def analyze_waterways(lines: list[list[Coordinate]]) -> WaterwayStats:
    """Analizza corsi d'acqua da dataset di linee fornito (lunghezze totali)."""
    if not lines:
        raise ValueError("lista di corsi d'acqua vuota")
    lengths: list[float] = []
    for line in lines:
        if len(line) < 2:
            raise ValueError("ogni corso d'acqua richiede almeno 2 coordinate")
        lengths.append(_line_length_km(line))
    return WaterwayStats(
        count=len(lines), total_length_km=sum(lengths),
        longest_km=max(lengths), average_length_km=statistics.fmean(lengths),
    )


# --- Confini amministrativi ---------------------------------------------------


def point_in_polygon(point: Coordinate, polygon: list[Coordinate]) -> bool:
    """Test punto-in-poligono (ray casting) su un poligono di coordinate.

    Il poligono non deve essere chiuso esplicitamente: l'ultimo lato
    collega l'ultimo punto al primo.
    """
    if len(polygon) < 3:
        raise ValueError("il poligono richiede almeno 3 vertici")
    x, y = point.longitude, point.latitude
    inside = False
    n = len(polygon)
    for i in range(n):
        a, b = polygon[i], polygon[(i + 1) % n]
        xi, yi = a.longitude, a.latitude
        xj, yj = b.longitude, b.latitude
        if (yi > y) != (yj > y):
            x_intersect = (xj - xi) * (y - yi) / (yj - yi) + xi
            if x < x_intersect:
                inside = not inside
    return inside


def point_on_boundary(point: Coordinate, polygon: list[Coordinate], *, tolerance_deg: float = 1e-9) -> bool:
    """True se il punto giace (entro tolleranza) su un lato del poligono."""
    if len(polygon) < 3:
        raise ValueError("il poligono richiede almeno 3 vertici")
    if tolerance_deg < 0:
        raise ValueError("tolerance_deg negativa")
    n = len(polygon)
    for i in range(n):
        a, b = polygon[i], polygon[(i + 1) % n]
        # Distanza punto-segmento in gradi (approssimazione locale).
        dx, dy = b.longitude - a.longitude, b.latitude - a.latitude
        length_sq = dx * dx + dy * dy
        if length_sq == 0:
            dist = math.hypot(point.longitude - a.longitude, point.latitude - a.latitude)
        else:
            t = max(0.0, min(1.0, ((point.longitude - a.longitude) * dx + (point.latitude - a.latitude) * dy) / length_sq))
            px, py = a.longitude + t * dx, a.latitude + t * dy
            dist = math.hypot(point.longitude - px, point.latitude - py)
        if dist <= tolerance_deg:
            return True
    return False


@dataclass(frozen=True)
class Boundary:
    """Confine amministrativo: nome e poligono."""

    name: str
    polygon: tuple[Coordinate, ...]

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("nome confine vuoto")
        if len(self.polygon) < 3:
            raise ValueError("il poligono del confine richiede almeno 3 vertici")

    def contains(self, point: Coordinate) -> bool:
        return point_in_polygon(point, list(self.polygon))

    def bounding_box(self) -> BoundingBox:
        return bounding_box(list(self.polygon))


def find_boundary(point: Coordinate, boundaries: list[Boundary]) -> Boundary | None:
    """Restituisce il primo confine che contiene il punto, o None."""
    for boundary in boundaries:
        if boundary.contains(point):
            return boundary
    return None


# --- Landmark -----------------------------------------------------------------


@dataclass(frozen=True)
class Landmark:
    """Punto di riferimento pubblico (nome, tipo, coordinate)."""

    name: str
    kind: str
    coordinate: Coordinate

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("nome landmark vuoto")
        if not self.kind.strip():
            raise ValueError("tipo landmark vuoto")


def nearest_landmark(point: Coordinate, landmarks: list[Landmark]) -> tuple[Landmark, float]:
    """Landmark più vicino al punto e distanza in km."""
    if not landmarks:
        raise ValueError("lista landmark vuota")
    best = min(landmarks, key=lambda lm: haversine_km(point, lm.coordinate))
    return best, haversine_km(point, best.coordinate)


def landmarks_within_radius(point: Coordinate, landmarks: list[Landmark], radius_km: float) -> list[tuple[Landmark, float]]:
    """Landmark entro il raggio (km), ordinati per distanza crescente."""
    if radius_km < 0:
        raise ValueError("raggio negativo")
    found = [
        (lm, haversine_km(point, lm.coordinate))
        for lm in landmarks if haversine_km(point, lm.coordinate) <= radius_km
    ]
    return sorted(found, key=lambda item: item[1])


def count_landmarks_by_kind(landmarks: list[Landmark]) -> dict[str, int]:
    """Conteggio dei landmark per tipo."""
    counts: dict[str, int] = {}
    for landmark in landmarks:
        counts[landmark.kind] = counts.get(landmark.kind, 0) + 1
    return counts


# --- Contesto di mappa --------------------------------------------------------


def map_context(point: Coordinate, *, landmarks: list[Landmark] | None = None,
                waterways: list[list[Coordinate]] | None = None,
                boundaries: list[Boundary] | None = None,
                radius_km: float = 5.0) -> dict[str, object]:
    """Contesto territoriale di un punto/area da dataset forniti.

    Restituisce confini contenenti il punto, landmark vicini entro il
    raggio e lunghezza dei corsi d'acqua entro il raggio (approssimata
    sui vertici delle linee).
    """
    if radius_km < 0:
        raise ValueError("raggio negativo")
    landmarks = list(landmarks or [])
    waterways = list(waterways or [])
    boundaries = list(boundaries or [])
    containing = [b.name for b in boundaries if b.contains(point)]
    nearby = [
        {"name": lm.name, "kind": lm.kind, "distance_km": round(dist, 3)}
        for lm, dist in landmarks_within_radius(point, landmarks, radius_km)
    ]
    waterway_km = 0.0
    for line in waterways:
        if any(haversine_km(point, vertex) <= radius_km for vertex in line):
            waterway_km += _line_length_km(line)
    return {
        "point": point.to_dict(),
        "radius_km": radius_km,
        "boundaries": containing,
        "landmarks_nearby": nearby,
        "landmark_count": len(nearby),
        "waterway_length_km_within_radius": round(waterway_km, 3),
    }


# --- Catalogo dataset ----------------------------------------------------------


@dataclass
class DatasetEntry:
    """Voce di catalogo di un dataset geografico (solo metadati)."""

    name: str
    source: str
    kind: str
    description: str = ""
    crs: str = "EPSG:4326"
    bounding_box: BoundingBox | None = None
    tags: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("nome dataset vuoto")
        if not self.source.strip():
            raise ValueError("sorgente dataset vuota")

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name, "source": self.source, "kind": self.kind,
            "description": self.description, "crs": self.crs,
            "bounding_box": self.bounding_box.to_dict() if self.bounding_box else None,
            "tags": list(self.tags),
        }


class DatasetCatalog:
    """Catalogo in memoria di dataset geografici, ricercabile per metadati."""

    def __init__(self, entries: list[DatasetEntry] | None = None) -> None:
        self._entries: list[DatasetEntry] = list(entries or [])

    def add(self, entry: DatasetEntry) -> None:
        if any(e.name == entry.name for e in self._entries):
            raise ValueError(f"dataset già presente nel catalogo: {entry.name!r}")
        self._entries.append(entry)

    def search(self, query: str = "", *, kind: str | None = None,
               bounding_box: BoundingBox | None = None) -> list[DatasetEntry]:
        """Ricerca per testo (nome/descrizione/tag), tipo e bounding box."""
        needle = query.strip().lower()
        results: list[DatasetEntry] = []
        for entry in self._entries:
            if kind is not None and entry.kind.lower() != kind.lower():
                continue
            if needle and needle not in " ".join(
                [entry.name, entry.description, entry.kind, *entry.tags]
            ).lower():
                continue
            if bounding_box is not None and entry.bounding_box is not None:
                # L'entry è rilevante se le bounding box si sovrappongono.
                eb = entry.bounding_box
                overlaps = not (
                    eb.max_latitude < bounding_box.min_latitude
                    or eb.min_latitude > bounding_box.max_latitude
                    or eb.max_longitude < bounding_box.min_longitude
                    or eb.min_longitude > bounding_box.max_longitude
                )
                if not overlaps:
                    continue
            results.append(entry)
        return results

    def list_kinds(self) -> list[str]:
        return sorted({entry.kind for entry in self._entries})

    def __len__(self) -> int:
        return len(self._entries)


__all__ = [
    "Boundary",
    "DatasetCatalog",
    "DatasetEntry",
    "DemStats",
    "Landmark",
    "WaterwayStats",
    "analyze_dem",
    "analyze_waterways",
    "count_landmarks_by_kind",
    "find_boundary",
    "landmarks_within_radius",
    "map_context",
    "nearest_landmark",
    "point_in_polygon",
    "point_on_boundary",
    "slope_grid",
]
