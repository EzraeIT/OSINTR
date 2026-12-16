"""Analisi di densità spaziale, outlier, griglie e confronto tra aree/tempi.

Modulo puro: lavora solo su punti forniti in memoria. Le densità
descrivono la distribuzione di fenomeni territoriali (es. strutture,
servizi, eventi pubblici) in celle di griglia; non descrivono persone.

Limiti: analisi di territorio e dataset pubblici, NON sorveglianza,
NON ricostruzione dei movimenti di persone, NON localizzazione di persone.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field

from .coordinates import Coordinate, GridCell, grid_cell


def _validate_cell_size(cell_size_deg: float) -> float:
    if isinstance(cell_size_deg, bool) or not isinstance(cell_size_deg, (int, float)) or not math.isfinite(float(cell_size_deg)) or cell_size_deg <= 0 or cell_size_deg > 180.0:
        raise ValueError("cell_size_deg deve essere tra 0 (escluso) e 180")
    return float(cell_size_deg)


@dataclass(frozen=True)
class CellCount:
    """Conteggio di punti in una cella di griglia."""

    cell: GridCell
    count: int

    def to_dict(self) -> dict[str, object]:
        return {"cell": self.cell.key, "row": self.cell.row, "column": self.cell.column, "count": self.count}


@dataclass
class DensityResult:
    """Risultato dell'analisi di densità su griglia."""

    cell_size_deg: float
    total_points: int
    cells: list[CellCount] = field(default_factory=list)
    mean_density: float = 0.0
    median_density: float = 0.0

    def to_dict(self) -> dict[str, object]:
        return {
            "cell_size_deg": self.cell_size_deg,
            "total_points": self.total_points,
            "mean_density": self.mean_density,
            "median_density": self.median_density,
            "cells": [c.to_dict() for c in self.cells],
        }

    def densest_cells(self, limit: int = 5) -> list[CellCount]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit deve essere positivo")
        return sorted(self.cells, key=lambda c: c.count, reverse=True)[:limit]


def count_per_cell(points: list[Coordinate], cell_size_deg: float) -> DensityResult:
    """Conta i punti per cella di griglia lat/lon."""
    size = _validate_cell_size(cell_size_deg)
    counts: dict[str, CellCount] = {}
    cell_by_key: dict[str, GridCell] = {}
    for point in points:
        cell = grid_cell(point, size)
        cell_by_key[cell.key] = cell
        previous = counts.get(cell.key)
        counts[cell.key] = CellCount(cell, (previous.count + 1) if previous else 1)
    cells = sorted(counts.values(), key=lambda c: (c.cell.row, c.cell.column))
    values = [c.count for c in cells]
    return DensityResult(
        cell_size_deg=size,
        total_points=len(points),
        cells=cells,
        mean_density=statistics.fmean(values) if values else 0.0,
        median_density=statistics.median(values) if values else 0.0,
    )


def build_grid(points: list[Coordinate], cell_size_deg: float) -> dict[str, list[Coordinate]]:
    """Suddivide i punti in celle di griglia: chiave cella -> punti."""
    size = _validate_cell_size(cell_size_deg)
    grid: dict[str, list[Coordinate]] = {}
    for point in points:
        grid.setdefault(grid_cell(point, size).key, []).append(point)
    return grid


@dataclass(frozen=True)
class OutlierCell:
    """Cella con densità anomala rispetto a media/mediana della griglia."""

    cell: GridCell
    count: int
    mean_density: float
    median_density: float
    deviation: float

    def to_dict(self) -> dict[str, object]:
        return {
            "cell": self.cell.key,
            "count": self.count,
            "mean_density": self.mean_density,
            "median_density": self.median_density,
            "deviation": self.deviation,
        }


def detect_spatial_outliers(points: list[Coordinate], cell_size_deg: float,
                            *, threshold_std: float = 2.0) -> list[OutlierCell]:
    """Celle con conteggio anomalo: oltre media + threshold_std * deviazione standard.

    Se la deviazione standard è 0 (densità uniforme) non ci sono outlier.
    """
    if isinstance(threshold_std, bool) or not isinstance(threshold_std, (int, float)) or not math.isfinite(float(threshold_std)) or threshold_std <= 0:
        raise ValueError("threshold_std deve essere positiva")
    result = count_per_cell(points, cell_size_deg)
    if len(result.cells) < 2:
        return []
    values = [c.count for c in result.cells]
    std = statistics.pstdev(values)
    if std == 0:
        return []
    limit = result.mean_density + threshold_std * std
    outliers = [
        OutlierCell(
            cell=c.cell, count=c.count,
            mean_density=result.mean_density, median_density=result.median_density,
            deviation=c.count - result.mean_density,
        )
        for c in result.cells if c.count > limit
    ]
    return sorted(outliers, key=lambda o: o.count, reverse=True)


@dataclass(frozen=True)
class AreaComparison:
    """Confronto di densità tra due dataset sulla stessa griglia."""

    cell_size_deg: float
    total_a: int
    total_b: int
    per_cell: tuple[dict[str, object], ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "cell_size_deg": self.cell_size_deg,
            "total_a": self.total_a,
            "total_b": self.total_b,
            "per_cell": list(self.per_cell),
        }


def compare_areas(points_a: list[Coordinate], points_b: list[Coordinate],
                  cell_size_deg: float) -> AreaComparison:
    """Confronta due dataset per cella: conteggi A, B e differenza (B - A)."""
    size = _validate_cell_size(cell_size_deg)
    counts_a = {c.cell.key: c.count for c in count_per_cell(points_a, size).cells}
    counts_b = {c.cell.key: c.count for c in count_per_cell(points_b, size).cells}
    cells_a = {c.cell.key: c.cell for c in count_per_cell(points_a, size).cells}
    cells_b = {c.cell.key: c.cell for c in count_per_cell(points_b, size).cells}
    per_cell: list[dict[str, object]] = []
    for key in sorted(set(counts_a) | set(counts_b)):
        a = counts_a.get(key, 0)
        b = counts_b.get(key, 0)
        cell = cells_a.get(key) or cells_b.get(key)
        assert cell is not None
        per_cell.append({
            "cell": key, "row": cell.row, "column": cell.column,
            "count_a": a, "count_b": b, "difference": b - a,
        })
    return AreaComparison(cell_size_deg=size, total_a=len(points_a), total_b=len(points_b),
                          per_cell=tuple(per_cell))


@dataclass(frozen=True)
class CellChange:
    """Variazione di una cella tra due osservazioni nel tempo."""

    cell: str
    count_before: int
    count_after: int
    change: int
    status: str  # "added" | "removed" | "increased" | "decreased" | "unchanged"

    def to_dict(self) -> dict[str, object]:
        return {
            "cell": self.cell, "count_before": self.count_before,
            "count_after": self.count_after, "change": self.change, "status": self.status,
        }


@dataclass(frozen=True)
class ChangeResult:
    """Esito del confronto temporale tra due dataset sulla stessa griglia."""

    cell_size_deg: float
    changes: tuple[CellChange, ...] = ()

    def added_cells(self) -> list[CellChange]:
        return [c for c in self.changes if c.status == "added"]

    def removed_cells(self) -> list[CellChange]:
        return [c for c in self.changes if c.status == "removed"]

    def to_dict(self) -> dict[str, object]:
        return {"cell_size_deg": self.cell_size_deg, "changes": [c.to_dict() for c in self.changes]}


def detect_spatial_change(points_before: list[Coordinate], points_after: list[Coordinate],
                          cell_size_deg: float) -> ChangeResult:
    """Confronta due dataset nel tempo, cella per cella (stessa griglia)."""
    size = _validate_cell_size(cell_size_deg)
    before = {c.cell.key: c.count for c in count_per_cell(points_before, size).cells}
    after = {c.cell.key: c.count for c in count_per_cell(points_after, size).cells}
    changes: list[CellChange] = []
    for key in sorted(set(before) | set(after)):
        b, a = before.get(key, 0), after.get(key, 0)
        if b == 0 and a > 0:
            status = "added"
        elif a == 0 and b > 0:
            status = "removed"
        elif a > b:
            status = "increased"
        elif a < b:
            status = "decreased"
        else:
            status = "unchanged"
        changes.append(CellChange(cell=key, count_before=b, count_after=a, change=a - b, status=status))
    return ChangeResult(cell_size_deg=size, changes=tuple(changes))


def density_ratio(points: list[Coordinate], cell_size_deg: float) -> float:
    """Rapporto tra densità massima e densità media (1.0 se uniforme o vuota)."""
    result = count_per_cell(points, cell_size_deg)
    if not result.cells or result.mean_density == 0:
        return 1.0
    return max(c.count for c in result.cells) / result.mean_density


__all__ = [
    "AreaComparison",
    "CellChange",
    "CellCount",
    "ChangeResult",
    "DensityResult",
    "OutlierCell",
    "build_grid",
    "compare_areas",
    "count_per_cell",
    "density_ratio",
    "detect_spatial_change",
    "detect_spatial_outliers",
]
