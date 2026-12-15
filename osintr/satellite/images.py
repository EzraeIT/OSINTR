"""Analisi di immagini satellitari: preprocessing, confronto, change detection,
copertura nuvolosa, qualità, statistiche raster e indici vegetazionali.

Modulo puro: lavora solo su array di pixel e metadati forniti in memoria
(liste di numeri), nessuna rete e nessun filesystem. Le immagini sono
analisi del territorio, non identificazione di persone.

Limiti: analisi di territorio e dataset pubblici, NON sorveglianza,
NON ricostruzione dei movimenti di persone, NON localizzazione di persone.
Le immagini satellitari descrivono il territorio (suolo, vegetazione,
acqua, costruito), non identificano persone.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass

Raster = list[list[float]]
Mask = list[list[int | bool]]


def _validate_raster(raster: Raster, *, name: str = "raster") -> tuple[int, int]:
    if not raster or not raster[0]:
        raise ValueError(f"{name} vuoto")
    columns = len(raster[0])
    for row in raster:
        if len(row) != columns:
            raise ValueError(f"{name} non rettangolare: righe di lunghezza diversa")
        for value in row:
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ValueError(f"{name} contiene un valore non numerico: {value!r}")
            if math.isnan(float(value)) or math.isinf(float(value)):
                raise ValueError(f"{name} contiene un valore non finito")
    return len(raster), columns


def raster_dimensions(raster: Raster) -> tuple[int, int]:
    """Dimensioni (righe, colonne) di un raster fornito."""
    return _validate_raster(raster)


@dataclass(frozen=True)
class RasterStats:
    """Statistiche descrittive di un raster."""

    rows: int
    columns: int
    minimum: float
    maximum: float
    mean: float
    median: float
    std_dev: float
    missing: int

    def to_dict(self) -> dict[str, object]:
        return {
            "rows": self.rows, "columns": self.columns,
            "minimum": self.minimum, "maximum": self.maximum,
            "mean": self.mean, "median": self.median,
            "std_dev": self.std_dev, "missing": self.missing,
        }


def raster_stats(raster: Raster, *, missing_value: float | None = None) -> RasterStats:
    """Statistiche di un raster; i valori pari a ``missing_value`` sono esclusi."""
    rows, columns = _validate_raster(raster)
    values = [
        float(v) for row in raster for v in row
        if missing_value is None or float(v) != missing_value
    ]
    missing = rows * columns - len(values)
    if not values:
        raise ValueError("raster senza valori validi")
    return RasterStats(
        rows=rows, columns=columns,
        minimum=min(values), maximum=max(values),
        mean=statistics.fmean(values), median=statistics.median(values),
        std_dev=statistics.pstdev(values) if len(values) > 1 else 0.0,
        missing=missing,
    )


def normalize_raster(raster: Raster, *, new_min: float = 0.0, new_max: float = 1.0) -> Raster:
    """Normalizzazione min-max di un raster nell'intervallo richiesto."""
    if new_max <= new_min:
        raise ValueError("new_max deve essere maggiore di new_min")
    stats = raster_stats(raster)
    span = stats.maximum - stats.minimum
    if span == 0:
        return [[new_min for _ in row] for row in raster]
    return [
        [new_min + (float(v) - stats.minimum) / span * (new_max - new_min) for v in row]
        for row in raster
    ]


def crop_raster(raster: Raster, row_start: int, row_end: int, col_start: int, col_end: int) -> Raster:
    """Ritaglia un raster: indici [start, end) su righe e colonne."""
    rows, columns = _validate_raster(raster)
    if not (0 <= row_start < row_end <= rows and 0 <= col_start < col_end <= columns):
        raise ValueError(
            f"intervallo di ritaglio non valido per raster {rows}x{columns}: "
            f"righe [{row_start}, {row_end}), colonne [{col_start}, {col_end})"
        )
    return [list(row[col_start:col_end]) for row in raster[row_start:row_end]]


def _same_shape(a: Raster, b: Raster) -> tuple[int, int]:
    rows_a, cols_a = _validate_raster(a, name="primo raster")
    rows_b, cols_b = _validate_raster(b, name="secondo raster")
    if (rows_a, cols_a) != (rows_b, cols_b):
        raise ValueError(f"raster di dimensioni diverse: {rows_a}x{cols_a} vs {rows_b}x{cols_b}")
    return rows_a, cols_a


@dataclass(frozen=True)
class ImageComparison:
    """Confronto tra due osservazioni territoriali (raster stessa dimensione)."""

    rows: int
    columns: int
    mean_absolute_difference: float
    max_absolute_difference: float
    changed_fraction: float  # frazione di pixel con |diff| > soglia

    def to_dict(self) -> dict[str, object]:
        return {
            "rows": self.rows, "columns": self.columns,
            "mean_absolute_difference": self.mean_absolute_difference,
            "max_absolute_difference": self.max_absolute_difference,
            "changed_fraction": self.changed_fraction,
        }


def compare_images(before: Raster, after: Raster, *, threshold: float = 0.1) -> ImageComparison:
    """Confronta due raster: differenza media/max assoluta e frazione di pixel cambiati."""
    if threshold < 0:
        raise ValueError("threshold negativa")
    rows, columns = _same_shape(before, after)
    diffs = [
        abs(float(after[r][c]) - float(before[r][c]))
        for r in range(rows) for c in range(columns)
    ]
    changed = sum(1 for d in diffs if d > threshold)
    return ImageComparison(
        rows=rows, columns=columns,
        mean_absolute_difference=statistics.fmean(diffs),
        max_absolute_difference=max(diffs),
        changed_fraction=changed / len(diffs),
    )


@dataclass(frozen=True)
class ChangeDetectionResult:
    """Esito della change detection tra due raster forniti."""

    rows: int
    columns: int
    changed_pixels: int
    total_pixels: int
    changed_fraction: float
    changed_mask: tuple[tuple[bool, ...], ...]
    mean_change: float

    def to_dict(self) -> dict[str, object]:
        return {
            "rows": self.rows, "columns": self.columns,
            "changed_pixels": self.changed_pixels, "total_pixels": self.total_pixels,
            "changed_fraction": self.changed_fraction, "mean_change": self.mean_change,
            "changed_mask": [[bool(v) for v in row] for row in self.changed_mask],
        }


def detect_change(before: Raster, after: Raster, *, threshold: float = 0.1) -> ChangeDetectionResult:
    """Change detection: maschera dei pixel la cui differenza supera la soglia."""
    if threshold < 0:
        raise ValueError("threshold negativa")
    rows, columns = _same_shape(before, after)
    mask: list[tuple[bool, ...]] = []
    diffs: list[float] = []
    changed = 0
    for r in range(rows):
        row_mask: list[bool] = []
        for c in range(columns):
            diff = float(after[r][c]) - float(before[r][c])
            diffs.append(diff)
            is_changed = abs(diff) > threshold
            row_mask.append(is_changed)
            changed += int(is_changed)
        mask.append(tuple(row_mask))
    return ChangeDetectionResult(
        rows=rows, columns=columns, changed_pixels=changed,
        total_pixels=rows * columns, changed_fraction=changed / (rows * columns),
        changed_mask=tuple(mask), mean_change=statistics.fmean(diffs),
    )


def cloud_coverage_from_mask(mask: Mask) -> float:
    """Stima la copertura nuvolosa (frazione 0..1) da una maschera fornita.

    La maschera è una griglia di 1/True (nuvola) e 0/False (sereno).
    """
    if not mask or not mask[0]:
        raise ValueError("maschera nuvole vuota")
    columns = len(mask[0])
    total = 0
    cloudy = 0
    for row in mask:
        if len(row) != columns:
            raise ValueError("maschera nuvole non rettangolare")
        for value in row:
            if value not in (0, 1, False, True):
                raise ValueError(f"valore maschera non valido (atteso 0/1): {value!r}")
            total += 1
            cloudy += int(bool(value))
    return cloudy / total


def cloud_coverage_from_metadata(metadata: dict[str, object]) -> float:
    """Copertura nuvolosa (frazione 0..1) dai metadati forniti.

    Accetta ``cloud_cover`` (percentuale 0..100) o ``cloud_fraction`` (0..1).
    """
    if "cloud_cover" in metadata:
        value = metadata["cloud_cover"]
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise ValueError("cloud_cover deve essere un numero")
        if not 0.0 <= float(value) <= 100.0:
            raise ValueError(f"cloud_cover fuori intervallo 0..100: {value!r}")
        return float(value) / 100.0
    if "cloud_fraction" in metadata:
        value = metadata["cloud_fraction"]
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise ValueError("cloud_fraction deve essere un numero")
        if not 0.0 <= float(value) <= 1.0:
            raise ValueError(f"cloud_fraction fuori intervallo 0..1: {value!r}")
        return float(value)
    raise ValueError("metadati senza cloud_cover né cloud_fraction")


@dataclass(frozen=True)
class ImageQuality:
    """Valutazione di qualità di un'immagine satellitare (metadati + raster)."""

    rows: int
    columns: int
    resolution_m: float | None
    completeness: float  # frazione di pixel validi (1 - missing/total)
    cloud_fraction: float | None
    usable: bool
    issues: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "rows": self.rows, "columns": self.columns,
            "resolution_m": self.resolution_m, "completeness": self.completeness,
            "cloud_fraction": self.cloud_fraction, "usable": self.usable,
            "issues": list(self.issues),
        }


def analyze_image_quality(raster: Raster, metadata: dict[str, object] | None = None,
                          *, missing_value: float | None = None,
                          max_cloud_fraction: float = 0.2) -> ImageQuality:
    """Qualità dell'immagine: risoluzione dai metadati, completezza, nuvole.

    Un'immagine è ``usable`` se completezza >= 0.9 e nuvole <= soglia.
    """
    if not 0.0 <= max_cloud_fraction <= 1.0:
        raise ValueError("max_cloud_fraction fuori intervallo 0..1")
    stats = raster_stats(raster, missing_value=missing_value)
    metadata = dict(metadata or {})
    resolution = metadata.get("resolution_m")
    if resolution is not None:
        if not isinstance(resolution, (int, float)) or isinstance(resolution, bool) or float(resolution) <= 0:
            raise ValueError(f"resolution_m non valida: {resolution!r}")
        resolution = float(resolution)
    cloud: float | None = None
    if "cloud_cover" in metadata or "cloud_fraction" in metadata:
        cloud = cloud_coverage_from_metadata(metadata)
    completeness = 1.0 - stats.missing / (stats.rows * stats.columns)
    issues: list[str] = []
    if completeness < 0.9:
        issues.append(f"completezza bassa: {completeness:.2f}")
    if cloud is not None and cloud > max_cloud_fraction:
        issues.append(f"copertura nuvolosa alta: {cloud:.2f}")
    if resolution is None:
        issues.append("risoluzione non indicata nei metadati")
    return ImageQuality(
        rows=stats.rows, columns=stats.columns, resolution_m=resolution,
        completeness=completeness, cloud_fraction=cloud,
        usable=not issues or (completeness >= 0.9 and (cloud is None or cloud <= max_cloud_fraction) and resolution is not None),
        issues=tuple(issues),
    )


def compute_ndvi(nir: Raster, red: Raster) -> Raster:
    """Indice NDVI-like da bande NIR e RED fornite: (NIR-RED)/(NIR+RED).

    Valori in [-1, 1]; 0 dove NIR+RED è 0. Bande devono avere stessa forma.
    """
    rows, columns = _same_shape(nir, red)
    out: Raster = []
    for r in range(rows):
        row: list[float] = []
        for c in range(columns):
            nir_v, red_v = float(nir[r][c]), float(red[r][c])
            denom = nir_v + red_v
            row.append((nir_v - red_v) / denom if denom != 0 else 0.0)
        out.append(row)
    return out


def compute_ndwi(green: Raster, nir: Raster) -> Raster:
    """Indice NDWI-like da bande GREEN e NIR fornite: (GREEN-NIR)/(GREEN+NIR)."""
    rows, columns = _same_shape(green, nir)
    out: Raster = []
    for r in range(rows):
        row: list[float] = []
        for c in range(columns):
            green_v, nir_v = float(green[r][c]), float(nir[r][c])
            denom = green_v + nir_v
            row.append((green_v - nir_v) / denom if denom != 0 else 0.0)
        out.append(row)
    return out


@dataclass(frozen=True)
class VegetationAnalysis:
    """Analisi vegetazionale da NDVI: statistiche e classificazione per pixel."""

    mean_ndvi: float
    median_ndvi: float
    vegetated_fraction: float  # frazione di pixel con NDVI > 0.3
    bare_fraction: float  # frazione di pixel con NDVI <= 0.1
    classes: dict[str, int]

    def to_dict(self) -> dict[str, object]:
        return {
            "mean_ndvi": self.mean_ndvi, "median_ndvi": self.median_ndvi,
            "vegetated_fraction": self.vegetated_fraction,
            "bare_fraction": self.bare_fraction, "classes": dict(self.classes),
        }


def analyze_vegetation(nir: Raster, red: Raster) -> VegetationAnalysis:
    """Analisi vegetazionale: NDVI da bande fornite, statistiche e classi."""
    ndvi = compute_ndvi(nir, red)
    flat = [v for row in ndvi for v in row]
    classes = {"acqua/neve": 0, "suolo nudo": 0, "vegetazione rada": 0, "vegetazione densa": 0}
    for value in flat:
        if value < 0:
            classes["acqua/neve"] += 1
        elif value <= 0.1:
            classes["suolo nudo"] += 1
        elif value <= 0.4:
            classes["vegetazione rada"] += 1
        else:
            classes["vegetazione densa"] += 1
    total = len(flat)
    return VegetationAnalysis(
        mean_ndvi=statistics.fmean(flat), median_ndvi=statistics.median(flat),
        vegetated_fraction=sum(1 for v in flat if v > 0.3) / total,
        bare_fraction=sum(1 for v in flat if v <= 0.1) / total,
        classes=classes,
    )


def analyze_environment(nir: Raster, red: Raster, green: Raster) -> dict[str, object]:
    """Analisi ambientale combinata: NDVI e NDWI da bande fornite."""
    ndvi_stats = raster_stats(compute_ndvi(nir, red))
    ndwi_stats = raster_stats(compute_ndwi(green, nir))
    vegetation = analyze_vegetation(nir, red)
    return {
        "ndvi": ndvi_stats.to_dict(),
        "ndwi": ndwi_stats.to_dict(),
        "vegetation": vegetation.to_dict(),
    }


__all__ = [
    "ChangeDetectionResult",
    "ImageComparison",
    "ImageQuality",
    "RasterStats",
    "VegetationAnalysis",
    "analyze_environment",
    "analyze_image_quality",
    "analyze_vegetation",
    "cloud_coverage_from_mask",
    "cloud_coverage_from_metadata",
    "compare_images",
    "compute_ndvi",
    "compute_ndwi",
    "crop_raster",
    "detect_change",
    "normalize_raster",
    "raster_dimensions",
    "raster_stats",
]
