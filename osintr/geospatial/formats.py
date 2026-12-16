"""Parser di formati geografici (KML, GPX, CSV) e validatore geospatial.

Modulo puro: parsa solo testo/dati forniti in memoria, nessuna rete e
nessun filesystem. I dati descrivono luoghi, tracce e aree di territorio
da dataset pubblici.

Limiti: analisi di territorio e dataset pubblici, NON sorveglianza,
NON ricostruzione dei movimenti di persone, NON localizzazione di persone.
Le tracce GPX/KML vanno trattate solo se fornite dall'utente o pubbliche
e mai usate per ricostruire spostamenti di persone.
"""

from __future__ import annotations

import csv
import io
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .coordinates import Coordinate, is_valid_coordinate

_KML_NS = "{http://www.opengis.net/kml/2.2}"
_KNOWN_CRS = {
    "EPSG:4326", "EPSG:3857", "EPSG:4258", "EPSG:32632", "EPSG:32633",
    "WGS84", "EPSG:4265", "EPSG:3035",
}


@dataclass(frozen=True)
class Placemark:
    """Segnaposto KML con nome e coordinate."""

    name: str
    coordinates: tuple[Coordinate, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "coordinates": [c.to_dict() for c in self.coordinates],
        }


_MAX_XML_CHARS = 5_000_000
_MAX_POINTS = 100_000


def _parse_xml(text: str, label: str) -> ET.Element:
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"testo {label} vuoto")
    if len(text) > _MAX_XML_CHARS:
        raise ValueError(f"{label} troppo grande (max {_MAX_XML_CHARS} caratteri)")
    lowered = text[:10000].lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError(f"{label} con DTD/entita' non accettato")
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"{label} malformato: {exc}") from exc


@dataclass
class GpxData:
    """Contenuto di un file GPX: waypoint e tracce (liste di coordinate)."""

    waypoints: list[Coordinate] = field(default_factory=list)
    tracks: list[list[Coordinate]] = field(default_factory=list)
    track_names: list[str] = field(default_factory=list)
    routes: list[list[Coordinate]] = field(default_factory=list)
    route_names: list[str] = field(default_factory=list)

    def total_points(self) -> int:
        return len(self.waypoints) + sum(len(t) for t in self.tracks) + sum(len(r) for r in self.routes)


@dataclass(frozen=True)
class GeoValidationResult:
    """Esito della validazione di un dataset geografico."""

    valid: bool
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {"valid": self.valid, "errors": list(self.errors), "warnings": list(self.warnings)}


def _parse_coord_tuple(text: str, *, context: str) -> list[Coordinate]:
    points: list[Coordinate] = []
    for token in re.split(r"\s+", text.strip()):
        if not token:
            continue
        parts = token.split(",")
        if len(parts) < 2:
            raise ValueError(f"coordinata malformata in {context}: {token!r}")
        try:
            lon = float(parts[0])
            lat = float(parts[1])
        except ValueError as exc:
            raise ValueError(f"coordinata non numerica in {context}: {token!r}") from exc
        if len(parts) > 3 or (len(parts) == 3 and not _finite_text(parts[2])):
            raise ValueError(f"altitudine non valida in {context}: {token!r}")
        if not is_valid_coordinate(lat, lon):
            raise ValueError(f"coordinata fuori intervallo in {context}: {token!r}")
        points.append(Coordinate(lat, lon))
        if len(points) > _MAX_POINTS:
            raise ValueError(f"troppi punti in {context} (max {_MAX_POINTS})")
    return points


def _finite_text(value: str) -> bool:
    try:
        number = float(value)
    except ValueError:
        return False
    return number == number and number not in (float("inf"), float("-inf"))


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_kml(text: str) -> list[Placemark]:
    """Estrae i Placemark (nome + coordinate) da un documento KML fornito."""
    root = _parse_xml(text, "KML")
    placemarks: list[Placemark] = []
    for element in root.iter():
        if _local(element.tag) != "Placemark":
            continue
        name = ""
        coords: list[Coordinate] = []
        for child in element:
            if _local(child.tag) == "name" and child.text and not name:
                name = child.text.strip()[:500]
        for child in element.iter():
            if _local(child.tag) == "coordinates" and child.text:
                coords.extend(_parse_coord_tuple(child.text, context="KML"))
                if len(coords) > _MAX_POINTS:
                    raise ValueError(f"troppi punti KML (max {_MAX_POINTS})")
        placemarks.append(Placemark(name=name, coordinates=tuple(coords)))
    if not placemarks:
        raise ValueError("nessun Placemark trovato nel KML")
    return placemarks


def parse_gpx(text: str) -> GpxData:
    """Parsa un documento GPX fornito: waypoint (wpt) e tracce (trk/trkseg)."""
    root = _parse_xml(text, "GPX")

    def _point(element: ET.Element) -> Coordinate:
        try:
            lat = float(element.get("lat", ""))
            lon = float(element.get("lon", ""))
        except ValueError as exc:
            raise ValueError(f"waypoint GPX con lat/lon non numerici: {element.attrib!r}") from exc
        if not is_valid_coordinate(lat, lon):
            raise ValueError(f"waypoint GPX fuori intervallo: lat={lat} lon={lon}")
        return Coordinate(lat, lon)

    data = GpxData()
    for element in root.iter():
        tag = _local(element.tag)
        if tag == "wpt":
            data.waypoints.append(_point(element))
        elif tag == "trk":
            name = ""
            segments: list[list[Coordinate]] = []
            for child in element.iter():
                if _local(child.tag) == "name" and child.text and not name:
                    name = child.text.strip()
                if _local(child.tag) == "trkseg":
                    segment = [_point(pt) for pt in child if _local(pt.tag) == "trkpt"]
                    if segment:
                        segments.append(segment)
            for segment in segments:
                data.tracks.append(segment)
                data.track_names.append(name)
        elif tag == "rte":
            name = ""
            route: list[Coordinate] = []
            for child in element:
                if _local(child.tag) == "name" and child.text and not name:
                    name = child.text.strip()[:500]
                elif _local(child.tag) == "rtept":
                    route.append(_point(child))
            if route:
                data.routes.append(route)
                data.route_names.append(name)
        if data.total_points() > _MAX_POINTS:
            raise ValueError(f"troppi punti GPX (max {_MAX_POINTS})")
    if not data.waypoints and not data.tracks and not data.routes:
        raise ValueError("nessun waypoint né traccia trovati nel GPX")
    return data


def parse_geo_csv(text: str, *, lat_column: str = "lat", lon_column: str = "lon") -> list[dict[str, object]]:
    """Parsa un CSV con colonne lat/lon e restituisce le righe con Coordinate.

    Ogni riga valida diventa un dict con le colonne originali più la chiave
    ``coordinate`` (Coordinate). Le righe con coordinate mancanti o non
    valide sollevano ValueError con il numero di riga.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("testo CSV vuoto")
    if len(text) > _MAX_XML_CHARS:
        raise ValueError("CSV troppo grande")
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    try:
        fieldnames = reader.fieldnames
        raw_rows = list(reader)
    except csv.Error as exc:
        raise ValueError(f"CSV non leggibile: {exc}") from None
    if fieldnames is None:
        raise ValueError("CSV senza intestazione")
    if len(fieldnames) != len(set(fieldnames)):
        raise ValueError("CSV con colonne duplicate")
    if lat_column not in fieldnames or lon_column not in fieldnames:
        raise ValueError(
            f"colonne {lat_column!r}/{lon_column!r} assenti; intestazione: {fieldnames!r}"
        )
    rows: list[dict[str, object]] = []
    for index, row in enumerate(raw_rows, start=2):
        if None in row:
            raise ValueError(f"riga {index}: troppe colonne")
        if index - 1 > _MAX_POINTS:
            raise ValueError(f"troppi punti CSV (max {_MAX_POINTS})")
        raw_lat = (row.get(lat_column) or "").strip()
        raw_lon = (row.get(lon_column) or "").strip()
        try:
            lat = float(raw_lat)
            lon = float(raw_lon)
        except ValueError as exc:
            raise ValueError(f"riga {index}: lat/lon non numerici ({raw_lat!r}, {raw_lon!r})") from exc
        if not is_valid_coordinate(lat, lon):
            raise ValueError(f"riga {index}: coordinata fuori intervallo ({lat}, {lon})")
        cleaned: dict[str, object] = {k: v for k, v in row.items() if k is not None}
        cleaned["coordinate"] = Coordinate(lat, lon)
        rows.append(cleaned)
    if not rows:
        raise ValueError("CSV senza righe di dati")
    return rows


def check_crs(crs: str | None) -> GeoValidationResult:
    """Valida un identificatore CRS (es. ``EPSG:4326``)."""
    if crs is None or not str(crs).strip():
        return GeoValidationResult(valid=False, errors=("CRS mancante",))
    value = str(crs).strip().upper()
    if value in _KNOWN_CRS:
        return GeoValidationResult(valid=True)
    if re.fullmatch(r"EPSG:\d+", value):
        return GeoValidationResult(
            valid=True, warnings=(f"CRS {value} non nella lista nota, verificare la definizione",)
        )
    return GeoValidationResult(valid=False, errors=(f"CRS non riconosciuto: {crs!r}",))


def detect_anomalies(points: list[Coordinate]) -> list[str]:
    """Rileva valori anomali in una lista di coordinate (isola nulla, duplicati, estremi)."""
    warnings: list[str] = []
    if not points:
        return ["nessun punto fornito"]
    seen: dict[tuple[float, float], int] = {}
    for point in points:
        if point.latitude == 0.0 and point.longitude == 0.0:
            warnings.append("punto all'isola nulla (0, 0): possibile dato mancante")
        key = (point.latitude, point.longitude)
        seen[key] = seen.get(key, 0) + 1
        if abs(point.latitude) == 90.0:
            warnings.append(f"punto al polo: {point!r}")
    duplicates = sum(count - 1 for count in seen.values() if count > 1)
    if duplicates:
        warnings.append(f"{duplicates} coordinate duplicate")
    return warnings


def validate_geospatial(
    points: list[Coordinate] | None = None,
    *,
    geometries: list[dict[str, object]] | None = None,
    crs: str | None = None,
    check_anomalies: bool = True,
) -> GeoValidationResult:
    """Valida un dataset geografico: coordinate, geometrie, CRS e anomalie.

    Le geometrie sono validate con lo stesso schema GeoJSON di
    :mod:`osintr.geospatial.geojson` (senza import circolare: la validazione
    qui è strutturale e controlla tipo e coordinate numeriche).
    """
    errors: list[str] = []
    warnings: list[str] = []
    points = list(points or [])
    for point in points:
        if not isinstance(point, Coordinate):
            errors.append(f"elemento non Coordinate: {point!r}")
        elif not is_valid_coordinate(point.latitude, point.longitude):
            errors.append(f"coordinata fuori intervallo: {point!r}")
    for geometry in geometries or []:
        if not isinstance(geometry, dict):
            errors.append(f"geometria non dict: {geometry!r}")
            continue
        if geometry.get("type") not in {
            "Point", "LineString", "Polygon", "MultiPoint", "MultiLineString", "MultiPolygon", "GeometryCollection",
        }:
            errors.append(f"tipo geometria non supportato: {geometry.get('type')!r}")
        elif "coordinates" not in geometry and geometry.get("type") != "GeometryCollection":
            errors.append("geometria senza coordinates")
        else:
            try:
                from .geojson import validate_geometry
                validate_geometry(geometry)
            except ValueError as exc:
                errors.append(str(exc))
    if crs is not None:
        result = check_crs(crs)
        errors.extend(result.errors)
        warnings.extend(result.warnings)
    if check_anomalies and points:
        warnings.extend(detect_anomalies(points))
    return GeoValidationResult(valid=not errors, errors=tuple(errors), warnings=tuple(warnings))


__all__ = [
    "GeoValidationResult",
    "GpxData",
    "Placemark",
    "check_crs",
    "detect_anomalies",
    "parse_geo_csv",
    "parse_gpx",
    "parse_kml",
    "validate_geospatial",
]
