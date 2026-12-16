"""Validazione, parsing ed export di GeoJSON.

Modulo puro: lavora solo su dict/list forniti in memoria, nessuna rete
e nessun filesystem. I dati GeoJSON descrivono geometrie di territorio
da dataset pubblici.

Limiti: analisi di territorio e dataset pubblici, NON sorveglianza,
NON ricostruzione dei movimenti di persone, NON localizzazione di persone.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field

from .coordinates import BoundingBox, Coordinate, bounding_box

GEOMETRY_TYPES = ("Point", "LineString", "Polygon", "MultiPoint", "MultiLineString", "MultiPolygon", "GeometryCollection")
_FEATURE_TYPES = ("Feature", "FeatureCollection")


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _validate_position(position: object, *, context: str) -> None:
    if not isinstance(position, (list, tuple)) or len(position) < 2:
        raise ValueError(f"posizione non valida in {context}: {position!r}")
    if not _is_number(position[0]) or not _is_number(position[1]):
        raise ValueError(f"coordinate non numeriche in {context}: {position!r}")
    # In GeoJSON l'ordine è [lon, lat]; la validazione degli intervalli è qui sotto.
    if len(position) > 3 or any(not _is_number(v) or v != v or v in (float("inf"), float("-inf")) for v in position):
        raise ValueError(f"posizione con valori non finiti/eccessivi in {context}: {position!r}")
    lon, lat = float(position[0]), float(position[1])
    if not -90.0 <= lat <= 90.0:
        raise ValueError(f"latitudine fuori intervallo in {context}: {lat!r}")
    if not -180.0 <= lon <= 180.0:
        raise ValueError(f"longitudine fuori intervallo in {context}: {lon!r}")


def _validate_ring(ring: object, *, context: str) -> None:
    if not isinstance(ring, (list, tuple)) or len(ring) < 4:
        raise ValueError(f"anello Polygon non valido in {context}: servono almeno 4 posizioni")
    for position in ring:
        _validate_position(position, context=context)
    if list(ring[0])[:2] != list(ring[-1])[:2]:
        raise ValueError(f"anello Polygon non chiuso in {context}")


def validate_geometry(geometry: object) -> dict[str, object]:
    """Valida una geometria GeoJSON e la restituisce come dict."""
    if not isinstance(geometry, dict):
        raise ValueError("la geometria deve essere un dict")
    geom_type = geometry.get("type")
    if geom_type not in GEOMETRY_TYPES:
        raise ValueError(f"tipo geometria non supportato: {geom_type!r}")
    crs = geometry.get("crs")
    if crs is not None:
        crs_name = str(((crs.get("properties") or {}).get("name") if isinstance(crs, dict) else "") or "")
        if crs_name not in {"urn:ogc:def:crs:OGC:1.3:CRS84", "EPSG:4326", "urn:ogc:def:crs:EPSG::4326"}:
            raise ValueError(f"CRS GeoJSON non WGS84 non supportato: {crs_name!r}")
    bbox = geometry.get("bbox")
    if bbox is not None:
        if not isinstance(bbox, (list, tuple)) or len(bbox) not in (4, 6) or any(not _is_number(v) or v != v or v in (float("inf"), float("-inf")) for v in bbox):
            raise ValueError("bbox GeoJSON non valido")
        west, south, east, north = float(bbox[0]), float(bbox[1]), float(bbox[-2]), float(bbox[-1]) if len(bbox)==4 else (float(bbox[0]), float(bbox[1]), float(bbox[3]), float(bbox[4]))
        # bbox puo' attraversare antimeridiano (west > east), ma latitudini ordinate.
        if not (-180 <= west <= 180 and -180 <= east <= 180 and -90 <= south <= north <= 90):
            raise ValueError("bbox GeoJSON fuori intervallo")
    if geom_type == "GeometryCollection":
        geometries = geometry.get("geometries")
        if not isinstance(geometries, (list, tuple)):
            raise ValueError("GeometryCollection senza geometries")
        for child in geometries:
            validate_geometry(child)
        return copy.deepcopy(geometry)
    if "coordinates" not in geometry:
        raise ValueError("geometria senza coordinates")
    coords = geometry["coordinates"]
    if geom_type == "Point":
        _validate_position(coords, context="Point")
    elif geom_type == "LineString":
        if not isinstance(coords, (list, tuple)) or len(coords) < 2:
            raise ValueError("LineString richiede almeno 2 posizioni")
        for position in coords:
            _validate_position(position, context="LineString")
    elif geom_type == "Polygon":
        if not isinstance(coords, (list, tuple)) or not coords:
            raise ValueError("Polygon richiede almeno un anello")
        for ring in coords:
            _validate_ring(ring, context="Polygon")
    elif geom_type == "MultiPoint":
        if not isinstance(coords, (list, tuple)) or not coords:
            raise ValueError("MultiPoint richiede almeno una posizione")
        for position in coords:
            _validate_position(position, context="MultiPoint")
    elif geom_type == "MultiLineString":
        if not isinstance(coords, (list, tuple)) or not coords:
            raise ValueError("MultiLineString richiede almeno una linea")
        for line in coords:
            if not isinstance(line, (list, tuple)) or len(line) < 2:
                raise ValueError("ogni linea di MultiLineString richiede almeno 2 posizioni")
            for position in line:
                _validate_position(position, context="MultiLineString")
    elif geom_type == "MultiPolygon":
        if not isinstance(coords, (list, tuple)) or not coords:
            raise ValueError("MultiPolygon richiede almeno un poligono")
        for polygon in coords:
            if not isinstance(polygon, (list, tuple)) or not polygon:
                raise ValueError("ogni poligono di MultiPolygon richiede almeno un anello")
            for ring in polygon:
                _validate_ring(ring, context="MultiPolygon")
    return copy.deepcopy(geometry)


def validate_feature(feature: object) -> dict[str, object]:
    """Valida una Feature GeoJSON e la restituisce come dict (copia)."""
    if not isinstance(feature, dict):
        raise ValueError("la feature deve essere un dict")
    if feature.get("type") != "Feature":
        raise ValueError(f"type non valido per Feature: {feature.get('type')!r}")
    if "geometry" not in feature:
        raise ValueError("Feature senza geometry")
    geometry = feature["geometry"]
    if geometry is not None:
        validate_geometry(geometry)
    properties = feature.get("properties", {})
    if properties is not None and not isinstance(properties, dict):
        raise ValueError("properties deve essere un dict o null")
    return copy.deepcopy(feature)


def validate_feature_collection(data: object) -> dict[str, object]:
    """Valida una FeatureCollection GeoJSON e la restituisce come dict (copia)."""
    if not isinstance(data, dict):
        raise ValueError("la FeatureCollection deve essere un dict")
    if data.get("type") != "FeatureCollection":
        raise ValueError(f"type non valido per FeatureCollection: {data.get('type')!r}")
    features = data.get("features")
    if not isinstance(features, list):
        raise ValueError("FeatureCollection senza lista features")
    for feature in features:
        validate_feature(feature)
    return copy.deepcopy(data)


def validate_geojson(data: object) -> dict[str, object]:
    """Valida un documento GeoJSON (Feature o FeatureCollection)."""
    if not isinstance(data, dict):
        raise ValueError("il documento GeoJSON deve essere un dict")
    doc_type = data.get("type")
    if doc_type == "Feature":
        return validate_feature(data)
    if doc_type == "FeatureCollection":
        return validate_feature_collection(data)
    raise ValueError(f"type GeoJSON non supportato: {doc_type!r}")


@dataclass
class GeoFeature:
    """Feature GeoJSON normalizzata (geometria + proprietà)."""

    geometry: dict[str, object] | None
    properties: dict[str, object] = field(default_factory=dict)
    feature_id: str | None = None

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "type": "Feature",
            "geometry": copy.deepcopy(self.geometry),
            "properties": dict(self.properties),
        }
        if self.feature_id is not None:
            result["id"] = self.feature_id
        return result


def parse_feature(data: dict[str, object]) -> GeoFeature:
    """Parsa e valida un dict in una GeoFeature."""
    validated = validate_feature(data)
    feature_id = validated.get("id")
    return GeoFeature(
        geometry=validated.get("geometry"),  # type: ignore[arg-type]
        properties=dict(validated.get("properties") or {}),
        feature_id=str(feature_id) if feature_id is not None else None,
    )


def parse_feature_collection(data: dict[str, object]) -> list[GeoFeature]:
    """Parsa e valida una FeatureCollection in una lista di GeoFeature."""
    validated = validate_feature_collection(data)
    return [parse_feature(feature) for feature in validated["features"]]  # type: ignore[arg-type]


def count_features(data: dict[str, object]) -> dict[str, int]:
    """Conta le feature totali e per tipo di geometria."""
    validated = validate_geojson(data)
    features: list[dict[str, object]]
    if validated["type"] == "Feature":
        features = [validated]
    else:
        features = validated["features"]  # type: ignore[assignment]
    counts: dict[str, int] = {"total": len(features)}
    for feature in features:
        geometry = feature.get("geometry")
        geom_type = geometry.get("type") if isinstance(geometry, dict) else "null"
        counts[str(geom_type)] = counts.get(str(geom_type), 0) + 1
    return counts


def _positions_of(geometry: dict[str, object]) -> list[Coordinate]:
    geom_type = geometry.get("type")
    coords = geometry.get("coordinates")
    positions: list[list[object]] = []
    if geom_type == "Point":
        positions = [coords]  # type: ignore[list-item]
    elif geom_type in ("LineString", "MultiPoint"):
        positions = list(coords)  # type: ignore[arg-type]
    elif geom_type in ("Polygon", "MultiLineString"):
        for part in coords:  # type: ignore[union-attr]
            positions.extend(part)
    elif geom_type == "MultiPolygon":
        for polygon in coords:  # type: ignore[union-attr]
            for ring in polygon:
                positions.extend(ring)
    elif geom_type == "GeometryCollection":
        points: list[Coordinate] = []
        for child in geometry.get("geometries") or []:  # type: ignore[union-attr]
            points.extend(_positions_of(child))
        return points
    return [Coordinate(float(p[1]), float(p[0])) for p in positions]


def extract_points(data: dict[str, object]) -> list[Coordinate]:
    """Estrae tutte le posizioni di un documento GeoJSON come Coordinate."""
    validated = validate_geojson(data)
    features: list[dict[str, object]]
    if validated["type"] == "Feature":
        features = [validated]
    else:
        features = validated["features"]  # type: ignore[assignment]
    points: list[Coordinate] = []
    for feature in features:
        geometry = feature.get("geometry")
        if isinstance(geometry, dict):
            points.extend(_positions_of(geometry))
    return points


def bounding_box_geojson(data: dict[str, object]) -> BoundingBox:
    """Bounding box di tutte le posizioni di un documento GeoJSON."""
    points = extract_points(data)
    if not points:
        raise ValueError("nessuna posizione nel documento GeoJSON")
    return bounding_box(points)


def to_feature(geometry: dict[str, object], properties: dict[str, object] | None = None,
               feature_id: str | None = None) -> dict[str, object]:
    """Costruisce una Feature GeoJSON valida da geometria e proprietà."""
    validated_geometry = validate_geometry(geometry)
    return GeoFeature(
        geometry=validated_geometry,
        properties=dict(properties or {}),
        feature_id=feature_id,
    ).to_dict()


def to_feature_collection(features: list[dict[str, object]]) -> dict[str, object]:
    """Costruisce una FeatureCollection GeoJSON valida da una lista di Feature."""
    parsed = [parse_feature(feature) for feature in features]
    return {"type": "FeatureCollection", "features": [f.to_dict() for f in parsed]}


def geometry_type_counts(features: list[GeoFeature]) -> dict[str, int]:
    """Conta le feature per tipo di geometria."""
    counts: dict[str, int] = {}
    for feature in features:
        geom_type = feature.geometry.get("type") if isinstance(feature.geometry, dict) else "null"
        counts[str(geom_type)] = counts.get(str(geom_type), 0) + 1
    return counts


__all__ = [
    "GEOMETRY_TYPES",
    "GeoFeature",
    "bounding_box_geojson",
    "count_features",
    "extract_points",
    "geometry_type_counts",
    "parse_feature",
    "parse_feature_collection",
    "to_feature",
    "to_feature_collection",
    "validate_feature",
    "validate_feature_collection",
    "validate_geojson",
    "validate_geometry",
]
