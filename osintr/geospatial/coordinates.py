"""Validazione, parsing e calcoli su coordinate geografiche.

Modulo puro: nessuna rete, nessun filesystem. Le coordinate descrivono
luoghi e aree di territorio da dataset pubblici; questo modulo non serve
a sorvegliare persone, non ricostruisce i movimenti di persone e non
localizza persone.

Limiti: analisi di territorio e dataset pubblici, NON sorveglianza,
NON ricostruzione dei movimenti di persone, NON localizzazione di persone.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

EARTH_RADIUS_KM = 6371.0088
_GEOHASH_BASE32 = "0123456789bcdefghjkmnpqrstuvwxyz"

_DMS_RE = re.compile(
    r"^\s*(?P<deg>\d+(?:\.\d+)?)\s*[°d]?\s*"
    r"(?:(?P<min>\d+(?:\.\d+)?)\s*['′m]?\s*)?"
    r"(?:(?P<sec>\d+(?:\.\d+)?)\s*[\"″s]?\s*)?"
    r"(?P<hem>[NSEWnsew])\s*$"
)
_DECIMAL_RE = re.compile(r"^\s*(?P<value>-?\d+(?:\.\d+)?)\s*(?P<hem>[NSEWnsew])?\s*$")


def validate_latitude(latitude: float) -> float:
    """Valida una latitudine in gradi decimali (-90..90)."""
    value = float(latitude)
    if math.isnan(value) or math.isinf(value):
        raise ValueError("latitudine non finita")
    if not -90.0 <= value <= 90.0:
        raise ValueError(f"latitudine fuori intervallo: {latitude!r}")
    return value


def validate_longitude(longitude: float) -> float:
    """Valida una longitudine in gradi decimali (-180..180)."""
    value = float(longitude)
    if math.isnan(value) or math.isinf(value):
        raise ValueError("longitudine non finita")
    if not -180.0 <= value <= 180.0:
        raise ValueError(f"longitudine fuori intervallo: {longitude!r}")
    return value


def is_valid_coordinate(latitude: float, longitude: float) -> bool:
    """Restituisce True se latitudine e longitudine sono valide."""
    try:
        validate_latitude(latitude)
        validate_longitude(longitude)
    except (TypeError, ValueError):
        return False
    return True


@dataclass(frozen=True)
class Coordinate:
    """Coordinata geografica in gradi decimali (WGS84)."""

    latitude: float
    longitude: float

    def __post_init__(self) -> None:
        object.__setattr__(self, "latitude", validate_latitude(self.latitude))
        object.__setattr__(self, "longitude", validate_longitude(self.longitude))

    def to_dict(self) -> dict[str, float]:
        return {"latitude": self.latitude, "longitude": self.longitude}

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> Coordinate:
        if not isinstance(data, dict):
            raise ValueError("la coordinata deve essere un dict")
        try:
            lat = data["latitude"]
            lon = data["longitude"]
        except KeyError as exc:
            raise ValueError("dict coordinata incompleto: mancano latitude/longitude") from exc
        if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
            raise ValueError("latitude/longitude devono essere numeri")
        return cls(float(lat), float(lon))


def _parse_dms_component(text: str, *, is_latitude: bool) -> float:
    match = _DMS_RE.match(text.strip())
    if not match:
        raise ValueError(f"componente DMS non valida: {text!r}")
    degrees = float(match.group("deg"))
    minutes = float(match.group("min") or 0.0)
    seconds = float(match.group("sec") or 0.0)
    hemisphere = (match.group("hem") or "").upper()
    if minutes >= 60.0 or seconds >= 60.0:
        raise ValueError(f"minuti/secondi fuori intervallo in {text!r}")
    if is_latitude and hemisphere not in {"N", "S"}:
        raise ValueError(f"emisfero latitudine non valido in {text!r}")
    if not is_latitude and hemisphere not in {"E", "W"}:
        raise ValueError(f"emisfero longitudine non valido in {text!r}")
    value = degrees + minutes / 60.0 + seconds / 3600.0
    if hemisphere in {"S", "W"}:
        value = -value
    return validate_latitude(value) if is_latitude else validate_longitude(value)


def _parse_decimal_component(text: str, *, is_latitude: bool) -> float:
    match = _DECIMAL_RE.match(text.strip())
    if not match:
        raise ValueError(f"componente decimale non valida: {text!r}")
    value = float(match.group("value"))
    hemisphere = (match.group("hem") or "").upper()
    if hemisphere:
        if is_latitude and hemisphere not in {"N", "S"}:
            raise ValueError(f"emisfero latitudine non valido in {text!r}")
        if not is_latitude and hemisphere not in {"E", "W"}:
            raise ValueError(f"emisfero longitudine non valido in {text!r}")
        value = abs(value) if hemisphere in {"N", "E"} else -abs(value)
    return validate_latitude(value) if is_latitude else validate_longitude(value)


def parse_coordinate(text: str) -> Coordinate:
    """Parsa una coordinata da testo.

    Formati accettati: ``"41.9028, 12.4964"``, ``"41.9028N, 12.4964E"``,
    ``"41°54'10\\"N, 12°29'47\\"E"`` (DMS con gradi/minuti/secondi).
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("testo coordinata vuoto")
    parts = text.split(",")
    if len(parts) != 2:
        raise ValueError(f"coordinata non valida, attese latitudine,longitudine: {text!r}")
    lat_text, lon_text = parts[0].strip(), parts[1].strip()
    if any(c in lat_text for c in "°'\"′″") or any(c in lon_text for c in "°'\"′″"):
        return Coordinate(
            _parse_dms_component(lat_text, is_latitude=True),
            _parse_dms_component(lon_text, is_latitude=False),
        )
    return Coordinate(
        _parse_decimal_component(lat_text, is_latitude=True),
        _parse_decimal_component(lon_text, is_latitude=False),
    )


def parse_dms(text: str, *, is_latitude: bool) -> float:
    """Parsa un singolo componente DMS (es. ``41°54'10\\"N``) in decimali."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("testo DMS vuoto")
    return _parse_dms_component(text, is_latitude=is_latitude)


def haversine_km(a: Coordinate, b: Coordinate) -> float:
    """Distanza ortodromica in km tra due coordinate (formula di haversine)."""
    lat1, lon1 = math.radians(a.latitude), math.radians(a.longitude)
    lat2, lon2 = math.radians(b.latitude), math.radians(b.longitude)
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    h = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(h)))


def bearing_degrees(a: Coordinate, b: Coordinate) -> float:
    """Azimut iniziale in gradi (0=Nord, senso orario) da ``a`` a ``b``."""
    lat1, lon1 = math.radians(a.latitude), math.radians(a.longitude)
    lat2, lon2 = math.radians(b.latitude), math.radians(b.longitude)
    dlon = lon2 - lon1
    x = math.sin(dlon) * math.cos(lat2)
    y = math.cos(lat1) * math.sin(lat2) - math.sin(lat1) * math.cos(lat2) * math.cos(dlon)
    return (math.degrees(math.atan2(x, y)) + 360.0) % 360.0


def destination_point(origin: Coordinate, bearing_deg: float, distance_km: float) -> Coordinate:
    """Punto raggiunto da ``origin`` seguendo azimut e distanza (km)."""
    if distance_km < 0:
        raise ValueError("distanza negativa")
    if not 0.0 <= float(bearing_deg) < 360.0:
        raise ValueError("azimut fuori intervallo 0..360")
    angular = distance_km / EARTH_RADIUS_KM
    bearing = math.radians(float(bearing_deg))
    lat1 = math.radians(origin.latitude)
    lon1 = math.radians(origin.longitude)
    lat2 = math.asin(
        math.sin(lat1) * math.cos(angular)
        + math.cos(lat1) * math.sin(angular) * math.cos(bearing)
    )
    lon2 = lon1 + math.atan2(
        math.sin(bearing) * math.sin(angular) * math.cos(lat1),
        math.cos(angular) - math.sin(lat1) * math.sin(lat2),
    )
    lon_deg = (math.degrees(lon2) + 540.0) % 360.0 - 180.0
    return Coordinate(math.degrees(lat2), lon_deg)


@dataclass(frozen=True)
class BoundingBox:
    """Rettangolo geografico (lat/lon min/max, in gradi decimali)."""

    min_latitude: float
    min_longitude: float
    max_latitude: float
    max_longitude: float

    def __post_init__(self) -> None:
        validate_latitude(self.min_latitude)
        validate_latitude(self.max_latitude)
        validate_longitude(self.min_longitude)
        validate_longitude(self.max_longitude)
        if self.min_latitude > self.max_latitude:
            raise ValueError("min_latitude maggiore di max_latitude")
        if self.min_longitude > self.max_longitude:
            raise ValueError("min_longitude maggiore di max_longitude")

    def contains(self, point: Coordinate) -> bool:
        return (
            self.min_latitude <= point.latitude <= self.max_latitude
            and self.min_longitude <= point.longitude <= self.max_longitude
        )

    def to_dict(self) -> dict[str, float]:
        return {
            "min_latitude": self.min_latitude,
            "min_longitude": self.min_longitude,
            "max_latitude": self.max_latitude,
            "max_longitude": self.max_longitude,
        }


def bounding_box(points: list[Coordinate]) -> BoundingBox:
    """Bounding box minima che contiene tutti i punti forniti."""
    if not points:
        raise ValueError("lista di punti vuota")
    return BoundingBox(
        min(p.latitude for p in points),
        min(p.longitude for p in points),
        max(p.latitude for p in points),
        max(p.longitude for p in points),
    )


def bounding_box_around(center: Coordinate, radius_km: float) -> BoundingBox:
    """Bounding box approssimata attorno a un centro entro ``radius_km``."""
    if radius_km < 0:
        raise ValueError("raggio negativo")
    if radius_km == 0:
        return BoundingBox(center.latitude, center.longitude, center.latitude, center.longitude)
    dlat = math.degrees(radius_km / EARTH_RADIUS_KM)
    cos_lat = max(abs(math.cos(math.radians(center.latitude))), 1e-9)
    dlon = math.degrees(radius_km / (EARTH_RADIUS_KM * cos_lat))
    return BoundingBox(
        max(-90.0, center.latitude - dlat),
        max(-180.0, center.longitude - dlon),
        min(90.0, center.latitude + dlat),
        min(180.0, center.longitude + dlon),
    )


@dataclass(frozen=True)
class GridCell:
    """Cella di griglia lat/lon identificata da indici interi."""

    row: int
    column: int
    cell_size_deg: float

    def __post_init__(self) -> None:
        if self.cell_size_deg <= 0:
            raise ValueError("cell_size_deg deve essere positiva")

    @property
    def key(self) -> str:
        return f"{self.row}:{self.column}"

    def bounds(self) -> BoundingBox:
        min_lat = -90.0 + self.row * self.cell_size_deg
        min_lon = -180.0 + self.column * self.cell_size_deg
        return BoundingBox(
            min_lat, min_lon,
            min(90.0, min_lat + self.cell_size_deg),
            min(180.0, min_lon + self.cell_size_deg),
        )

    def center(self) -> Coordinate:
        box = self.bounds()
        return Coordinate(
            (box.min_latitude + box.max_latitude) / 2.0,
            (box.min_longitude + box.max_longitude) / 2.0,
        )


def grid_cell(point: Coordinate, cell_size_deg: float) -> GridCell:
    """Cella di griglia che contiene il punto (dimensione in gradi)."""
    if cell_size_deg <= 0:
        raise ValueError("cell_size_deg deve essere positiva")
    if cell_size_deg > 180.0:
        raise ValueError("cell_size_deg troppo grande")
    row = int(math.floor((point.latitude + 90.0) / cell_size_deg))
    column = int(math.floor((point.longitude + 180.0) / cell_size_deg))
    return GridCell(row, column, cell_size_deg)


def encode_geohash(point: Coordinate, precision: int = 8) -> str:
    """Codifica geohash (base32) del punto, con la precisione richiesta."""
    if not 1 <= precision <= 12:
        raise ValueError("precision deve essere tra 1 e 12")
    lat_range = (-90.0, 90.0)
    lon_range = (-180.0, 180.0)
    bits: list[int] = []
    even = True
    while len(bits) < precision * 5:
        if even:
            mid = sum(lon_range) / 2.0
            if point.longitude >= mid:
                bits.append(1)
                lon_range = (mid, lon_range[1])
            else:
                bits.append(0)
                lon_range = (lon_range[0], mid)
        else:
            mid = sum(lat_range) / 2.0
            if point.latitude >= mid:
                bits.append(1)
                lat_range = (mid, lat_range[1])
            else:
                bits.append(0)
                lat_range = (lat_range[0], mid)
        even = not even
    out = []
    for i in range(0, len(bits), 5):
        value = 0
        for bit in bits[i : i + 5]:
            value = (value << 1) | bit
        out.append(_GEOHASH_BASE32[value])
    return "".join(out)


def decode_geohash(geohash: str) -> Coordinate:
    """Decodifica un geohash restituendo il centro della cella."""
    if not geohash or any(c not in _GEOHASH_BASE32 for c in geohash.lower()):
        raise ValueError(f"geohash non valido: {geohash!r}")
    lat_range = (-90.0, 90.0)
    lon_range = (-180.0, 180.0)
    even = True
    for char in geohash.lower():
        value = _GEOHASH_BASE32.index(char)
        for shift in range(4, -1, -1):
            bit = (value >> shift) & 1
            if even:
                mid = sum(lon_range) / 2.0
                lon_range = (mid, lon_range[1]) if bit else (lon_range[0], mid)
            else:
                mid = sum(lat_range) / 2.0
                lat_range = (mid, lat_range[1]) if bit else (lat_range[0], mid)
            even = not even
    return Coordinate(sum(lat_range) / 2.0, sum(lon_range) / 2.0)


__all__ = [
    "EARTH_RADIUS_KM",
    "BoundingBox",
    "Coordinate",
    "GridCell",
    "bearing_degrees",
    "bounding_box",
    "bounding_box_around",
    "decode_geohash",
    "destination_point",
    "encode_geohash",
    "grid_cell",
    "haversine_km",
    "is_valid_coordinate",
    "parse_coordinate",
    "parse_dms",
    "validate_latitude",
    "validate_longitude",
]
