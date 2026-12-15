"""GEOINT senza chiave e con chiave leggera: Overpass/OSM e Mapillary.

- Overpass API (nessuna chiave): punti di interesse e infrastrutture
  intorno a coordinate — nodi e way OpenStreetMap in un raggio, per
  categoria (amenity, shop, tourism, leisure, building, highway...).
  Rispetta la policy del servizio: una richiesta al secondo al massimo
  (``HttpClientAdapter`` con delay 1.0) e timeout breve. Un timeout o
  un 429 non e' "nessun POI trovato": e' un errore del servizio e viene
  segnalato come tale.
- Mapillary (chiave gratuita ``MAPILLARY_API_KEY``): foto a livello
  strada intorno a coordinate, con autore e data di scatto. Senza
  chiave il modulo salta, non fallisce.

Limiti onesti: i POI sono quelli mappati su OpenStreetMap (copertura
variabile per zona); le foto Mapillary sono contributi di utenti e
possono essere vecchie; coordinate e raggio vanno usati solo su luoghi
pubblici o di indagine legittima, mai per tracciare persone.
"""

from __future__ import annotations

import math
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    post_bytes,
    skipped_result,
)

OVERPASS_API = "https://overpass-api.de/api/interpreter"
MAPILLARY_API = "https://graph.mapillary.com/images"

MAPILLARY_DISABLED_REASON = (
    "MAPILLARY_API_KEY non impostata (chiave gratuita su "
    "mapillary.com/dashboard/developers; inseriscila con osintr "
    "--setup): provider disabilitato, la scansione continua senza "
    "questi dati"
)

# Categorie Overpass interrogate di default (tag OSM -> etichetta).
DEFAULT_POI_TAGS: tuple[str, ...] = (
    "amenity",
    "shop",
    "tourism",
    "leisure",
    "building",
    "highway",
    "office",
    "craft",
)


def _bbox(lat: float, lon: float, radius_m: float) -> tuple[float, float, float, float]:
    """Rettangolo (minlon, minlat, maxlon, maxlat) intorno a lat/lon."""
    dlat = radius_m / 111_320.0
    dlon = radius_m / max(1.0, 111_320.0 * math.cos(math.radians(lat)))
    return (lon - dlon, lat - dlat, lon + dlon, lat + dlat)


def _valid_coords(lat: float, lon: float) -> bool:
    return -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0


# ---------------------------------------------------------------------------
# Overpass / OpenStreetMap
# ---------------------------------------------------------------------------


@dataclass
class OverpassConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    query_timeout_seconds: int = 25
    max_results: int = 100


@dataclass
class OverpassSource:
    """Client Overpass API dietro il port HTTP iniettato."""

    http: HttpClient
    config: OverpassConfig = field(default_factory=OverpassConfig)

    def pois(
        self,
        latitude: float,
        longitude: float,
        radius_m: float = 500.0,
        tags: tuple[str, ...] = DEFAULT_POI_TAGS,
    ) -> SourceResult[dict[str, Any]]:
        """POI e infrastrutture intorno a coordinate (nodi + way OSM)."""
        if not _valid_coords(latitude, longitude):
            return error_result("overpass", "coordinate non valide")
        if radius_m <= 0 or radius_m > 50_000:
            return error_result(
                "overpass", "raggio non valido (1 - 50000 metri)"
            )
        if not tags:
            return error_result("overpass", "nessuna categoria richiesta")
        parts: list[str] = []
        for tag in tags:
            parts.append(
                f'node(around:{radius_m:.0f},{latitude},{longitude})["{tag}"];'
            )
            parts.append(
                f'way(around:{radius_m:.0f},{latitude},{longitude})["{tag}"];'
            )
        query = (
            f"[out:json][timeout:{self.config.query_timeout_seconds}];"
            f"({' '.join(parts)});out center {self.config.max_results};"
        )
        response = post_bytes(
            self.http,
            OVERPASS_API,
            urllib.parse.urlencode({"data": query}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        failure = http_failure("overpass", response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result("overpass", str(exc))
        if not isinstance(payload, Mapping):
            return error_result("overpass", "risposta Overpass non valida")
        elements = payload.get("elements")
        poi: list[dict[str, Any]] = []
        categories: dict[str, int] = {}
        if isinstance(elements, list):
            for element in elements:
                if not isinstance(element, Mapping):
                    continue
                el_tags = element.get("tags")
                el_tags = el_tags if isinstance(el_tags, Mapping) else {}
                category = next(
                    (t for t in tags if t in el_tags), "altro"
                )
                categories[category] = categories.get(category, 0) + 1
                lat = element.get("lat")
                lon = element.get("lon")
                center = element.get("center")
                if lat is None and isinstance(center, Mapping):
                    lat, lon = center.get("lat"), center.get("lon")
                poi.append(
                    {
                        "type": element.get("type"),
                        "id": element.get("id"),
                        "category": category,
                        "name": el_tags.get("name"),
                        "lat": lat,
                        "lon": lon,
                        "tags": {
                            k: v
                            for k, v in el_tags.items()
                            if k in ("amenity", "shop", "tourism", "leisure",
                                     "building", "highway", "office", "craft",
                                     "name", "operator", "brand")
                        },
                    }
                )
        return ok_result(
            "overpass",
            {
                "center": {"lat": latitude, "lon": longitude},
                "radius_m": radius_m,
                "poi": poi,
                "count": len(poi),
                "categories": categories,
                "_note": (
                    "POI da OpenStreetMap via Overpass: la copertura "
                    "dipende da quanto la zona e' mappata."
                ),
            },
            raw=payload,
        )


# ---------------------------------------------------------------------------
# Mapillary
# ---------------------------------------------------------------------------


@dataclass
class MapillaryConfig:
    """Impostazioni del provider; la chiave non viene mai letta da qui."""

    api_key: str | None = None
    max_results: int = 20


@dataclass
class MapillarySource:
    """Client Mapillary (foto a livello strada) dietro il port HTTP."""

    http: HttpClient
    config: MapillaryConfig = field(default_factory=MapillaryConfig)

    def images(
        self,
        latitude: float,
        longitude: float,
        radius_m: float = 500.0,
    ) -> SourceResult[dict[str, Any]]:
        """Foto a livello strada intorno a coordinate."""
        if not self.config.api_key:
            return skipped_result("mapillary", MAPILLARY_DISABLED_REASON)
        if not _valid_coords(latitude, longitude):
            return error_result("mapillary", "coordinate non valide")
        if radius_m <= 0 or radius_m > 50_000:
            return error_result(
                "mapillary", "raggio non valido (1 - 50000 metri)"
            )
        minlon, minlat, maxlon, maxlat = _bbox(latitude, longitude, radius_m)
        response = get_response(
            self.http,
            MAPILLARY_API,
            headers={},
            params={
                "access_token": self.config.api_key,
                "bbox": f"{minlon},{minlat},{maxlon},{maxlat}",
                "fields": "id,computed_geometry,captured_at,creator,"
                "thumb_256_url,compass_angle",
                "limit": self.config.max_results,
            },
        )
        failure = http_failure("mapillary", response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result("mapillary", str(exc))
        if not isinstance(payload, Mapping):
            return error_result("mapillary", "risposta Mapillary non valida")
        rows = payload.get("data")
        images: list[dict[str, Any]] = []
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                geometry = row.get("computed_geometry")
                coords = (
                    geometry.get("coordinates")
                    if isinstance(geometry, Mapping)
                    else None
                )
                lon, lat = (None, None)
                if isinstance(coords, list) and len(coords) >= 2:
                    lon, lat = coords[0], coords[1]
                creator = row.get("creator")
                images.append(
                    {
                        "id": row.get("id"),
                        "lat": lat,
                        "lon": lon,
                        "captured_at": row.get("captured_at"),
                        "creator": (
                            creator.get("username")
                            if isinstance(creator, Mapping)
                            else None
                        ),
                        "thumb_url": row.get("thumb_256_url"),
                        "compass_angle": row.get("compass_angle"),
                        "link": (
                            f"https://www.mapillary.com/app/?pKey={row.get('id')}"
                            if row.get("id")
                            else None
                        ),
                    }
                )
        return ok_result(
            "mapillary",
            {
                "center": {"lat": latitude, "lon": longitude},
                "radius_m": radius_m,
                "images": images,
                "count": len(images),
                "_note": (
                    "Foto di utenti Mapillary: possono essere vecchie; "
                    "la data di scatto e' nel campo captured_at."
                ),
            },
            raw=payload,
        )


def overpass_pois(
    latitude: float,
    longitude: float,
    http: HttpClient,
    radius_m: float = 500.0,
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: POI Overpass intorno a coordinate."""
    return OverpassSource(http).pois(latitude, longitude, radius_m)


def mapillary_images(
    latitude: float,
    longitude: float,
    http: HttpClient,
    api_key: str | None,
    radius_m: float = 500.0,
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: foto Mapillary con chiave esplicita."""
    return MapillarySource(http, MapillaryConfig(api_key=api_key)).images(
        latitude, longitude, radius_m
    )


__all__ = [
    "MapillaryConfig",
    "MapillarySource",
    "OverpassConfig",
    "OverpassSource",
    "mapillary_images",
    "overpass_pois",
]
