"""Nominatim adapter for checking already-public company addresses.

La geocodifica e' solo un controllo di plausibilita': un risultato OSM
non prova che una societa' occupi l'indirizzo, e candidati multipli o
componenti mancanti restano dichiarati ambigui/inconcludenti invece di
scegliere silenziosamente il primo risultato.
"""

from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from ..geospatial.coordinates import Coordinate, haversine_km
from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
)


NOMINATIM_URL = "https://nominatim.openstreetmap.org/search"
NOMINATIM_MIN_DELAY = 1.0
PRECISE_CLASSES = {"building", "office", "shop", "amenity", "house", "place:house"}
VAGUE_TYPES = {
    "administrative", "city", "town", "village", "state", "country",
    "postcode", "suburb", "hamlet", "locality", "neighbourhood", "county",
    "region", "province", "district", "municipality",
}
_LOCALITY_KEYS = ("city", "town", "village", "municipality", "hamlet", "suburb")
_STOP_TOKENS = {
    "via", "viale", "corso", "piazza", "strada", "rua", "avenida", "av",
    "street", "st", "road", "rd", "calle", "carrer", "platz", "strasse",
    "the", "di", "de", "da", "do", "das", "dos", "del", "della",
}


@dataclass(frozen=True)
class GeocodingConfig:
    min_delay: float = NOMINATIM_MIN_DELAY
    user_agent: str = "osintr/1.0"


def _clean_text(value: Any, *, limit: int = 500) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.replace("\x00", " ").split())[:limit]


def _tokens(value: Any) -> set[str]:
    text = unicodedata.normalize("NFKD", _clean_text(value).lower())
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return {
        token for token in re.findall(r"[a-z0-9]+", text)
        if len(token) >= 3 and token not in _STOP_TOKENS
    }


def _finite(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _precision(osm_class: str, osm_type: str, address: dict[str, Any]) -> str:
    addresstype = _clean_text(address.get("_addresstype")).lower()
    if address.get("house_number") or addresstype in {"house", "building"} or osm_class in PRECISE_CLASSES:
        return "building"
    if address.get("road") or osm_class == "highway" or addresstype in {"road", "street"}:
        return "street"
    if any(address.get(key) for key in _LOCALITY_KEYS) or osm_type in VAGUE_TYPES:
        return "locality"
    if address.get("postcode") or osm_type == "postcode":
        return "postcode"
    return "region"


def _candidate(hit: Any, query: str, expected_country: str) -> dict[str, Any] | None:
    if not isinstance(hit, dict):
        return None
    lat, lon = _finite(hit.get("lat")), _finite(hit.get("lon"))
    if lat is None or lon is None:
        return None
    try:
        coordinate = Coordinate(lat, lon)
    except ValueError:
        return None
    raw_address = hit.get("address")
    address = dict(raw_address) if isinstance(raw_address, dict) else {}
    address["_addresstype"] = hit.get("addresstype")
    osm_class = _clean_text(hit.get("class"), limit=80).lower()
    osm_type = _clean_text(hit.get("type"), limit=80).lower()
    country = _clean_text(address.get("country_code"), limit=8).upper()
    if country and not re.fullmatch(r"[A-Z]{2}", country):
        country = ""
    precision = _precision(osm_class, osm_type, address)
    query_tokens = _tokens(query)
    component_values = {
        "house_number": _clean_text(address.get("house_number"), limit=40),
        "road": _clean_text(address.get("road"), limit=160),
        "postcode": _clean_text(address.get("postcode"), limit=40),
        "locality": next((_clean_text(address.get(key), limit=160) for key in _LOCALITY_KEYS if address.get(key)), ""),
        "state": _clean_text(address.get("state"), limit=160),
        "country_code": country,
    }
    matched: list[str] = []
    conflicts: list[str] = []
    query_numbers = set(re.findall(r"\b\d+[a-z]?\b", query.lower()))
    if component_values["house_number"]:
        if component_values["house_number"].lower() in query_numbers:
            matched.append("house_number")
        elif query_numbers:
            conflicts.append("house_number")
    for key in ("road", "locality", "state"):
        tokens = _tokens(component_values[key])
        if tokens and tokens & query_tokens:
            matched.append(key)
    postcode_norm = re.sub(r"[^a-z0-9]", "", component_values["postcode"].lower())
    query_norm = re.sub(r"[^a-z0-9]", "", query.lower())
    if postcode_norm and len(postcode_norm) >= 4:
        if postcode_norm in query_norm:
            matched.append("postcode")
        elif re.search(r"\b\d{4,}(?:[- ]\d{3,})?\b", query):
            conflicts.append("postcode")
    if expected_country and country:
        (matched if country == expected_country else conflicts).append("country")
    importance = _finite(hit.get("importance"))
    importance = min(1.0, max(0.0, importance)) if importance is not None else 0.0
    score = (
        (3 if "house_number" in matched else 0)
        + (3 if "postcode" in matched else 0)
        + (2 if "road" in matched else 0)
        + (2 if "locality" in matched else 0)
        + (1 if "state" in matched else 0)
        + (2 if "country" in matched else 0)
        - 3 * len(conflicts)
        + importance
    )
    bbox_raw = hit.get("boundingbox")
    bbox = None
    if isinstance(bbox_raw, (list, tuple)) and len(bbox_raw) == 4:
        values = [_finite(value) for value in bbox_raw]
        if all(value is not None for value in values):
            south, north, west, east = (float(value) for value in values if value is not None)
            if -90 <= south <= north <= 90 and -180 <= west <= 180 and -180 <= east <= 180:
                bbox = [south, north, west, east]
    return {
        "display_name": _clean_text(hit.get("display_name")) or None,
        "lat": coordinate.latitude,
        "lon": coordinate.longitude,
        "country_code": country,
        "osm_class": osm_class,
        "osm_type": osm_type,
        "osm_id": hit.get("osm_id") if isinstance(hit.get("osm_id"), int) else None,
        "place_rank": hit.get("place_rank") if isinstance(hit.get("place_rank"), int) else None,
        "importance": importance,
        "boundingbox": bbox,
        "address_components": component_values,
        "precision": precision,
        "precise": precision in {"building", "street"},
        "matched_components": matched,
        "conflicting_components": conflicts,
        "_score": score,
    }


@dataclass
class GeocodingSources:
    http: HttpClient
    config: GeocodingConfig = field(default_factory=GeocodingConfig)

    def geocode(
        self, address: str, *, expected_country: str | None = None
    ) -> SourceResult[dict[str, Any] | None]:
        source_id = "nominatim"
        query = _clean_text(address)
        if len(query) < 4:
            return ok_result(source_id, None)
        expected = _clean_text(expected_country, limit=8).upper()
        if expected and not re.fullmatch(r"[A-Z]{2}", expected):
            expected = ""
        delay = getattr(self.http, "delay", self.config.min_delay)
        if isinstance(delay, (int, float)) and not isinstance(delay, bool) and delay < self.config.min_delay:
            try:
                setattr(self.http, "delay", self.config.min_delay)
            except (AttributeError, TypeError):
                pass
        params: dict[str, Any] = {
            "q": query, "format": "jsonv2", "addressdetails": 1, "limit": 5,
        }
        # Niente countrycodes: restringere la ricerca nasconderebbe proprio
        # l'eventuale paese diverso da segnalare con prudenza.
        response = get_response(
            self.http,
            NOMINATIM_URL,
            headers={"User-Agent": self.config.user_agent, "Accept": "application/json"},
            params=params,
        )
        failure: SourceResult[Any] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            if not isinstance(payload, list):
                return error_result(source_id, "risposta Nominatim non valida: atteso elenco")
            if not payload:
                return ok_result(source_id, None, raw=payload)
            candidates: list[dict[str, Any]] = []
            seen: set[tuple[Any, ...]] = set()
            for hit in payload[:5]:
                candidate = _candidate(hit, query, expected)
                if candidate is None:
                    continue
                key = (
                    candidate["osm_class"], candidate["osm_type"], candidate["osm_id"],
                    round(candidate["lat"], 6), round(candidate["lon"], 6),
                )
                if key not in seen:
                    seen.add(key)
                    candidates.append(candidate)
            if not candidates:
                return error_result(source_id, "risposta Nominatim senza coordinate valide")
            candidates.sort(key=lambda item: item["_score"], reverse=True)
            top = candidates[0]
            ambiguous = False
            alternatives: list[dict[str, Any]] = []
            for other in candidates[1:]:
                distance = haversine_km(
                    Coordinate(top["lat"], top["lon"]), Coordinate(other["lat"], other["lon"])
                )
                distinct = distance > 1.0 or (
                    top["country_code"] and other["country_code"]
                    and top["country_code"] != other["country_code"]
                )
                if distinct and other["_score"] >= top["_score"] - 1.0:
                    ambiguous = True
                    alternatives.append(other)
            matched = set(top["matched_components"])
            if ambiguous:
                status = "ambiguous"
            elif top["conflicting_components"]:
                status = "inconclusive"
            elif top["precise"] and ({"house_number", "postcode"} & matched) and ({"road", "locality"} & matched):
                status = "corroborated"
            elif matched:
                status = "plausible"
            else:
                status = "inconclusive"
            result = {
                "query": query,
                "display_name": top["display_name"],
                "lat": top["lat"],
                "lon": top["lon"],
                "country_code": top["country_code"],
                "osm_class": top["osm_class"],
                "osm_type": top["osm_type"],
                "osm_id": top["osm_id"],
                "place_rank": top["place_rank"],
                "importance": top["importance"],
                "boundingbox": top["boundingbox"],
                "address_components": top["address_components"],
                "precision": top["precision"],
                "precise": bool(top["precise"] and status in {"corroborated", "plausible"}),
                "match_status": status,
                "matched_components": top["matched_components"],
                "conflicting_components": top["conflicting_components"],
                "candidate_count": len(candidates),
                "alternatives": [
                    {
                        "display_name": item["display_name"],
                        "country_code": item["country_code"],
                        "precision": item["precision"],
                        "lat": item["lat"],
                        "lon": item["lon"],
                    }
                    for item in alternatives
                ],
                "identity_assertion": False,
                "source": "Nominatim (OpenStreetMap)",
            }
            return ok_result(source_id, result, raw=payload)
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))


def cnpj_address_text(cnpj_registry: dict[str, Any]) -> str:
    parts = [
        cnpj_registry.get(key)
        for key in ("logradouro", "numero", "bairro", "municipio", "uf", "cep")
    ]
    cleaned = [_clean_text(part, limit=160) for part in parts]
    cleaned = [part for part in cleaned if part]
    if cleaned:
        cleaned.append("Brasil")
    return ", ".join(cleaned)


GeocodingAdapter = GeocodingSources
geocode = GeocodingSources.geocode
