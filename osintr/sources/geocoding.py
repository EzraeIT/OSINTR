"""Nominatim adapter for checking already-public company addresses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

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
    "administrative",
    "city",
    "town",
    "village",
    "state",
    "country",
    "postcode",
    "suburb",
}


@dataclass(frozen=True)
class GeocodingConfig:
    min_delay: float = NOMINATIM_MIN_DELAY
    user_agent: str = "osintr/1.0"


@dataclass
class GeocodingSources:
    http: HttpClient
    config: GeocodingConfig = field(default_factory=GeocodingConfig)

    def geocode(self, address: str) -> SourceResult[dict[str, Any] | None]:
        source_id = "nominatim"
        query = (address or "").strip()
        if len(query) < 4:
            return ok_result(source_id, None)
        delay = getattr(self.http, "delay", self.config.min_delay)
        if delay < self.config.min_delay:
            try:
                setattr(self.http, "delay", self.config.min_delay)
            except (AttributeError, TypeError):
                pass
        response = get_response(
            self.http,
            NOMINATIM_URL,
            headers={
                "User-Agent": self.config.user_agent,
                "Accept": "application/json",
            },
            params={"q": query, "format": "jsonv2", "addressdetails": 1, "limit": 1},
        )
        failure: SourceResult[Any] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            if not isinstance(payload, list) or not payload:
                return ok_result(source_id, None, raw=payload)
            hit = payload[0]
            address_data = hit.get("address") or {}
            country = str(address_data.get("country_code") or "").upper()
            osm_type = hit.get("type", "")
            osm_class = hit.get("class", "")
            precise = osm_class in PRECISE_CLASSES or (
                osm_class == "place" and osm_type not in VAGUE_TYPES
            )
            return ok_result(
                source_id,
                {
                    "query": query,
                    "display_name": hit.get("display_name"),
                    "lat": hit.get("lat"),
                    "lon": hit.get("lon"),
                    "country_code": country,
                    "osm_class": osm_class,
                    "osm_type": osm_type,
                    "precise": precise,
                    "source": "Nominatim (OpenStreetMap)",
                },
                raw=payload,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))


def cnpj_address_text(cnpj_registry: dict[str, Any]) -> str:
    parts = [
        cnpj_registry.get(key)
        for key in ("logradouro", "numero", "bairro", "municipio", "uf")
    ]
    return ", ".join(str(part) for part in parts if part)


GeocodingAdapter = GeocodingSources
geocode = GeocodingSources.geocode
