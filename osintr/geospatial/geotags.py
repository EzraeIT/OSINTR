"""Conversione di geotag (nomi di città + data/ora) in record di posizione.

Un geotag di un post (Instagram o altro) indica solo una città, non un
punto preciso: la conversione usa le coordinate del centro città e un
``accuracy_m`` pari al raggio approssimativo della città. Il geotag è
quindi evidenza debole per definizione: il record prodotto ha
affidabilità bassa (vedere ``osintr.geospatial.movement``) e la
ricostruzione che ne deriva è solo indicativa.

Geocoding:
- di default SOLO la tabella interna di grandi città (nessuna rete,
  nessuna chiave): coordinate del centro città, raggio, paese, fuso
  orario e lingua principale documentati in ``CITY_TABLE``;
- con un ``geocoder`` esplicito (ad esempio Nominatim, vedere
  ``nominatim_geocoder``) si possono risolvere altre città: la rete
  viene usata solo se l'utente lo richiede espressamente.

Una città non trovata produce un errore chiaro con il nome: le
coordinate non vengono mai inventate.

Modulo puro tranne il geocoder opzionale: solo libreria standard.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from ..domain.timeparse import parse_iso_datetime

from .crosscheck import crosscheck_event
from .movement import PositionRecord, reliability_for_source

__all__ = [
    "CITY_TABLE",
    "CityInfo",
    "geocode_city",
    "geotag_to_record",
    "geotags_to_records",
    "lookup_city",
    "nominatim_geocoder",
    "normalize_city_name",
]

# Raggi usati per accuracy_m (documentati, approssimativi):
# metropoli 25 km, grande città 15 km, città media 10 km, città piccola 5 km.
_RADIUS_METROPOLIS_M = 25000
_RADIUS_LARGE_M = 15000
_RADIUS_MEDIUM_M = 10000
_RADIUS_SMALL_M = 5000


@dataclass(frozen=True)
class CityInfo:
    """Dati noti di una città (centro, raggio, paese, fuso, lingua)."""

    name: str
    country_code: str
    latitude: float
    longitude: float
    radius_m: int
    timezone: str
    language: str

    def __post_init__(self) -> None:
        from .coordinates import Coordinate
        coord = Coordinate(self.latitude, self.longitude)
        object.__setattr__(self, "latitude", coord.latitude)
        object.__setattr__(self, "longitude", coord.longitude)
        if isinstance(self.radius_m, bool) or not isinstance(self.radius_m, (int, float)) or not 0 < float(self.radius_m) <= 100000:
            raise ValueError("radius_m non valido")
        object.__setattr__(self, "radius_m", int(self.radius_m))

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "country_code": self.country_code,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "radius_m": self.radius_m,
            "timezone": self.timezone,
            "language": self.language,
        }


def _city(
    name: str,
    country: str,
    lat: float,
    lon: float,
    radius: int,
    tz: str,
    lang: str,
) -> CityInfo:
    return CityInfo(
        name=name,
        country_code=country,
        latitude=lat,
        longitude=lon,
        radius_m=radius,
        timezone=tz,
        language=lang,
    )


# Tabella interna: coordinate del centro città (dati pubblici di
# dominio comune). Chiavi normalizzate (vedere normalize_city_name).
_CITIES: tuple[CityInfo, ...] = (
    _city("Milano", "IT", 45.4642, 9.1900, _RADIUS_LARGE_M, "Europe/Rome", "it"),
    _city("Roma", "IT", 41.9028, 12.4964, _RADIUS_LARGE_M, "Europe/Rome", "it"),
    _city("Torino", "IT", 45.0703, 7.6869, _RADIUS_MEDIUM_M, "Europe/Rome", "it"),
    _city("Napoli", "IT", 40.8518, 14.2681, _RADIUS_MEDIUM_M, "Europe/Rome", "it"),
    _city("Venezia", "IT", 45.4408, 12.3155, _RADIUS_MEDIUM_M, "Europe/Rome", "it"),
    _city("Firenze", "IT", 43.7696, 11.2558, _RADIUS_MEDIUM_M, "Europe/Rome", "it"),
    _city("Bologna", "IT", 44.4949, 11.3426, _RADIUS_MEDIUM_M, "Europe/Rome", "it"),
    _city("Genova", "IT", 44.4056, 8.9463, _RADIUS_MEDIUM_M, "Europe/Rome", "it"),
    _city("Palermo", "IT", 38.1157, 13.3615, _RADIUS_MEDIUM_M, "Europe/Rome", "it"),
    _city("Bressanone", "IT", 46.7167, 11.6500, _RADIUS_SMALL_M, "Europe/Rome", "it"),
    _city("Bolzano", "IT", 46.4983, 11.3548, _RADIUS_SMALL_M, "Europe/Rome", "it"),
    _city("Trento", "IT", 46.0667, 11.1167, _RADIUS_SMALL_M, "Europe/Rome", "it"),
    _city("Elche", "ES", 38.2699, -0.7126, _RADIUS_SMALL_M, "Europe/Madrid", "es"),
    _city("Alicante", "ES", 38.3452, -0.4810, _RADIUS_MEDIUM_M, "Europe/Madrid", "es"),
    _city("Madrid", "ES", 40.4168, -3.7038, _RADIUS_LARGE_M, "Europe/Madrid", "es"),
    _city("Barcellona", "ES", 41.3874, 2.1686, _RADIUS_LARGE_M, "Europe/Madrid", "es"),
    _city("Valencia", "ES", 39.4699, -0.3763, _RADIUS_MEDIUM_M, "Europe/Madrid", "es"),
    _city("Siviglia", "ES", 37.3891, -5.9845, _RADIUS_MEDIUM_M, "Europe/Madrid", "es"),
    _city("Santa Pola", "ES", 38.1916, -0.5562, _RADIUS_SMALL_M, "Europe/Madrid", "es"),
    _city("Torrevieja", "ES", 37.9844, -0.6831, _RADIUS_SMALL_M, "Europe/Madrid", "es"),
    _city("Parigi", "FR", 48.8566, 2.3522, _RADIUS_METROPOLIS_M, "Europe/Paris", "fr"),
    _city("Lione", "FR", 45.7640, 4.8357, _RADIUS_MEDIUM_M, "Europe/Paris", "fr"),
    _city("Marsiglia", "FR", 43.2965, 5.3698, _RADIUS_MEDIUM_M, "Europe/Paris", "fr"),
    _city("Londra", "GB", 51.5074, -0.1278, _RADIUS_METROPOLIS_M, "Europe/London", "en"),
    _city("Manchester", "GB", 53.4808, -2.2426, _RADIUS_MEDIUM_M, "Europe/London", "en"),
    _city("Dublino", "IE", 53.3498, -6.2603, _RADIUS_MEDIUM_M, "Europe/Dublin", "en"),
    _city("Berlino", "DE", 52.5200, 13.4050, _RADIUS_LARGE_M, "Europe/Berlin", "de"),
    _city("Monaco di Baviera", "DE", 48.1371, 11.5754, _RADIUS_LARGE_M, "Europe/Berlin", "de"),
    _city("Amburgo", "DE", 53.5511, 9.9937, _RADIUS_MEDIUM_M, "Europe/Berlin", "de"),
    _city("Vienna", "AT", 48.2082, 16.3738, _RADIUS_LARGE_M, "Europe/Vienna", "de"),
    _city("Zurigo", "CH", 47.3769, 8.5417, _RADIUS_MEDIUM_M, "Europe/Zurich", "de"),
    _city("Ginevra", "CH", 46.2044, 6.1432, _RADIUS_MEDIUM_M, "Europe/Zurich", "fr"),
    _city("Amsterdam", "NL", 52.3676, 4.9041, _RADIUS_MEDIUM_M, "Europe/Amsterdam", "nl"),
    _city("Bruxelles", "BE", 50.8503, 4.3517, _RADIUS_MEDIUM_M, "Europe/Brussels", "fr"),
    _city("Lisbona", "PT", 38.7223, -9.1393, _RADIUS_LARGE_M, "Europe/Lisbon", "pt"),
    _city("Porto", "PT", 41.1579, -8.6291, _RADIUS_MEDIUM_M, "Europe/Lisbon", "pt"),
    _city("Atene", "GR", 37.9838, 23.7275, _RADIUS_LARGE_M, "Europe/Athens", "el"),
    _city("San Paolo", "BR", -23.5505, -46.6333, _RADIUS_METROPOLIS_M, "America/Sao_Paulo", "pt"),
    _city("Rio de Janeiro", "BR", -22.9068, -43.1729, _RADIUS_METROPOLIS_M, "America/Sao_Paulo", "pt"),
    _city("Fortaleza", "BR", -3.7319, -38.5267, _RADIUS_LARGE_M, "America/Fortaleza", "pt"),
    _city("Brasilia", "BR", -15.7801, -47.9292, _RADIUS_LARGE_M, "America/Sao_Paulo", "pt"),
    _city("Salvador", "BR", -12.9714, -38.5014, _RADIUS_LARGE_M, "America/Bahia", "pt"),
    _city("Belo Horizonte", "BR", -19.9167, -43.9345, _RADIUS_LARGE_M, "America/Sao_Paulo", "pt"),
    _city("Recife", "BR", -8.0476, -34.8770, _RADIUS_MEDIUM_M, "America/Recife", "pt"),
    _city("Curitiba", "BR", -25.4284, -49.2733, _RADIUS_MEDIUM_M, "America/Sao_Paulo", "pt"),
    _city("Buenos Aires", "AR", -34.6037, -58.3816, _RADIUS_METROPOLIS_M, "America/Argentina/Buenos_Aires", "es"),
    _city("Città del Messico", "MX", 19.4326, -99.1332, _RADIUS_METROPOLIS_M, "America/Mexico_City", "es"),
    _city("New York", "US", 40.7128, -74.0060, _RADIUS_METROPOLIS_M, "America/New_York", "en"),
    _city("Los Angeles", "US", 34.0522, -118.2437, _RADIUS_METROPOLIS_M, "America/Los_Angeles", "en"),
    _city("Miami", "US", 25.7617, -80.1918, _RADIUS_LARGE_M, "America/New_York", "en"),
    _city("Chicago", "US", 41.8781, -87.6298, _RADIUS_LARGE_M, "America/Chicago", "en"),
    _city("Toronto", "CA", 43.6532, -79.3832, _RADIUS_LARGE_M, "America/Toronto", "en"),
    _city("Montreal", "CA", 45.5019, -73.5674, _RADIUS_LARGE_M, "America/Toronto", "fr"),
    _city("Tokyo", "JP", 35.6762, 139.6503, _RADIUS_METROPOLIS_M, "Asia/Tokyo", "ja"),
)

# Alias comuni (nomi in altre lingue o varianti).
_ALIASES: dict[str, str] = {
    "sao paulo": "san paolo",
    "são paulo": "san paolo",
    "sao paolo": "san paolo",
    "rio": "rio de janeiro",
    "mexico city": "citta del messico",
    "munich": "monaco di baviera",
    "munchen": "monaco di baviera",
    "münchen": "monaco di baviera",
    "paris": "parigi",
    "london": "londra",
    "rome": "roma",
    "milan": "milano",
    "venice": "venezia",
    "florence": "firenze",
    "naples": "napoli",
    "turin": "torino",
    "lisbon": "lisbona",
    "bologna": "bologna",
    "athens": "atene",
    "berlin": "berlino",
    "barcelona": "barcellona",
    "seville": "siviglia",
    "marseille": "marsiglia",
    "lyon": "lione",
    "brussels": "bruxelles",
}


def normalize_city_name(name: str) -> str:
    """Normalizza un nome di città (minuscole, senza accenti, spazi singoli)."""
    if not isinstance(name, str):
        raise ValueError("nome città non valido")
    decomposed = unicodedata.normalize("NFKD", name.strip().lower())
    ascii_name = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(ascii_name.split())


CITY_TABLE: dict[str, CityInfo] = {normalize_city_name(c.name): c for c in _CITIES}


def lookup_city(name: str) -> CityInfo | None:
    """Cerca una città nella tabella interna (con alias); None se assente."""
    key = normalize_city_name(name)
    key = _ALIASES.get(key, key)
    return CITY_TABLE.get(key)


def geocode_city(
    name: str,
    *,
    geocoder: Callable[[str], Mapping[str, Any] | None] | None = None,
) -> CityInfo:
    """Risolve una città: tabella interna, poi geocoder esterno se dato.

    Solleva ValueError se la città non viene trovata: le coordinate
    non vengono mai inventate.
    """
    found = lookup_city(name)
    if found is not None:
        return found
    if geocoder is not None:
        result = geocoder(name)
        if result is not None:
            if result.get("match_status") in {"ambiguous", "inconclusive"}:
                raise ValueError(f"città ambigua/non verificabile: {name!r}")
            return CityInfo(
                name=str(result.get("name") or name),
                country_code=str(result.get("country_code") or ""),
                latitude=float(result["latitude"]),  # type: ignore[arg-type]
                longitude=float(result["longitude"]),  # type: ignore[arg-type]
                radius_m=int(result.get("radius_m") or _RADIUS_MEDIUM_M),
                timezone=str(result.get("timezone") or ""),
                language=str(result.get("language") or ""),
            )
    raise ValueError(
        f"città non trovata: {name!r} (non è nella tabella interna; "
        "fornire le coordinate direttamente o usare --geocoder nominatim)"
    )


def nominatim_geocoder(http_client: Any) -> Callable[[str], Mapping[str, Any] | None]:
    """Geocoder basato su Nominatim (rete): da usare solo su richiesta esplicita.

    Restituisce None se la città non viene trovata. Il raggio è 500 m
    per risultati precisi (edifici/luoghi) e 15 km per risultati
    amministrativi/città.
    """
    from ..sources.geocoding import GeocodingSources

    adapter = GeocodingSources(http=http_client)

    def _geocode(name: str) -> Mapping[str, Any] | None:
        result = adapter.geocode(name)
        data = result.data if result.ok else None
        if not isinstance(data, dict) or data.get("lat") is None or data.get("match_status") in {"ambiguous", "inconclusive"}:
            return None
        return {
            "name": str(data.get("display_name") or name),
            "country_code": str(data.get("country_code") or ""),
            "latitude": float(data["lat"]),  # type: ignore[arg-type]
            "longitude": float(data["lon"]),  # type: ignore[arg-type]
            "radius_m": _radius_from_bbox(data) or (500 if data.get("precise") else _RADIUS_LARGE_M),
            "match_status": data.get("match_status"),
            "timezone": "",
            "language": "",
        }

    return _geocode


def _radius_from_bbox(data: Mapping[str, Any]) -> int | None:
    bbox = data.get("boundingbox")
    if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
        return None
    try:
        from .coordinates import Coordinate, haversine_km
        south, north, west, east = (float(v) for v in bbox)
        diagonal = haversine_km(Coordinate(south, west), Coordinate(north, east)) * 1000
    except (TypeError, ValueError):
        return None
    return max(100, min(100000, int(diagonal / 2))) if diagonal > 0 else None


def _get(item: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in item and item[key] not in (None, ""):
            return item[key]
    return None


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        ts = value
    elif isinstance(value, str):
        ts = parse_iso_datetime(value)
    else:
        raise ValueError("timestamp non valido (attesa stringa ISO 8601)")
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


def geotag_to_record(
    item: Mapping[str, Any],
    *,
    geocoder: Callable[[str], Mapping[str, Any] | None] | None = None,
) -> tuple[PositionRecord, dict[str, Any]]:
    """Converte un geotag (città + data/ora) in un PositionRecord.

    Chiavi accettate (anche in italiano): ``city``/``città``,
    ``timestamp``/``data``/``date``, ``source``/``fonte``,
    ``reliability``/``affidabilità``, ``timezone``/``fuso_orario``,
    ``language``/``lingua``, ``country``/``paese``,
    ``ip_country``/``paese_ip``. I segnali opzionali (fuso, lingua,
    paese) vengono passati alla verifica incrociata e i suoi finding
    sono inclusi nel report di conversione.
    """
    if not isinstance(item, Mapping):
        raise ValueError("il geotag deve essere un oggetto JSON")
    city_raw = _get(item, "city", "città")
    if not isinstance(city_raw, str) or not city_raw.strip():
        raise ValueError("geotag senza città (chiave 'city'/'città')")
    raw_ts = _get(item, "timestamp", "data", "date")
    if raw_ts is None:
        raise ValueError(f"geotag {city_raw!r} senza timestamp (chiave 'timestamp'/'data')")
    timestamp = _parse_timestamp(raw_ts)
    city = geocode_city(city_raw, geocoder=geocoder)
    source = str(_get(item, "source", "fonte") or "geotag")
    if "geotag" not in source.lower() and "instagram" not in source.lower():
        source = f"geotag ({source})"
    raw_rel = _get(item, "reliability", "affidabilita", "affidabilità")
    accuracy = _get(item, "accuracy_m", "accuratezza_m")
    if isinstance(accuracy, bool) or isinstance(raw_rel, bool):
        raise ValueError("accuracy_m/reliability devono essere numeri")
    try:
        accuracy_value = float(accuracy) if accuracy is not None else city.radius_m
        reliability_value = float(raw_rel) if raw_rel is not None else None
    except (TypeError, ValueError) as exc:
        raise ValueError("accuracy_m/reliability devono essere numeri") from exc
    # Un geotag cittadino non diventa preciso per un accuracy dichiarato
    # minore del raggio del luogo risolto.
    accuracy_value = max(accuracy_value, float(city.radius_m))
    record = PositionRecord(
        timestamp=timestamp, latitude=city.latitude, longitude=city.longitude,
        accuracy_m=accuracy_value, source=source, reliability=reliability_value,
    )
    # La fonte geotag è evidenza debole per definizione: se l'affidabilità
    # dedotta dalla fonte è più alta di 0.3 senza un valore esplicito,
    # viene limitata a 0.3 (un geotag non diventa preciso da solo).
    if raw_rel is None and (reliability_for_source(source) or 0.0) > 0.3:
        record = PositionRecord(
            timestamp=record.timestamp,
            latitude=record.latitude,
            longitude=record.longitude,
            accuracy_m=record.accuracy_m,
            source=record.source,
            reliability=0.3,
        )
    event: dict[str, Any] = {
        "city": city.name,
        "timestamp": timestamp.isoformat(),
        "timezone": _get(item, "timezone", "fuso_orario"),
        "language": _get(item, "language", "lingua"),
        "country": _get(item, "country", "paese"),
        "ip_country": _get(item, "ip_country", "paese_ip"),
    }
    findings = crosscheck_event(event, city=city) if any(
        event[key] is not None for key in ("timezone", "language", "country", "ip_country")
    ) else []
    info: dict[str, Any] = {
        "city": city.name,
        "display_name": city.name,
        "latitude": city.latitude,
        "longitude": city.longitude,
        "accuracy_m": record.accuracy_m,
        "reliability": record.effective_reliability,
        "reliability_label": record.reliability_label,
        "geocoded_by": "geocoder esterno" if lookup_city(city_raw) is None else "tabella interna",
        "country_code": city.country_code,
        "timezone": city.timezone,
        "language": city.language,
        "crosscheck": [f.to_dict() for f in findings],
    }
    return record, info


def geotags_to_records(
    items: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
    *,
    geocoder: Callable[[str], Mapping[str, Any] | None] | None = None,
    weather_http: Any | None = None,
) -> tuple[list[PositionRecord], dict[str, Any]]:
    """Converte una lista di geotag in record di posizione.

    Se una città non viene risolta, solleva ValueError con l'elenco
    delle città non trovate (nessuna coordinata inventata).
    Con ``weather_http`` (client HTTP opzionale) ogni info riceve anche
    il contesto meteo Open-Meteo (senza chiave) di quel giorno e luogo.
    """
    if not isinstance(items, (list, tuple)) or not items:
        raise ValueError("serve una lista non vuota di geotag")
    records: list[PositionRecord] = []
    infos: list[dict[str, Any]] = []
    unresolved: list[str] = []
    for item in items:
        city_raw = _get(item, "city", "città") if isinstance(item, Mapping) else None
        try:
            record, info = geotag_to_record(item, geocoder=geocoder)  # type: ignore[arg-type]
        except ValueError as exc:
            if isinstance(city_raw, str) and "non trovata" in str(exc):
                unresolved.append(city_raw)
                continue
            raise
        records.append(record)
        infos.append(info)
    if weather_http is not None:
        from .weather import weather_context

        for record, info in zip(records, infos):
            ctx = weather_context(
                record.latitude,
                record.longitude,
                record.timestamp.date(),
                weather_http,
            )
            if ctx.ok and ctx.data is not None:
                info["meteo"] = ctx.data
            else:
                info["meteo_error"] = ctx.status.error or "meteo non disponibile"
    if unresolved:
        raise ValueError(
            "città non trovate (coordinate non inventate): "
            + ", ".join(sorted(set(unresolved)))
            + ". Aggiungere le coordinate manualmente o usare --geocoder nominatim."
        )
    total_findings = sum(len(info["crosscheck"]) for info in infos)
    report: dict[str, Any] = {
        "converted": len(records),
        "unresolved": [],
        "records": infos,
        "crosscheck_findings": total_findings,
    }
    return records, report
