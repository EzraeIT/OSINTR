"""Meteo e quota da Open-Meteo (API gratuite, SENZA chiave).

Interroga tre endpoint pubblici di Open-Meteo, nessuno dei quali richiede
registrazione o chiave API:

- archivio storico: ``archive-api.open-meteo.com/v1/archive``
  (temperature, precipitazioni e vento orari dal 1940);
- previsioni: ``api.open-meteo.com/v1/forecast`` (fino a 16 giorni);
- quota: ``api.open-meteo.com/v1/elevation`` (quota in metri sul livello
  del mare per una coordinata).

Uso principale: contesto meteo per un geotag o per un movimento
(``weather_context`` risponde a "che tempo faceva li', allora?").

Questo modulo NON viene cablato qui in geotag/movimenti/report: espone
funzioni pulite e restituisce sempre ``SourceResult`` (mai eccezioni
verso il chiamante, mai traceback). Vedi lo snippet di cablaggio in
fondo al file.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any, Mapping

from ..ports.http import HttpClient
from ..sources._common import (
    SourceResult,
    error_result,
    get_response,
    ok_result,
    parse_json,
    response_error,
    response_status,
    service_message,
)
from .coordinates import validate_latitude, validate_longitude

ARCHIVE_URL = "https://archive-api.open-meteo.com/v1/archive"
FORECAST_URL = "https://api.open-meteo.com/v1/forecast"
ELEVATION_URL = "https://api.open-meteo.com/v1/elevation"
USER_AGENT = "osintr/0.5.0"

SOURCE_ID = "openmeteo"
LABEL = "Open-Meteo"

ARCHIVE_START = date(1940, 1, 1)
FORECAST_DAYS = 16

HOURLY_VARIABLES = "temperature_2m,precipitation,wind_speed_10m"


# --- Errori in italiano chiaro ---------------------------------------------
#
# Open-Meteo non e' tra i provider con chiave (vedi
# ``osintr.providers.errors``), quindi gli errori HTTP vengono tradotti
# qui, con lo stesso stile: messaggio italiano comprensibile + rimedio,
# dettaglio tecnico grezzo salvato in ``dettaglio_tecnico``.


def _failure(response: Any) -> SourceResult[Any]:
    status = response_status(response)
    raw = service_message(response) or response_error(response)
    if status == 429:
        message = (
            f"Limite di richieste raggiunto su {LABEL} (429, rate limit): "
            "aspetta qualche minuto e riprova; se succede spesso, riduci "
            "la frequenza delle richieste."
        )
    elif status == 503:
        message = (
            f"Errore temporaneo del servizio {LABEL} (503, servizio non "
            "disponibile): sovraccarico o manutenzione in corso. Riprova "
            "tra qualche minuto."
        )
    elif status and 500 <= status < 600:
        message = (
            f"Errore temporaneo del servizio {LABEL} ({status}): il problema "
            "e' del provider, non dei tuoi dati. Riprova tra qualche minuto."
        )
    elif status == 400:
        message = (
            f"Richiesta non valida per {LABEL} (400): coordinate o data "
            f"rifiutate dal servizio. Dettaglio: {raw}"
            if raw
            else f"Richiesta non valida per {LABEL} (400): coordinate o data "
            "rifiutate dal servizio."
        )
    elif status:
        message = (
            f"Errore imprevisto di {LABEL} (HTTP {status}): riprova piu' "
            "tardi."
        )
    else:
        message = (
            f"Il servizio {LABEL} non ha risposto entro il tempo previsto "
            "(timeout di rete) oppure non e' raggiungibile: controlla la "
            "connessione e riprova."
        )
    return error_result(
        SOURCE_ID,
        message,
        metadata={"http_status": status, "dettaglio_tecnico": raw or message},
    )


def _input_error(message: str) -> SourceResult[Any]:
    return error_result(SOURCE_ID, message)


# --- Validazione input ------------------------------------------------------


def _validate_coordinate(latitude: Any, longitude: Any) -> tuple[float, float] | None:
    try:
        lat = validate_latitude(float(latitude))  # type: ignore[arg-type]
        lon = validate_longitude(float(longitude))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return lat, lon


def _parse_date(value: Any) -> date | None:
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip()[:10])
        except ValueError:
            return None
    return None


# --- Modelli ----------------------------------------------------------------


@dataclass(frozen=True)
class HourlyWeather:
    """Una riga oraria: ora locale, temperatura, precipitazioni, vento."""

    time: str  # ISO 8601, es. "2026-12-01T00:00"
    temperature_c: float | None
    precipitation_mm: float | None
    wind_speed_kmh: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "time": self.time,
            "temperature_c": self.temperature_c,
            "precipitation_mm": self.precipitation_mm,
            "wind_speed_kmh": self.wind_speed_kmh,
        }


@dataclass(frozen=True)
class WeatherReport:
    """Meteo orario di un giorno per una coordinata, con quota."""

    latitude: float
    longitude: float
    day: str  # YYYY-MM-DD
    kind: str  # "archive" (storico) o "forecast" (previsioni)
    elevation_m: float | None
    hourly: tuple[HourlyWeather, ...] = field(default_factory=tuple)

    @property
    def temperature_min_c(self) -> float | None:
        values = [h.temperature_c for h in self.hourly if h.temperature_c is not None]
        return min(values) if values else None

    @property
    def temperature_max_c(self) -> float | None:
        values = [h.temperature_c for h in self.hourly if h.temperature_c is not None]
        return max(values) if values else None

    @property
    def precipitation_total_mm(self) -> float | None:
        values = [h.precipitation_mm for h in self.hourly if h.precipitation_mm is not None]
        return round(sum(values), 2) if values else None

    @property
    def wind_max_kmh(self) -> float | None:
        values = [h.wind_speed_kmh for h in self.hourly if h.wind_speed_kmh is not None]
        return max(values) if values else None

    def summary_it(self) -> str:
        """Riepilogo in italiano: "che tempo faceva li', allora?"."""

        parts = [f"il {self.day}"]
        if self.temperature_min_c is not None and self.temperature_max_c is not None:
            parts.append(
                f"temperatura tra {self.temperature_min_c:.1f} °C "
                f"e {self.temperature_max_c:.1f} °C"
            )
        if self.precipitation_total_mm is not None:
            parts.append(f"precipitazioni totali {self.precipitation_total_mm:.1f} mm")
        if self.wind_max_kmh is not None:
            parts.append(f"vento massimo {self.wind_max_kmh:.1f} km/h")
        text = ", ".join(parts)
        if self.elevation_m is not None:
            text += f"; quota {self.elevation_m:.0f} m sul livello del mare"
        return text + "."

    def to_dict(self) -> dict[str, Any]:
        return {
            "latitude": self.latitude,
            "longitude": self.longitude,
            "date": self.day,
            "kind": self.kind,
            "elevation_m": self.elevation_m,
            "temperature_min_c": self.temperature_min_c,
            "temperature_max_c": self.temperature_max_c,
            "precipitation_total_mm": self.precipitation_total_mm,
            "wind_max_kmh": self.wind_max_kmh,
            "summary_it": self.summary_it(),
            "hourly": [h.to_dict() for h in self.hourly],
            "source": "Open-Meteo (senza chiave)",
        }


# --- Chiamate ----------------------------------------------------------------


def _fetch(
    http: HttpClient, url: str, params: Mapping[str, object]
) -> SourceResult[dict[str, Any]]:
    try:
        response = get_response(
            http,
            url,
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            params=params,
        )
    except Exception as exc:  # mai traceback verso il chiamante
        return error_result(
            SOURCE_ID,
            f"Il servizio {LABEL} non e' raggiungibile (rete o timeout): "
            "controlla la connessione e riprova.",
            metadata={"dettaglio_tecnico": f"{type(exc).__name__}: {exc}"},
        )
    failure = _failure(response) if response_status(response) not in range(200, 300) else None
    if failure is not None:
        return failure
    try:
        payload = parse_json(response)
    except ValueError as exc:
        return error_result(
            SOURCE_ID,
            f"Risposta non valida ricevuta da {LABEL}: il servizio ha "
            "restituito dati non leggibili. Riprova piu' tardi.",
            metadata={"dettaglio_tecnico": str(exc)},
        )
    if not isinstance(payload, dict):
        return error_result(
            SOURCE_ID,
            f"Risposta non valida ricevuta da {LABEL}: formato inatteso.",
        )
    return ok_result(SOURCE_ID, payload, raw=payload)


def weather_for(
    latitude: Any,
    longitude: Any,
    day: Any,
    http: HttpClient,
    *,
    kind: str = "archive",
) -> SourceResult[WeatherReport]:
    """Meteo orario di ``day`` per una coordinata.

    ``kind="archive"`` interroga l'archivio storico (dal 1940 fino a oggi),
    ``kind="forecast"`` le previsioni (da oggi fino a 16 giorni).
    Coordinate fuori intervallo, date non valide o ``kind`` sconosciuto
    restituiscono ``status="error"`` con messaggio in italiano, mai
    un'eccezione.
    """

    coords = _validate_coordinate(latitude, longitude)
    if coords is None:
        return _input_error(
            "Coordinate non valide: la latitudine deve essere tra -90 e 90 "
            "e la longitudine tra -180 e 180."
        )
    lat, lon = coords
    parsed_day = _parse_date(day)
    if parsed_day is None:
        return _input_error(
            "Data non valida: usa il formato AAAA-MM-GG, ad esempio 2026-12-01."
        )
    if kind not in {"archive", "forecast"}:
        return _input_error(
            "Tipo di meteo non valido: usa 'archive' per lo storico o "
            "'forecast' per le previsioni."
        )
    today = date.today()
    if kind == "archive":
        if parsed_day < ARCHIVE_START:
            return _input_error(
                "Data non valida per l'archivio Open-Meteo: i dati storici "
                "partono dal 1940-01-01."
            )
        if parsed_day > today:
            return _input_error(
                "Data nel futuro: per una data futura usa le previsioni "
                "('forecast'), non l'archivio."
            )
    else:
        if parsed_day < today:
            return _input_error(
                "Data nel passato: per una data passata usa l'archivio "
                "('archive'), non le previsioni."
            )
        if parsed_day > today + timedelta(days=FORECAST_DAYS):
            return _input_error(
                "Data troppo lontana: le previsioni Open-Meteo arrivano fino "
                f"a {FORECAST_DAYS} giorni da oggi."
            )
    url = ARCHIVE_URL if kind == "archive" else FORECAST_URL
    day_iso = parsed_day.isoformat()
    result = _fetch(
        http,
        url,
        params={
            "latitude": lat,
            "longitude": lon,
            "start_date": day_iso,
            "end_date": day_iso,
            "hourly": HOURLY_VARIABLES,
            "timezone": "auto",
        },
    )
    if not result.ok or result.data is None:
        return result  # type: ignore[return-value]
    payload = result.data
    hourly = payload.get("hourly") or {}
    times = hourly.get("time") or []
    temps = hourly.get("temperature_2m") or []
    precs = hourly.get("precipitation") or []
    winds = hourly.get("wind_speed_10m") or []
    if not times or not (
        len(times) == len(temps) == len(precs) == len(winds)
    ):
        return error_result(
            SOURCE_ID,
            f"Risposta incompleta ricevuta da {LABEL}: mancano i dati orari "
            "per questa data. Riprova piu' tardi.",
            raw=payload,
        )
    rows = tuple(
        HourlyWeather(
            time=str(t),
            temperature_c=_as_float(temps[i]),
            precipitation_mm=_as_float(precs[i]),
            wind_speed_kmh=_as_float(winds[i]),
        )
        for i, t in enumerate(times)
    )
    elevation = _as_float(payload.get("elevation"))
    return ok_result(
        SOURCE_ID,
        WeatherReport(
            latitude=lat,
            longitude=lon,
            day=day_iso,
            kind=kind,
            elevation_m=elevation,
            hourly=rows,
        ),
        raw=payload,
    )


def _as_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    return number


def elevation_for(
    latitude: Any, longitude: Any, http: HttpClient
) -> SourceResult[float]:
    """Quota in metri sul livello del mare per una coordinata."""

    coords = _validate_coordinate(latitude, longitude)
    if coords is None:
        return _input_error(
            "Coordinate non valide: la latitudine deve essere tra -90 e 90 "
            "e la longitudine tra -180 e 180."
        )
    lat, lon = coords
    result = _fetch(
        http,
        ELEVATION_URL,
        params={"latitude": lat, "longitude": lon},
    )
    if not result.ok or result.data is None:
        return result  # type: ignore[return-value]
    values = result.data.get("elevation")
    if not isinstance(values, list) or not values:
        return error_result(
            SOURCE_ID,
            f"Risposta incompleta ricevuta da {LABEL}: quota non restituita.",
            raw=result.data,
        )
    elevation = _as_float(values[0])
    if elevation is None:
        return error_result(
            SOURCE_ID,
            f"Risposta non valida ricevuta da {LABEL}: quota non numerica.",
            raw=result.data,
        )
    return ok_result(SOURCE_ID, elevation, raw=result.data)


def weather_context(
    latitude: Any,
    longitude: Any,
    day: Any,
    http: HttpClient,
    *,
    kind: str = "archive",
) -> SourceResult[dict[str, Any]]:
    """Contesto meteo per un geotag o un movimento: "che tempo faceva li'?".

    Restituisce un dizionario pronto da allegare a un record di geotag o
    di movimento: coordinate, data, quota, min/max di temperatura,
    precipitazioni totali, vento massimo e un ``riepilogo`` in italiano.
    Se l'archivio non restituisce la quota, la recupera con
    :func:`elevation_for`.
    """

    report_result = weather_for(latitude, longitude, day, http, kind=kind)
    if not report_result.ok or report_result.data is None:
        return report_result  # type: ignore[return-value]
    report = report_result.data
    elevation = report.elevation_m
    if elevation is None:
        elevation_result = elevation_for(latitude, longitude, http)
        if elevation_result.ok and elevation_result.data is not None:
            elevation = elevation_result.data
    context = {
        "latitude": report.latitude,
        "longitude": report.longitude,
        "date": report.day,
        "kind": report.kind,
        "elevation_m": elevation,
        "temperature_min_c": report.temperature_min_c,
        "temperature_max_c": report.temperature_max_c,
        "precipitation_total_mm": report.precipitation_total_mm,
        "wind_max_kmh": report.wind_max_kmh,
        "riepilogo": report.summary_it(),
        "source": "Open-Meteo (senza chiave)",
    }
    return ok_result(SOURCE_ID, context, raw=report_result.raw)


__all__ = [
    "ARCHIVE_URL",
    "ELEVATION_URL",
    "FORECAST_URL",
    "HourlyWeather",
    "WeatherReport",
    "elevation_for",
    "weather_context",
    "weather_for",
]

# --- Snippet di cablaggio (NON eseguito: da copiare dove serve) -------------
#
# Geotag (osintr/geospatial/geotags.py): allegare il contesto meteo al
# record di un geotag gia' in possesso.
#
#     from osintr.geospatial.weather import weather_context
#
#     ctx = weather_context(record.latitude, record.longitude,
#                           record.timestamp.date(), http)
#     if ctx.ok and ctx.data is not None:
#         record_meteo = {**record.to_dict(), "meteo": ctx.data}
#     # se ctx non e' ok: ctx.status.error e' gia' in italiano chiaro,
#     # registralo in "errors" e prosegui senza meteo.
#
# Movimenti (osintr/geospatial/movement.py): contesto meteo per ogni
# PositionRecord della ricostruzione.
#
#     from osintr.geospatial.weather import weather_context
#
#     for leg in summary.legs:  # o per ogni PositionRecord
#         ctx = weather_context(leg.from_lat, leg.from_lon,
#                               leg.started_at.date(), http)
#         leg_meteo = ctx.data if ctx.ok else None
#         # errore in italiano in ctx.status.error, se presente.
#
# Report: il campo "riepilogo" di weather_context e' gia' una frase
# italiana pronta da inserire nel testo del report.
