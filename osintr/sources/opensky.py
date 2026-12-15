"""Client OpenSky Network: voli pubblici ADS-B (TRACINT, senza chiave).

OpenSky raccoglie i segnali ADS-B trasmessi in chiaro dagli aerei e li
pubblica via API. Senza account l'accesso anonimo funziona con limiti
giornalieri (crediti, header ``X-Rate-Limit-Remaining``; verificato dal
vivo il 12 dicembre 2026). Un account gratuito opzionale alza i limiti,
ma non e' richiesto e il tool non lo crea.

Limiti onesti: sono dati di traffico aereo pubblico (aeromobili, non
persone); la copertura dipende dai ricevitori volontari, gli aerei
militari/privati possono essere assenti o filtrati e la posizione puo'
avere minuti di ritardo. Informativo per il verdetto (0 punti).
"""

from __future__ import annotations

import re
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
    response_status,
)

SOURCE_ID = "opensky"
API_BASE = "https://opensky-network.org/api"
MAX_FLIGHTS = 50
_ICAO24 = re.compile(r"^[0-9a-fA-F]{6}$")

# Indici del vettore di stato OpenSky (documentazione ufficiale).
_FIELDS = (
    "icao24", "callsign", "origin_country", "time_position",
    "last_contact", "longitude", "latitude", "baro_altitude_m",
    "on_ground", "velocity_ms", "true_track_deg", "vertical_rate_ms",
    "sensors", "geo_altitude_m", "squawk", "spi", "position_source",
)


@dataclass
class OpenSkyConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_flights: int = MAX_FLIGHTS


@dataclass
class OpenSkySource:
    """Client OpenSky dietro il port HTTP iniettato."""

    http: HttpClient
    config: OpenSkyConfig = field(default_factory=OpenSkyConfig)

    def _states(
        self, params: Mapping[str, object], query: dict[str, Any]
    ) -> SourceResult[dict[str, Any]]:
        response = get_response(
            self.http, f"{API_BASE}/states/all", params=params
        )
        if response_status(response) == 429:
            return error_result(
                SOURCE_ID,
                "Limite giornaliero OpenSky anonimo esaurito (429): "
                "riprova domani o crea un account gratuito OpenSky "
                "per limiti piu' alti",
            )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta OpenSky non valida")
        flights: list[dict[str, Any]] = []
        for state in payload.get("states") or []:
            if not isinstance(state, (list, tuple)):
                continue
            item = {
                name: (state[i] if i < len(state) else None)
                for i, name in enumerate(_FIELDS)
            }
            if isinstance(item.get("callsign"), str):
                item["callsign"] = item["callsign"].strip() or None
            flights.append(item)
        data: dict[str, Any] = {
            "query": query,
            "time": payload.get("time"),
            "flights": flights[: self.config.max_flights],
            "count": min(len(flights), self.config.max_flights),
            "total": len(flights),
            "_source": "opensky-network.org (ADS-B pubblico, senza chiave)",
            "_note": (
                "Traffico aereo pubblico da ricevitori volontari: "
                "copertura parziale, possibili ritardi, aerei "
                "militari/privati possono mancare. Nessuna "
                "localizzazione di persone."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)

    def by_icao24(self, icao24: str) -> SourceResult[dict[str, Any]]:
        """Stato attuale dell'aeromobile con codice ICAO24 (6 hex)."""
        code = (icao24 or "").strip().lower()
        if not _ICAO24.match(code):
            return error_result(
                SOURCE_ID,
                "codice ICAO24 non valido: servono 6 caratteri "
                "esadecimali (es. 4ca242)",
            )
        return self._states({"icao24": code}, {"icao24": code})

    def by_bbox(
        self,
        lamin: float,
        lomin: float,
        lamax: float,
        lomax: float,
        callsign: str | None = None,
    ) -> SourceResult[dict[str, Any]]:
        """Voli in un rettangolo lat/lon, filtro callsign opzionale."""
        if not (-90 <= lamin < lamax <= 90 and -180 <= lomin < lomax <= 180):
            return error_result(
                SOURCE_ID,
                "rettangolo non valido: serve lamin<lamax entro "
                "-90..90 e lomin<lomax entro -180..180",
            )
        result = self._states(
            {
                "lamin": lamin,
                "lomin": lomin,
                "lamax": lamax,
                "lomax": lomax,
            },
            {"bbox": [lamin, lomin, lamax, lomax], "callsign": callsign},
        )
        if callsign and result.ok and result.data is not None:
            wanted = callsign.strip().upper()
            kept = [
                f
                for f in result.data["flights"]
                if (f.get("callsign") or "").upper() == wanted
            ]
            result.data["flights"] = kept
            result.data["count"] = len(kept)
            result.data["total_before_callsign_filter"] = result.data[
                "total"
            ]
            result.data["total"] = len(kept)
        return result


def opensky_by_icao24(
    icao24: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: volo OpenSky per codice ICAO24."""
    return OpenSkySource(http).by_icao24(icao24)


__all__ = ["OpenSkyConfig", "OpenSkySource", "opensky_by_icao24"]
