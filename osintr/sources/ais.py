"""Client AIS navi via Open Waters (TRACINT, senza chiave).

Verifica dal vivo 12 dicembre 2026: AISHub concede l'API solo a chi
gestisce una stazione ricevente qualificata, VesselFinder e
MarineTraffic sono a pagamento e aisstream.io chiude il 31 dicembre
2026 senza emettere nuove chiavi. Open Waters AIS
(ais.openwaters.io) offre invece una REST pubblica anonima
``GET /v1/vessels`` (bbox/MMSI/ricerca nome, 120 richieste/minuto per
indirizzo, area anonima max 100 gradi quadrati) aggregando
BarentsWatch, Digitraffic, AISHub e ricevitori volontari; un token
personale gratuito opzionale alza i limiti.

Limiti onesti: posizioni AIS pubbliche di navi, copertura costiera
parziale (in alto mare puo' mancare), dati dichiarati dall'equipaggio
(nome/destinazione possono essere errati o vecchi). Nessuna
localizzazione di persone. Informativo per il verdetto (0 punti).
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

SOURCE_ID = "ais"
API_BASE = "https://ais.openwaters.io/v1"
MAX_VESSELS = 50
# La policy Open Waters richiede uno User-Agent con app, versione e
# contatto: dichiarato, mai anonimo.
USER_AGENT = "osintr/0.5.0 (contatto@esempio.invalid)"
_MMSI = re.compile(r"^\d{9}$")


@dataclass
class AisConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_vessels: int = MAX_VESSELS


@dataclass
class AisSource:
    """Client Open Waters AIS dietro il port HTTP iniettato."""

    http: HttpClient
    config: AisConfig = field(default_factory=AisConfig)

    def _vessels(
        self, params: Mapping[str, object], query: dict[str, Any]
    ) -> SourceResult[dict[str, Any]]:
        response = get_response(
            self.http,
            f"{API_BASE}/vessels",
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            params=params,
        )
        if response_status(response) == 429:
            return error_result(
                SOURCE_ID,
                "Limite Open Waters AIS raggiunto (429): massimo 120 "
                "richieste/minuto anonime, riprova tra un minuto",
            )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta AIS non valida")
        vessels: list[dict[str, Any]] = []
        for feature in payload.get("features") or []:
            if not isinstance(feature, Mapping):
                continue
            props = feature.get("properties") or {}
            coords = (feature.get("geometry") or {}).get("coordinates")
            lon = lat = None
            if isinstance(coords, (list, tuple)) and len(coords) >= 2:
                lon, lat = coords[0], coords[1]
            vessels.append(
                {
                    "mmsi": props.get("mmsi") or feature.get("id"),
                    "name": props.get("name"),
                    "callsign": props.get("callsign"),
                    "imo": props.get("imo"),
                    "flag": props.get("flag"),
                    "ship_type": props.get("type"),
                    "destination": props.get("destination"),
                    "latitude": lat,
                    "longitude": lon,
                    "sog_kn": props.get("sog"),
                    "cog_deg": props.get("cog"),
                    "heading_deg": props.get("heading"),
                    "nav_status": props.get("nav_status"),
                    "seen": props.get("seen"),
                    "source": props.get("source"),
                }
            )
        data: dict[str, Any] = {
            "query": query,
            "vessels": vessels[: self.config.max_vessels],
            "count": min(len(vessels), self.config.max_vessels),
            "total": len(vessels),
            "attribution": payload.get("attribution") or {},
            "_source": "ais.openwaters.io (AIS pubblico, senza chiave)",
            "_note": (
                "Posizioni AIS pubbliche: copertura costiera parziale, "
                "nome/destinazione dichiarati dall'equipaggio possono "
                "essere errati o vecchi. Nessuna localizzazione di "
                "persone."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)

    def by_bbox(
        self, minlat: float, minlon: float, maxlat: float, maxlon: float
    ) -> SourceResult[dict[str, Any]]:
        """Navi in un rettangolo (minlat,minlon,maxlat,maxlon)."""
        if not (
            -90 <= minlat < maxlat <= 90
            and -180 <= minlon < maxlon <= 180
        ):
            return error_result(
                SOURCE_ID,
                "rettangolo non valido: serve minlat<maxlat entro "
                "-90..90 e minlon<maxlon entro -180..180",
            )
        if (maxlat - minlat) * (maxlon - minlon) > 100:
            return error_result(
                SOURCE_ID,
                "area troppo grande per l'accesso anonimo (max 100 "
                "gradi quadrati): restringi il rettangolo",
            )
        bbox = f"{minlat},{minlon},{maxlat},{maxlon}"
        return self._vessels({"bbox": bbox}, {"bbox": bbox})

    def by_mmsi(self, mmsi: str) -> SourceResult[dict[str, Any]]:
        """Ultima posizione nota della nave con questo MMSI (9 cifre)."""
        code = (mmsi or "").strip()
        if not _MMSI.match(code):
            return error_result(
                SOURCE_ID, "MMSI non valido: servono 9 cifre"
            )
        return self._vessels({"mmsi": code}, {"mmsi": code})

    def search_name(self, name: str) -> SourceResult[dict[str, Any]]:
        """Navi il cui nome inizia con ``name`` (prefisso, min 2 char)."""
        text = (name or "").strip()
        if len(text) < 2:
            return error_result(
                SOURCE_ID, "nome nave troppo corto: minimo 2 caratteri"
            )
        return self._vessels({"q": text}, {"q": text})


def ais_by_mmsi(mmsi: str, http: HttpClient) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: nave AIS per MMSI."""
    return AisSource(http).by_mmsi(mmsi)


__all__ = ["AisConfig", "AisSource", "ais_by_mmsi"]
