"""Statistiche pubbliche Eurostat + INE Spagna (SOCINT, senza chiave).

Contesto territoriale da fonti ufficiali, pochi indicatori sensati:
popolazione, tasso di disoccupazione e pernottamenti turistici
(Eurostat, API dissemination JSON-stat) e serie storiche INE Spagna
per codice serie (servicios.ine.es). Verificato dal vivo il
12 dicembre 2026.

Limiti onesti: statistiche aggregate ufficiali, aggiornate con mesi
di ritardo; servono come contesto su una zona, mai come evidenza su
una persona o una societa'. Informativo per il verdetto (0 punti).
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
)

SOURCE_ID = "statistics"
EUROSTAT_BASE = (
    "https://ec.europa.eu/eurostat/api/dissemination/statistics/1.0/data"
)
INE_BASE = "https://servicios.ine.es/wstempus/js/ES"
_GEO = re.compile(r"^[A-Z]{2}([A-Z0-9]{1,3})?$")
_SERIE = re.compile(r"^[A-Za-z0-9]{3,20}$")

# Indicatori Eurostat fissi: (dataset, parametri, etichetta italiana).
_INDICATORS: tuple[tuple[str, dict[str, str], str], ...] = (
    (
        "demo_pjan",
        {"age": "TOTAL", "sex": "T", "unit": "NR"},
        "popolazione al 1 gennaio (abitanti)",
    ),
    (
        "une_rt_a",
        {"age": "Y15-74", "sex": "T", "unit": "PC_ACT"},
        "tasso di disoccupazione 15-74 anni (%)",
    ),
    (
        "tour_occ_ninat",
        {"c_resid": "TOTAL", "unit": "NR", "nace_r2": "I551-I553"},
        "pernottamenti in strutture ricettive (notti/anno)",
    ),
)


@dataclass
class StatisticsConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""

    max_points: int = 12


@dataclass
class StatisticsSource:
    """Client Eurostat/INE dietro il port HTTP iniettato."""

    http: HttpClient
    config: StatisticsConfig = field(default_factory=StatisticsConfig)

    def eurostat(self, geo: str) -> SourceResult[dict[str, Any]]:
        """Indicatori di contesto per un paese/regione NUTS (es. ES, IT)."""
        code = (geo or "").strip().upper()
        if not _GEO.match(code):
            return error_result(
                SOURCE_ID,
                "codice geografico non valido: paese ISO/NUTS "
                "(es. ES, IT, ES61)",
            )
        indicators: list[dict[str, Any]] = []
        errors: list[str] = []
        for dataset, params, label in _INDICATORS:
            response = get_response(
                self.http,
                f"{EUROSTAT_BASE}/{dataset}",
                params={
                    "format": "JSON",
                    "lang": "EN",
                    "geo": code,
                    "lastTimePeriod": 1,
                    **params,
                },
            )
            failure = http_failure(SOURCE_ID, response)
            if failure is not None:
                errors.append(dataset)
                continue
            try:
                payload = parse_json(response)
            except ValueError:
                errors.append(dataset)
                continue
            value, year = _jsonstat_value(payload)
            indicators.append(
                {
                    "dataset": dataset,
                    "label": label,
                    "value": value,
                    "year": year,
                }
            )
        if not indicators:
            return error_result(
                SOURCE_ID,
                "Eurostat non ha restituito indicatori per "
                f"{code} (dataset in errore: {', '.join(errors) or 'nessuno'})",
            )
        data: dict[str, Any] = {
            "geo": code,
            "indicators": indicators,
            "count": len(indicators),
            "_source": "Eurostat (ec.europa.eu, senza chiave)",
            "_note": (
                "Statistiche aggregate ufficiali con mesi di ritardo: "
                "contesto territoriale, mai evidenza su persone o "
                "societa'."
            ),
        }
        return ok_result(SOURCE_ID, data)

    def ine_series(self, code: str) -> SourceResult[dict[str, Any]]:
        """Ultimi valori di una serie INE Spagna per codice (es. IPC206449)."""
        serie = (code or "").strip()
        if not _SERIE.match(serie):
            return error_result(
                SOURCE_ID,
                "codice serie INE non valido (es. IPC206449)",
            )
        response = get_response(
            self.http,
            f"{INE_BASE}/DATOS_SERIE/{serie}",
            params={"nult": self.config.max_points},
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta INE non valida")
        points = [
            {
                "year": item.get("Anyo"),
                "period": item.get("FK_Periodo"),
                "value": item.get("Valor"),
            }
            for item in payload.get("Data") or []
            if isinstance(item, Mapping)
        ]
        data: dict[str, Any] = {
            "serie": payload.get("COD") or serie,
            "name": (payload.get("Nombre") or "").strip() or None,
            "points": points,
            "count": len(points),
            "_source": "INE Spagna (servicios.ine.es, senza chiave)",
            "_note": (
                "Serie statistica ufficiale spagnola: contesto "
                "aggregato, mai evidenza su persone o societa'."
            ),
        }
        return ok_result(SOURCE_ID, data, raw=payload)


def _jsonstat_value(payload: Any) -> tuple[Any, str | None]:
    """(valore, anno) dal JSON-stat Eurostat a singola cella."""
    if not isinstance(payload, Mapping):
        return None, None
    values = payload.get("value") or {}
    value = None
    if isinstance(values, Mapping) and values:
        value = values.get("0", next(iter(values.values())))
    year = None
    dimension = payload.get("dimension") or {}
    time_dim = dimension.get("time") or {}
    index = (time_dim.get("category") or {}).get("index") or {}
    if isinstance(index, Mapping) and index:
        year = next(iter(index))
    return value, year


def eurostat_context(
    geo: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: indicatori Eurostat per paese/regione."""
    return StatisticsSource(http).eurostat(geo)


__all__ = ["StatisticsConfig", "StatisticsSource", "eurostat_context"]
