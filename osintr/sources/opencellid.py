"""Client OpenCelliD: celle telefoniche pubbliche (chiave gratuita).

OpenCelliD e' il database aperto delle antenne cellulari (MCC/MNC/
LAC/CID con coordinate stimate da misure crowd-sourced). L'API
richiede una chiave gratuita con registrazione su opencellid.org
(verificato dal vivo il 12 dicembre 2026: senza chiave risponde 401
"API Key not known"). Senza chiave il modulo resta dormiente
(skipped), come Hunter/SecurityTrails: la chiave la crea l'utente e
la inserisce con ``osintr --setup`` (OPENCELLID_API_KEY). Il tool non
crea account.

Limiti onesti: le coordinate sono la posizione stimata dell'antenna,
NON di un telefono o di una persona; il dataset e' crowd-sourced e
puo' essere incompleto o datato. Informativo per il verdetto (0 punti).
"""

from __future__ import annotations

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
    skipped_result,
)

SOURCE_ID = "opencellid"
API_BASE = "https://opencellid.org"
MAX_CELLS = 50

DISABLED_REASON = (
    "OPENCELLID_API_KEY non impostata (account gratuito su "
    "opencellid.org, chiave da inserire con osintr --setup)"
)

_NOTE = (
    "Coordinate stimate dell'antenna da misure crowd-sourced, non "
    "posizione di un telefono o di una persona; dataset parziale e "
    "possibilmente datato."
)


@dataclass
class OpenCellIdConfig:
    """Impostazioni del provider; chiave gratuita richiesta."""

    api_key: str | None = None
    max_cells: int = MAX_CELLS


@dataclass
class OpenCellIdSource:
    """Client OpenCelliD dietro il port HTTP iniettato."""

    http: HttpClient
    config: OpenCellIdConfig = field(default_factory=OpenCellIdConfig)

    def _get(
        self, path: str, params: Mapping[str, object]
    ) -> SourceResult[Any]:
        if not self.config.api_key:
            return skipped_result(SOURCE_ID, DISABLED_REASON)
        merged = {"key": self.config.api_key, "format": "json", **params}
        response = get_response(self.http, f"{API_BASE}{path}", params=merged)
        if response_status(response) in (401, 403):
            return error_result(
                SOURCE_ID,
                "Chiave OpenCelliD non valida (controlla con: "
                "osintr --check-keys)",
            )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        return ok_result(SOURCE_ID, payload, raw=payload)

    @staticmethod
    def _cell(item: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "radio": item.get("radio"),
            "mcc": item.get("mcc"),
            "mnc": item.get("mnc"),
            "lac": item.get("lac"),
            "cellid": item.get("cellid"),
            "latitude": item.get("lat"),
            "longitude": item.get("lon"),
            "range_m": item.get("range"),
            "samples": item.get("samples"),
            "average_signal_strength": item.get("averageSignalStrength"),
        }

    def cell(
        self, mcc: int, mnc: int, lac: int, cellid: int
    ) -> SourceResult[dict[str, Any]]:
        """Posizione stimata di una cella MCC/MNC/LAC/CID."""
        result = self._get(
            "/cell/get",
            {"mcc": mcc, "mnc": mnc, "lac": lac, "cellid": cellid},
        )
        if not result.ok or result.data is None:
            return result  # type: ignore[return-value]
        payload = result.data
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta OpenCelliD non valida")
        if payload.get("error"):
            return ok_result(
                SOURCE_ID,
                {
                    "found": False,
                    "query": {
                        "mcc": mcc, "mnc": mnc, "lac": lac,
                        "cellid": cellid,
                    },
                    "_note": "cella non presente nel dataset OpenCelliD",
                },
                raw=payload,
            )
        data: dict[str, Any] = {
            "found": True,
            "cell": self._cell(payload),
            "_source": "opencellid.org (celle crowd-sourced, chiave gratuita)",
            "_note": _NOTE,
        }
        return ok_result(SOURCE_ID, data, raw=payload)

    def in_area(
        self, minlat: float, minlon: float, maxlat: float, maxlon: float
    ) -> SourceResult[dict[str, Any]]:
        """Celle note in un rettangolo lat/lon (BBOX OpenCelliD)."""
        if not (
            -90 <= minlat < maxlat <= 90
            and -180 <= minlon < maxlon <= 180
        ):
            return error_result(
                SOURCE_ID,
                "rettangolo non valido: serve minlat<maxlat entro "
                "-90..90 e minlon<maxlon entro -180..180",
            )
        bbox = f"{minlat},{minlon},{maxlat},{maxlon}"
        result = self._get("/cell/getInArea", {"BBOX": bbox})
        if not result.ok or result.data is None:
            return result  # type: ignore[return-value]
        payload = result.data
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta OpenCelliD non valida")
        cells = [
            self._cell(item)
            for item in payload.get("cells") or []
            if isinstance(item, Mapping)
        ]
        data: dict[str, Any] = {
            "query": {"bbox": bbox},
            "cells": cells[: self.config.max_cells],
            "count": min(len(cells), self.config.max_cells),
            "total": payload.get("count", len(cells)),
            "_source": "opencellid.org (celle crowd-sourced, chiave gratuita)",
            "_note": _NOTE,
        }
        return ok_result(SOURCE_ID, data, raw=payload)


def opencellid_cell(
    mcc: int, mnc: int, lac: int, cellid: int,
    http: HttpClient, api_key: str | None = None,
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: cella OpenCelliD per MCC/MNC/LAC/CID."""
    return OpenCellIdSource(
        http, OpenCellIdConfig(api_key=api_key)
    ).cell(mcc, mnc, lac, cellid)


__all__ = ["OpenCellIdConfig", "OpenCellIdSource", "opencellid_cell"]
