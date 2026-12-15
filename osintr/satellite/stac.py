"""Metadati STAC Sentinel-2 / Landsat dal Planetary Computer (SENZA chiave).

Interroga il catalogo STAC del Microsoft Planetary Computer
(``planetarycomputer.microsoft.com/api/stac/v1/search``), accessibile
senza chiave, e restituisce SOLO metadati e catalogazione delle scene
disponibili per un'area e un intervallo di date: identificativo della
scena, collezione, data di acquisizione, copertura nuvolosa,
risoluzione, piattaforma e link ai dati.

NESSUN download raster in questo modulo: se un metadato punta a un
file raster (asset ``visual``, ``B04``, ``B08``...), viene restituito
solo il riferimento (URL) in ``StacScene.data_links``. Scaricare un
raster richiederebbe rasterio/GDAL, che non fanno parte di questo giro.

Collezioni interrogate di default:

- ``sentinel-2-l2a`` (Sentinel-2 L2A, risoluzione 10 m);
- ``landsat-c2-l2`` (Landsat Collection 2 Level-2, risoluzione 30 m).

Come il modulo meteo, restituisce sempre ``SourceResult`` (mai
eccezioni verso il chiamante, mai traceback) e non viene cablato qui
nel modulo satellite: espone funzioni pulite, vedi lo snippet di
cablaggio in fondo al file.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Mapping, Sequence

from ..ports.http import HttpClient
from ..sources._common import (
    SourceResult,
    error_result,
    ok_result,
    parse_json,
    response_error,
    response_status,
    service_message,
)

STAC_SEARCH_URL = (
    "https://planetarycomputer.microsoft.com/api/stac/v1/search"
)
USER_AGENT = "osintr/0.5.0"

SOURCE_ID = "stac"
LABEL = "Planetary Computer STAC"

SENTINEL_2_COLLECTION = "sentinel-2-l2a"
LANDSAT_COLLECTION = "landsat-c2-l2"
DEFAULT_COLLECTIONS = (SENTINEL_2_COLLECTION, LANDSAT_COLLECTION)

DEFAULT_LIMIT = 10
MAX_LIMIT = 100


# --- Errori in italiano chiaro ---------------------------------------------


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
            f"Richiesta non valida per {LABEL} (400): area o date rifiutate "
            "dal catalogo."
            + (f" Dettaglio: {raw}" if raw else "")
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


# --- Validazione input ------------------------------------------------------


def _parse_date(value: Any) -> date | None:
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip()[:10])
        except ValueError:
            return None
    return None


def _validate_bbox(bbox: Any) -> list[float] | str:
    """Restituisce la bbox normalizzata [minlon, minlat, maxlon, maxlat]
    oppure il messaggio di errore in italiano."""

    if not isinstance(bbox, Sequence) or isinstance(bbox, (str, bytes)):
        return (
            "Area non valida: servono quattro numeri "
            "[longitudine minima, latitudine minima, longitudine massima, "
            "latitudine massima]."
        )
    if len(bbox) != 4:
        return (
            "Area non valida: servono esattamente quattro numeri "
            "[longitudine minima, latitudine minima, longitudine massima, "
            "latitudine massima]."
        )
    try:
        values = [float(v) for v in bbox]  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "Area non valida: i quattro valori devono essere numeri."
    for value in values:
        if value != value or value in (float("inf"), float("-inf")):
            return "Area non valida: i valori devono essere numeri finiti."
    min_lon, min_lat, max_lon, max_lat = values
    if not (-180.0 <= min_lon <= 180.0 and -180.0 <= max_lon <= 180.0):
        return (
            "Area non valida: le longitudini devono essere tra -180 e 180."
        )
    if not (-90.0 <= min_lat <= 90.0 and -90.0 <= max_lat <= 90.0):
        return "Area non valida: le latitudini devono essere tra -90 e 90."
    if not (min_lon < max_lon and min_lat < max_lat):
        return (
            "Area non valida: la longitudine minima deve essere minore di "
            "quella massima e la latitudine minima minore di quella massima."
        )
    return values


# --- Modelli ----------------------------------------------------------------


@dataclass(frozen=True)
class StacScene:
    """Metadati di una scena satellitare (nessun raster, solo riferimenti)."""

    scene_id: str
    collection: str
    acquired: str  # data/ora di acquisizione ISO 8601
    cloud_cover_pct: float | None
    resolution_m: float | None  # GSD (ground sample distance)
    platform: str | None
    bbox: tuple[float, float, float, float]
    # Riferimenti ai dati (URL): nome asset -> href. NON scaricati.
    data_links: Mapping[str, str] = field(default_factory=dict)
    thumbnail_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scene_id": self.scene_id,
            "collection": self.collection,
            "acquired": self.acquired,
            "cloud_cover_pct": self.cloud_cover_pct,
            "resolution_m": self.resolution_m,
            "platform": self.platform,
            "bbox": list(self.bbox),
            "data_links": dict(self.data_links),
            "thumbnail_url": self.thumbnail_url,
            "note": "Solo metadati e riferimenti: nessun raster scaricato.",
        }


@dataclass(frozen=True)
class StacSearchResult:
    """Esito della ricerca nel catalogo STAC."""

    scenes: tuple[StacScene, ...]
    total_matched: int | None
    collections: tuple[str, ...]
    bbox: tuple[float, float, float, float]
    start_date: str
    end_date: str
    max_cloud_cover_pct: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenes": [scene.to_dict() for scene in self.scenes],
            "scene_count": len(self.scenes),
            "total_matched": self.total_matched,
            "collections": list(self.collections),
            "bbox": list(self.bbox),
            "start_date": self.start_date,
            "end_date": self.end_date,
            "max_cloud_cover_pct": self.max_cloud_cover_pct,
            "source": "Planetary Computer STAC (senza chiave)",
            "note": "Solo metadati e riferimenti: nessun raster scaricato.",
        }


# --- Parsing ----------------------------------------------------------------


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


def _parse_scene(feature: Mapping[str, Any]) -> StacScene | None:
    if not isinstance(feature, Mapping):
        return None
    properties = feature.get("properties") or {}
    if not isinstance(properties, Mapping):
        return None
    scene_id = str(feature.get("id") or "")
    collection = str(feature.get("collection") or "")
    acquired = str(properties.get("datetime") or "")
    if not scene_id or not collection or not acquired:
        return None
    raw_bbox = feature.get("bbox") or []
    bbox_values = [_as_float(v) for v in raw_bbox] if len(raw_bbox) == 4 else []
    if len(bbox_values) != 4 or any(v is None for v in bbox_values):
        bbox = (0.0, 0.0, 0.0, 0.0)
    else:
        bbox = tuple(bbox_values)  # type: ignore[assignment]
    assets = feature.get("assets") or {}
    links: dict[str, str] = {}
    thumbnail_url: str | None = None
    if isinstance(assets, Mapping):
        for name, asset in assets.items():
            if not isinstance(asset, Mapping):
                continue
            href = asset.get("href")
            if not isinstance(href, str) or not href:
                continue
            if name in {"thumbnail", "rendered_preview"}:
                thumbnail_url = href
            else:
                links[str(name)] = href
    return StacScene(
        scene_id=scene_id,
        collection=collection,
        acquired=acquired,
        cloud_cover_pct=_as_float(properties.get("eo:cloud_cover")),
        resolution_m=_as_float(properties.get("gsd")),
        platform=(
            str(properties.get("platform"))
            if properties.get("platform") is not None
            else None
        ),
        bbox=bbox,  # type: ignore[arg-type]
        data_links=links,
        thumbnail_url=thumbnail_url,
    )


# --- Ricerca -----------------------------------------------------------------


def search_scenes(
    bbox: Any,
    start_date: Any,
    end_date: Any,
    http: HttpClient,
    *,
    collections: Sequence[str] = DEFAULT_COLLECTIONS,
    max_cloud_cover: float | None = None,
    limit: int = DEFAULT_LIMIT,
) -> SourceResult[StacSearchResult]:
    """Scene Sentinel-2 / Landsat disponibili per area e date (solo metadati).

    ``bbox`` e' [minlon, minlat, maxlon, maxlat]; le date sono
    ``AAAA-MM-GG`` (o ``datetime.date``). ``max_cloud_cover`` filtra le
    scene con copertura nuvolosa superiore (percentuale 0-100).
    Restituisce metadati e link ai dati: nessun raster viene scaricato.
    Input non validi o errori del servizio restituiscono
    ``status="error"`` con messaggio in italiano, mai un'eccezione.
    """

    validated_bbox = _validate_bbox(bbox)
    if isinstance(validated_bbox, str):
        return error_result(SOURCE_ID, validated_bbox)
    start = _parse_date(start_date)
    end = _parse_date(end_date)
    if start is None or end is None:
        return error_result(
            SOURCE_ID,
            "Date non valide: usa il formato AAAA-MM-GG, ad esempio "
            "2026-12-01.",
        )
    if start > end:
        return error_result(
            SOURCE_ID,
            "Date non valide: la data di inizio deve essere precedente o "
            "uguale alla data di fine.",
        )
    if max_cloud_cover is not None:
        cloud = _as_float(max_cloud_cover)
        if cloud is None or not 0.0 <= cloud <= 100.0:
            return error_result(
                SOURCE_ID,
                "Copertura nuvolosa non valida: deve essere una percentuale "
                "tra 0 e 100.",
            )
        max_cloud_cover = cloud
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        return error_result(
            SOURCE_ID,
            "Limite non valido: deve essere un numero intero di almeno 1.",
        )
    limit = min(limit, MAX_LIMIT)
    wanted = [str(c).strip() for c in collections if str(c).strip()]
    if not wanted:
        return error_result(
            SOURCE_ID,
            "Nessuna collezione indicata: scegli almeno una tra "
            "'sentinel-2-l2a' e 'landsat-c2-l2'.",
        )

    body: dict[str, Any] = {
        "collections": wanted,
        "bbox": validated_bbox,
        "datetime": (
            f"{start.isoformat()}T00:00:00Z/{end.isoformat()}T23:59:59Z"
        ),
        "limit": limit,
        "sortby": [{"field": "properties.datetime", "direction": "desc"}],
    }
    if max_cloud_cover is not None:
        body["query"] = {"eo:cloud_cover": {"lt": max_cloud_cover}}

    try:
        response = http.post(
            STAC_SEARCH_URL,
            json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/geo+json",
                "User-Agent": USER_AGENT,
            },
        )
    except Exception as exc:  # mai traceback verso il chiamante
        return error_result(
            SOURCE_ID,
            f"Il servizio {LABEL} non e' raggiungibile (rete o timeout): "
            "controlla la connessione e riprova.",
            metadata={"dettaglio_tecnico": f"{type(exc).__name__}: {exc}"},
        )
    status = response_status(response)
    if status not in range(200, 300):
        return _failure(response)
    try:
        payload = parse_json(response)
    except ValueError as exc:
        return error_result(
            SOURCE_ID,
            f"Risposta non valida ricevuta da {LABEL}: il catalogo ha "
            "restituito dati non leggibili. Riprova piu' tardi.",
            metadata={"dettaglio_tecnico": str(exc)},
        )
    if not isinstance(payload, dict) or not isinstance(
        payload.get("features"), list
    ):
        return error_result(
            SOURCE_ID,
            f"Risposta non valida ricevuta da {LABEL}: formato inatteso.",
            raw=payload,
        )
    scenes = tuple(
        scene
        for feature in payload["features"]
        if (scene := _parse_scene(feature)) is not None
    )
    total = payload.get("numberMatched")
    total_matched = int(total) if isinstance(total, int) else None
    return ok_result(
        SOURCE_ID,
        StacSearchResult(
            scenes=scenes,
            total_matched=total_matched,
            collections=tuple(wanted),
            bbox=tuple(validated_bbox),  # type: ignore[arg-type]
            start_date=start.isoformat(),
            end_date=end.isoformat(),
            max_cloud_cover_pct=max_cloud_cover,
        ),
        raw=payload,
    )


__all__ = [
    "DEFAULT_COLLECTIONS",
    "LANDSAT_COLLECTION",
    "SENTINEL_2_COLLECTION",
    "STAC_SEARCH_URL",
    "StacScene",
    "StacSearchResult",
    "search_scenes",
]

# --- Snippet di cablaggio (NON eseguito: da copiare dove serve) -------------
#
# Modulo satellite (osintr/satellite/images.py o reports.py): elencare le
# scene disponibili per l'area di interesse prima di qualsiasi analisi.
#
#     from osintr.satellite.stac import search_scenes
#
#     result = search_scenes(
#         bbox=[min_lon, min_lat, max_lon, max_lat],
#         start_date="2026-12-01",
#         end_date="2026-12-10",
#         http=http,
#         max_cloud_cover=20,
#     )
#     if result.ok and result.data is not None:
#         for scene in result.data.scenes:
#             # scene.scene_id, scene.collection, scene.acquired,
#             # scene.cloud_cover_pct, scene.resolution_m,
#             # scene.data_links: SOLO riferimenti (URL), mai scaricati.
#             ...
#     else:
#         # errore in italiano in result.status.error; il catalogo non
#         # e' disponibile ma l'analisi locale puo' proseguire.
#
# Per scaricare un raster da un link in scene.data_links servirebbero
# rasterio/GDAL: NON farlo in questo giro, il modulo restituisce solo
# i riferimenti.
